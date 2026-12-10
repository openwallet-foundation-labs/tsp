//! One set of scenarios, run against every verifier this crate enables: logs the `write`
//! side produces, verified by each backend, must come out the same.

use serde_json::{Map, Value, json};
use tsp_webvh::crypto::RustCrypto;
use tsp_webvh::{Cryptosuite, Error, KeyType, Policy, Resolution, Verifier, write};

/// A signing key of either type, held in the test, with its multikey and a signer.
enum TestKey {
    Ed25519(Box<ed25519_dalek::SigningKey>),
    MlDsa65(Box<ml_dsa::SigningKey<ml_dsa::MlDsa65>>),
}

impl TestKey {
    fn generate(key_type: KeyType) -> Self {
        match key_type {
            KeyType::Ed25519 => TestKey::Ed25519(Box::new(ed25519_dalek::SigningKey::generate(
                &mut rand::rngs::OsRng,
            ))),
            KeyType::MlDsa65 => TestKey::MlDsa65(Box::new(
                <ml_dsa::SigningKey<ml_dsa::MlDsa65> as ml_dsa::Generate>::generate(),
            )),
        }
    }

    fn multikey(&self) -> String {
        match self {
            TestKey::Ed25519(k) => {
                tsp_webvh::multikey(KeyType::Ed25519, k.verifying_key().as_bytes())
            }
            TestKey::MlDsa65(k) => tsp_webvh::multikey(
                KeyType::MlDsa65,
                &ml_dsa::Keypair::verifying_key(k.as_ref()).encode(),
            ),
        }
    }

    fn sign(&self, data: &[u8]) -> Result<Vec<u8>, Error> {
        Ok(match self {
            TestKey::Ed25519(k) => ed25519_dalek::Signer::sign(k.as_ref(), data)
                .to_bytes()
                .to_vec(),
            TestKey::MlDsa65(k) => ml_dsa::Signer::sign(k.as_ref(), data).encode().to_vec(),
        })
    }
}

fn document(did: &str, endpoint: &str) -> Map<String, Value> {
    json!({
        "@context": ["https://www.w3.org/ns/did/v1"],
        "id": did,
        "service": [{ "id": format!("{did}#tsp"), "type": "TSPTransport", "serviceEndpoint": endpoint }],
    })
    .as_object()
    .cloned()
    .unwrap()
}

/// A first entry signed by `key`, committing `next`, with the given witnesses.
fn genesis(key: &TestKey, next: &TestKey, witnesses: &[String]) -> Value {
    let params = write::first_parameters(&write::key_hash(&next.multikey()), false, witnesses, &[]);
    write::first_entry(
        &RustCrypto,
        "did:webvh:{SCID}:example.com:ids:alice",
        &write::now(),
        params,
        &key.multikey(),
        document(
            "did:webvh:{SCID}:example.com:ids:alice",
            "https://example.com/a",
        ),
        &|d| key.sign(d),
    )
    .unwrap()
}

/// The entry after `previous`, signed by `key` (committed before), committing `next`.
fn handover(previous: &Value, key: &TestKey, next: &TestKey, endpoint: &str) -> Value {
    let did = previous["state"]["id"].as_str().unwrap();
    write::handover_entry(
        &RustCrypto,
        previous,
        Map::new(),
        document(did, endpoint),
        &key.multikey(),
        &write::key_hash(&next.multikey()),
        &|d| key.sign(d),
    )
    .unwrap()
}

fn log_of(entries: &[&Value]) -> String {
    entries.iter().map(|e| format!("{e}\n")).collect()
}

fn did_of(entry: &Value) -> String {
    entry["state"]["id"].as_str().unwrap().to_string()
}

fn suites<'a>(entries: &'a [&'a Value]) -> Vec<&'a str> {
    entries
        .iter()
        .map(|e| e["proof"][0]["cryptosuite"].as_str().unwrap())
        .collect()
}

async fn verify<V: Verifier>(
    v: &V,
    entries: &[&Value],
    witness: Option<&str>,
    policy: &Policy,
) -> Result<Resolution, Error> {
    v.verify(&did_of(entries[0]), &log_of(entries), witness, policy)
        .await
}

/// Every scenario, against one verifier.
async fn exercise<V: Verifier>(v: &V) {
    let policy = Policy::default();

    // an Ed25519 log of two entries: the second hands over to the committed successor
    let (k1, k2, k3) = (
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::Ed25519),
    );
    let e1 = genesis(&k1, &k2, &[]);
    let e2 = handover(&e1, &k2, &k3, "https://example.com/b");
    let r = verify(v, &[&e1, &e2], None, &policy)
        .await
        .expect("an Ed25519 log verifies");
    assert_eq!(r.metadata.version_number, 2);
    assert!(r.metadata.version_id.starts_with("2-"));
    assert_eq!(r.document["id"], did_of(&e1));
    assert_eq!(
        r.document["service"][0]["serviceEndpoint"],
        "https://example.com/b"
    );
    assert_eq!(r.update_keys, vec![k2.multikey()]);
    assert_eq!(r.next_key_hashes, vec![write::key_hash(&k3.multikey())]);
    assert_eq!(r.versions.len(), 2);
    assert_eq!(r.entry["versionId"], e2["versionId"]);
    assert!(!r.metadata.deactivated);
    // the same log under the 1.0 policy: all Ed25519, admitted
    verify(v, &[&e1, &e2], None, &Policy::spec_1_0())
        .await
        .expect("1.0 admits eddsa-jcs-2022");

    // an entry signed by a key the log never committed does not verify
    let stranger = TestKey::generate(KeyType::Ed25519);
    let forged = handover(&e1, &stranger, &k3, "https://example.com/x");
    assert!(
        verify(v, &[&e1, &forged], None, &policy).await.is_err(),
        "a stranger's entry"
    );

    // a document changed after signing does not verify
    let mut tampered = e2.clone();
    tampered["state"]["service"][0]["serviceEndpoint"] = json!("https://evil.example");
    assert!(
        verify(v, &[&e1, &tampered], None, &policy).await.is_err(),
        "a tampered entry"
    );

    // an ML-DSA-65 log: verified under the default policy, refused under 1.0's
    let (m1, m2, m3) = (
        TestKey::generate(KeyType::MlDsa65),
        TestKey::generate(KeyType::MlDsa65),
        TestKey::generate(KeyType::MlDsa65),
    );
    let p1 = genesis(&m1, &m2, &[]);
    let p2 = handover(&p1, &m2, &m3, "https://example.com/pq");
    assert_eq!(suites(&[&p1, &p2]), vec!["mldsa65-jcs-2024"; 2]);
    let r = verify(v, &[&p1, &p2], None, &policy)
        .await
        .expect("an ML-DSA-65 log verifies");
    assert_eq!(r.update_keys, vec![m2.multikey()]);
    assert!(matches!(
        verify(v, &[&p1, &p2], None, &Policy::spec_1_0()).await,
        Err(Error::Proof(_))
    ));

    // an Ed25519 log moves to ML-DSA-65 keys: the committing entry is still Ed25519-signed
    let (n1, n2, n3, n4) = (
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::MlDsa65),
        TestKey::generate(KeyType::MlDsa65),
    );
    let q1 = genesis(&n1, &n2, &[]);
    let q2 = handover(&q1, &n2, &n3, "https://example.com/moving");
    let q3 = handover(&q2, &n3, &n4, "https://example.com/moved");
    assert_eq!(
        suites(&[&q1, &q2, &q3]),
        vec!["eddsa-jcs-2022", "eddsa-jcs-2022", "mldsa65-jcs-2024"]
    );
    let r = verify(v, &[&q1, &q2, &q3], None, &policy)
        .await
        .expect("the move verifies");
    assert_eq!(r.update_keys, vec![n3.multikey()]);
    assert_eq!(r.metadata.version_number, 3);

    // deactivation: two entries end the log, and the state says so
    let [d2, d3] = write::deactivation(&RustCrypto, &p1, &m2.multikey(), &|d| m2.sign(d)).unwrap();
    let r = verify(v, &[&p1, &d2, &d3], None, &policy)
        .await
        .expect("a deactivated log verifies");
    assert!(r.metadata.deactivated);
    assert_eq!(r.metadata.version_number, 3);
    assert!(r.update_keys.is_empty());
    // nothing follows a deactivation
    let after = handover(&d3, &m2, &m3, "https://example.com/after");
    let outcome = verify(v, &[&p1, &d2, &d3, &after], None, &policy).await;
    assert!(
        outcome.is_err() || outcome.unwrap().metadata.deactivated,
        "an entry after the end"
    );

    // a witness signing with ML-DSA-65 over an Ed25519 log: its proof over the versionId
    // admits the entry, and only the witness's suite is at issue under 1.0's policy
    let witness = TestKey::generate(KeyType::MlDsa65);
    let w1 = genesis(&k1, &k2, &[format!("did:key:{}", witness.multikey())]);
    let mut attested = Map::new();
    attested.insert("versionId".into(), w1["versionId"].clone());
    let proof = write::proof(
        &RustCrypto,
        &attested,
        &witness.multikey(),
        &write::now(),
        &|d| witness.sign(d),
    )
    .unwrap();
    assert_eq!(proof["cryptosuite"], Cryptosuite::Mldsa65Jcs2024.as_str());
    let witness_file = json!([{ "versionId": w1["versionId"], "proof": [proof] }]).to_string();
    let r = verify(v, &[&w1], Some(&witness_file), &policy)
        .await
        .expect("a witnessed entry verifies");
    assert_eq!(
        r.metadata.witness,
        Some(tsp_webvh::Witnesses::Value {
            threshold: 1,
            witnesses: vec![tsp_webvh::Witness {
                id: format!("did:key:{}", witness.multikey())
            }],
        })
    );
    // without its proof the threshold is not met; under 1.0's policy the suite is refused
    assert!(
        verify(v, &[&w1], None, &policy).await.is_err(),
        "a witnessed entry without proof"
    );
    assert!(matches!(
        verify(v, &[&w1], Some(&witness_file), &Policy::spec_1_0()).await,
        Err(Error::Witness(_))
    ));

    // the identifier must be the log's
    assert!(
        v.verify(
            "did:webvh:QmOther:example.com",
            &log_of(&[&e1]),
            None,
            &policy
        )
        .await
        .is_err()
    );
    assert!(matches!(
        v.verify("did:web:example.com", &log_of(&[&e1]), None, &policy)
            .await,
        Err(Error::InvalidDid(_) | Error::Unsupported(_) | Error::Validation(_))
    ));
}

#[cfg(feature = "backend-didwebvh-rs")]
#[tokio::test]
async fn the_affinidi_backend_passes_every_scenario() {
    exercise(&tsp_webvh::AffinidiVerifier).await;
}

#[cfg(feature = "backend-native")]
#[tokio::test]
async fn the_native_verifier_passes_every_scenario() {
    exercise(&tsp_webvh::NativeVerifier::new()).await;
}
