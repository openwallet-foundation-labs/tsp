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
                &mut ed25519_dalek::rand_core::UnwrapErr(getrandom::SysRng),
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

/// Whether a verifier admits an ML-DSA-65 log: the Affinidi backend does only with the
/// patched library (`.cargo/affinidi-patch.toml`).
async fn admits_ml_dsa_65<V: Verifier>(v: &V) -> bool {
    let (k1, k2) = (
        TestKey::generate(KeyType::MlDsa65),
        TestKey::generate(KeyType::MlDsa65),
    );
    let e1 = genesis(&k1, &k2, &[]);
    match verify(v, &[&e1], None, &Policy::default()).await {
        Ok(_) => true,
        Err(e) => {
            eprintln!("no mldsa65-jcs-2024 in this backend ({e}); post-quantum scenarios skipped");
            false
        }
    }
}

/// Every scenario, against one verifier.
async fn exercise<V: Verifier>(v: &V) {
    let policy = Policy::default();
    let pq = admits_ml_dsa_65(v).await;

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

    if pq {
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
        let [d2, d3] =
            write::deactivation(&RustCrypto, &p1, &m2.multikey(), &|d| m2.sign(d)).unwrap();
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
    }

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

/// The incremental reader, entry by entry as a publisher appends, agrees with the whole-log
/// verifier, and a publisher's single-version witness check holds.
#[cfg(feature = "backend-native")]
#[tokio::test]
async fn the_reader_agrees_with_the_verifier() {
    use tsp_webvh::{NativeVerifier, Reader, crypto::RustCrypto};
    let (k1, k2, k3) = (
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::MlDsa65),
        TestKey::generate(KeyType::MlDsa65),
    );
    let witness = TestKey::generate(KeyType::MlDsa65);
    let e1 = genesis(&k1, &k2, &[format!("did:key:{}", witness.multikey())]);
    let e2 = handover(&e1, &k2, &k3, "https://example.com/b");
    let attest = |e: &Value| {
        let mut doc = Map::new();
        doc.insert("versionId".into(), e["versionId"].clone());
        let p = write::proof(
            &RustCrypto,
            &doc,
            &witness.multikey(),
            &write::now(),
            &|d| witness.sign(d),
        )
        .unwrap();
        json!({ "versionId": e["versionId"], "proof": [p] })
    };
    let witness_file = json!([attest(&e1), attest(&e2)]);

    let now = write::now_secs();
    let mut reader = Reader::first(RustCrypto, Policy::default(), &e1, now).unwrap();
    assert_eq!(reader.versions().len(), 1);
    assert_eq!(reader.update_keys(), [k1.multikey()]);
    // the appended entry alone, as a server checks it, with only its own witness proof
    reader.apply(&e2).unwrap();
    reader
        .check_witnesses(Some(&json!([attest(&e2)])), 2)
        .unwrap();
    assert!(
        reader
            .check_witnesses(Some(&json!([attest(&e1)])), 2)
            .is_err()
    );
    reader.check_witnesses(Some(&witness_file), 1).unwrap();
    assert_eq!(reader.tip().number, 2);
    assert_eq!(reader.update_keys(), [k2.multikey()]);
    assert_eq!(reader.witness().unwrap().threshold, 1);

    let whole = NativeVerifier::new()
        .at(now)
        .verify(
            &did_of(&e1),
            &log_of(&[&e1, &e2]),
            Some(&witness_file.to_string()),
            &Policy::default(),
        )
        .await
        .unwrap();
    assert_eq!(reader.resolution(&did_of(&e1)).unwrap(), whole);
    // a reader asked for another DID refuses, as the verifier does
    assert!(reader.resolution("did:webvh:QmOther:example.com").is_err());
    // a time before the entries refuses them
    assert!(Reader::first(RustCrypto, Policy::default(), &e1, now - 3600).is_err());
}

/// Any document signed the way the method signs: who signed it, under which suite.
#[test]
fn a_documents_proofs_say_who_signed_it() {
    use tsp_webvh::verify::proof;
    let (ed, ml) = (
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::MlDsa65),
    );
    let mut doc = Map::new();
    doc.insert("hello".into(), json!("world"));
    let p1 = write::proof(&RustCrypto, &doc, &ed.multikey(), &write::now(), &|d| {
        ed.sign(d)
    })
    .unwrap();
    let p2 = write::proof(&RustCrypto, &doc, &ml.multikey(), &write::now(), &|d| {
        ml.sign(d)
    })
    .unwrap();
    doc.insert("proof".into(), json!([p1, p2]));
    let signed = proof::verify_all(&RustCrypto, &doc, &Policy::default().entry_suites).unwrap();
    assert_eq!(signed[0].multikey, ed.multikey());
    assert_eq!(signed[0].suite, Cryptosuite::EddsaJcs2022);
    assert_eq!(signed[1].multikey, ml.multikey());
    assert_eq!(signed[1].suite, Cryptosuite::Mldsa65Jcs2024);
    // under 1.0's policy the ML-DSA-65 proof is refused, and a tampered document fails
    assert!(proof::verify_all(&RustCrypto, &doc, &Policy::spec_1_0().entry_suites).is_err());
    doc.insert("hello".into(), json!("there"));
    assert!(proof::verify_all(&RustCrypto, &doc, &Policy::default().entry_suites).is_err());
}

#[cfg(all(feature = "backend-native", feature = "crypto-aws-lc-rs"))]
#[tokio::test]
async fn the_native_verifier_over_aws_lc_passes_every_scenario() {
    exercise(&tsp_webvh::NativeVerifier::with_crypto(
        tsp_webvh::crypto::AwsLcCrypto,
    ))
    .await;
}

/// The two cryptographies compute the same hash data and accept each other's proofs.
#[cfg(feature = "crypto-aws-lc-rs")]
#[test]
fn rustcrypto_and_aws_lc_agree() {
    use tsp_webvh::crypto::{AwsLcCrypto, Crypto, hash_data};
    for suite in [Cryptosuite::EddsaJcs2022, Cryptosuite::Mldsa65Jcs2024] {
        assert_eq!(
            RustCrypto.hash(suite, b"abc"),
            AwsLcCrypto.hash(suite, b"abc")
        );
        assert_eq!(
            hash_data(&RustCrypto, suite, "{}", "[]"),
            hash_data(&AwsLcCrypto, suite, "{}", "[]")
        );
    }
    let (ed, ml) = (
        TestKey::generate(KeyType::Ed25519),
        TestKey::generate(KeyType::MlDsa65),
    );
    let mut doc = Map::new();
    doc.insert("hello".into(), json!("world"));
    for key in [&ed, &ml] {
        // written with RustCrypto's hashing, verified by AWS-LC, and the other way round
        let p = write::proof(&RustCrypto, &doc, &key.multikey(), &write::now(), &|d| {
            key.sign(d)
        })
        .unwrap();
        let mut signed = doc.clone();
        signed.insert("proof".into(), json!([p]));
        let suites = Policy::default().entry_suites;
        assert_eq!(
            tsp_webvh::verify::proof::verify_all(&AwsLcCrypto, &signed, &suites).unwrap()[0]
                .multikey,
            key.multikey()
        );
        let p = write::proof(&AwsLcCrypto, &doc, &key.multikey(), &write::now(), &|d| {
            key.sign(d)
        })
        .unwrap();
        let mut signed = doc.clone();
        signed.insert("proof".into(), json!([p]));
        assert_eq!(
            tsp_webvh::verify::proof::verify_all(&RustCrypto, &signed, &suites).unwrap()[0]
                .multikey,
            key.multikey()
        );
        // a wrong signature is refused by both
        let mut bad = signed.clone();
        bad["proof"][0]["proofValue"] = json!("z3MvGcVxzRzzMvGcVxzRzzMvGcVxzRzz");
        assert!(tsp_webvh::verify::proof::verify_all(&AwsLcCrypto, &bad, &suites).is_err());
        assert!(tsp_webvh::verify::proof::verify_all(&RustCrypto, &bad, &suites).is_err());
    }
}

/// Under the FIPS feature the validated module is the one in force, not the ordinary build.
#[cfg(feature = "crypto-aws-lc-rs-fips")]
#[test]
fn the_fips_module_is_in_force() {
    aws_lc_rs::try_fips_mode().expect("AWS-LC is in FIPS mode");
}
