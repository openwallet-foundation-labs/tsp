//! Data Integrity proofs with JCS canonicalisation, as `did:webvh` uses them on log entries,
//! witness proofs, and any other document a party signs the same way.

use crate::Error;
use crate::crypto::{Crypto, hash_data};
use crate::log::{Cryptosuite, decode_multikey, jcs};
use serde_json::{Map, Value};

/// One proof that verified: who made it and how.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Signed {
    /// The multikey the proof's `did:key` verification method names.
    pub multikey: String,
    pub suite: Cryptosuite,
    /// The proof's `created` time, if it has one.
    pub created: Option<String>,
}

/// Verify one proof over `signed`, the document without its `proof`: the proof's shape, a
/// cryptosuite among `suites` and of the key's own type, a `did:key` verification method
/// whose fragment is its body, and the signature over the suite's hash data.
pub fn verify(
    crypto: &impl Crypto,
    proof: &Value,
    signed: &Value,
    suites: &[Cryptosuite],
) -> Result<Signed, Error> {
    let malformed = |m: &str| Error::Proof(m.to_string());
    let proof = proof
        .as_object()
        .ok_or_else(|| malformed("the proof is not an object"))?;
    let text = |key: &str| proof.get(key).and_then(Value::as_str);
    if text("type") != Some("DataIntegrityProof") {
        return Err(malformed("the proof is not a DataIntegrityProof"));
    }
    let suite_name =
        text("cryptosuite").ok_or_else(|| malformed("the proof names no cryptosuite"))?;
    let suite = Cryptosuite::parse(suite_name)
        .filter(|s| suites.contains(s))
        .ok_or_else(|| Error::Proof(format!("cryptosuite {suite_name} is not admitted")))?;
    if text("proofPurpose") != Some("assertionMethod") {
        return Err(malformed("proofPurpose is not assertionMethod"));
    }
    let vm = text("verificationMethod").ok_or_else(|| malformed("no verificationMethod"))?;
    let (body, fragment) = vm
        .strip_prefix("did:key:")
        .and_then(|rest| rest.split_once('#'))
        .ok_or_else(|| malformed("verificationMethod is not did:key:<key>#<key>"))?;
    if body != fragment {
        return Err(malformed("verificationMethod's fragment is not its key"));
    }
    let (key_type, public_key) = decode_multikey(body)
        .ok_or_else(|| Error::Proof(format!("{body} is not a multikey this crate knows")))?;
    if Cryptosuite::for_key(key_type) != suite {
        return Err(Error::Proof(format!(
            "the key is not of {suite_name}'s type"
        )));
    }
    let signature = text("proofValue")
        .and_then(|v| bs58::decode(v.strip_prefix('z')?).into_vec().ok())
        .ok_or_else(|| malformed("proofValue is not base58btc"))?;
    let mut options = proof.clone();
    options.remove("proofValue");
    let data = hash_data(crypto, suite, &jcs(&Value::Object(options)), &jcs(signed));
    crypto.verify(suite, &public_key, &data, &signature)?;
    Ok(Signed {
        multikey: body.to_string(),
        suite,
        created: text("created").map(str::to_string),
    })
}

/// Verify every proof of `document`, which carries them under `proof`, and say who made
/// each. A document without a proof, or with one that fails, is an error. This says which
/// keys signed; whether they were authorised is the caller's question.
pub fn verify_all(
    crypto: &impl Crypto,
    document: &Map<String, Value>,
    suites: &[Cryptosuite],
) -> Result<Vec<Signed>, Error> {
    let proofs: Vec<&Value> = match document.get("proof") {
        Some(Value::Array(list)) if !list.is_empty() => list.iter().collect(),
        Some(p @ Value::Object(_)) => vec![p],
        _ => return Err(Error::Proof("the document has no proof".into())),
    };
    let mut unsigned = document.clone();
    unsigned.remove("proof");
    let signed = Value::Object(unsigned);
    proofs
        .iter()
        .map(|p| verify(crypto, p, &signed, suites))
        .collect()
}
