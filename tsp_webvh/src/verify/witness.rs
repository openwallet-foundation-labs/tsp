//! Witness proofs (spec §The Witness Proofs File): a `did-witness.json` is an array of
//! `{ "versionId", "proof": [...] }`, each proof a Data Integrity proof over the document
//! `{"versionId": "<versionId>"}` by a witness's `did:key`.

use super::proof;
use crate::Error;
use crate::crypto::Crypto;
use crate::log::Cryptosuite;
use serde_json::{Value, json};
use std::collections::BTreeSet;

/// The distinct witnesses among `allowed` with a verifying proof over `version_id` in the
/// witness file. A proof by a key not in `allowed` is discarded, as the method says, not an
/// error; a malformed or failing proof is an error. The caller counts the result against
/// the threshold.
pub fn signers(
    crypto: &impl Crypto,
    witness_file: &Value,
    version_id: &str,
    allowed: &[String],
    suites: &[Cryptosuite],
) -> Result<Vec<String>, Error> {
    let records = witness_file
        .as_array()
        .ok_or_else(|| Error::Witness("the witness file is not an array".into()))?;
    let signed = json!({ "versionId": version_id });
    let mut attributed = BTreeSet::new();
    for record in records {
        if record["versionId"].as_str() != Some(version_id) {
            continue;
        }
        let proofs: Vec<&Value> = match &record["proof"] {
            Value::Array(list) => list.iter().collect(),
            p @ Value::Object(_) => vec![p],
            _ => {
                return Err(Error::Witness(format!(
                    "version {version_id}: a record has no proof"
                )));
            }
        };
        for p in proofs {
            let who = proof::verify(crypto, p, &signed, suites)
                .map_err(|e| Error::Witness(format!("version {version_id}: {e}")))?;
            let id = format!("did:key:{}", who.multikey);
            if allowed.contains(&id) {
                attributed.insert(id);
            }
        }
    }
    Ok(attributed.into_iter().collect())
}
