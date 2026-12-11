//! The method's data: key types and their multikeys, cryptosuites, hashes, and what a
//! verified log resolves to.

use serde::{Deserialize, Serialize};
use serde_json::Value;

/// The method and version this crate writes.
pub const METHOD: &str = "did:webvh:1.0";

/// The types of key that may sign a log entry or a witness proof.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum KeyType {
    Ed25519,
    MlDsa65,
}

impl KeyType {
    /// The multicodec prefix as an unsigned varint: `ed 01` for Ed25519, `91 24`
    /// (`mldsa-65-pub`, 0x1211) for ML-DSA-65.
    pub fn multicodec_prefix(self) -> &'static [u8] {
        match self {
            KeyType::Ed25519 => &[0xed, 0x01],
            KeyType::MlDsa65 => &[0x91, 0x24],
        }
    }

    /// The length of a public key of this type.
    pub fn public_key_len(self) -> usize {
        match self {
            KeyType::Ed25519 => 32,
            KeyType::MlDsa65 => 1952,
        }
    }
}

/// The Data Integrity cryptosuites a log entry or witness proof may carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum Cryptosuite {
    /// Ed25519 over SHA-256 hash data; the suite `did:webvh` 1.0 mandates.
    #[serde(rename = "eddsa-jcs-2022")]
    EddsaJcs2022,
    /// ML-DSA-65 over SHA-384 hash data, as the W3C Quantum-Resistant Cryptosuites draft
    /// assigns to security category 3; the suite `did:webvh` 2.0 proposes.
    #[serde(rename = "mldsa65-jcs-2024")]
    Mldsa65Jcs2024,
}

impl Cryptosuite {
    /// The suite a key of this type signs with.
    pub fn for_key(key_type: KeyType) -> Self {
        match key_type {
            KeyType::Ed25519 => Cryptosuite::EddsaJcs2022,
            KeyType::MlDsa65 => Cryptosuite::Mldsa65Jcs2024,
        }
    }

    /// The type of key this suite verifies with.
    pub fn key_type(self) -> KeyType {
        match self {
            Cryptosuite::EddsaJcs2022 => KeyType::Ed25519,
            Cryptosuite::Mldsa65Jcs2024 => KeyType::MlDsa65,
        }
    }

    /// The suite's name as a proof carries it.
    pub fn as_str(self) -> &'static str {
        match self {
            Cryptosuite::EddsaJcs2022 => "eddsa-jcs-2022",
            Cryptosuite::Mldsa65Jcs2024 => "mldsa65-jcs-2024",
        }
    }

    /// The suite a proof names; `None` for one this crate does not know.
    pub fn parse(name: &str) -> Option<Self> {
        match name {
            "eddsa-jcs-2022" => Some(Cryptosuite::EddsaJcs2022),
            "mldsa65-jcs-2024" => Some(Cryptosuite::Mldsa65Jcs2024),
            _ => None,
        }
    }
}

impl std::fmt::Display for Cryptosuite {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The multikey of a public key: `z` + base58btc(multicodec prefix ‖ key). What a log lists
/// in `updateKeys` and a witness is named by.
pub fn multikey(key_type: KeyType, public: &[u8]) -> String {
    let mut bytes = key_type.multicodec_prefix().to_vec();
    bytes.extend_from_slice(public);
    format!("z{}", bs58::encode(bytes).into_string())
}

/// The key type a multikey names, by its multicodec prefix; `None` for one that is not
/// base58btc or whose prefix this crate does not know.
pub fn multikey_key_type(multikey: &str) -> Option<KeyType> {
    decode_multikey(multikey).map(|(t, _)| t)
}

/// A multikey's key type and public key bytes; `None` if it is not one this crate knows, or
/// the key has the wrong length for its type.
pub fn decode_multikey(multikey: &str) -> Option<(KeyType, Vec<u8>)> {
    let bytes = bs58::decode(multikey.strip_prefix('z')?).into_vec().ok()?;
    [KeyType::Ed25519, KeyType::MlDsa65]
        .into_iter()
        .find(|t| bytes.starts_with(t.multicodec_prefix()))
        .and_then(|t| {
            let key = &bytes[t.multicodec_prefix().len()..];
            (key.len() == t.public_key_len()).then(|| (t, key.to_vec()))
        })
}

/// JCS (RFC 8785) canonical form of a JSON value.
pub fn jcs(value: &Value) -> String {
    serde_json_canonicalizer::to_string(value).expect("a serde_json::Value always canonicalises")
}

/// `base58btc(multihash(sha256(bytes)))`: SCIDs, entry hashes and key hashes.
pub fn multihash_b58(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    let mut mh = Vec::with_capacity(34);
    mh.push(0x12);
    mh.push(0x20);
    mh.extend_from_slice(&digest);
    bs58::encode(mh).into_string()
}

/// The pre-rotation hash of a multikey: what goes in `nextKeyHashes`.
pub fn key_hash(multikey: &str) -> String {
    multihash_b58(multikey.as_bytes())
}

/// `did:key:<mb>#<mb>`, the verification method form the method requires of a proof.
pub fn verification_method(multikey: &str) -> String {
    format!("did:key:{multikey}#{multikey}")
}

/// The `versionId`s of a `did.jsonl`, oldest first; a line that is not an entry ends the
/// list.
pub fn versions_of(log: &str) -> Vec<String> {
    log.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            serde_json::from_str::<Value>(l)
                .ok()
                .and_then(|e| e["versionId"].as_str().map(str::to_string))
        })
        .take_while(Option::is_some)
        .flatten()
        .collect()
}

/// The cryptosuites named by the proofs of every entry of a `did.jsonl`, entry by entry; a
/// line that is not JSON, or a proof without a suite, is an error.
pub fn entry_suites(log: &str) -> Result<Vec<Vec<String>>, crate::Error> {
    log.lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| {
            let entry: Value = serde_json::from_str(l)
                .map_err(|e| crate::Error::Malformed(format!("a log entry is not JSON: {e}")))?;
            proof_suites(&entry["proof"])
        })
        .collect()
}

/// The cryptosuites named by the proofs of a `did-witness.json`.
pub fn witness_suites(witness: &str) -> Result<Vec<String>, crate::Error> {
    let records: Vec<Value> = serde_json::from_str(witness)
        .map_err(|e| crate::Error::Malformed(format!("the witness file is not JSON: {e}")))?;
    Ok(records
        .iter()
        .map(|r| proof_suites(&r["proof"]))
        .collect::<Result<Vec<_>, _>>()?
        .concat())
}

fn proof_suites(proofs: &Value) -> Result<Vec<String>, crate::Error> {
    let list = match proofs {
        Value::Array(list) => list.iter().collect::<Vec<_>>(),
        Value::Object(_) => vec![proofs],
        _ => return Err(crate::Error::Malformed("an entry has no proof".into())),
    };
    list.iter()
        .map(|p| {
            p["cryptosuite"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| crate::Error::Malformed("a proof names no cryptosuite".into()))
        })
        .collect()
}

/// A witness, named by its `did:key`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Witness {
    pub id: String,
}

/// The `witness` parameter: a threshold over a list, or none.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Witnesses {
    Value {
        threshold: u32,
        witnesses: Vec<Witness>,
    },
    // last: it matches anything
    Empty {},
}

/// What a verified log says about its tip, in the field names the method's resolution
/// metadata uses; this is also the shape stored in wallets, so its names are stable.
#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Metadata {
    /// `<n>-<hash>` of the tip.
    pub version_id: String,
    /// `n` of the tip.
    pub version_number: u32,
    /// The tip's `versionTime`.
    pub version_time: String,
    /// The first entry's `versionTime`.
    pub created: String,
    /// The tip's `versionTime` again, as the method reports it.
    pub updated: String,
    pub scid: String,
    pub portable: bool,
    pub deactivated: bool,
    /// The witness parameter in force at the tip.
    pub witness: Option<Witnesses>,
    /// The watchers the log names.
    pub watchers: Option<Vec<String>>,
}

/// A verified log: the document at its tip and what the log says about it.
#[derive(Clone, Debug, PartialEq)]
pub struct Resolution {
    /// The tip entry as verified: `versionId`, `versionTime`, `parameters`, `state`, `proof`.
    /// What the next entry is built after.
    pub entry: Value,
    /// The DID document at the tip (`state`).
    pub document: Value,
    pub metadata: Metadata,
    /// The multikeys that may sign the next entry.
    pub update_keys: Vec<String>,
    /// The hashes of the keys committed for the entry after that.
    pub next_key_hashes: Vec<String>,
    /// Every `versionId` of the log, oldest first.
    pub versions: Vec<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multikey_names_its_key_type_and_carries_its_key() {
        let ed = multikey(KeyType::Ed25519, &[7u8; 32]);
        assert!(ed.starts_with("z6Mk"));
        assert_eq!(
            decode_multikey(&ed),
            Some((KeyType::Ed25519, vec![7u8; 32]))
        );
        let ml = multikey(KeyType::MlDsa65, &[9u8; 1952]);
        assert_eq!(multikey_key_type(&ml), Some(KeyType::MlDsa65));
        assert_eq!(multikey_key_type("zNotAKey"), None);
        assert_eq!(
            multikey_key_type(&multikey(KeyType::Ed25519, &[7u8; 31])),
            None
        );
        assert_eq!(multikey_key_type("u6Mk"), None);
    }

    #[test]
    fn a_suite_follows_its_key_and_reads_back() {
        for t in [KeyType::Ed25519, KeyType::MlDsa65] {
            let s = Cryptosuite::for_key(t);
            assert_eq!(s.key_type(), t);
            assert_eq!(Cryptosuite::parse(s.as_str()), Some(s));
            assert_eq!(serde_json::to_value(s).unwrap(), s.as_str());
        }
        assert_eq!(Cryptosuite::parse("eddsa-rdfc-2022"), None);
    }

    #[test]
    fn the_witness_parameter_reads_and_writes_the_methods_json() {
        let w: Witnesses =
            serde_json::from_str(r#"{"threshold":1,"witnesses":[{"id":"did:key:z6Mk"}]}"#).unwrap();
        assert_eq!(
            w,
            Witnesses::Value {
                threshold: 1,
                witnesses: vec![Witness {
                    id: "did:key:z6Mk".into()
                }]
            }
        );
        assert_eq!(
            serde_json::from_str::<Witnesses>("{}").unwrap(),
            Witnesses::Empty {}
        );
    }

    #[test]
    fn suites_are_read_off_a_log_and_a_witness_file() {
        let log = "{\"versionId\":\"1-a\",\"proof\":[{\"cryptosuite\":\"eddsa-jcs-2022\"}]}\n\
                   {\"versionId\":\"2-b\",\"proof\":[{\"cryptosuite\":\"mldsa65-jcs-2024\"}]}\n";
        assert_eq!(
            entry_suites(log).unwrap(),
            vec![vec!["eddsa-jcs-2022"], vec!["mldsa65-jcs-2024"]]
        );
        assert_eq!(versions_of(log), vec!["1-a", "2-b"]);
        let witness = r#"[{"versionId":"1-a","proof":[{"cryptosuite":"eddsa-jcs-2022"}]}]"#;
        assert_eq!(witness_suites(witness).unwrap(), vec!["eddsa-jcs-2022"]);
        assert!(entry_suites("not json\n").is_err());
    }
}
