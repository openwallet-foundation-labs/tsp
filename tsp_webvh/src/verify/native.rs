//! The crate's own verifier: `did:webvh` 1.0's Read algorithm over the files the caller
//! holds. Every rule is checked here, in the order the method gives: the identifier, each
//! entry's version number, hash, time, parameters, authorised keys and proofs, the SCID of
//! the first entry, portability, deactivation, and the witness proofs against the witness
//! list in force for each entry. Cryptosuites are admitted by the caller's [`Policy`], and
//! hashes and signatures are computed by the [`Crypto`] it is built over.

use super::{Policy, Verifier};
use crate::crypto::{Crypto, RustCrypto, hash_data};
use crate::log::{
    Cryptosuite, METHOD, Metadata, Resolution, Witness, Witnesses, decode_multikey, jcs, key_hash,
    multihash_b58,
};
use crate::{Error, url};
use chrono::{DateTime, FixedOffset, Utc};
use serde_json::{Map, Value, json};
use std::collections::{HashMap, HashSet};

/// How far ahead of the verifier's clock a `versionTime` may be: the method's suggested
/// tolerance of five minutes.
const CLOCK_TOLERANCE_SECS: i64 = 300;

/// The parameter names `did:webvh` 1.0 defines; any other is an error, never ignored.
const PARAMETERS: [&str; 9] = [
    "method",
    "scid",
    "updateKeys",
    "nextKeyHashes",
    "witness",
    "watchers",
    "portable",
    "deactivated",
    "ttl",
];

/// The SDK's own `did:webvh` verifier, over a [`Crypto`].
#[derive(Clone, Copy, Debug, Default)]
pub struct NativeVerifier<C: Crypto = RustCrypto> {
    crypto: C,
}

impl NativeVerifier<RustCrypto> {
    pub fn new() -> Self {
        Self::default()
    }
}

impl<C: Crypto> NativeVerifier<C> {
    pub fn with_crypto(crypto: C) -> Self {
        NativeVerifier { crypto }
    }
}

impl<C: Crypto> Verifier for NativeVerifier<C> {
    async fn verify(
        &self,
        did: &str,
        log: &str,
        witness: Option<&str>,
        policy: &Policy,
    ) -> Result<Resolution, Error> {
        self.verify_log(did, log, witness, policy)
    }
}

fn validation(what: impl Into<String>) -> Error {
    Error::Validation(what.into())
}

/// A witness list in force: threshold and the `did:key`s.
#[derive(Clone, Debug, PartialEq, Eq)]
struct WitnessList {
    threshold: u32,
    ids: Vec<String>,
}

impl WitnessList {
    fn to_parameter(&self) -> Witnesses {
        Witnesses::Value {
            threshold: self.threshold,
            witnesses: self
                .ids
                .iter()
                .map(|id| Witness { id: id.clone() })
                .collect(),
        }
    }
}

/// The parameters in force while the log is read, entry by entry.
struct State {
    scid: String,
    update_keys: Vec<String>,
    next_key_hashes: Vec<String>,
    witness: Option<WitnessList>,
    watchers: Vec<String>,
    portable: bool,
    deactivated: bool,
}

/// One entry as read: what later steps need of it.
struct Entry {
    number: u32,
    version_id: String,
    version_time: String,
    /// The witness list this entry must satisfy, if any.
    witnessed_by: Option<WitnessList>,
    value: Value,
}

impl<C: Crypto> NativeVerifier<C> {
    fn verify_log(
        &self,
        did: &str,
        log: &str,
        witness_file: Option<&str>,
        policy: &Policy,
    ) -> Result<Resolution, Error> {
        let target = url::parse(did)?;
        let now = Utc::now().timestamp() + CLOCK_TOLERANCE_SECS;

        let mut entries: Vec<Entry> = Vec::new();
        let mut state: Option<State> = None;
        let mut prev_time: Option<DateTime<FixedOffset>> = None;
        let mut created = String::new();
        let mut did_seen = false;

        for (index, line) in log.lines().filter(|l| !l.trim().is_empty()).enumerate() {
            let n = index as u32 + 1;
            let entry: Map<String, Value> = serde_json::from_str::<Value>(line)
                .ok()
                .and_then(|v| v.as_object().cloned())
                .ok_or_else(|| validation(format!("entry {n} is not a JSON object")))?;
            let at = |what: &str| validation(format!("entry {n}: {what}"));

            // the entry's shape
            let version_id = string(&entry, "versionId").ok_or_else(|| at("no versionId"))?;
            let version_time = string(&entry, "versionTime").ok_or_else(|| at("no versionTime"))?;
            let params = entry
                .get("parameters")
                .and_then(Value::as_object)
                .ok_or_else(|| at("no parameters object"))?;
            let document = entry
                .get("state")
                .and_then(Value::as_object)
                .ok_or_else(|| at("no state object"))?;
            let proofs = match entry.get("proof") {
                Some(Value::Array(list)) if !list.is_empty() => list.clone(),
                Some(p @ Value::Object(_)) => vec![p.clone()],
                _ => return Err(at("no proof")),
            };
            for name in params.keys() {
                if !PARAMETERS.contains(&name.as_str()) {
                    return Err(at(&format!("unknown parameter {name}")));
                }
            }

            // the version number and the hash chain
            let (number, hash) = version_id
                .split_once('-')
                .filter(|(_, h)| !h.contains('-') && !h.is_empty())
                .ok_or_else(|| at("versionId is not <n>-<hash>"))?;
            if number.parse::<u32>().ok() != Some(n) {
                return Err(at(&format!("version number {number}, expected {n}")));
            }
            let mut unsigned = entry.clone();
            unsigned.remove("proof");

            // the time
            let time = DateTime::parse_from_rfc3339(&version_time)
                .map_err(|_| at("versionTime is not RFC 3339"))?;
            if time.offset().local_minus_utc() != 0 {
                return Err(at("versionTime is not UTC"));
            }
            if time.timestamp() > now {
                return Err(at("versionTime is in the future"));
            }
            if let Some(prev) = prev_time
                && time <= prev
            {
                return Err(at("versionTime is not after the previous entry's"));
            }

            // the parameters, read against those in force
            let state_id = string(document, "id").ok_or_else(|| at("state has no id"))?;
            let state_did = url::parse(&state_id)
                .map_err(|e| at(&format!("state.id is not a did:webvh: {e}")))?;
            let update_keys = params
                .get("updateKeys")
                .map(|v| multikeys(v, "updateKeys").map_err(|e| at(&e)))
                .transpose()?;
            let next_key_hashes = params
                .get("nextKeyHashes")
                .map(|v| strings(v, "nextKeyHashes").map_err(|e| at(&e)))
                .transpose()?;
            let witness = params
                .get("witness")
                .map(|v| witness_list(v).map_err(|e| at(&e)))
                .transpose()?;
            let watchers = params
                .get("watchers")
                .map(|v| strings(v, "watchers").map_err(|e| at(&e)))
                .transpose()?;
            let portable = params
                .get("portable")
                .map(|v| boolean(v, "portable").map_err(|e| at(&e)))
                .transpose()?;
            let deactivated = params
                .get("deactivated")
                .map(|v| boolean(v, "deactivated").map_err(|e| at(&e)))
                .transpose()?;
            if let Some(ttl) = params.get("ttl")
                && !ttl.is_null()
                && !ttl.is_u64()
            {
                return Err(at("ttl is not an unsigned integer"));
            }

            let (signing_keys, witnessed_by, mut next) = match state.take() {
                None => {
                    // the first entry: method, scid and updateKeys are required, and the SCID
                    // is the hash of the entry with itself replaced by the placeholder
                    let method = string(params, "method").ok_or_else(|| at("no method"))?;
                    if method != METHOD {
                        return Err(at(&format!("method {method} is not {METHOD}")));
                    }
                    let scid = string(params, "scid").ok_or_else(|| at("no scid"))?;
                    if scid != target.scid {
                        return Err(validation(format!(
                            "the log's SCID {scid} is not the DID's {}",
                            target.scid
                        )));
                    }
                    let mut preliminary = unsigned.clone();
                    preliminary.insert("versionId".into(), json!("{SCID}"));
                    let text = jcs(&Value::Object(preliminary)).replace(&scid, "{SCID}");
                    if multihash_b58(text.as_bytes()) != scid {
                        return Err(validation("the SCID is not the hash of the first entry"));
                    }
                    let keys = update_keys
                        .clone()
                        .filter(|k| !k.is_empty())
                        .ok_or_else(|| at("the first entry names no updateKeys"))?;
                    let witness = witness.clone().flatten();
                    created = version_time.clone();
                    let next = State {
                        scid,
                        update_keys: keys.clone(),
                        next_key_hashes: next_key_hashes.clone().unwrap_or_default(),
                        witness: witness.clone(),
                        watchers: watchers.clone().unwrap_or_default(),
                        portable: portable.unwrap_or(false),
                        deactivated: deactivated.unwrap_or(false),
                    };
                    (keys, witness, next)
                }
                Some(prev) => {
                    if prev.deactivated {
                        return Err(at("the DID was deactivated by an earlier entry"));
                    }
                    if params.contains_key("scid") {
                        return Err(at("scid may appear in the first entry only"));
                    }
                    if let Some(method) = string(params, "method")
                        && method != METHOD
                    {
                        return Err(at(&format!("method {method} is not {METHOD}")));
                    }
                    if portable == Some(true) && !prev.portable {
                        return Err(at("portable may be set true in the first entry only"));
                    }
                    // the keys that may sign this entry: under pre-rotation this entry's own
                    // updateKeys, each committed by hash before; otherwise the ones in force
                    let signing_keys = if prev.next_key_hashes.is_empty() {
                        prev.update_keys.clone()
                    } else {
                        let keys = update_keys.clone().ok_or_else(|| {
                            at("pre-rotation is active but the entry has no updateKeys")
                        })?;
                        if next_key_hashes.is_none() {
                            return Err(at(
                                "pre-rotation is active but the entry has no nextKeyHashes",
                            ));
                        }
                        for key in &keys {
                            if !prev.next_key_hashes.contains(&key_hash(key)) {
                                return Err(at(&format!("update key {key} was not committed")));
                            }
                        }
                        keys
                    };
                    // a replaced witness list takes effect after this entry; a first list
                    // takes effect at once
                    let witnessed_by = match (&prev.witness, &witness) {
                        (None, Some(Some(new))) => Some(new.clone()),
                        (old, _) => old.clone(),
                    };
                    let next = State {
                        scid: prev.scid,
                        update_keys: update_keys.clone().unwrap_or(prev.update_keys),
                        next_key_hashes: next_key_hashes.clone().unwrap_or(prev.next_key_hashes),
                        witness: match witness.clone() {
                            Some(w) => w,
                            None => prev.witness,
                        },
                        watchers: watchers.clone().unwrap_or(prev.watchers),
                        portable: portable.unwrap_or(prev.portable),
                        deactivated: deactivated.unwrap_or(false),
                    };
                    (signing_keys, witnessed_by, next)
                }
            };

            // the SCID never changes, and the DID moves only if portable
            if state_did.scid != next.scid {
                return Err(at("state.id has another SCID"));
            }
            if let Some(prev) = entries.last()
                && prev.value["state"]["id"] != state_id
                && !next.portable
            {
                return Err(at("state.id changed but the DID is not portable"));
            }
            if state_did == target {
                did_seen = true;
            }

            // the entry hash: the entry without its proof, under the predecessor's versionId
            let predecessor = entries
                .last()
                .map(|e| e.version_id.clone())
                .unwrap_or_else(|| next.scid.clone());
            unsigned.insert("versionId".into(), json!(predecessor));
            if multihash_b58(jcs(&Value::Object(unsigned.clone())).as_bytes()) != hash {
                return Err(at("the entry hash does not match"));
            }

            // the proofs: every one by an authorised key, verifying over the entry
            unsigned.insert("versionId".into(), json!(version_id));
            for proof in &proofs {
                let key = self
                    .verify_proof(
                        proof,
                        &Value::Object(unsigned.clone()),
                        &policy.entry_suites,
                    )
                    .map_err(|e| Error::Proof(format!("entry {n}: {e}")))?;
                if !signing_keys.contains(&key) {
                    return Err(Error::Proof(format!(
                        "entry {n}: the proof's key {key} is not an authorised update key"
                    )));
                }
            }

            // under pre-rotation, every later entry commits again (or ends it with [])
            if !next.next_key_hashes.is_empty() || next_key_hashes.is_some() {
                // nothing more: the commitment is checked when the next entry is read
            }
            if deactivated == Some(true) {
                next.deactivated = true;
            }

            prev_time = Some(time);
            entries.push(Entry {
                number: n,
                version_id,
                version_time,
                witnessed_by,
                value: Value::Object(entry),
            });
            state = Some(next);
        }

        let state = state.ok_or_else(|| validation("the log has no entry"))?;
        if !did_seen {
            return Err(validation(format!(
                "the DID {did} is not the id of any version of the document"
            )));
        }

        self.verify_witnesses(&entries, witness_file, policy)?;

        let tip = entries.last().expect("at least one entry");
        let metadata = Metadata {
            version_id: tip.version_id.clone(),
            version_number: tip.number,
            version_time: tip.version_time.clone(),
            created,
            updated: tip.version_time.clone(),
            scid: state.scid,
            portable: state.portable,
            deactivated: state.deactivated,
            witness: state.witness.as_ref().map(WitnessList::to_parameter),
            watchers: (!state.watchers.is_empty()).then_some(state.watchers),
        };
        Ok(Resolution {
            entry: tip.value.clone(),
            document: tip.value["state"].clone(),
            metadata,
            update_keys: state.update_keys,
            next_key_hashes: state.next_key_hashes,
            versions: entries.iter().map(|e| e.version_id.clone()).collect(),
        })
    }

    /// A Data Integrity proof over `signed`: its shape, its suite among `suites`, its key
    /// read from the `did:key` verification method, and its signature. Returns the multikey.
    fn verify_proof(
        &self,
        proof: &Value,
        signed: &Value,
        suites: &[Cryptosuite],
    ) -> Result<String, String> {
        let proof = proof.as_object().ok_or("the proof is not an object")?;
        if string(proof, "type").as_deref() != Some("DataIntegrityProof") {
            return Err("the proof is not a DataIntegrityProof".into());
        }
        let suite_name = string(proof, "cryptosuite").ok_or("the proof names no cryptosuite")?;
        let suite = Cryptosuite::parse(&suite_name)
            .filter(|s| suites.contains(s))
            .ok_or_else(|| format!("cryptosuite {suite_name} is not admitted"))?;
        if string(proof, "proofPurpose").as_deref() != Some("assertionMethod") {
            return Err("proofPurpose is not assertionMethod".into());
        }
        let vm = string(proof, "verificationMethod").ok_or("no verificationMethod")?;
        let (body, fragment) = vm
            .strip_prefix("did:key:")
            .and_then(|rest| rest.split_once('#'))
            .ok_or("verificationMethod is not did:key:<key>#<key>")?;
        if body != fragment {
            return Err("verificationMethod's fragment is not its key".into());
        }
        let (key_type, public_key) = decode_multikey(body)
            .ok_or_else(|| format!("{body} is not a multikey this crate knows"))?;
        if Cryptosuite::for_key(key_type) != suite {
            return Err(format!("the key is not of {suite_name}'s type"));
        }
        let signature = string(proof, "proofValue")
            .and_then(|v| bs58::decode(v.strip_prefix('z')?).into_vec().ok())
            .ok_or("proofValue is not base58btc")?;
        let mut options = proof.clone();
        options.remove("proofValue");
        let data = hash_data(
            &self.crypto,
            suite,
            &jcs(&Value::Object(options)),
            &jcs(signed),
        );
        self.crypto
            .verify(suite, &public_key, &data, &signature)
            .map_err(|e| e.to_string())?;
        Ok(body.to_string())
    }

    /// Every entry with a witness list in force has proofs from at least `threshold`
    /// distinct witnesses of that list, over its own `versionId` or a later entry's.
    fn verify_witnesses(
        &self,
        entries: &[Entry],
        witness_file: Option<&str>,
        policy: &Policy,
    ) -> Result<(), Error> {
        if entries.iter().all(|e| e.witnessed_by.is_none()) {
            return Ok(());
        }
        let records: Vec<Value> = match witness_file {
            Some(text) => serde_json::from_str(text)
                .map_err(|e| Error::Witness(format!("the witness file is not JSON: {e}")))?,
            None => Vec::new(),
        };
        let numbers: HashMap<&str, u32> = entries
            .iter()
            .map(|e| (e.version_id.as_str(), e.number))
            .collect();
        // for each witness, the highest version it has verifiably attested
        let mut attested: HashMap<String, u32> = HashMap::new();
        for record in &records {
            let Some(version_id) = record["versionId"].as_str() else {
                continue;
            };
            // a proof for a version this log does not have attests nothing here
            let Some(&number) = numbers.get(version_id) else {
                continue;
            };
            let proofs: Vec<&Value> = match &record["proof"] {
                Value::Array(list) => list.iter().collect(),
                p @ Value::Object(_) => vec![p],
                _ => continue,
            };
            let signed = json!({ "versionId": version_id });
            for proof in proofs {
                let key = self
                    .verify_proof(proof, &signed, &policy.witness_suites)
                    .map_err(|e| Error::Witness(format!("version {version_id}: {e}")))?;
                let witness = format!("did:key:{key}");
                let highest = attested.entry(witness).or_insert(0);
                *highest = (*highest).max(number);
            }
        }
        for entry in entries {
            let Some(list) = &entry.witnessed_by else {
                continue;
            };
            let distinct: HashSet<&String> = list
                .ids
                .iter()
                .filter(|id| attested.get(*id).is_some_and(|&n| n >= entry.number))
                .collect();
            if (distinct.len() as u32) < list.threshold {
                return Err(Error::Witness(format!(
                    "entry {} has {} of the {} witness proofs it needs",
                    entry.number,
                    distinct.len(),
                    list.threshold
                )));
            }
        }
        Ok(())
    }
}

fn string(object: &Map<String, Value>, key: &str) -> Option<String> {
    object.get(key).and_then(Value::as_str).map(str::to_string)
}

/// An array of strings; `null` is the empty array, as the method asks resolvers to read it.
fn strings(value: &Value, name: &str) -> Result<Vec<String>, String> {
    match value {
        Value::Null => Ok(Vec::new()),
        Value::Array(list) => list
            .iter()
            .map(|v| {
                v.as_str()
                    .map(str::to_string)
                    .ok_or_else(|| format!("{name} holds a non-string"))
            })
            .collect(),
        _ => Err(format!("{name} is not an array")),
    }
}

/// An array of multikeys this crate can verify with.
fn multikeys(value: &Value, name: &str) -> Result<Vec<String>, String> {
    let keys = strings(value, name)?;
    for key in &keys {
        if decode_multikey(key).is_none() {
            return Err(format!(
                "{name} holds {key}, not a multikey this crate knows"
            ));
        }
    }
    Ok(keys)
}

fn boolean(value: &Value, name: &str) -> Result<bool, String> {
    match value {
        Value::Null => Ok(false),
        Value::Bool(b) => Ok(*b),
        _ => Err(format!("{name} is not a boolean")),
    }
}

/// The `witness` parameter: `{}` or `null` is no witnessing; otherwise a threshold of 1 to
/// the number of distinct `did:key` witnesses, each a key this crate can verify with.
fn witness_list(value: &Value) -> Result<Option<WitnessList>, String> {
    let object = match value {
        Value::Null => return Ok(None),
        Value::Object(o) if o.is_empty() => return Ok(None),
        Value::Object(o) => o,
        _ => return Err("witness is not an object".into()),
    };
    let threshold = object
        .get("threshold")
        .and_then(Value::as_u64)
        .ok_or("witness.threshold is not a positive integer")?;
    let ids: Vec<String> = object
        .get("witnesses")
        .and_then(Value::as_array)
        .ok_or("witness.witnesses is not an array")?
        .iter()
        .map(|w| {
            w["id"]
                .as_str()
                .map(str::to_string)
                .ok_or_else(|| "a witness has no id".to_string())
        })
        .collect::<Result<_, _>>()?;
    let mut seen = HashSet::new();
    for id in &ids {
        let key = id
            .strip_prefix("did:key:")
            .ok_or_else(|| format!("witness {id} is not a did:key"))?;
        if decode_multikey(key).is_none() {
            return Err(format!("witness {id} is not a key this crate knows"));
        }
        if !seen.insert(id.as_str()) {
            return Err(format!("witness {id} is listed twice"));
        }
    }
    if ids.is_empty() {
        return Err("witness.witnesses is empty".into());
    }
    if threshold < 1 || threshold > ids.len() as u64 {
        return Err(format!(
            "witness.threshold {threshold} is not 1 to {}",
            ids.len()
        ));
    }
    Ok(Some(WitnessList {
        threshold: threshold as u32,
        ids,
    }))
}
