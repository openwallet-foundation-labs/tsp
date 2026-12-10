//! Building and signing log entries (spec §Create, §Update, §Deactivate, §Entry Hash
//! Generation, §Pre-Rotation). The key that authorises an entry never enters this module:
//! the proof is computed here and a [`Signer`] is asked only for the signature.

use crate::Error;
use crate::crypto::{Crypto, hash_data};
use crate::log::{Cryptosuite, METHOD, multikey_key_type};
pub use crate::log::{jcs, key_hash, multihash_b58, verification_method};
use serde_json::{Map, Value, json};

/// Signs the hash data of a proof with the key the caller chose.
pub type Signer<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, Error> + 'a;

/// The current time as the method writes it, whole seconds, UTC.
pub fn now() -> String {
    format_utc(now_secs())
}

/// The current Unix time in seconds.
pub fn now_secs() -> i64 {
    chrono::Utc::now().timestamp()
}

/// A `versionTime` as Unix seconds, if it is RFC 3339 in UTC.
pub fn parse_utc(text: &str) -> Option<i64> {
    let t = chrono::DateTime::parse_from_rfc3339(text).ok()?;
    (t.offset().local_minus_utc() == 0).then(|| t.timestamp())
}

/// Strictly after `previous`'s `versionTime`, and not in the future: a resolver refuses both.
/// An entry made within the same second as the previous one waits for the next.
pub fn now_after(previous: &Value) -> String {
    let prev = previous
        .get("versionTime")
        .and_then(Value::as_str)
        .and_then(|t| chrono::DateTime::parse_from_rfc3339(t).ok())
        .map(|t| t.timestamp())
        .unwrap_or(0);
    let mut now = chrono::Utc::now().timestamp();
    if now <= prev {
        std::thread::sleep(std::time::Duration::from_millis(
            ((prev + 1 - now) as u64) * 1000 + 50,
        ));
        now = chrono::Utc::now().timestamp();
    }
    format_utc(now.max(prev + 1))
}

/// Unix seconds as the method writes a time: `YYYY-MM-DDTHH:MM:SSZ`.
pub fn format_utc(secs: i64) -> String {
    chrono::DateTime::from_timestamp(secs, 0)
        .map(|t| t.format("%Y-%m-%dT%H:%M:%SZ").to_string())
        .unwrap_or_default()
}

/// The `witness` parameter: `threshold` of `witnesses`, each a `did:key`.
pub fn witness_parameter(threshold: u32, witnesses: &[String]) -> Value {
    let list: Vec<Value> = witnesses.iter().map(|w| json!({ "id": w })).collect();
    json!({ "threshold": threshold, "witnesses": list })
}

/// The parameters of a first entry beyond `method`, `scid` and `updateKeys`, which
/// [`first_entry`] sets: the committed successor's hash, and the optional `portable`,
/// `witness` (threshold 1) and `watchers`.
pub fn first_parameters(
    next_key_hash: &str,
    portable: bool,
    witnesses: &[String],
    watchers: &[String],
) -> Map<String, Value> {
    let mut params = Map::new();
    params.insert("nextKeyHashes".into(), json!([next_key_hash]));
    if portable {
        params.insert("portable".into(), json!(true));
    }
    if !witnesses.is_empty() {
        params.insert("witness".into(), witness_parameter(1, witnesses));
    }
    if !watchers.is_empty() {
        params.insert("watchers".into(), json!(watchers));
    }
    params
}

/// A proof over `document`, which must not already contain `proof`, by the key `multikey`,
/// whose signature `signer` provides; the cryptosuite follows the key's type, read from the
/// multikey.
pub fn proof(
    crypto: &impl Crypto,
    document: &Map<String, Value>,
    multikey: &str,
    created: &str,
    signer: &Signer<'_>,
) -> Result<Value, Error> {
    let key_type = multikey_key_type(multikey).ok_or_else(|| {
        Error::Unsupported(format!(
            "the multikey {multikey} names no key that signs a log"
        ))
    })?;
    let suite = Cryptosuite::for_key(key_type);
    let options = json!({
        "type": "DataIntegrityProof",
        "cryptosuite": suite.as_str(),
        "created": created,
        "verificationMethod": verification_method(multikey),
        "proofPurpose": "assertionMethod",
    });
    let data = hash_data(
        crypto,
        suite,
        &jcs(&options),
        &jcs(&Value::Object(document.clone())),
    );
    let signature = signer(&data)?;
    let mut p = options.as_object().cloned().expect("an object");
    p.insert(
        "proofValue".into(),
        Value::String(format!("z{}", bs58::encode(signature).into_string())),
    );
    Ok(Value::Object(p))
}

/// Build and sign a first entry. `placeholder_did` holds the literal `{SCID}`; `params`
/// carries everything beyond `method`, `scid` and `updateKeys`, which are set here (see
/// [`first_parameters`]); `state` is the document for the placeholder DID. The SCID is the
/// hash of the preliminary entry and replaces the placeholder everywhere.
pub fn first_entry(
    crypto: &impl Crypto,
    placeholder_did: &str,
    version_time: &str,
    mut params: Map<String, Value>,
    update_multikey: &str,
    state: Map<String, Value>,
    signer: &Signer<'_>,
) -> Result<Value, Error> {
    if !placeholder_did.contains("{SCID}") {
        return Err(Error::Malformed(
            "a first entry starts from a DID with the {SCID} placeholder".into(),
        ));
    }
    params.insert("method".into(), json!(METHOD));
    params.insert("scid".into(), json!("{SCID}"));
    params.insert("updateKeys".into(), json!([update_multikey]));

    let mut pre = Map::new();
    pre.insert("versionId".into(), json!("{SCID}"));
    pre.insert("versionTime".into(), json!(version_time));
    pre.insert("parameters".into(), Value::Object(params));
    pre.insert("state".into(), Value::Object(state));

    let pre_text = jcs(&Value::Object(pre));
    let scid = multihash_b58(pre_text.as_bytes());
    let mut entry: Map<String, Value> = serde_json::from_str(&pre_text.replace("{SCID}", &scid))
        .map_err(|e| Error::Malformed(format!("substituted entry: {e}")))?;
    let entry_hash = multihash_b58(jcs(&Value::Object(entry.clone())).as_bytes());
    entry.insert("versionId".into(), json!(format!("1-{entry_hash}")));
    let p = proof(crypto, &entry, update_multikey, version_time, signer)?;
    entry.insert("proof".into(), json!([p]));
    Ok(Value::Object(entry))
}

/// Build and sign the entry after `previous`: `params` are this entry's overrides, `state`
/// the new document, `update_multikey` the key that signs, which under pre-rotation must be
/// in `params.updateKeys`.
pub fn next_entry(
    crypto: &impl Crypto,
    previous: &Value,
    version_time: &str,
    params: Map<String, Value>,
    state: Map<String, Value>,
    update_multikey: &str,
    signer: &Signer<'_>,
) -> Result<Value, Error> {
    let prev_id = previous
        .get("versionId")
        .and_then(Value::as_str)
        .ok_or_else(|| Error::Malformed("previous entry has no versionId".into()))?;
    let n: u64 = prev_id
        .split('-')
        .next()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| Error::Malformed("previous versionId is malformed".into()))?;
    let mut pre = Map::new();
    pre.insert("versionId".into(), json!(prev_id));
    pre.insert("versionTime".into(), json!(version_time));
    pre.insert("parameters".into(), Value::Object(params));
    pre.insert("state".into(), Value::Object(state));
    let entry_hash = multihash_b58(jcs(&Value::Object(pre.clone())).as_bytes());
    pre.insert("versionId".into(), json!(format!("{}-{entry_hash}", n + 1)));
    let p = proof(crypto, &pre, update_multikey, version_time, signer)?;
    pre.insert("proof".into(), json!([p]));
    Ok(Value::Object(pre))
}

/// The entry after `previous` that hands control to a successor: `updateKeys` names the
/// signing key, `nextKeyHashes` commits `next_key_hash`, `params` carries any other change
/// (a new `witness` set, new `watchers`), `state` the new document.
pub fn handover_entry(
    crypto: &impl Crypto,
    previous: &Value,
    mut params: Map<String, Value>,
    state: Map<String, Value>,
    update_multikey: &str,
    next_key_hash: &str,
    signer: &Signer<'_>,
) -> Result<Value, Error> {
    params.insert("updateKeys".into(), json!([update_multikey]));
    params.insert("nextKeyHashes".into(), json!([next_key_hash]));
    next_entry(
        crypto,
        previous,
        &now_after(previous),
        params,
        state,
        update_multikey,
        signer,
    )
}

/// The two entries that end a log (spec §Deactivate, under pre-rotation): the first ends
/// pre-rotation, `nextKeyHashes: []` with `updateKeys` naming the signing key, the key the
/// previous entry committed; the second is `deactivated: true` with `updateKeys: []`, signed
/// by the same key, active since the first. One entry with `deactivated: true` and a named
/// update key is valid by the specification's text and accepted by the DIF Python resolver,
/// but `didwebvh-rs` refuses a deactivation whose `updateKeys` is not empty, and under
/// pre-rotation emptying them takes the first entry; two entries are valid under all three.
/// No successor is made: nothing may follow. The document is unchanged.
pub fn deactivation(
    crypto: &impl Crypto,
    previous: &Value,
    update_multikey: &str,
    signer: &Signer<'_>,
) -> Result<[Value; 2], Error> {
    let state = previous
        .get("state")
        .and_then(Value::as_object)
        .cloned()
        .ok_or_else(|| Error::Malformed("previous entry has no document".into()))?;

    let mut params = Map::new();
    params.insert("updateKeys".into(), json!([update_multikey]));
    params.insert("nextKeyHashes".into(), json!([]));
    let end_pre_rotation = next_entry(
        crypto,
        previous,
        &now_after(previous),
        params,
        state.clone(),
        update_multikey,
        signer,
    )?;

    let mut params = Map::new();
    params.insert("updateKeys".into(), json!([]));
    params.insert("deactivated".into(), json!(true));
    let deactivated = next_entry(
        crypto,
        &end_pre_rotation,
        &now_after(&end_pre_rotation),
        params,
        state,
        update_multikey,
        signer,
    )?;
    Ok([end_pre_rotation, deactivated])
}
