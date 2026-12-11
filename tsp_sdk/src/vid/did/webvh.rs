//! `did:webvh` for TSP: creating an identity's first log entry, appending a later one, and
//! resolving, on the `tsp_webvh` crate.
//!
//! The method itself, building and signing entries and verifying a log, is the crate's; what
//! is here is the SDK's part: the keys live in the wallet's secure area and are asked only
//! for signatures, the served files are fetched with the SDK's own client and handed to the
//! crate's verifier, and a VID is read out of the verified document.

use crate::{
    OwnedVid, SecureArea, Vid,
    definitions::{VidEncryptionKeyType, VidSignatureKeyType},
    vid::{
        HostPolicy, VidError,
        did::web::{DidDocument, resolve_document},
        vid_to_did_document,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use std::sync::Arc;
use tsp_webvh::{Policy, Verifier, crypto::RustCrypto, write};
use url::Url;

pub use tsp_webvh::versions_of;

/// Building and signing log entries, as this module has always exposed it: the crate's
/// `write` module with the SDK's cryptography, and a signer that answers with the secure
/// area's own error.
pub mod entry {
    use crate::{SecureAreaError, vid::VidError};
    use serde_json::{Map, Value};
    use std::cell::Cell;
    use tsp_webvh::{crypto::RustCrypto, write};

    pub use tsp_webvh::METHOD;
    pub use tsp_webvh::write::{
        first_parameters, format_utc, jcs, key_hash, multihash_b58, now, now_after, now_secs,
        parse_utc, verification_method, witness_parameter,
    };

    /// Signs the hash data of a proof with the key the caller chose.
    pub type Signer<'a> = dyn Fn(&[u8]) -> Result<Vec<u8>, SecureAreaError> + 'a;

    /// The Data Integrity cryptosuite a key signs log entries with, or `None` for a key that
    /// signs no log.
    pub fn cryptosuite(key_type: crate::KeyType) -> Option<&'static str> {
        match key_type {
            crate::KeyType::Ed25519 => Some(tsp_webvh::Cryptosuite::EddsaJcs2022.as_str()),
            crate::KeyType::MlDsa65 => Some(tsp_webvh::Cryptosuite::Mldsa65Jcs2024.as_str()),
            crate::KeyType::X25519 | crate::KeyType::MlKem768X25519 => None,
        }
    }

    /// Run `f` with a crate signer over `signer`; a refusal of the secure area comes back as
    /// itself (`Ok`), anything else as the crate's error (`Err`).
    fn with_signer<T>(
        signer: &Signer<'_>,
        f: impl FnOnce(&write::Signer<'_>) -> Result<T, tsp_webvh::Error>,
    ) -> Result<T, Result<SecureAreaError, tsp_webvh::Error>> {
        let refused: Cell<Option<SecureAreaError>> = Cell::new(None);
        let crate_signer = |data: &[u8]| {
            signer(data).map_err(|e| {
                let text = e.to_string();
                refused.set(Some(e));
                tsp_webvh::Error::Signer(text)
            })
        };
        f(&crate_signer).map_err(|e| match refused.take() {
            Some(area) => Ok(area),
            None => Err(e),
        })
    }

    /// A proof over `document`, which must not already contain `proof`, by the key
    /// `multikey`, whose signature `signer` provides; the cryptosuite follows the key's type.
    pub fn proof(
        document: &Map<String, Value>,
        multikey: &str,
        created: &str,
        signer: &Signer<'_>,
    ) -> Result<Value, SecureAreaError> {
        with_signer(signer, |s| {
            write::proof(&RustCrypto, document, multikey, created, s)
        })
        .map_err(|e| e.unwrap_or_else(|e| SecureAreaError::Malformed(e.to_string())))
    }

    /// Build and sign a first entry; see [`tsp_webvh::write::first_entry`].
    pub fn first_entry(
        placeholder_did: &str,
        version_time: &str,
        params: Map<String, Value>,
        update_multikey: &str,
        state: Map<String, Value>,
        signer: &Signer<'_>,
    ) -> Result<Value, VidError> {
        with_signer(signer, |s| {
            write::first_entry(
                &RustCrypto,
                placeholder_did,
                version_time,
                params,
                update_multikey,
                state,
                s,
            )
        })
        .map_err(|e| e.map_or_else(VidError::from, VidError::SecureArea))
    }

    /// Build and sign the entry after `previous`; see [`tsp_webvh::write::next_entry`].
    pub fn next_entry(
        previous: &Value,
        version_time: &str,
        params: Map<String, Value>,
        state: Map<String, Value>,
        update_multikey: &str,
        signer: &Signer<'_>,
    ) -> Result<Value, VidError> {
        with_signer(signer, |s| {
            write::next_entry(
                &RustCrypto,
                previous,
                version_time,
                params,
                state,
                update_multikey,
                s,
            )
        })
        .map_err(|e| e.map_or_else(VidError::from, VidError::SecureArea))
    }
}

pub(crate) const SCHEME: &str = "webvh";

#[derive(Debug, Serialize, Deserialize)]
pub struct WebvhMetadata {
    pub webvh_meta_data: tsp_webvh::Metadata,
    pub update_keys: Option<Vec<String>>,
    /// Hash of the next update key (if precommit is active)
    pub next_key_hashes: Option<Vec<String>>,
    /// Every `versionId` of the log as the server served it, oldest first: the held tip of
    /// an earlier resolution must be among them, and a watcher's copy is compared against
    /// them (flow 5).
    #[serde(default)]
    pub served_versions: Vec<String>,
    /// The watchers the log names, URLs: the default watchers a verifier asks.
    #[serde(default)]
    pub watchers: Vec<String>,
}

/// The update keys of an identity, by name. The keys themselves are in the secure area
/// the identity was created with, under these names.
#[derive(Debug, Clone)]
pub struct WebvhKeys {
    /// The key that signed the last entry: its name in the area.
    pub update_kid: String,
    /// The successor, committed by hash in that entry, unused until the next.
    pub next_update_kid: String,
}

/// The outcome of a later entry.
#[derive(Debug, Clone)]
pub struct UpdateResult {
    /// The new log entry to publish, one line of `did.jsonl`.
    pub log_entry: Value,
    /// The key that signed this entry.
    pub current_update_kid: String,
    /// The successor committed in this entry, already in the secure area.
    pub next_update_kid: String,
}

/// The implementation this SDK verifies logs with: the crate's own verifier over RustCrypto,
/// over AWS-LC when the feature `webvh-aws-lc-rs` says so, or Affinidi's `didwebvh-rs` when
/// `webvh-didwebvh-rs` does.
#[cfg(not(any(feature = "webvh-didwebvh-rs", feature = "webvh-aws-lc-rs")))]
fn verifier() -> tsp_webvh::NativeVerifier {
    tsp_webvh::NativeVerifier::new()
}

#[cfg(all(feature = "webvh-aws-lc-rs", not(feature = "webvh-didwebvh-rs")))]
fn verifier() -> tsp_webvh::NativeVerifier<tsp_webvh::crypto::AwsLcCrypto> {
    tsp_webvh::NativeVerifier::with_crypto(tsp_webvh::crypto::AwsLcCrypto)
}

#[cfg(feature = "webvh-didwebvh-rs")]
fn verifier() -> tsp_webvh::AffinidiVerifier {
    tsp_webvh::AffinidiVerifier
}

/// The cryptosuites this SDK admits on log entries and witness proofs: the crate's default,
/// `eddsa-jcs-2022` and `mldsa65-jcs-2024`.
fn policy() -> Policy {
    Policy::default()
}

/// The cryptography the SDK builds entries with.
const CRYPTO: RustCrypto = RustCrypto;

/// A signer for the crate over a key in a secure area.
fn signer_for<'a>(
    area: &'a dyn SecureArea,
    kid: &'a str,
) -> impl Fn(&[u8]) -> Result<Vec<u8>, tsp_webvh::Error> + 'a {
    move |data: &[u8]| {
        area.sign(kid, data)
            .map_err(|e| tsp_webvh::Error::Signer(e.to_string()))
    }
}

/// Fetch one of the files a DID or a watcher serves, as text: `None` for a 404. The URL's
/// host must be one the SDK fetches from, the client follows no redirect and consults no
/// proxy, and the body must declare a length under [`MAX_FETCHED_BODY`]: a server that will
/// not say how much it sends, or says too much, is not read.
pub(crate) async fn fetch_text(url: &Url, policy: HostPolicy) -> Result<Option<String>, VidError> {
    let host = url
        .host_str()
        .ok_or_else(|| VidError::WebVHError(format!("{url} has no host")))?;
    crate::http_client::fetchable_host(host, policy)
        .map_err(|why| VidError::WebVHError(format!("{url}: {why}")))?;
    let plain_http_allowed = policy == HostPolicy::AllowPrivate
        || crate::http_client::guard::is_local_name(&host.to_ascii_lowercase());
    if url.scheme() != "https" && !(url.scheme() == "http" && plain_http_allowed) {
        return Err(VidError::WebVHError(format!(
            "{url}: only https, or http to localhost for development"
        )));
    }
    let client = crate::http_client::guarded_client(policy)
        .map_err(|e| VidError::WebVHError(format!("{}: {}", e.context, e.source)))?;
    let response = client
        .get(url.clone())
        .send()
        .await
        .map_err(|e| VidError::Http(url.to_string(), e))?;
    if response.status() == reqwest::StatusCode::NOT_FOUND {
        return Ok(None);
    }
    // anything but success is refused, a redirect included: it is not followed
    if !response.status().is_success() {
        return Err(VidError::WebVHError(format!(
            "{url}: HTTP {}",
            response.status()
        )));
    }
    match response.content_length() {
        Some(n) if n <= MAX_FETCHED_BODY => {}
        Some(n) => {
            return Err(VidError::WebVHError(format!(
                "{url}: {n} bytes is more than the {MAX_FETCHED_BODY} the SDK reads"
            )));
        }
        None => {
            return Err(VidError::WebVHError(format!(
                "{url}: the response does not say its length"
            )));
        }
    }
    let bytes = response
        .bytes()
        .await
        .map_err(|e| VidError::Http(url.to_string(), e))?;
    if bytes.len() as u64 > MAX_FETCHED_BODY {
        return Err(VidError::WebVHError(format!(
            "{url}: more bytes than declared"
        )));
    }
    String::from_utf8(bytes.to_vec())
        .map(Some)
        .map_err(|_| VidError::WebVHError(format!("{url}: the body is not UTF-8")))
}

pub use crate::http_client::MAX_FETCHED_BODY;

/// The two files a `did:webvh` publishes, `did.jsonl` and, where there is one,
/// `did-witness.json`, fetched from the DID's own URL. The SDK fetches them itself and hands
/// them to the crate's verifier, so one fetch serves verification, the served versions the
/// key-state check compares against, and the watcher comparison (flow 5).
async fn fetch_served(id: &str, policy: HostPolicy) -> Result<(String, Option<String>), VidError> {
    let urls = tsp_webvh::url::served_urls(id)?;
    let log = fetch_text(&urls.log, policy)
        .await?
        .ok_or(VidError::ResolveVid("Not found"))?;
    let witness = fetch_text(&urls.witness, policy).await?;
    Ok((log, witness))
}

/// Verify a copy of a `did:webvh` log, wherever it came from, and read the VID and its
/// metadata out of it. The verifier refuses a log with an entry that does not verify, as the
/// method requires, so what comes back is the whole log's tip or an error.
pub(crate) async fn resolve_copy(
    id: &str,
    log: &str,
    witness: Option<&str>,
) -> Result<(Vid, serde_json::Value), VidError> {
    let resolved = verifier().verify(id, log, witness, &policy()).await?;
    if resolved.versions.is_empty() {
        return Err(VidError::ResolveVid("the served log has no entry"));
    }
    if resolved.metadata.deactivated {
        // the method returns no document for a deactivated DID; the outcome is the DID's state
        return Err(VidError::Deactivated(id.to_string()));
    }
    let did_doc: DidDocument = serde_json::from_value(resolved.document)?;
    let some = |v: Vec<String>| (!v.is_empty()).then_some(v);
    let metadata = WebvhMetadata {
        watchers: resolved.metadata.watchers.clone().unwrap_or_default(),
        update_keys: some(resolved.update_keys),
        next_key_hashes: some(resolved.next_key_hashes),
        webvh_meta_data: resolved.metadata,
        served_versions: resolved.versions,
    };
    Ok((
        resolve_document(did_doc, id)?,
        serde_json::to_value(&metadata)?,
    ))
}

pub async fn resolve(id: &str) -> Result<(Vid, serde_json::Value), VidError> {
    resolve_with(id, HostPolicy::default()).await
}

/// [`resolve`] fetching under `policy`.
pub async fn resolve_with(
    id: &str,
    policy: HostPolicy,
) -> Result<(Vid, serde_json::Value), VidError> {
    let (log, witness) = fetch_served(id, policy).await?;
    resolve_copy(id, &log, witness.as_deref()).await
}

/// The log as a watcher holds it, `GET /log?scid=`, as its `versionId`s; `None` if the
/// watcher holds no copy.
pub async fn watcher_versions(watcher: &str, scid: &str) -> Result<Option<Vec<String>>, VidError> {
    watcher_versions_with(watcher, scid, HostPolicy::default()).await
}

/// [`watcher_versions`] fetching under `policy`.
pub async fn watcher_versions_with(
    watcher: &str,
    scid: &str,
    policy: HostPolicy,
) -> Result<Option<Vec<String>>, VidError> {
    let url = watcher_url(watcher, &format!("log?scid={scid}"))?;
    Ok(fetch_text(&url, policy).await?.map(|log| versions_of(&log)))
}

/// A watcher's URL for `path`; the watcher is a URL the log names, so it is checked like a
/// DID's host when fetched.
fn watcher_url(watcher: &str, path: &str) -> Result<Url, VidError> {
    Url::parse(&format!("{}/{path}", watcher.trim_end_matches('/')))
        .map_err(|e| VidError::WebVHError(format!("watcher {watcher}: {e}")))
}

/// How a watcher's copy stands to the log the server serves, by `versionId`s.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WatcherComparison {
    /// The same log.
    Same,
    /// The served log extends the watcher's copy: the watcher has not caught up yet.
    ServerAhead,
    /// The watcher's copy extends the served log: the server serves less than it did, a
    /// rollback.
    WatcherAhead,
    /// The two share a prefix and differ after it: a fork.
    Fork,
    /// The watcher holds nothing for this log.
    WatcherEmpty,
}

pub fn compare_with_watcher(served: &[String], watched: &[String]) -> WatcherComparison {
    if watched.is_empty() {
        return WatcherComparison::WatcherEmpty;
    }
    let common = served
        .iter()
        .zip(watched.iter())
        .take_while(|(a, b)| a == b)
        .count();
    match (common == served.len(), common == watched.len()) {
        (true, true) => WatcherComparison::Same,
        (false, true) => WatcherComparison::ServerAhead,
        (true, false) => WatcherComparison::WatcherAhead,
        (false, false) => WatcherComparison::Fork,
    }
}

/// Resolve a DID from the copy a watcher holds, when the DID's own server serves nothing
/// (flow 5, "gone"): the watcher's `did.jsonl` and `did-witness.json` are verified as the
/// method's Read says, the watcher being a source, never an authority.
pub async fn resolve_from_watcher(
    id: &str,
    watcher: &str,
) -> Result<(Vid, serde_json::Value), VidError> {
    resolve_from_watcher_with(id, watcher, HostPolicy::default()).await
}

/// [`resolve_from_watcher`] fetching under `policy`.
pub async fn resolve_from_watcher_with(
    id: &str,
    watcher: &str,
    policy: HostPolicy,
) -> Result<(Vid, serde_json::Value), VidError> {
    let scid = tsp_webvh::url::scid(id)?;
    let Some(log) = fetch_text(&watcher_url(watcher, &format!("log?scid={scid}"))?, policy).await?
    else {
        return Err(VidError::ResolveVid("the watcher holds no copy of the log"));
    };
    let witness = fetch_text(
        &watcher_url(watcher, &format!("witness?scid={scid}"))?,
        policy,
    )
    .await?;

    resolve_copy(id, &log, witness.as_deref()).await
}

/// Options for the first log entry of a `did:webvh` beyond the keys: the parameters a host
/// may require of an identity it admits.
#[derive(Clone, Debug, Default)]
pub struct WebvhOptions {
    /// The witness keys the first entry names, as `did:key`s, any one of whose proof it must
    /// carry: the `witness` parameter with these witnesses and threshold 1.
    pub witnesses: Vec<String>,
    /// Watcher URLs for the `watchers` parameter.
    pub watchers: Vec<String>,
    /// The `portable` parameter: whether the DID may later move to another web location.
    pub portable: bool,
    /// The type of the VID's signing key, the one its TSP messages are signed with. Ed25519
    /// unless chosen. This is the key the DID document publishes; the keys that sign the log
    /// are `update_key_type`.
    pub sig_key_type: VidSignatureKeyType,
    /// The type of the VID's encryption key. X25519 unless chosen.
    pub enc_key_type: VidEncryptionKeyType,
    /// The type of the keys that sign the log: the update key and every committed successor.
    /// Ed25519, with `eddsa-jcs-2022` proofs, unless chosen; ML-DSA-65 signs with
    /// `mldsa65-jcs-2024`, the cryptosuite did:webvh 2.0 proposes.
    pub update_key_type: VidSignatureKeyType,
}

/// Creates a default WebVH DID that can be used with TSP. The two update keys are made in
/// `area` and stay there; see [`WebvhKeys`].
///
/// did_path: Server path to use as the base for the DID ID (expects this to be server.name/path)
/// transport: URL to use for the service record
///
/// # Returns
/// * VID Record - contains key info
/// * The Genesis Log Entry record for WebVH DID's
/// * WebvhKeys naming the current and next update keys
pub async fn create_webvh(
    area: &Arc<crate::SoftwareSecureArea>,
    did_path: &str,
    transport: Url,
) -> Result<(OwnedVid, Value, WebvhKeys), VidError> {
    create_webvh_with(area, did_path, transport, WebvhOptions::default()).await
}

/// [`create_webvh`] with explicit [`WebvhOptions`]. The VID's keys and the update keys
/// are made in `area`: in its KMS when one is attached.
pub async fn create_webvh_with(
    area_arc: &Arc<crate::SoftwareSecureArea>,
    did_path: &str,
    transport: Url,
    options: WebvhOptions,
) -> Result<(OwnedVid, Value, WebvhKeys), VidError> {
    let area = area_arc;
    // the DID with the SCID placeholder, as the method's create step starts from
    let path_url = Url::parse(&["http://", did_path].concat())?;
    let placeholder_did = tsp_webvh::url::placeholder_did(&path_url)?;

    // the VID's two keys, named by their public halves, under the placeholder for now
    let sig_key_type = options.sig_key_type;
    let enc_key_type = options.enc_key_type;
    let sig = area.create_key(sig_key_type.into())?;
    let enc = area.create_key(enc_key_type.into())?;
    let placeholder_vid = crate::vid::Vid::new(
        placeholder_did.clone(),
        transport.clone(),
        sig_key_type,
        sig.public.into(),
        enc_key_type,
        enc.public.into(),
    );
    let area: &dyn SecureArea = area.as_ref();

    // the update key and its committed successor, made where they will live
    let update = area.create_key(options.update_key_type.into())?;
    let next = area.create_key(options.update_key_type.into())?;
    let update_multikey = update_multikey(area, &update.name)?;

    // a signing key's name is the hash of its multikey: the committed hash itself
    let params = write::first_parameters(
        &next.name,
        options.portable,
        &options.witnesses,
        &options.watchers,
    );

    let did_doc = vid_to_did_document(&placeholder_vid);
    let state = did_doc
        .as_object()
        .cloned()
        .ok_or_else(|| VidError::InternalError("DID document is not an object".into()))?;

    let genesis = write::first_entry(
        &CRYPTO,
        &placeholder_did,
        &write::now(),
        params,
        &update_multikey,
        state,
        &signer_for(area, &update.name),
    )?;

    let id = genesis
        .pointer("/state/id")
        .and_then(Value::as_str)
        .ok_or(VidError::InternalError(
            "Couldn't get DID ID from WebVH Log Entry".to_string(),
        ))?
        .to_string();
    // the same keys, under the identifier the entry gave them
    let vid = OwnedVid::in_area(placeholder_vid.with_identifier(id), area_arc.clone())?;

    Ok((
        vid,
        genesis,
        WebvhKeys {
            update_kid: update.name,
            next_update_kid: next.name,
        },
    ))
}

/// Create the next log entry of an existing WebVH DID, resolving its current log first.
///
/// `update_kid` names, in `area`, the key authorised to sign this entry: under pre-rotation
/// the successor committed in the previous entry. A new successor is made in `area` and
/// committed in this entry.
pub async fn update(
    area: &dyn SecureArea,
    updated_document: Value,
    update_kid: &str,
) -> Result<UpdateResult, VidError> {
    update_to(area, updated_document, update_kid, None).await
}

/// [`update`] with the type of the committed successor chosen; see [`update_after_to`].
pub async fn update_to(
    area: &dyn SecureArea,
    updated_document: Value,
    update_kid: &str,
    successor: Option<VidSignatureKeyType>,
) -> Result<UpdateResult, VidError> {
    update_to_with(
        area,
        updated_document,
        update_kid,
        successor,
        HostPolicy::default(),
    )
    .await
}

/// [`update_to`] fetching the served log under `policy`.
pub async fn update_to_with(
    area: &dyn SecureArea,
    updated_document: Value,
    update_kid: &str,
    successor: Option<VidSignatureKeyType>,
    host_policy: HostPolicy,
) -> Result<UpdateResult, VidError> {
    let did_id =
        updated_document
            .get("id")
            .and_then(Value::as_str)
            .ok_or(VidError::InternalError(
                "Couldn't get DID ID from updated DID Document".to_string(),
            ))?;

    let (log, witness) = fetch_served(did_id, host_policy).await?;
    let previous = verifier()
        .verify(did_id, &log, witness.as_deref(), &policy())
        .await?
        .entry;

    update_after_to(
        area,
        &previous,
        updated_document,
        update_kid,
        Map::new(),
        successor,
    )
}

/// [`update`] given the previous entry, for a log the caller already holds.
pub fn update_after(
    area: &dyn SecureArea,
    previous: &Value,
    updated_document: Value,
    update_kid: &str,
) -> Result<UpdateResult, VidError> {
    update_after_with(area, previous, updated_document, update_kid, Map::new())
}

/// [`update_after`] with further parameters for the entry: a new `witness` set, new
/// `watchers`. The update key hands over as always.
pub fn update_after_with(
    area: &dyn SecureArea,
    previous: &Value,
    updated_document: Value,
    update_kid: &str,
    params: Map<String, Value>,
) -> Result<UpdateResult, VidError> {
    update_after_to(area, previous, updated_document, update_kid, params, None)
}

/// [`update_after_with`] with the type of the committed successor chosen. `None` keeps the
/// current key's type. `Some` commits a key of that type in `nextKeyHashes`: this entry is
/// still signed by `update_kid`, and the entry after it by the new key, with the cryptosuite
/// of its type. That is how a log signed with Ed25519 moves to ML-DSA-65 keys. The SDK sets
/// no direction; which cryptosuites a log may use, and in what order, is the method's and
/// its verifier's.
pub fn update_after_to(
    area: &dyn SecureArea,
    previous: &Value,
    updated_document: Value,
    update_kid: &str,
    params: Map<String, Value>,
    successor: Option<VidSignatureKeyType>,
) -> Result<UpdateResult, VidError> {
    let next_type = match successor {
        Some(key_type) => key_type.into(),
        None => area.key_type(update_kid)?,
    };
    let next = area.create_key(next_type)?;
    let update_multikey = update_multikey(area, update_kid)?;

    let state = updated_document
        .as_object()
        .cloned()
        .ok_or_else(|| VidError::InternalError("DID document is not an object".into()))?;

    let log_entry = write::handover_entry(
        &CRYPTO,
        previous,
        params,
        state,
        &update_multikey,
        &next.name,
        &signer_for(area, update_kid),
    )?;

    Ok(UpdateResult {
        log_entry,
        current_update_kid: update_kid.to_string(),
        next_update_kid: next.name,
    })
}

/// The two entries that end a log (see [`write::deactivation`]), signed by `update_kid`, the
/// key the previous entry committed. No successor is made: nothing may follow.
pub fn deactivate_after(
    area: &dyn SecureArea,
    previous: &Value,
    update_kid: &str,
) -> Result<[Value; 2], VidError> {
    let update_multikey = update_multikey(area, update_kid)?;
    Ok(write::deactivation(
        &CRYPTO,
        previous,
        &update_multikey,
        &signer_for(area, update_kid),
    )?)
}

/// The multikey a log names an update key by.
fn update_multikey(area: &dyn SecureArea, kid: &str) -> Result<String, VidError> {
    crate::secure_area::multikey(area.key_type(kid)?, &area.public_key(kid)?).ok_or_else(|| {
        VidError::InternalError(format!(
            "the key {kid} has no multikey and cannot sign a log"
        ))
    })
}

#[cfg(feature = "async")]
#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        KeyType, SecureArea, SecureAreaError, SoftwareSecureArea, definitions::VerifiedVid,
    };
    use serde_json::json;
    use std::sync::Arc;

    /// The entries as `did.jsonl`, verified by the SDK's verifier under its policy.
    async fn verify_log(
        did: &str,
        entries: &[&Value],
    ) -> Result<tsp_webvh::Resolution, tsp_webvh::Error> {
        let log: String = entries.iter().map(|e| format!("{e}\n")).collect();
        verifier().verify(did, &log, None, &policy()).await
    }

    #[tokio::test]
    async fn a_first_entry_signed_behind_the_boundary_resolves() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh(
            &area,
            "example.com/endpoint/alice",
            "tcp://example.com:1234".parse().unwrap(),
        )
        .await
        .unwrap();

        // names are hashes of multikeys; the log lists the multikeys and commits the hashes
        assert!(keys.update_kid.starts_with("Qm"));
        assert!(keys.next_update_kid.starts_with("Qm"));
        let update_multikey =
            crate::secure_area::ed25519_multikey(&area.public_key(&keys.update_kid).unwrap());
        assert_eq!(entry::key_hash(&update_multikey), keys.update_kid);
        assert_eq!(
            genesis["parameters"]["nextKeyHashes"][0],
            keys.next_update_kid
        );
        assert_eq!(genesis["parameters"]["updateKeys"][0], update_multikey);
        assert!(vid.identifier().starts_with("did:webvh:"));
        assert!(!vid.identifier().contains("{SCID}"));
        assert_eq!(genesis["state"]["id"], vid.identifier());

        // and the library, which only verifies, accepts it
        let resolved = verify_log(vid.identifier(), &[&genesis]).await.unwrap();
        assert_eq!(resolved.document["id"], vid.identifier());
        assert!(resolved.metadata.version_id.starts_with("1-"));
    }

    /// A did:webvh whose message keys are post-quantum is still vouched for by an
    /// Ed25519 update key unless `update_key_type` says otherwise, as the method's 1.0 rules
    /// require; resolution records that key.
    #[tokio::test]
    async fn post_quantum_message_keys_over_an_ed25519_log() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh_with(
            &area,
            "example.com/endpoint/pq",
            "tcp://example.com:1234".parse().unwrap(),
            WebvhOptions {
                sig_key_type: VidSignatureKeyType::MlDsa65,
                enc_key_type: VidEncryptionKeyType::MlKem768X25519,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(vid.signature_key_type(), VidSignatureKeyType::MlDsa65);
        assert_eq!(
            vid.encryption_key_type(),
            VidEncryptionKeyType::MlKem768X25519
        );
        assert_eq!(
            genesis["state"]["verificationMethod"][0]["publicKeyJwk"]["kty"],
            "AKP"
        );

        // the update key is Ed25519 whatever the VID's own keys are
        let update_multikey =
            crate::secure_area::ed25519_multikey(&area.public_key(&keys.update_kid).unwrap());
        assert_eq!(genesis["parameters"]["updateKeys"][0], update_multikey);
        assert_eq!(genesis["proof"][0]["cryptosuite"], "eddsa-jcs-2022");

        // the library accepts the log, and resolution records the Ed25519 update key
        let resolved = verify_log(vid.identifier(), &[&genesis]).await.unwrap();
        assert_eq!(resolved.update_keys, vec![update_multikey]);
    }

    /// A log signed with ML-DSA-65 keys from its first entry: `mldsa65-jcs-2024` proofs,
    /// committed successors of the same type, the library verifying every entry, and
    /// resolution recording the ML-DSA-65 update key.
    #[tokio::test]
    async fn a_post_quantum_log_resolves() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh_with(
            &area,
            "example.com/endpoint/pq",
            "tcp://example.com:1234".parse().unwrap(),
            WebvhOptions {
                sig_key_type: VidSignatureKeyType::MlDsa65,
                enc_key_type: VidEncryptionKeyType::MlKem768X25519,
                update_key_type: VidSignatureKeyType::MlDsa65,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        assert_eq!(
            area.key_type(&keys.update_kid).unwrap(),
            crate::KeyType::MlDsa65
        );
        assert_eq!(genesis["proof"][0]["cryptosuite"], "mldsa65-jcs-2024");
        let update_multikey = update_multikey(area.as_ref(), &keys.update_kid).unwrap();
        assert_eq!(genesis["parameters"]["updateKeys"][0], update_multikey);
        assert_eq!(
            genesis["parameters"]["nextKeyHashes"][0], keys.next_update_kid,
            "an ML-DSA-65 key's name is the hash of its multikey, as the log commits it"
        );

        // a second entry, signed by the committed ML-DSA-65 successor
        let new_vid = crate::OwnedVid::bind_with_key_types(
            vid.identifier(),
            "tcp://example.com:4321".parse().unwrap(),
            VidSignatureKeyType::MlDsa65,
            VidEncryptionKeyType::MlKem768X25519,
        );
        let result = update_after(
            area.as_ref(),
            &genesis,
            vid_to_did_document(new_vid.vid()),
            &keys.next_update_kid,
        )
        .unwrap();
        assert_eq!(
            result.log_entry["proof"][0]["cryptosuite"],
            "mldsa65-jcs-2024"
        );
        assert_eq!(
            area.key_type(&result.next_update_kid).unwrap(),
            crate::KeyType::MlDsa65,
            "the successor keeps the type"
        );

        // the library verifies both entries, and the metadata says what signed them
        let log = format!("{genesis}\n{}\n", result.log_entry);
        let (resolved, metadata) = resolve_copy(vid.identifier(), &log, None).await.unwrap();
        assert_eq!(resolved.identifier(), vid.identifier());
        assert_eq!(resolved.endpoint().as_str(), "tcp://example.com:4321");
        assert_eq!(
            metadata["update_keys"],
            serde_json::json!([
                self::update_multikey(area.as_ref(), &keys.next_update_kid).unwrap()
            ])
        );
    }

    #[tokio::test]
    async fn a_later_entry_hands_the_update_key_over_and_resolves() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh(
            &area,
            "example.com/endpoint/bob",
            "tcp://example.com:1234".parse().unwrap(),
        )
        .await
        .unwrap();

        // a new transport, signed by the committed successor
        let new_vid = OwnedVid::bind(vid.identifier(), "tcp://example.com:4321".parse().unwrap());
        let doc = vid_to_did_document(new_vid.vid());
        let result = update_after(&area, &genesis, doc, &keys.next_update_kid).unwrap();
        assert_eq!(result.current_update_kid, keys.next_update_kid);
        assert_ne!(result.next_update_kid, keys.next_update_kid);
        assert!(area.has_key(&result.next_update_kid));
        assert!(
            result.log_entry["versionId"]
                .as_str()
                .unwrap()
                .starts_with("2-")
        );

        let resolved = verify_log(vid.identifier(), &[&genesis, &result.log_entry])
            .await
            .unwrap();
        assert!(resolved.metadata.version_id.starts_with("2-"));
        assert_eq!(
            resolved.document["service"][0]["serviceEndpoint"],
            "tcp://example.com:4321"
        );

        // a key the previous entry did not commit to: the resolver stops before that entry
        let stranger = area.create_key(crate::KeyType::Ed25519).unwrap();
        let doc = vid_to_did_document(new_vid.vid());
        let forged = update_after(&area, &genesis, doc, &stranger.name).unwrap();
        let outcome = verify_log(vid.identifier(), &[&genesis, &forged.log_entry]).await;
        assert!(
            outcome.is_err() || outcome.unwrap().metadata.version_id.starts_with("1-"),
            "the forged entry must not resolve"
        );
    }

    #[tokio::test]
    async fn a_deactivation_ends_the_log_and_nothing_follows() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh(
            &area,
            "example.com/endpoint/dave",
            "tcp://example.com:1234".parse().unwrap(),
        )
        .await
        .unwrap();
        let [ended, last] = deactivate_after(&area, &genesis, &keys.next_update_kid).unwrap();
        assert_eq!(ended["parameters"]["nextKeyHashes"], serde_json::json!([]));
        assert_eq!(last["parameters"]["deactivated"], true);
        assert_eq!(last["parameters"]["updateKeys"], serde_json::json!([]));

        let resolved = verify_log(vid.identifier(), &[&genesis, &ended, &last])
            .await
            .unwrap();
        assert!(resolved.metadata.version_id.starts_with("3-"));
        assert!(resolved.metadata.deactivated);

        // nothing may follow: a further entry, however signed, does not resolve past the end
        let doc = vid_to_did_document(vid.vid());
        let after = update_after(&area, &last, doc, &keys.next_update_kid).unwrap();
        let outcome = verify_log(
            vid.identifier(),
            &[&genesis, &ended, &last, &after.log_entry],
        )
        .await;
        assert!(
            outcome.is_err() || outcome.unwrap().metadata.deactivated,
            "an entry after deactivation must not resolve"
        );
    }

    #[tokio::test]
    async fn a_witness_change_lands_in_the_entry_and_the_key_hands_over() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh_with(
            &area,
            "example.com/t/erin",
            "https://p.example/x".parse().unwrap(),
            WebvhOptions {
                witnesses: vec!["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into()],
                watchers: vec![],
                portable: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let mut params = Map::new();
        params.insert(
            "witness".into(),
            json!({ "threshold": 1, "witnesses": [{ "id": "did:key:z6MktHhPycwsZ2yuckDzftLJqn7EqGrUn9AqnZdhERqPfUSH" }] }),
        );
        let doc = vid_to_did_document(vid.vid());
        let result =
            update_after_with(&area, &genesis, doc, &keys.next_update_kid, params).unwrap();
        let p = &result.log_entry["parameters"];
        assert_eq!(
            p["witness"]["witnesses"][0]["id"],
            "did:key:z6MktHhPycwsZ2yuckDzftLJqn7EqGrUn9AqnZdhERqPfUSH"
        );
        let next_multikey =
            crate::secure_area::ed25519_multikey(&area.public_key(&keys.next_update_kid).unwrap());
        assert_eq!(p["updateKeys"][0], next_multikey);
        assert_eq!(p["nextKeyHashes"][0], result.next_update_kid);
    }

    #[test]
    fn the_served_versions_are_the_entries_in_order() {
        let log = "{\"versionId\":\"1-a\"}\n{\"versionId\":\"2-b\"}\n\n";
        assert_eq!(versions_of(log), vec!["1-a", "2-b"]);
        assert!(versions_of("").is_empty());
        assert!(versions_of("not json\n").is_empty());
    }

    #[test]
    fn a_watchers_copy_is_the_same_behind_ahead_or_forked() {
        let v = |s: &[&str]| s.iter().map(|x| x.to_string()).collect::<Vec<_>>();
        use WatcherComparison::*;
        assert_eq!(
            compare_with_watcher(&v(&["1-a", "2-b"]), &v(&["1-a", "2-b"])),
            Same
        );
        assert_eq!(
            compare_with_watcher(&v(&["1-a", "2-b"]), &v(&["1-a"])),
            ServerAhead
        );
        assert_eq!(
            compare_with_watcher(&v(&["1-a"]), &v(&["1-a", "2-b"])),
            WatcherAhead
        );
        assert_eq!(
            compare_with_watcher(&v(&["1-a", "2-x"]), &v(&["1-a", "2-b"])),
            Fork
        );
        assert_eq!(compare_with_watcher(&v(&["1-a"]), &v(&[])), WatcherEmpty);
    }

    #[tokio::test]
    async fn options_land_in_the_parameters() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (_, genesis, _) = create_webvh_with(
            &area,
            "example.com/t/carol",
            "https://p.example/x".parse().unwrap(),
            WebvhOptions {
                witnesses: vec!["did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK".into()],
                watchers: vec!["https://watch.example".into()],
                portable: true,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let p = &genesis["parameters"];
        assert_eq!(p["portable"], true);
        assert_eq!(p["witness"]["threshold"], 1);
        assert_eq!(p["watchers"][0], "https://watch.example");
        assert_eq!(p["method"], "did:webvh:1.0");
    }

    /// A witness that signs with ML-DSA-65: its proof over the versionId is admitted on
    /// resolution, and without it the witnessed entry does not resolve at all.
    #[tokio::test]
    async fn a_witness_signing_with_ml_dsa_65_is_admitted() {
        let area = Arc::new(SoftwareSecureArea::new());
        let witness = area.create_key(KeyType::MlDsa65).unwrap();
        let witness_multikey = update_multikey(area.as_ref(), &witness.name).unwrap();
        let (vid, genesis, _) = create_webvh_with(
            &area,
            "example.com/endpoint/witnessed",
            "tcp://example.com:1234".parse().unwrap(),
            WebvhOptions {
                witnesses: vec![format!("did:key:{witness_multikey}")],
                update_key_type: VidSignatureKeyType::MlDsa65,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let version_id = genesis["versionId"].as_str().unwrap().to_string();

        // the witness attests to the versionId, as the method's witness file carries it
        let mut attested = Map::new();
        attested.insert("versionId".into(), json!(version_id));
        let signer = |data: &[u8]| area.sign(&witness.name, data);
        let proof = entry::proof(&attested, &witness_multikey, &entry::now(), &signer).unwrap();
        assert_eq!(proof["cryptosuite"], "mldsa65-jcs-2024");
        let witness_file = json!([{ "versionId": version_id, "proof": [proof] }]).to_string();

        let log = format!("{genesis}\n");
        let (resolved, _) = resolve_copy(vid.identifier(), &log, Some(&witness_file))
            .await
            .unwrap();
        assert_eq!(resolved.identifier(), vid.identifier());

        // the proof is what admits the entry: without it the threshold is not met
        assert!(resolve_copy(vid.identifier(), &log, None).await.is_err());
    }

    /// A log signed with Ed25519 moves to ML-DSA-65 keys: the entry that commits the first
    /// ML-DSA-65 successor is still signed by the Ed25519 key, the next one by the new key
    /// with its cryptosuite, and the library verifies the whole log.
    #[tokio::test]
    async fn an_ed25519_log_moves_to_ml_dsa_65_keys() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh(
            &area,
            "example.com/endpoint/moving",
            "tcp://example.com:1234".parse().unwrap(),
        )
        .await
        .unwrap();
        assert_eq!(genesis["proof"][0]["cryptosuite"], "eddsa-jcs-2022");

        let doc = vid_to_did_document(vid.vid());
        let handover = update_after_to(
            area.as_ref(),
            &genesis,
            doc.clone(),
            &keys.next_update_kid,
            Map::new(),
            Some(VidSignatureKeyType::MlDsa65),
        )
        .unwrap();
        assert_eq!(
            handover.log_entry["proof"][0]["cryptosuite"],
            "eddsa-jcs-2022"
        );
        assert_eq!(
            area.key_type(&handover.next_update_kid).unwrap(),
            KeyType::MlDsa65
        );

        let moved = update_after(
            area.as_ref(),
            &handover.log_entry,
            doc,
            &handover.next_update_kid,
        )
        .unwrap();
        assert_eq!(
            moved.log_entry["proof"][0]["cryptosuite"],
            "mldsa65-jcs-2024"
        );
        assert_eq!(
            area.key_type(&moved.next_update_kid).unwrap(),
            KeyType::MlDsa65,
            "the successor keeps the type unless chosen"
        );

        let log = format!("{genesis}\n{}\n{}\n", handover.log_entry, moved.log_entry);
        let (resolved, metadata) = resolve_copy(vid.identifier(), &log, None).await.unwrap();
        assert_eq!(resolved.identifier(), vid.identifier());
        assert_eq!(
            metadata["update_keys"],
            json!([self::update_multikey(area.as_ref(), &handover.next_update_kid).unwrap()])
        );
    }

    /// A log signed with ML-DSA-65 ends like any other: the two deactivation entries carry
    /// its cryptosuite, and the library resolves the deactivated state.
    #[tokio::test]
    async fn an_ml_dsa_65_log_deactivates() {
        let area = Arc::new(SoftwareSecureArea::new());
        let (vid, genesis, keys) = create_webvh_with(
            &area,
            "example.com/endpoint/ending",
            "tcp://example.com:1234".parse().unwrap(),
            WebvhOptions {
                update_key_type: VidSignatureKeyType::MlDsa65,
                ..Default::default()
            },
        )
        .await
        .unwrap();
        let [ended, last] =
            deactivate_after(area.as_ref(), &genesis, &keys.next_update_kid).unwrap();
        assert_eq!(ended["proof"][0]["cryptosuite"], "mldsa65-jcs-2024");
        assert_eq!(last["proof"][0]["cryptosuite"], "mldsa65-jcs-2024");
        assert_eq!(last["parameters"]["deactivated"], true);

        let log = format!("{genesis}\n{ended}\n{last}\n");
        let err = resolve_copy(vid.identifier(), &log, None)
            .await
            .unwrap_err();
        assert!(matches!(err, VidError::Deactivated(_)), "{err:?}");
    }

    /// A key that cannot sign a log is refused when a proof is asked of it: an encryption
    /// key's multikey names no signing key the crate knows, nor does a malformed one.
    #[test]
    fn a_key_that_cannot_sign_a_log_is_refused() {
        let area = SoftwareSecureArea::new();
        let enc = area.create_key(KeyType::X25519).unwrap();
        let enc_multikey = update_multikey(&area, &enc.name).unwrap();
        let signer = |data: &[u8]| area.sign(&enc.name, data);
        assert!(matches!(
            entry::proof(&Map::new(), &enc_multikey, &entry::now(), &signer),
            Err(SecureAreaError::Malformed(_))
        ));
        assert!(matches!(
            entry::proof(&Map::new(), "zNotAMultikey", &entry::now(), &signer),
            Err(SecureAreaError::Malformed(_))
        ));
        // a secure area's refusal comes back as itself
        let ed = area.create_key(KeyType::Ed25519).unwrap();
        let ed_multikey = update_multikey(&area, &ed.name).unwrap();
        let refusing = |_: &[u8]| Err(SecureAreaError::WrongKeyType("refused".into()));
        assert!(matches!(
            entry::proof(&Map::new(), &ed_multikey, &entry::now(), &refusing),
            Err(SecureAreaError::WrongKeyType(_))
        ));
    }

    /// A server answering one request with the given status line and headers, on localhost.
    fn one_shot_server(response: &'static str) -> Url {
        use std::io::{Read, Write};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        std::thread::spawn(move || {
            if let Ok((mut stream, _)) = listener.accept() {
                let mut buf = [0u8; 4096];
                let _ = stream.read(&mut buf);
                let _ = stream.write_all(response.as_bytes());
            }
        });
        Url::parse(&format!("http://localhost:{port}/did.jsonl")).unwrap()
    }

    /// The fetch follows no redirect, reads no body that does not say its length or says too
    /// much, and refuses hosts that are not public names or localhost.
    #[tokio::test]
    async fn the_fetch_is_guarded() {
        let redirect = one_shot_server(
            "HTTP/1.1 302 Found\r\nLocation: http://169.254.169.254/latest/\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert!(matches!(
            fetch_text(&redirect, HostPolicy::PublicOnly).await,
            Err(VidError::WebVHError(m)) if m.contains("302")
        ));

        let no_length = one_shot_server(
            "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n2\r\n{}\r\n0\r\n\r\n",
        );
        assert!(matches!(
            fetch_text(&no_length, HostPolicy::PublicOnly).await,
            Err(VidError::WebVHError(m)) if m.contains("does not say its length")
        ));

        let too_big = one_shot_server(
            "HTTP/1.1 200 OK\r\nContent-Length: 99999999\r\nConnection: close\r\n\r\n",
        );
        assert!(matches!(
            fetch_text(&too_big, HostPolicy::PublicOnly).await,
            Err(VidError::WebVHError(m)) if m.contains("more than")
        ));

        let fine =
            one_shot_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        assert_eq!(
            fetch_text(&fine, HostPolicy::PublicOnly).await.unwrap(),
            Some("{}".to_string())
        );

        let missing = one_shot_server(
            "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
        );
        assert_eq!(
            fetch_text(&missing, HostPolicy::PublicOnly).await.unwrap(),
            None
        );

        // hosts the SDK does not fetch from, refused before any request
        for url in [
            "http://127.0.0.1:1/did.jsonl",
            "https://169.254.169.254/did.jsonl",
            "https://intranet/did.jsonl",
            "https://printer.local/did.jsonl",
            "http://example.com/did.jsonl",
        ] {
            assert!(
                matches!(
                    fetch_text(&Url::parse(url).unwrap(), HostPolicy::PublicOnly).await,
                    Err(VidError::WebVHError(_))
                ),
                "{url}"
            );
        }

        // a deployment that allows private hosts fetches from an address, over http
        let private =
            one_shot_server("HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}");
        let by_address = Url::parse(&format!(
            "http://127.0.0.1:{}/did.jsonl",
            private.port().unwrap()
        ))
        .unwrap();
        assert!(
            fetch_text(&by_address, HostPolicy::PublicOnly)
                .await
                .is_err()
        );
        assert_eq!(
            fetch_text(&by_address, HostPolicy::AllowPrivate)
                .await
                .unwrap(),
            Some("{}".to_string())
        );
    }
}
