use std::collections::HashMap;
use std::sync::{Arc, RwLock};
use std::time::{Duration, Instant};

use crate::{
    OwnedVid, RelationshipStatus,
    cesr::CryptoType,
    crypto::CryptoError,
    definitions::{Digest, ReceivedTspMessage, TSPStream, VerifiedVid},
    error::Error,
    store::{SecureStore, WalletState},
    vid::{ResolutionContext, VerifyVidOptions},
};
use bytes::BytesMut;
use futures::StreamExt;
use tracing::debug;
use url::Url;

/// Holds private and verified VIDs
///
/// A Store contains verified VIDs, our relationship status to them,
/// as well as the private VIDs that this application has control over.
///
/// # Example
///
/// ```rust
/// use tsp_sdk::{AsyncSecureStore, OwnedVid, Error, ReceivedTspMessage};
///
/// #[tokio::main]
/// # #[serial_test::serial(clean_wallet)]
/// async fn main() {
///     // alice wallet
///     let mut db = AsyncSecureStore::new();
///     let alice_vid = OwnedVid::from_file("../examples/test/alice/piv.json").await.unwrap();
///     db.add_private_vid(alice_vid, None).unwrap();
///     db.verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None).await.unwrap();
///
///     // send a message
///     let result = db.send(
///         "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
///         "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
///         b"hello world",
///     ).await;
/// }
/// ```
/// Local policy for when a peer's VID is re-resolved to obtain its current key
/// state (spec 7.4.2). It applies to VID types whose key state the endpoint
/// resolves for itself; where the VID implementation tracks key state
/// continuously, resolution returns current state and these bounds do no harm.
///
/// The thresholds are a local choice: endpoints need not agree on them, and
/// they are not communicated.
#[derive(Clone, Copy, Debug)]
pub struct KeyStatePolicy {
    /// Re-resolve a peer's VID before acting on a message that arrives after a
    /// silence longer than this. A peer that has been silent may have rotated
    /// its keys without the endpoint having had any occasion to observe it, and
    /// this bounds how long such a change may remain unobserved. `None`
    /// disables the check.
    pub re_verification_threshold: Option<Duration>,
    /// The shortest interval between two resolutions of the same peer's VID.
    /// Re-resolution can be provoked by messages that have not been
    /// authenticated, so the rate at which any one peer is resolved is bounded.
    pub resolution_rate_limit: Duration,
}

impl Default for KeyStatePolicy {
    fn default() -> Self {
        Self {
            re_verification_threshold: Some(Duration::from_secs(24 * 60 * 60)),
            resolution_rate_limit: Duration::from_secs(60),
        }
    }
}

/// When each peer was last heard from and last resolved, which is what the
/// thresholds in [KeyStatePolicy] are measured against.
#[derive(Default)]
struct KeyStateTracker {
    last_seen: HashMap<String, Instant>,
    last_resolved: HashMap<String, Instant>,
    /// Peers whose key state this endpoint is not currently relying on, and
    /// why. Spec 3.7: an endpoint suspends reliance when it cannot confirm a
    /// peer's key state, or when what it obtains conflicts with what it holds
    /// rather than extending it, and accepts no message under that key state —
    /// including one that would otherwise verify — until it is confirmed.
    unconfirmed: HashMap<String, KeyStateDoubt>,
}

/// Why an endpoint is not relying on a peer's key state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum KeyStateDoubt {
    /// The VID could not be resolved, so its current key state is unknown.
    /// Spec 11.2 calls this common and usually transient.
    Unconfirmed,
    /// Resolution returned key state that replaces what was held rather than
    /// continuing it. Spec 11.2 treats this as evidence of compromise.
    Conflicting,
}

impl std::fmt::Display for KeyStateDoubt {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            KeyStateDoubt::Unconfirmed => write!(f, "its key state could not be confirmed"),
            KeyStateDoubt::Conflicting => {
                write!(
                    f,
                    "the key state obtained conflicts with the key state held"
                )
            }
        }
    }
}

/// What a resolution found (flow 5 of the flows note). Every outcome comes back to the
/// application with its evidence; the store decides nothing beyond keeping or not keeping
/// what it obtained.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ResolutionOutcome {
    /// Nothing was held for this VID; it is now held with the tip that was verified.
    FirstContact,
    /// The served log contains the held tip and goes beyond it; keys may have changed,
    /// the relationship has not.
    Extension,
    /// The served log ends at the held tip.
    Unchanged,
    /// The served log does not contain the held tip, or a watcher holds another log; the
    /// held state is kept and reliance on it suspended. What to do with the VID is the
    /// application's.
    Contradiction(Contradiction),
    /// The log ends in `deactivated: true`; the method returns no document. Whatever was
    /// held is kept as it was.
    Deactivated,
    /// The VID's server serves nothing; the VID was resolved from a watcher's copy, which
    /// verified.
    Gone,
}

/// Why the copies disagree.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Contradiction {
    /// The served log is shorter than what was held or what a watcher holds.
    Rollback,
    /// The served log shares a prefix with the held tip or a watcher's copy and differs
    /// after it.
    Fork,
}

/// What the watcher said, when one was asked.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum WatcherCheck {
    /// No watcher designated and none named in the log, or the VID is not a `did:webvh`.
    NotAsked,
    /// The watcher's copy is the served log, or a prefix of it.
    Agrees(String),
    /// The watcher holds no copy of this log yet.
    HoldsNothing(String),
    /// The watcher could not be read; the flow prescribes nothing.
    Unreachable(String, String),
}

/// A resolution's result: the outcome and what the watcher said.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Resolution {
    pub outcome: ResolutionOutcome,
    pub watcher: WatcherCheck,
}

#[derive(Default, Clone)]
pub struct AsyncSecureStore {
    inner: SecureStore,
    key_state_policy: Arc<RwLock<KeyStatePolicy>>,
    key_state: Arc<RwLock<KeyStateTracker>>,
    /// The watcher this verifier asks, by the application's choice; a URL until watchers
    /// are TSP endpoints. `None`: the watchers a log names.
    watcher: Arc<RwLock<Option<String>>>,
}

impl AsyncSecureStore {
    /// Create a new and empty store
    pub fn new() -> Self {
        Default::default()
    }

    /// Designate the watcher this verifier asks on every resolution of a `did:webvh`; see
    /// [`AsyncSecureStore::watcher`]. `None` falls back to the watchers a log names.
    pub fn set_watcher(&self, watcher: Option<String>) -> Result<(), Error> {
        *self.watcher.write()? = watcher;
        Ok(())
    }

    /// The watcher this verifier asks, if the application designated one. The watcher is
    /// the verifier's choice: anyone may run one and the verifier decides whom it trusts;
    /// the watchers an endpoint names in its log are a default, never an obligation.
    pub fn watcher(&self) -> Result<Option<String>, Error> {
        Ok(self.watcher.read()?.clone())
    }

    /// Set the policy for re-resolving peers' key state; see [KeyStatePolicy]
    pub fn set_key_state_policy(&self, policy: KeyStatePolicy) -> Result<(), Error> {
        *self.key_state_policy.write()? = policy;

        Ok(())
    }

    /// The current key-state policy; see [KeyStatePolicy]
    pub fn key_state_policy(&self) -> Result<KeyStatePolicy, Error> {
        Ok(*self.key_state_policy.read()?)
    }

    /// Whether this peer may be resolved now, per the policy's rate limit. When
    /// it may, the attempt is recorded, so a caller that asks must resolve.
    fn claim_resolution_slot(&self, vid: &str) -> Result<bool, Error> {
        let rate_limit = self.key_state_policy()?.resolution_rate_limit;
        let mut key_state = self.key_state.write()?;

        if let Some(last) = key_state.last_resolved.get(vid)
            && last.elapsed() < rate_limit
        {
            return Ok(false);
        }
        key_state
            .last_resolved
            .insert(vid.to_string(), Instant::now());

        Ok(true)
    }

    /// Whether this peer has been silent for longer than the re-verification
    /// threshold, so its key state should be refreshed before we act on it.
    fn silent_beyond_threshold(&self, vid: &str) -> Result<bool, Error> {
        let Some(threshold) = self.key_state_policy()?.re_verification_threshold else {
            return Ok(false);
        };

        Ok(match self.key_state.read()?.last_seen.get(vid) {
            Some(last_seen) => last_seen.elapsed() > threshold,
            // the rule is about acting after an observed silence; with no
            // record of this peer there is no silence to measure, and
            // resolving every peer on startup would make the cost of a restart
            // grow with the size of the wallet. Verifying a VID records it, so
            // this is the case of a wallet loaded from storage.
            None => false,
        })
    }

    /// Stop relying on this peer's key state until it can be confirmed
    /// (spec 3.7). Returns the doubt, for reporting.
    fn suspend_key_state(&self, vid: &str, doubt: KeyStateDoubt) -> Result<KeyStateDoubt, Error> {
        debug!("suspending reliance on the key state of {vid}: {doubt}");
        self.key_state
            .write()?
            .unconfirmed
            .insert(vid.to_string(), doubt);

        Ok(doubt)
    }

    /// Whether this endpoint is currently declining to rely on a peer's key
    /// state; see [KeyStateDoubt]
    pub fn key_state_doubt(&self, vid: &str) -> Result<Option<KeyStateDoubt>, Error> {
        Ok(self.key_state.read()?.unconfirmed.get(vid).copied())
    }

    fn confirm_key_state(&self, vid: &str) -> Result<(), Error> {
        self.key_state.write()?.unconfirmed.remove(vid);

        Ok(())
    }

    fn record_seen(&self, vid: &str) -> Result<(), Error> {
        self.key_state
            .write()?
            .last_seen
            .insert(vid.to_string(), Instant::now());

        Ok(())
    }

    /// Try to lift a suspension by resolving the peer again. Returns whether
    /// the key state is now confirmed; a conflicting one leaves the suspension
    /// in place, so this can only clear a suspension the peer has resolved.
    async fn reconfirm_key_state(&self, vid: &str) -> Result<bool, Error> {
        match self.refresh_key_state(vid).await {
            Ok(true) => Ok(self.key_state_doubt(vid)?.is_none()),
            // rate limited, or still unreachable
            Ok(false) | Err(_) => Ok(false),
        }
    }

    /// Re-resolve a peer's VID to refresh its key state, subject to the rate
    /// limit. Returns whether a resolution actually happened.
    async fn refresh_key_state(&self, vid: &str) -> Result<bool, Error> {
        if !self.claim_resolution_slot(vid)? {
            debug!("not re-resolving {vid}: rate limited");
            return Ok(false);
        }

        let options = VerifyVidOptions {
            resolution_context: self.get_resolution_context(vid)?,
            ..Default::default()
        };
        self.verify_vid_with_options(vid, None, options).await?;

        Ok(true)
    }

    /// Export the wallet to serializable default types
    pub fn export(&self) -> Result<WalletState, Error> {
        self.inner.export()
    }

    /// Expose the inner non-async wallet
    pub fn as_store(&self) -> &SecureStore {
        &self.inner
    }

    /// Import the wallet from serializable default types
    pub fn import(&self, state: WalletState) -> Result<(), Error> {
        self.inner.import(state)
    }

    /// Get the current relationship status for a VID pair
    pub fn get_relation_status_for_vid_pair(
        &self,
        local_vid: &str,
        remote_vid: &str,
    ) -> Result<RelationshipStatus, Error> {
        self.inner
            .relation_status_for_vid_pair(local_vid, remote_vid)
    }

    /// Adds a relation to an already existing VID, making it a nested VID
    pub fn set_relation_and_status_for_vid(
        &self,
        vid: &str,
        status: RelationshipStatus,
        relation_vid: &str,
    ) -> Result<(), Error> {
        self.inner
            .set_relation_and_status_for_vid(vid, status, relation_vid)
    }

    /// Adds a route to an already existing VID, making it a nested VID
    pub fn set_route_for_vid(&self, vid: &str, route: &[&str]) -> Result<(), Error> {
        self.inner.set_route_for_vid(vid, route)
    }

    /// Sets the parent for a VID. This is used to create a nested message.
    pub fn set_parent_for_vid(&self, vid: &str, parent: Option<&str>) -> Result<(), Error> {
        self.inner.set_parent_for_vid(vid, parent)
    }

    /// List all VIDs in the wallet
    pub fn list_vids(&self) -> Result<Vec<String>, Error> {
        self.inner.list_vids()
    }

    /// Adds `private_vid` to the wallet
    pub fn add_private_vid(
        &self,
        private_vid: OwnedVid,
        metadata: Option<serde_json::Value>,
    ) -> Result<(), Error> {
        self.inner.add_private_vid(private_vid, metadata)
    }

    /// Remove a VID from the [`AsyncSecureStore`]
    /// Keep the VID as a verified VID only; see [`SecureStore::retire_private_vid`].
    pub fn retire_private_vid(&self, vid: &str) -> Result<(), Error> {
        self.inner.retire_private_vid(vid)
    }

    pub fn remove_alias(&self, alias: &str) -> Result<(), Error> {
        self.inner.remove_alias(alias)
    }

    pub fn forget_vid(&self, vid: &str) -> Result<(), Error> {
        self.inner.forget_vid(vid)
    }

    /// Add the already resolved `verified_vid` to the wallet as a relationship
    pub fn add_verified_vid(
        &self,
        verified_vid: impl VerifiedVid + 'static,
        metadata: Option<serde_json::Value>,
    ) -> Result<(), Error> {
        self.inner.add_verified_vid(verified_vid, metadata)
    }

    /// Check whether the [crate::PrivateVid] identified by `vid` exists in the wallet
    pub fn has_private_vid(&self, vid: &str) -> Result<bool, Error> {
        self.inner.has_private_vid(vid)
    }

    /// Retrieve the [OwnedVid] identified by `vid` from the wallet if it exists.
    pub fn get_private_vid(&self, vid: &str) -> Result<OwnedVid, Error> {
        self.inner.get_owned_private_vid(vid)
    }

    /// Check whether the [VerifiedVid] identified by `vid` exists in the wallet
    pub fn has_verified_vid(&self, vid: &str) -> Result<bool, Error> {
        self.inner.has_verified_vid(vid)
    }

    /// Retrieve the [VerifiedVid] identified by `vid` from the wallet if it exists.
    pub fn get_verified_vid(&self, vid: &str) -> Result<Arc<dyn VerifiedVid>, Error> {
        self.inner.get_verified_vid(vid)
    }

    /// Resolve and verify public key material for a VID identified by `vid` and add it to the wallet as a relationship
    pub async fn verify_vid(&self, vid: &str, alias: Option<String>) -> Result<(), Error> {
        self.verify_vid_with_options(vid, alias, VerifyVidOptions::default())
            .await
    }

    /// Resolve and verify public key material for a VID identified by `vid` and add it to
    /// the wallet as a relationship. A contradiction or a deactivation is an error here;
    /// [`AsyncSecureStore::resolve_vid`] returns them as outcomes instead.
    pub async fn verify_vid_with_options(
        &self,
        vid: &str,
        alias: Option<String>,
        options: VerifyVidOptions,
    ) -> Result<(), Error> {
        match self.resolve_vid(vid, alias, options).await?.outcome {
            ResolutionOutcome::Contradiction(_) => Err(Error::ConflictingKeyState(
                self.inner.try_resolve_alias(vid)?,
            )),
            ResolutionOutcome::Deactivated => Err(Error::Vid(crate::vid::VidError::Deactivated(
                vid.to_string(),
            ))),
            _ => Ok(()),
        }
    }

    /// Flow 5: resolve `vid`, compare what the server serves with the tip held and with
    /// a watcher's copy, keep the result unless the copies contradict, and return the
    /// outcome with what the watcher said. The reason to resolve is the caller's; the
    /// rate limit and the silence threshold are applied where messages arrive.
    pub async fn resolve_vid(
        &self,
        vid: &str,
        alias: Option<String>,
        options: VerifyVidOptions,
    ) -> Result<Resolution, Error> {
        let resolution_context = verification_resolution_context(vid, &options)?;
        let held_before = self.inner.get_verified_vid(vid).ok();
        let held_metadata = match &held_before {
            Some(held) => self.inner.metadata_for_vid(held.identifier())?,
            None => None,
        };
        let watcher_named = |metadata: Option<&serde_json::Value>| -> Option<String> {
            metadata?["watchers"]
                .as_array()?
                .first()?
                .as_str()
                .map(str::to_string)
        };

        let host_policy = options.host_policy;
        let (verified_vid, metadata, gone) = match crate::vid::verify_vid_with_options(vid, options)
            .await
        {
            Ok((v, m)) => (v, m, false),
            Err(crate::vid::VidError::Deactivated(_)) => {
                return Ok(Resolution {
                    outcome: ResolutionOutcome::Deactivated,
                    watcher: WatcherCheck::NotAsked,
                });
            }
            // the server serves nothing: a watcher's copy, if one holds it and it
            // verifies, is what the method lets a verifier resolve from
            Err(e) if vid.starts_with("did:webvh:") => {
                let watcher = self
                    .watcher()?
                    .or_else(|| watcher_named(held_metadata.as_ref()));
                let Some(watcher) = watcher else {
                    return Err(e.into());
                };
                let (v, m) =
                    crate::vid::did::webvh::resolve_from_watcher_with(vid, &watcher, host_policy)
                        .await
                        .map_err(|_| e)?;
                (v, Some(m), true)
            }
            Err(e) => return Err(e.into()),
        };
        let verified_vid_id = verified_vid.identifier().to_string();

        // the held tip: key state that replaces what is held rather than continuing it is
        // evidence of compromise, not a rotation to adopt (spec 3.7, 11.2); the held state
        // is kept and reliance on it suspended
        if let Some(held) = &held_before
            && !crate::vid::extends_held_key_state(
                &**held,
                held_metadata.as_ref(),
                &verified_vid,
                metadata.as_ref(),
            )
        {
            self.suspend_key_state(&verified_vid_id, KeyStateDoubt::Conflicting)?;
            let kind = match (
                held_metadata
                    .as_ref()
                    .and_then(|m| m["served_versions"].as_array().map(Vec::len)),
                metadata
                    .as_ref()
                    .and_then(|m| m["served_versions"].as_array().map(Vec::len)),
            ) {
                (Some(before), Some(now)) if now < before => Contradiction::Rollback,
                _ => Contradiction::Fork,
            };
            return Ok(Resolution {
                outcome: ResolutionOutcome::Contradiction(kind),
                watcher: WatcherCheck::NotAsked,
            });
        }

        // the watcher: the one designated, else the first the log names; read only, and
        // compared by versionIds against what the server served
        let mut watcher_check = WatcherCheck::NotAsked;
        if !gone
            && let Some(served) = metadata
                .as_ref()
                .and_then(|m| m["served_versions"].as_array())
                .map(|a| {
                    a.iter()
                        .filter_map(|v| v.as_str().map(str::to_string))
                        .collect::<Vec<_>>()
                })
            && let Some(watcher) = self.watcher()?.or_else(|| watcher_named(metadata.as_ref()))
        {
            let scid = metadata
                .as_ref()
                .and_then(|m| m["webvh_meta_data"]["scid"].as_str())
                .unwrap_or_default()
                .to_string();
            watcher_check =
                match crate::vid::did::webvh::watcher_versions_with(&watcher, &scid, host_policy)
                    .await
                {
                    Err(e) => WatcherCheck::Unreachable(watcher, e.to_string()),
                    Ok(None) => WatcherCheck::HoldsNothing(watcher),
                    Ok(Some(watched)) => {
                        use crate::vid::did::webvh::WatcherComparison::*;
                        match crate::vid::did::webvh::compare_with_watcher(&served, &watched) {
                            Same | ServerAhead => WatcherCheck::Agrees(watcher),
                            WatcherEmpty => WatcherCheck::HoldsNothing(watcher),
                            WatcherAhead | Fork => {
                                let kind = if matches!(
                                    crate::vid::did::webvh::compare_with_watcher(&served, &watched),
                                    WatcherAhead
                                ) {
                                    Contradiction::Rollback
                                } else {
                                    Contradiction::Fork
                                };
                                if held_before.is_some() {
                                    self.suspend_key_state(
                                        &verified_vid_id,
                                        KeyStateDoubt::Conflicting,
                                    )?;
                                }
                                return Ok(Resolution {
                                    outcome: ResolutionOutcome::Contradiction(kind),
                                    watcher: WatcherCheck::Agrees(watcher),
                                });
                            }
                        }
                    }
                };
        }

        let outcome = if gone {
            ResolutionOutcome::Gone
        } else if held_before.is_none() {
            ResolutionOutcome::FirstContact
        } else {
            let held_tip = held_metadata
                .as_ref()
                .and_then(|m| m["webvh_meta_data"]["versionId"].as_str());
            let now_tip = metadata
                .as_ref()
                .and_then(|m| m["webvh_meta_data"]["versionId"].as_str());
            match (held_tip, now_tip) {
                (Some(a), Some(b)) if a == b => ResolutionOutcome::Unchanged,
                _ => ResolutionOutcome::Extension,
            }
        };

        self.inner.add_verified_vid(verified_vid, metadata)?;
        self.confirm_key_state(&verified_vid_id)?;

        // resolving is how key state is confirmed: this peer's state is fresh
        // as of now, for both of the policy's thresholds
        self.record_seen(&verified_vid_id)?;
        self.key_state
            .write()?
            .last_resolved
            .insert(verified_vid_id.clone(), Instant::now());

        if let Some(context) = resolution_context {
            self.register_resolution_context(verified_vid_id.clone(), context)?;
        }

        if let Some(alias) = alias {
            self.set_alias(alias, verified_vid_id)?;
        }

        Ok(Resolution {
            outcome,
            watcher: watcher_check,
        })
    }

    /// Resolve alias to its corresponding DID
    pub fn resolve_alias(&self, alias: &str) -> Result<Option<String>, Error> {
        self.inner.resolve_alias(alias)
    }

    /// Resolve alias to its corresponding DID
    pub fn try_resolve_alias(&self, alias: &str) -> Result<String, Error> {
        self.inner.try_resolve_alias(alias)
    }

    /// Set alias for a DID
    pub fn set_alias(&self, alias: String, did: String) -> Result<(), Error> {
        self.inner.set_alias(alias, did)
    }

    /// The wallet's secure area for keys that belong to no VID; see
    /// [`SecureStore::secure_area`].
    pub fn secure_area(&self) -> &Arc<crate::SoftwareSecureArea> {
        self.inner.secure_area()
    }

    /// Bring key material in from outside, under `kid`; see [`SecureStore::import_key`].
    pub fn import_key(
        &self,
        key_type: crate::KeyType,
        material: crate::secure_area::Secret,
    ) -> Result<crate::KeyInfo, Error> {
        self.inner.import_key(key_type, material)
    }

    /// Make a key in the wallet's secure area; see [`SecureStore::create_key`].
    pub fn create_key(&self, key_type: crate::KeyType) -> Result<crate::KeyInfo, Error> {
        self.inner.create_key(key_type)
    }

    pub fn has_key(&self, kid: &str) -> bool {
        self.inner.has_key(kid)
    }

    pub fn delete_key(&self, kid: &str) -> Result<(), Error> {
        self.inner.delete_key(kid)
    }

    /// A signature over `data` by the key `kid` in the wallet's secure area.
    pub fn sign_with_key(&self, kid: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
        self.inner.sign_with_key(kid, data)
    }

    /// Produce a raw detached signature over `data` using the private
    /// signing key of the private VID identified by `vid`.
    ///
    /// Does not construct a CESR envelope — the caller is responsible
    /// for any domain-separation prefix or framing. The returned bytes
    /// are the signature only; their format depends on the VID's
    /// signature key type (Ed25519 → 64 bytes; MlDsa65 → ML-DSA-65
    /// signature).
    ///
    /// Typical callers: issuers of non-TSP-envelope artefacts (e.g.
    /// Biscuit capabilities) that want to sign with the VID key.
    /// Verifiers should resolve the matching public key via
    /// `verify_vid(…)` and use the corresponding primitive.
    pub fn sign_raw(&self, vid: &str, data: &[u8]) -> Result<Vec<u8>, Error> {
        let signer = self.inner.get_private_vid(vid)?;
        Ok(crate::crypto::sign_detached(signer.as_ref(), data)?)
    }

    pub fn register_resolution_context(
        &self,
        did: String,
        context: ResolutionContext,
    ) -> Result<(), Error> {
        self.inner.register_resolution_context(did, context)
    }

    pub fn get_resolution_context(&self, did: &str) -> Result<Option<ResolutionContext>, Error> {
        self.inner.get_resolution_context(did)
    }

    /// Seal a TSP message.
    /// The message is encrypted, encoded, and signed using the key material
    /// of the sender and receiver, specified by their VIDs.
    ///
    /// Note that the corresponding VIDs should first be added and configured
    /// using this store.
    pub fn seal_message(
        &self,
        sender: &str,
        receiver: &str,
        message: &[u8],
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner.seal_message(sender, receiver, message)
    }

    /// Seal a TSP message, choosing how the payload itself is protected; see
    /// [`crate::crypto::PayloadConfidentiality`] and
    /// [`SecureStore::seal_message_with_confidentiality`].
    pub fn seal_message_with_confidentiality(
        &self,
        sender: &str,
        receiver: &str,
        message: &[u8],
        confidentiality: crate::crypto::PayloadConfidentiality,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner
            .seal_message_with_confidentiality(sender, receiver, message, confidentiality)
    }

    /// Send a TSP message given earlier resolved VIDs
    /// Encodes, encrypts, signs, and sends a TSP message
    ///
    /// # Arguments
    ///
    /// * `sender`               - A sender VID
    /// * `receiver`             - A receiver VID
    /// * `payload`              - The raw message payload as byte slice
    ///
    /// # Example
    ///
    /// ```rust
    /// use tsp_sdk::{AsyncSecureStore, OwnedVid};
    ///
    /// #[tokio::main]
    /// # #[serial_test::serial(clean_wallet)]
    /// async fn main() {
    ///     let mut db = AsyncSecureStore::new();
    ///     let private_vid = OwnedVid::from_file("../examples/test/bob/piv.json").await.unwrap();
    ///     db.add_private_vid(private_vid, None).unwrap();
    ///     db.verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None).await.unwrap();
    ///
    ///     let sender = "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob";
    ///     let receiver = "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice";
    ///
    ///     let result = db.send(sender, receiver, b"hello world").await;
    /// }
    /// ```
    pub async fn send(&self, sender: &str, receiver: &str, message: &[u8]) -> Result<(), Error> {
        // the first message of a relationship must carry the relationship
        // forming fields (spec 3.6), so form the relationship first
        match self.inner.relation_status_for_vid_pair(sender, receiver) {
            Ok(relation) => {
                if matches!(relation, RelationshipStatus::Unrelated) {
                    self.send_relationship_request(sender, receiver, None)
                        .await?
                }
            }
            Err(Error::Relationship(_)) => {
                self.send_relationship_request(sender, receiver, None)
                    .await?
            }
            Err(e) => return Err(e),
        };

        let (endpoint, message) = self.inner.seal_message(sender, receiver, message)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    pub async fn send_with_crypto_type(
        &self,
        sender: &str,
        receiver: &str,
        message: &[u8],
        crypto_type: CryptoType,
    ) -> Result<(), Error> {
        match self.inner.relation_status_for_vid_pair(sender, receiver) {
            Ok(relation) => {
                if matches!(relation, RelationshipStatus::Unrelated) {
                    self.send_relationship_request_with_crypto_type(
                        sender,
                        receiver,
                        None,
                        crypto_type,
                    )
                    .await?
                }
            }
            Err(Error::Relationship(_)) => {
                self.send_relationship_request_with_crypto_type(sender, receiver, None, crypto_type)
                    .await?
            }
            Err(e) => return Err(e),
        };

        let (endpoint, message) =
            self.inner
                .seal_message_with_crypto_type(sender, receiver, message, crypto_type)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Send a message, choosing how the payload itself is protected.
    ///
    /// [`crate::crypto::PayloadConfidentiality::Confidential`] is what
    /// [`Self::send`] does. `SignedOnly` signs the payload without encrypting
    /// it, which is only meaningful under nesting: the outer envelope is
    /// confidential either way, so nothing goes over the wire in the clear, but
    /// the payload's confidentiality then rests on the outer relationship's
    /// keys rather than the inner relationship's (spec 4).
    pub async fn send_with_confidentiality(
        &self,
        sender: &str,
        receiver: &str,
        message: &[u8],
        confidentiality: crate::crypto::PayloadConfidentiality,
    ) -> Result<(), Error> {
        self.send_with(
            sender,
            receiver,
            message,
            crate::SendOptions {
                confidentiality,
                ..Default::default()
            },
        )
        .await
    }

    /// Send a message, choosing both the cipher suite and how the payload
    /// itself is protected. The two are independent.
    pub async fn send_with(
        &self,
        sender: &str,
        receiver: &str,
        message: &[u8],
        options: crate::SendOptions<'_>,
    ) -> Result<(), Error> {
        self.form_relationship_if_needed(sender, receiver).await?;
        let (endpoint, message) = self
            .inner
            .seal_message_with(sender, receiver, message, options)?;

        tracing::info!("sending message to {endpoint}");
        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Send an upper layer's own control payload (`XCTL`); see
    /// [`SecureStore::seal_control_message`].
    pub async fn send_control_message(
        &self,
        sender: &str,
        receiver: &str,
        message: &[u8],
        options: crate::SendOptions<'_>,
    ) -> Result<(), Error> {
        self.form_relationship_if_needed(sender, receiver).await?;
        let (endpoint, message) = self
            .inner
            .seal_control_message(sender, receiver, message, options)?;

        tracing::info!("sending control message to {endpoint}");
        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Send a padding message (`XPAD`), which carries nothing; see
    /// [`SecureStore::seal_padding_message`].
    pub async fn send_padding_message(
        &self,
        sender: &str,
        receiver: &str,
        options: crate::SendOptions<'_>,
    ) -> Result<(), Error> {
        self.form_relationship_if_needed(sender, receiver).await?;
        let (endpoint, message) = self.inner.seal_padding_message(sender, receiver, options)?;

        tracing::info!("sending padding message to {endpoint}");
        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// The first message of a relationship must carry the relationship-forming
    /// fields (spec 3.6), so form the relationship first when there is none.
    async fn form_relationship_if_needed(&self, sender: &str, receiver: &str) -> Result<(), Error> {
        match self.inner.relation_status_for_vid_pair(sender, receiver) {
            Ok(relation) => {
                if matches!(relation, RelationshipStatus::Unrelated) {
                    self.send_relationship_request(sender, receiver, None)
                        .await?
                }
            }
            Err(Error::Relationship(_)) => {
                self.send_relationship_request(sender, receiver, None)
                    .await?
            }
            Err(e) => return Err(e),
        }

        Ok(())
    }

    /// Build a relationship request message without transmitting it.
    ///
    /// Returns `(endpoint, message)` where `endpoint` is the receiver's transport
    /// URL and `message` is the sealed, CESR-encoded TSP request ready to send.
    ///
    /// Use this instead of [`AsyncSecureStore::send_relationship_request`] when
    /// you need to transmit over a custom transport (e.g., Matrix, A2A, or any
    /// non-HTTP channel). The receiver VID must be publicly discoverable.
    pub fn make_relationship_request(
        &self,
        sender: &str,
        receiver: &str,
        route: Option<&[&str]>,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner
            .make_relationship_request(sender, receiver, route)
    }

    /// Request a direct relationship with a resolved VID using the TSP
    /// Encodes the control message, encrypts, signs, and sends a TSP message
    ///
    /// # Arguments
    ///
    /// * `sender`               - A sender VID
    /// * `receiver`             - A receiver VID
    ///
    /// # Example
    ///
    /// ```rust
    /// use tsp_sdk::{AsyncSecureStore, OwnedVid};
    ///
    /// #[tokio::main]
    /// # #[serial_test::serial(clean_wallet)]
    /// async fn main() {
    ///     let mut db = AsyncSecureStore::new();
    ///     let private_vid = OwnedVid::from_file("../examples/test/bob/piv.json").await.unwrap();
    ///     db.add_private_vid(private_vid, None).unwrap();
    ///     db.verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None).await.unwrap();
    ///
    ///     let sender = "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob";
    ///     let receiver = "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice";
    ///
    ///     let result = db.send_relationship_request(sender, receiver, None).await;
    /// }
    /// ```
    pub async fn send_relationship_request(
        &self,
        sender: &str,
        receiver: &str,
        route: Option<&[&str]>,
    ) -> Result<(), Error> {
        let (endpoint, message) = self
            .inner
            .make_relationship_request(sender, receiver, route)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    pub async fn send_relationship_request_with_crypto_type(
        &self,
        sender: &str,
        receiver: &str,
        route: Option<&[&str]>,
        crypto_type: CryptoType,
    ) -> Result<(), Error> {
        let (endpoint, message) = self.inner.make_relationship_request_with_crypto_type(
            sender,
            receiver,
            route,
            crypto_type,
        )?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Build a parallel relationship request message without transmitting it.
    ///
    /// Returns `(endpoint, message)`. Requires an existing bidirectional
    /// relationship between `sender` and `receiver` as a referral channel.
    ///
    /// Use this instead of [`AsyncSecureStore::send_parallel_relationship_request`]
    /// when you need to transmit over a custom transport.
    pub fn make_parallel_relationship_request(
        &self,
        sender: &str,
        receiver: &str,
        sender_new_vid: &str,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner
            .make_parallel_relationship_request(sender, receiver, sender_new_vid)
    }

    pub async fn send_parallel_relationship_request(
        &self,
        sender: &str,
        receiver: &str,
        sender_new_vid: &str,
    ) -> Result<(), Error> {
        let (endpoint, message) =
            self.inner
                .make_parallel_relationship_request(sender, receiver, sender_new_vid)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Build a relationship acceptance message without transmitting it.
    ///
    /// `thread_id` must match the one received in the corresponding relationship
    /// request. Returns `(endpoint, message)`.
    ///
    /// Use this instead of [`AsyncSecureStore::send_relationship_accept`] when
    /// you need to transmit over a custom transport.
    pub fn make_relationship_accept(
        &self,
        sender: &str,
        receiver: &str,
        thread_id: Digest,
        route: Option<&[&str]>,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner
            .make_relationship_accept(sender, receiver, thread_id, route)
    }

    /// Accept a direct relationship between the resolved VIDs identifier by `sender` and `receiver`.
    /// `thread_id` must be the same as the one that was present in the relationship request.
    /// Encodes the control message, encrypts, signs, and sends a TSP message
    pub async fn send_relationship_accept(
        &self,
        sender: &str,
        receiver: &str,
        thread_id: Digest,
        route: Option<&[&str]>,
    ) -> Result<(), Error> {
        let (endpoint, message) =
            self.make_relationship_accept(sender, receiver, thread_id, route)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Build a parallel relationship acceptance message without transmitting it.
    ///
    /// Returns `(endpoint, message)`.
    ///
    /// Use this instead of [`AsyncSecureStore::send_parallel_relationship_accept`]
    /// when you need to transmit over a custom transport.
    pub fn make_parallel_relationship_accept(
        &self,
        sender_new_vid: &str,
        receiver_new_vid: &str,
        thread_id: Digest,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner
            .make_parallel_relationship_accept(sender_new_vid, receiver_new_vid, thread_id)
    }

    pub async fn send_parallel_relationship_accept(
        &self,
        sender_new_vid: &str,
        receiver_new_vid: &str,
        thread_id: Digest,
    ) -> Result<(), Error> {
        let (endpoint, message) = self.inner.make_parallel_relationship_accept(
            sender_new_vid,
            receiver_new_vid,
            thread_id,
        )?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Build a relationship cancellation message without transmitting it.
    ///
    /// Returns `(endpoint, message)`.
    ///
    /// Use this instead of [`AsyncSecureStore::send_relationship_cancel`] when
    /// you need to transmit over a custom transport.
    pub fn make_relationship_cancel(
        &self,
        sender: &str,
        receiver: &str,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner.make_relationship_cancel(sender, receiver)
    }

    /// Cancels a direct relationship between the resolved `sender` and `receiver` VIDs.
    /// Encodes the control message, encrypts, signs, and sends a TSP message
    pub async fn send_relationship_cancel(
        &self,
        sender: &str,
        receiver: &str,
    ) -> Result<(), Error> {
        let (endpoint, message) = self.inner.make_relationship_cancel(sender, receiver)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Build the reply to a cancellation without transmitting it.
    ///
    /// Returns `(endpoint, message)`. Use this instead of
    /// [`AsyncSecureStore::send_relationship_cancel_reply`] when you need to
    /// transmit over a custom transport.
    pub fn make_relationship_cancel_reply(
        &self,
        sender: &str,
        receiver: &str,
        thread_id: Digest,
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner
            .make_relationship_cancel_reply(sender, receiver, thread_id)
    }

    /// Reply to a cancellation of a bidirectional relationship with a `TSP_RFD`
    /// of our own, echoing the digest the incoming one named (spec 7.3).
    /// See [`SecureStore::make_relationship_cancel_reply`].
    pub async fn send_relationship_cancel_reply(
        &self,
        sender: &str,
        receiver: &str,
        thread_id: Digest,
    ) -> Result<(), Error> {
        let (endpoint, message) = self
            .inner
            .make_relationship_cancel_reply(sender, receiver, thread_id)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(())
    }

    /// Build a nested relationship request message without transmitting it.
    ///
    /// Creates a new nested VID under `parent_sender` for private communication
    /// with `receiver`. Returns `((endpoint, message), nested_vid)` where
    /// `nested_vid` is the newly generated nested VID to track locally.
    ///
    /// Use this instead of [`AsyncSecureStore::send_nested_relationship_request`]
    /// when you need to transmit over a custom transport.
    pub fn make_nested_relationship_request(
        &self,
        parent_sender: &str,
        receiver: &str,
    ) -> Result<((Url, Vec<u8>), OwnedVid), Error> {
        self.inner
            .make_nested_relationship_request(parent_sender, receiver)
    }

    /// Send a nested relationship request to `receiver`, creating a new nested vid with `outer_sender` as a parent.
    pub async fn send_nested_relationship_request(
        &self,
        parent_sender: &str,
        receiver: &str,
    ) -> Result<OwnedVid, Error> {
        let ((endpoint, message), vid) = self
            .inner
            .make_nested_relationship_request(parent_sender, receiver)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(vid)
    }

    /// Build a nested relationship acceptance message without transmitting it.
    ///
    /// Generates a new nested VID under `parent_sender` to pair with the
    /// requester's nested VID. `thread_id` must match the one received in
    /// the nested relationship request. Returns `((endpoint, message), nested_vid)`.
    ///
    /// Use this instead of [`AsyncSecureStore::send_nested_relationship_accept`]
    /// when you need to transmit over a custom transport.
    pub fn make_nested_relationship_accept(
        &self,
        parent_sender: &str,
        nested_receiver: &str,
        thread_id: Digest,
    ) -> Result<((Url, Vec<u8>), OwnedVid), Error> {
        self.inner
            .make_nested_relationship_accept(parent_sender, nested_receiver, thread_id)
    }

    /// Accept a nested relationship with the (nested) VID identified by `nested_receiver`.
    /// Generate a new nested VID that will have `parent_sender` as its parent.
    /// `thread_id` must be the same as the one that was present in the relationship request.
    /// Encodes the control message, encrypts, signs, and sends a TSP message
    pub async fn send_nested_relationship_accept(
        &self,
        parent_sender: &str,
        nested_receiver: &str,
        thread_id: Digest,
    ) -> Result<OwnedVid, Error> {
        let ((endpoint, message), vid) =
            self.make_nested_relationship_accept(parent_sender, nested_receiver, thread_id)?;

        tracing::info!("sending message to {endpoint}");

        crate::transport::send_message(&endpoint, &message).await?;

        Ok(vid)
    }

    /// Build the next forwarding hop of a routed message without transmitting it.
    ///
    /// Wraps `opaque_message` for forwarding to `next_hop`, stripping the first
    /// entry from `path`. Returns `(endpoint, message)`.
    ///
    /// Use this instead of [`AsyncSecureStore::forward_routed_message`] when
    /// you need to transmit over a custom transport.
    pub fn make_next_routed_message(
        &self,
        next_hop: &str,
        path: Vec<impl AsRef<[u8]>>,
        opaque_message: &[u8],
    ) -> Result<(Url, Vec<u8>), Error> {
        self.inner.forward_routed_message(
            next_hop,
            path.iter().map(|x| x.as_ref()).collect(),
            opaque_message,
        )
    }

    /// Pass along an in-transit routed TSP `opaque_message`
    /// that is not meant for us, given earlier resolved VIDs.
    /// The message is routed through the route that has been established with `receiver`.
    pub async fn forward_routed_message(
        &self,
        next_hop: &str,
        path: Vec<impl AsRef<[u8]>>,
        opaque_message: &[u8],
    ) -> Result<Url, Error> {
        let (transport, message) = self.make_next_routed_message(next_hop, path, opaque_message)?;

        crate::transport::send_message(&transport, &message).await?;

        Ok(transport)
    }

    /// Decode an encrypted `message`, which has to be addressed to one of the VIDs in `receivers`,
    /// and has to have `verified_vids` as one of the senders.
    pub fn open_message<'a>(
        &self,
        message: &'a mut [u8],
    ) -> Result<ReceivedTspMessage<&'a [u8]>, Error> {
        self.inner.open_message(message)
    }

    /// Receive TSP messages for the private VID identified by `vid`, using the appropriate transport mechanism for it.
    /// Messages will be queued in a channel
    /// The returned channel contains a maximum of 16 messages
    pub async fn receive(&self, vid: &str) -> Result<TSPStream<ReceivedTspMessage, Error>, Error> {
        self.receive_with_cursor(vid, None).await
    }

    /// Receive messages with cursor tracking.
    /// Returns the stream AND a shared cursor that updates with each received event ID.
    /// The caller can read the cursor to persist it and send acks.
    pub async fn receive_tracked(
        &self,
        vid: &str,
        last_event_id: Option<String>,
    ) -> Result<
        (
            TSPStream<ReceivedTspMessage, Error>,
            crate::transport::SseCursor,
        ),
        Error,
    > {
        let receiver = self.inner.get_private_vid(vid)?;
        let mut transport = receiver.endpoint().clone();
        let path = transport
            .path()
            .replace("[vid_placeholder]", &self.inner.try_resolve_alias(vid)?);
        transport.set_path(&path);

        tracing::trace!("Listening (tracked) for {vid} on {transport}");

        let (messages, cursor) =
            crate::transport::receive_messages_tracked(&transport, last_event_id.as_deref())
                .await?;

        let db = self.inner.clone();
        let self_clone = self.clone();
        let stream: TSPStream<ReceivedTspMessage, Error> =
            Box::pin(messages.then(move |message| {
                let db_inner = db.clone();
                let self_inner = self_clone.clone();
                async move { self_inner.open_incoming(&db_inner, message?).await }
            }));

        Ok((stream, cursor))
    }

    /// Send a cumulative buffer acknowledgment to the intermediary.
    /// Tells the intermediary to delete all messages up to and including `up_to_sequence`.
    pub async fn send_buffer_ack(&self, vid: &str, up_to_sequence: u64) -> Result<(), Error> {
        let receiver = self.inner.get_private_vid(vid)?;
        let transport = receiver.endpoint().clone();
        let resolved_vid = self.inner.try_resolve_alias(vid)?;

        crate::transport::send_ack(&transport, &resolved_vid, up_to_sequence).await?;

        Ok(())
    }

    /// Receive messages with an optional SSE cursor for resuming from a known position.
    /// The cursor is the last event ID received in a previous session.
    pub async fn receive_with_cursor(
        &self,
        vid: &str,
        last_event_id: Option<String>,
    ) -> Result<TSPStream<ReceivedTspMessage, Error>, Error> {
        let receiver = self.inner.get_private_vid(vid)?;
        let mut transport = receiver.endpoint().clone();
        let path = transport
            .path()
            .replace("[vid_placeholder]", &self.inner.try_resolve_alias(vid)?);
        transport.set_path(&path);

        tracing::trace!("Listening for {vid} on {transport}");

        let messages =
            crate::transport::receive_messages_with_cursor(&transport, last_event_id).await?;

        let db = self.inner.clone();
        let self_clone = self.clone();

        Ok(Box::pin(messages.then(move |message| {
            let db_inner = db.clone();
            let self_inner = self_clone.clone();
            async move { self_inner.open_incoming(&db_inner, message?).await }
        })))
    }

    /// Open one received message.
    ///
    /// A message that fails any verification or validation step is discarded
    /// silently, which is a rule about the wire: nothing is sent in response,
    /// since a response would disclose information to whoever sent it (spec
    /// 3.7). It says nothing about the local caller, so the failure is returned
    /// and what to make of it is the caller's to decide; it does not end the
    /// stream, which `Error::ends_stream` lets the caller tell apart.
    async fn open_incoming(
        &self,
        db: &SecureStore,
        message: BytesMut,
    ) -> Result<ReceivedTspMessage, Error> {
        // Rendering the message only to discard it costs ~31 us/KiB on every
        // message, so do not format unless TRACE is actually enabled.
        if tracing::enabled!(tracing::Level::TRACE)
            && let Ok(colored) = crate::cesr::color_format(&message)
        {
            tracing::trace!("CESR-encoded message: {}", colored);
        }

        if let Ok((sender, _)) = crate::cesr::get_sender_receiver(&message)
            && let Ok(sender) = std::str::from_utf8(sender)
            && db.has_verified_vid(sender)?
        {
            // reliance on this peer's key state is suspended until it can be
            // confirmed, and no message is accepted under it in the meantime —
            // including one that would otherwise verify (spec 3.7)
            if let Some(doubt) = self.key_state_doubt(sender)?
                && !self.reconfirm_key_state(sender).await?
            {
                return Err(Error::UnconfirmedKeyState(
                    sender.to_string(),
                    doubt.to_string(),
                ));
            }

            // a peer that has been silent longer than the re-verification
            // threshold may have rotated its keys unobserved; refresh its key
            // state before acting on this message (spec 7.4.2)
            if self.silent_beyond_threshold(sender)? {
                debug!("re-resolving {sender} after silence");
                match self.refresh_key_state(sender).await {
                    // acting on a message whose key state could not be
                    // confirmed is exactly what the rule forbids, and a
                    // resolution the rate limit declined is not a confirmation
                    Ok(false) | Err(_) => {
                        let doubt = self.suspend_key_state(sender, KeyStateDoubt::Unconfirmed)?;

                        return Err(Error::UnconfirmedKeyState(
                            sender.to_string(),
                            doubt.to_string(),
                        ));
                    }
                    Ok(true) => {}
                }
            }
        }

        // opening decrypts in place, so every attempt needs the message as it
        // arrived rather than the buffer a previous attempt left behind
        let mut attempt = message.clone();
        let opened = match db.open_message(&mut attempt) {
            // first contact: the sender is not in the wallet yet, so it has to
            // be resolved before the message can be opened at all
            Err(Error::UnverifiedSource(unknown_vid, _))
            | Err(Error::UnverifiedVid(unknown_vid)) => {
                debug!("verifying {unknown_vid}");
                match self.refresh_key_state(&unknown_vid).await {
                    Ok(true) => {
                        attempt = message.clone();
                        db.open_message(&mut attempt)
                    }
                    Ok(false) => Err(Error::UnverifiedVid(unknown_vid)),
                    Err(e) => Err(e),
                }
            }
            // a signature that does not verify may be the result of a rotation
            // we have not observed: within an established relationship,
            // re-resolve and retry once before discarding (spec 3.7, 7.4.2)
            Err(Error::Crypto(CryptoError::Verify(vid, reason))) => {
                if db.has_relationship_with(&vid)? && self.refresh_key_state(&vid).await.is_ok() {
                    debug!("re-verifying {vid}");
                    attempt = message.clone();
                    db.open_message(&mut attempt)
                } else {
                    Err(Error::Crypto(CryptoError::Verify(vid, reason)))
                }
            }
            maybe_message => maybe_message,
        };

        match opened {
            Ok(message) => {
                if let Some(sender) = message.sender() {
                    self.record_seen(sender)?;
                }

                Ok(message.into_owned())
            }
            Err(e) => {
                debug!("discarded a message that failed validation: {e}");

                Err(e)
            }
        }
    }

    /// Send a TSP broadcast message to the specified VIDs
    pub async fn send_anycast(
        &self,
        sender: &str,
        receivers: impl IntoIterator<Item = impl AsRef<str>>,
        nonconfidential_message: &[u8],
    ) -> Result<(), Error> {
        let message = self.inner.sign_anycast(sender, nonconfidential_message)?;

        for vid in receivers {
            let receiver = self.inner.get_verified_vid(vid.as_ref())?;

            crate::transport::send_message(receiver.endpoint(), &message).await?;
        }

        Ok(())
    }

    /// Process the payload from a 'PendingMessage' by resolving the unknown vid and retrying
    /// This takes a Vec as a payload; for a borrowing version the `as_inner()` version can be used;
    /// usually after unpacking a TSP message, you can't or need to do anything with it anyway.
    pub async fn verify_and_open(
        &self,
        vid: &str,
        mut payload: BytesMut,
    ) -> Result<ReceivedTspMessage, Error> {
        let options = VerifyVidOptions {
            resolution_context: self.get_resolution_context(vid)?,
            ..Default::default()
        };
        self.verify_vid_with_options(vid, None, options).await?;

        Ok(self.inner.open_message(&mut payload)?.into_owned())
    }
}

fn verification_resolution_context(
    vid: &str,
    options: &VerifyVidOptions,
) -> Result<Option<ResolutionContext>, Error> {
    if !vid.starts_with("did:scid:") {
        return Ok(None);
    }

    if let Some(context) = options.resolution_context.clone() {
        return Ok(Some(context));
    }

    Ok(crate::vid::did::scid::query_resolution_context(vid)?.map(ResolutionContext::Scid))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vid::did::scid::{ScidLocator, ScidMethod, ScidResolutionContext, ScidSourceMethod};

    #[test]
    fn resolution_is_rate_limited_per_peer() {
        let store = AsyncSecureStore::new();
        store
            .set_key_state_policy(KeyStatePolicy {
                re_verification_threshold: None,
                resolution_rate_limit: Duration::from_millis(80),
            })
            .unwrap();

        assert!(store.claim_resolution_slot("did:test:alice").unwrap());
        // a second attempt within the interval is refused ...
        assert!(!store.claim_resolution_slot("did:test:alice").unwrap());
        // ... but the limit is per peer
        assert!(store.claim_resolution_slot("did:test:bob").unwrap());

        std::thread::sleep(Duration::from_millis(100));
        assert!(store.claim_resolution_slot("did:test:alice").unwrap());
    }

    #[test]
    fn silence_beyond_the_threshold_is_detected() {
        let store = AsyncSecureStore::new();
        store
            .set_key_state_policy(KeyStatePolicy {
                re_verification_threshold: Some(Duration::from_millis(80)),
                resolution_rate_limit: Duration::from_secs(60),
            })
            .unwrap();

        // a peer we have no record of has no observed silence to measure
        assert!(!store.silent_beyond_threshold("did:test:alice").unwrap());

        store.record_seen("did:test:alice").unwrap();
        assert!(!store.silent_beyond_threshold("did:test:alice").unwrap());

        std::thread::sleep(Duration::from_millis(100));
        assert!(store.silent_beyond_threshold("did:test:alice").unwrap());

        // the check is disabled when no threshold is set
        store
            .set_key_state_policy(KeyStatePolicy {
                re_verification_threshold: None,
                resolution_rate_limit: Duration::from_secs(60),
            })
            .unwrap();
        assert!(!store.silent_beyond_threshold("did:test:alice").unwrap());
    }

    #[tokio::test]
    async fn a_message_is_not_acted_on_while_key_state_is_suspended() {
        // Spec 3.7: while an endpoint cannot confirm a peer's key state it
        // accepts no message under that key state, including one that would
        // otherwise verify.
        let alice = crate::OwnedVid::new_did_peer("tcp://127.0.0.1:1337".parse().unwrap());
        let bob = crate::OwnedVid::new_did_peer("tcp://127.0.0.1:1338".parse().unwrap());

        let a_store = AsyncSecureStore::new();
        a_store.add_private_vid(alice.clone(), None).unwrap();
        a_store.add_verified_vid(bob.vid().clone(), None).unwrap();

        let b_store = AsyncSecureStore::new();
        b_store.add_private_vid(bob.clone(), None).unwrap();
        b_store.add_verified_vid(alice.vid().clone(), None).unwrap();
        for store in [&a_store, &b_store] {
            store
                .as_store()
                .set_relationship_policy(crate::store::RelationshipPolicy::Ungated)
                .unwrap();
        }

        let (_url, sealed) = a_store
            .as_store()
            .seal_message(alice.identifier(), bob.identifier(), b"hello")
            .unwrap();

        // it opens while the key state is not in doubt
        let opened = b_store
            .open_incoming(b_store.as_store(), BytesMut::from(&sealed[..]))
            .await;
        assert!(opened.is_ok(), "a message opens normally: {opened:?}");

        // suspend, and the same message is no longer acted on
        b_store
            .suspend_key_state(alice.identifier(), KeyStateDoubt::Conflicting)
            .unwrap();
        assert_eq!(
            b_store.key_state_doubt(alice.identifier()).unwrap(),
            Some(KeyStateDoubt::Conflicting)
        );
        let refused = b_store
            .open_incoming(b_store.as_store(), BytesMut::from(&sealed[..]))
            .await;
        assert!(
            matches!(refused, Err(Error::UnconfirmedKeyState(..))),
            "a suspended key state refuses a message that would verify: {refused:?}"
        );

        // and once confirmed it opens again
        b_store.confirm_key_state(alice.identifier()).unwrap();
        assert!(
            b_store
                .open_incoming(b_store.as_store(), BytesMut::from(&sealed[..]))
                .await
                .is_ok()
        );
    }

    #[test]
    fn verification_context_prefers_explicit_options() {
        let context = ResolutionContext::Scid(ScidResolutionContext {
            version: 1,
            method: ScidMethod::Vh,
            source_method: ScidSourceMethod::Webvh,
            locator: ScidLocator::Src("did:webvh:testscid:example.com:explicit".to_string()),
        });
        let options = VerifyVidOptions {
            resolution_context: Some(context),
            ..Default::default()
        };

        let resolved = verification_resolution_context(
            "did:scid:vh:1:testscid?src=example.com/query",
            &options,
        )
        .expect("context should resolve");

        match resolved {
            Some(ResolutionContext::Scid(context)) => assert_eq!(
                context.locator,
                ScidLocator::Src("did:webvh:testscid:example.com:explicit".to_string())
            ),
            _ => panic!("expected scid context"),
        }
    }

    #[test]
    fn verification_context_ignores_non_scid_vids() {
        let options = VerifyVidOptions {
            resolution_context: Some(ResolutionContext::Scid(ScidResolutionContext {
                version: 1,
                method: ScidMethod::Vh,
                source_method: ScidSourceMethod::Webvh,
                locator: ScidLocator::Src("did:webvh:testscid:example.com:explicit".to_string()),
            })),
            ..Default::default()
        };

        let resolved = verification_resolution_context("did:web:example.com:alice", &options)
            .expect("non-scid context check should not fail");

        assert!(resolved.is_none());
    }

    #[test]
    fn verification_context_derives_query_src() {
        let resolved = verification_resolution_context(
            "did:scid:vh:1:testscid?src=localhost:3000/vid/path",
            &VerifyVidOptions::default(),
        )
        .expect("context should resolve");

        match resolved {
            Some(ResolutionContext::Scid(context)) => assert_eq!(
                context.locator,
                ScidLocator::Src("did:webvh:testscid:localhost%3A3000:vid:path".to_string())
            ),
            _ => panic!("expected scid context"),
        }
    }
}
