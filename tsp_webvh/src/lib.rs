//! `did:webvh` behind one interface.
//!
//! - [`write`]: building and signing log entries for a controller, whose keys never enter
//!   this crate; a [`write::Signer`] callback supplies each signature.
//! - [`verify`]: the [`Verifier`] trait a resolver uses over a `did.jsonl` and a
//!   `did-witness.json` it holds, under a [`Policy`] of admitted cryptosuites, and the
//!   implementations behind it, selected by feature.
//! - [`crypto`]: the hash and signature-check primitives both sides rest on, swappable.
//! - [`log`]: the method's data, shared by all of the above.
//! - [`url`]: a DID and the URLs it is served at.
//!
//! No network code: the caller fetches, this crate reads what it is given, so it runs on
//! `wasm32` as it does elsewhere.

pub mod crypto;
mod error;
pub mod log;
pub mod url;
pub mod verify;
pub mod write;

pub use error::Error;
pub use log::{
    Cryptosuite, KeyType, METHOD, Metadata, Resolution, Witness, Witnesses, multikey,
    multikey_key_type, versions_of,
};
pub use verify::{Policy, Verifier};

#[cfg(feature = "backend-didwebvh-rs")]
pub use verify::affinidi::AffinidiVerifier;
#[cfg(feature = "backend-native")]
pub use verify::native::{NativeVerifier, Reader, Version, WitnessList};
