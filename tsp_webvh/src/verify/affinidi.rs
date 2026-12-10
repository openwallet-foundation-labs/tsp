//! Verification by Affinidi's `didwebvh-rs`, hosted by DIF: the library's in-memory
//! `resolve_log_with` over the files the caller holds. The library admits both suites this
//! crate knows on log entries and takes the witness suites as options, so the [`Policy`] is
//! applied over the raw files first and the library verifies what the policy admits.

use super::{Policy, Verifier};
use crate::{Cryptosuite, Error, Metadata, Resolution, log::versions_of};
use didwebvh_rs::{
    DIDWebVHError, DIDWebVHState, log_entry::LogEntryMethods, prelude::CryptoSuite as Suite,
    witness::WitnessVerifyOptions,
};

#[derive(Clone, Copy, Debug, Default)]
pub struct AffinidiVerifier;

impl Verifier for AffinidiVerifier {
    async fn verify(
        &self,
        did: &str,
        log: &str,
        witness: Option<&str>,
        policy: &Policy,
    ) -> Result<Resolution, Error> {
        policy.check(log, witness)?;
        let mut options = WitnessVerifyOptions::new();
        for suite in &policy.witness_suites {
            if let Cryptosuite::Mldsa65Jcs2024 = suite {
                options = options.with_extra_allowed_suite(Suite::MlDsa65Jcs2024);
            }
        }
        let mut state = DIDWebVHState::default();
        let (entry, meta) = state
            .resolve_log_with(did, log, witness, &options)
            .await
            .map_err(map_error)?;
        let params = entry.get_parameters();
        let strings = |keys: Option<&std::sync::Arc<Vec<didwebvh_rs::Multibase>>>| {
            keys.map(|k| k.iter().map(|m| m.to_string()).collect())
                .unwrap_or_default()
        };
        // the library's metadata has the field names this crate's does; through JSON, so a
        // field the library adds or drops is a compile-free difference, not a mismatch
        let metadata: Metadata = serde_json::from_value(serde_json::to_value(&meta)?)?;
        Ok(Resolution {
            entry: serde_json::to_value(entry)?,
            document: entry.get_state().clone(),
            metadata,
            update_keys: strings(params.update_keys.as_ref()),
            next_key_hashes: strings(params.next_key_hashes.as_ref()),
            versions: versions_of(log),
        })
    }
}

fn map_error(err: DIDWebVHError) -> Error {
    match err {
        DIDWebVHError::NotFound(s) => Error::NotFound(s),
        DIDWebVHError::DIDError(s) => Error::InvalidDid(s),
        DIDWebVHError::InvalidMethodIdentifier(s) | DIDWebVHError::UnsupportedMethod(s) => {
            Error::Unsupported(s)
        }
        DIDWebVHError::WitnessProofError(s) => Error::Witness(s),
        DIDWebVHError::LogEntryError(s) => Error::Proof(s),
        other => Error::Validation(other.to_string()),
    }
}
