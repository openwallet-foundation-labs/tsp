//! Verifying a log a resolver holds, through the [`Verifier`] trait, under a [`Policy`].

use crate::{Cryptosuite, Error, Resolution};

#[cfg(feature = "backend-didwebvh-rs")]
pub mod affinidi;
#[cfg(feature = "backend-native")]
pub mod native;
pub mod proof;
pub mod witness;

/// The verifier's policy: which cryptosuites it admits on log entries and on witness
/// proofs. The place for judgments about suites, applied at verification time and changed
/// when the facts change, rather than fixed into any log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Policy {
    pub entry_suites: Vec<Cryptosuite>,
    pub witness_suites: Vec<Cryptosuite>,
}

impl Default for Policy {
    /// Both suites this crate knows, on entries and on witness proofs.
    fn default() -> Self {
        let both = vec![Cryptosuite::EddsaJcs2022, Cryptosuite::Mldsa65Jcs2024];
        Policy {
            entry_suites: both.clone(),
            witness_suites: both,
        }
    }
}

impl Policy {
    /// `did:webvh` 1.0 as written: `eddsa-jcs-2022` only, everywhere.
    pub fn spec_1_0() -> Self {
        Policy {
            entry_suites: vec![Cryptosuite::EddsaJcs2022],
            witness_suites: vec![Cryptosuite::EddsaJcs2022],
        }
    }

    pub fn admits_entry_suite(&self, name: &str) -> bool {
        Cryptosuite::parse(name).is_some_and(|s| self.entry_suites.contains(&s))
    }

    pub fn admits_witness_suite(&self, name: &str) -> bool {
        Cryptosuite::parse(name).is_some_and(|s| self.witness_suites.contains(&s))
    }

    /// Every proof of every entry, and every witness proof, names an admitted suite. For an
    /// implementation that cannot narrow its own list of suites, this is the policy applied
    /// over the raw files before it sees them.
    pub fn check(&self, log: &str, witness: Option<&str>) -> Result<(), Error> {
        for (i, suites) in crate::log::entry_suites(log)?.iter().enumerate() {
            if let Some(s) = suites.iter().find(|s| !self.admits_entry_suite(s)) {
                return Err(Error::Proof(format!(
                    "entry {} carries a proof with cryptosuite {s}, which the policy does not admit",
                    i + 1
                )));
            }
        }
        if let Some(witness) = witness
            && let Some(s) = crate::log::witness_suites(witness)?
                .iter()
                .find(|s| !self.admits_witness_suite(s))
        {
            return Err(Error::Witness(format!(
                "a witness proof carries cryptosuite {s}, which the policy does not admit"
            )));
        }
        Ok(())
    }
}

/// Verifies a `did:webvh` log the caller holds and reads its tip. No network: `log` is the
/// served `did.jsonl`, `witness` the served `did-witness.json` if there is one, wherever
/// they were fetched from.
#[allow(async_fn_in_trait)]
pub trait Verifier {
    async fn verify(
        &self,
        did: &str,
        log: &str,
        witness: Option<&str>,
        policy: &Policy,
    ) -> Result<Resolution, Error>;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_policy_admits_what_it_lists_and_nothing_else() {
        let log = "{\"versionId\":\"1-a\",\"proof\":[{\"cryptosuite\":\"mldsa65-jcs-2024\"}]}\n";
        assert!(Policy::default().check(log, None).is_ok());
        assert!(matches!(
            Policy::spec_1_0().check(log, None),
            Err(Error::Proof(m)) if m.contains("entry 1") && m.contains("mldsa65-jcs-2024")
        ));
        let witness = r#"[{"versionId":"1-a","proof":[{"cryptosuite":"eddsa-rdfc-2022"}]}]"#;
        assert!(matches!(
            Policy::default().check("", Some(witness)),
            Err(Error::Witness(_))
        ));
    }
}
