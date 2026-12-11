//! The primitives a proof rests on, behind one trait so the cryptography can be swapped on
//! its own: the hash a cryptosuite prescribes, and the check of a signature by a public key.
//! Signing is not here; a controller's keys stay in its own secure area.

use crate::{Cryptosuite, Error, KeyType};

/// Hashing and signature verification for the cryptosuites a log may use.
pub trait Crypto {
    /// The digest a suite's hash data is built from: SHA-256 for `eddsa-jcs-2022`, SHA-384
    /// for `mldsa65-jcs-2024`.
    fn hash(&self, suite: Cryptosuite, data: &[u8]) -> Vec<u8>;

    /// Check `signature` over `data` by `public_key`, a key of the suite's type. ML-DSA-65 is
    /// pure mode with an empty context string.
    fn verify(
        &self,
        suite: Cryptosuite,
        public_key: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), Error>;
}

/// A suite's hash data: the digest of the canonical proof options followed by the digest of
/// the canonical document (W3C Data Integrity, "eddsa-jcs-2022" and the quantum-resistant
/// draft alike).
pub fn hash_data(
    crypto: &impl Crypto,
    suite: Cryptosuite,
    options: &str,
    document: &str,
) -> Vec<u8> {
    [
        crypto.hash(suite, options.as_bytes()),
        crypto.hash(suite, document.as_bytes()),
    ]
    .concat()
}

/// The RustCrypto implementations: `sha2`, `ed25519-dalek`, `ml-dsa`.
#[derive(Clone, Copy, Debug, Default)]
pub struct RustCrypto;

impl Crypto for RustCrypto {
    fn hash(&self, suite: Cryptosuite, data: &[u8]) -> Vec<u8> {
        use sha2::Digest;
        match suite {
            Cryptosuite::EddsaJcs2022 => sha2::Sha256::digest(data).to_vec(),
            Cryptosuite::Mldsa65Jcs2024 => sha2::Sha384::digest(data).to_vec(),
        }
    }

    fn verify(
        &self,
        suite: Cryptosuite,
        public_key: &[u8],
        data: &[u8],
        signature: &[u8],
    ) -> Result<(), Error> {
        let wrong = |what: &str| Error::Proof(format!("{what} is not a valid {suite} value"));
        match suite.key_type() {
            KeyType::Ed25519 => {
                let key = ed25519_dalek::VerifyingKey::try_from(public_key)
                    .map_err(|_| wrong("the public key"))?;
                let signature = ed25519_dalek::Signature::from_slice(signature)
                    .map_err(|_| wrong("the signature"))?;
                ed25519_dalek::Verifier::verify(&key, data, &signature)
                    .map_err(|_| Error::Proof(format!("the {suite} signature does not verify")))
            }
            KeyType::MlDsa65 => {
                let encoded = ml_dsa::EncodedVerifyingKey::<ml_dsa::MlDsa65>::try_from(public_key)
                    .map_err(|_| wrong("the public key"))?;
                let key = ml_dsa::VerifyingKey::<ml_dsa::MlDsa65>::decode(&encoded);
                let signature = ml_dsa::Signature::<ml_dsa::MlDsa65>::try_from(signature)
                    .map_err(|_| wrong("the signature"))?;
                ml_dsa::Verifier::verify(&key, data, &signature)
                    .map_err(|_| Error::Proof(format!("the {suite} signature does not verify")))
            }
        }
    }
}

/// The AWS-LC implementations: `aws-lc-rs` for SHA-2, Ed25519 and ML-DSA-65. With the
/// crate's `crypto-aws-lc-rs-fips` feature the FIPS-validated module (`aws-lc-fips-sys`)
/// stands behind it; without, the same library's non-FIPS build.
#[cfg(feature = "crypto-aws-lc-rs")]
pub use aws_lc::AwsLcCrypto;

#[cfg(feature = "crypto-aws-lc-rs")]
mod aws_lc {
    use super::Crypto;
    use crate::{Cryptosuite, Error, KeyType};
    use aws_lc_rs::signature::{ED25519, ML_DSA_65, UnparsedPublicKey};

    #[derive(Clone, Copy, Debug, Default)]
    pub struct AwsLcCrypto;

    impl Crypto for AwsLcCrypto {
        fn hash(&self, suite: Cryptosuite, data: &[u8]) -> Vec<u8> {
            let algorithm = match suite {
                Cryptosuite::EddsaJcs2022 => &aws_lc_rs::digest::SHA256,
                Cryptosuite::Mldsa65Jcs2024 => &aws_lc_rs::digest::SHA384,
            };
            aws_lc_rs::digest::digest(algorithm, data).as_ref().to_vec()
        }

        fn verify(
            &self,
            suite: Cryptosuite,
            public_key: &[u8],
            data: &[u8],
            signature: &[u8],
        ) -> Result<(), Error> {
            let outcome = match suite.key_type() {
                KeyType::Ed25519 => {
                    UnparsedPublicKey::new(&ED25519, public_key).verify(data, signature)
                }
                // pure ML-DSA with an empty context, as the suite and the SDK's signer use it
                KeyType::MlDsa65 => {
                    UnparsedPublicKey::new(&ML_DSA_65, public_key).verify(data, signature)
                }
            };
            outcome.map_err(|_| Error::Proof(format!("the {suite} signature does not verify")))
        }
    }
}
