/// What can go wrong building or verifying a `did:webvh` log.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    /// The identifier is not a `did:webvh`, or not a well-formed one.
    #[error("not a valid did:webvh: {0}")]
    InvalidDid(String),
    /// The log, or something it refers to, is not there.
    #[error("not found: {0}")]
    NotFound(String),
    /// A method version, key type or cryptosuite this crate does not handle.
    #[error("unsupported: {0}")]
    Unsupported(String),
    /// The log does not validate: a hash, a parameter, an ordering.
    #[error("the log does not validate: {0}")]
    Validation(String),
    /// A log entry's proof does not verify, or uses a cryptosuite the policy does not admit.
    #[error("a proof does not verify: {0}")]
    Proof(String),
    /// The witness proofs do not satisfy the log's witness parameters.
    #[error("the witness proofs do not satisfy the log: {0}")]
    Witness(String),
    /// The caller's signer refused to sign.
    #[error("the signer refused: {0}")]
    Signer(String),
    /// Input that is not what it claims to be: a multikey, an entry, a document.
    #[error("malformed: {0}")]
    Malformed(String),
}

impl From<serde_json::Error> for Error {
    fn from(e: serde_json::Error) -> Self {
        Error::Malformed(e.to_string())
    }
}
