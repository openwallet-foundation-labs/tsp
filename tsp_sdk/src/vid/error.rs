#[cfg(feature = "resolve")]
use didwebvh_rs::DIDWebVHError;

#[derive(thiserror::Error, Debug)]
pub enum VidError {
    #[cfg(feature = "resolve")]
    #[error("fetching '{0}' failed: {1}")]
    Http(String, reqwest::Error),
    #[cfg(feature = "resolve")]
    #[error("deserializing '{0}' failed: {1}")]
    Json(String, reqwest::Error),
    #[cfg(feature = "resolve")]
    #[error("(de)serializing '{0}")]
    Serde(#[from] serde_json::Error),
    #[error("the secure area refused: {0}")]
    SecureArea(#[from] crate::SecureAreaError),
    #[error(
        "the DID {0} is deactivated: its log ends in deactivated: true and no document is returned"
    )]
    Deactivated(String),
    #[error("connection to '{0}' failed: {1}")]
    Connection(String, std::io::Error),
    #[error("invalid VID '{0}'")]
    InvalidVid(String),
    #[error("resolution context required for '{0}'")]
    ResolutionContextRequired(String),
    #[error("could not resolve VID '{0}'")]
    ResolveVid(&'static str),
    #[error("unsupported did:scid source method '{0}'")]
    UnsupportedScidSource(String),
    #[error("invalid did:scid '{0}'")]
    InvalidScid(String),
    #[error("source DID mismatch for '{0}'")]
    SourceDidMismatch(String),
    #[error("{0}")]
    InternalError(String),
    #[error("{0}")]
    Verification(String),
    #[error("invalid URL")]
    Url(#[from] url::ParseError),
    #[cfg(feature = "resolve")]
    #[error("WebVH DID resolution failed: {0}")]
    WebVHError(String),
}

#[cfg(feature = "resolve")]
// Convert WebVH Errors to VidError
impl From<DIDWebVHError> for VidError {
    fn from(err: DIDWebVHError) -> Self {
        match err {
            DIDWebVHError::NotFound(_) => Self::ResolveVid("Not found"),
            DIDWebVHError::DIDError(s) => Self::InvalidVid(s),
            DIDWebVHError::InvalidMethodIdentifier(_) => Self::ResolveVid("Method not supported"),
            DIDWebVHError::UnsupportedMethod(_) => Self::ResolveVid("Method not supported"),
            other => Self::WebVHError(other.to_string()),
        }
    }
}
