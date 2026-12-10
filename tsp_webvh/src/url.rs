//! A `did:webvh` and the URLs it is served at. In this step the mapping is the one
//! `didwebvh-rs` implements; the crate's own, with the DIF suite's URL fixtures, comes with
//! the native verifier.

use crate::Error;
use url::Url;

/// Where a DID's files are served.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ServedUrls {
    pub log: Url,
    pub witness: Url,
}

#[cfg(feature = "backend-didwebvh-rs")]
mod imp {
    use super::*;
    use didwebvh_rs::url::WebVHURL;

    fn invalid(e: impl std::fmt::Display) -> Error {
        Error::InvalidDid(e.to_string())
    }

    /// The `did.jsonl` and `did-witness.json` URLs of a DID.
    pub fn served_urls(did: &str) -> Result<ServedUrls, Error> {
        let parsed = WebVHURL::parse_did_url(did).map_err(invalid)?;
        Ok(ServedUrls {
            log: parsed.get_http_url(Some("did.jsonl")).map_err(invalid)?,
            witness: parsed
                .get_http_url(Some("did-witness.json"))
                .map_err(invalid)?,
        })
    }

    /// The SCID of a DID.
    pub fn scid(did: &str) -> Result<String, Error> {
        Ok(WebVHURL::parse_did_url(did).map_err(invalid)?.scid)
    }

    /// The DID, with the `{SCID}` placeholder, that a first entry for `path` starts from:
    /// `http://host/path` becomes `did:webvh:{SCID}:host:path`.
    pub fn placeholder_did(path: &Url) -> Result<String, Error> {
        Ok(WebVHURL::parse_url(path).map_err(invalid)?.to_string())
    }
}

#[cfg(not(feature = "backend-didwebvh-rs"))]
mod imp {
    use super::*;

    fn unsupported() -> Error {
        Error::Unsupported("DID to URL mapping needs a backend feature in this step".into())
    }
    pub fn served_urls(_did: &str) -> Result<ServedUrls, Error> {
        Err(unsupported())
    }
    pub fn scid(_did: &str) -> Result<String, Error> {
        Err(unsupported())
    }
    pub fn placeholder_did(_path: &Url) -> Result<String, Error> {
        Err(unsupported())
    }
}

pub use imp::{placeholder_did, scid, served_urls};
