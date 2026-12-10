//! `did:web`, retained for testing and demonstration.
//!
//! **This is not a VID type the specification considers suitable.** Spec 2.2
//! lists KERI AIDs, `did:webs`, `did:webvh`, `did:peer` and `urn:said`, and
//! spec 2 requires a VID's key state to be verifiable. A `did:web` publishes a
//! document with no history, so a verifier has no way to tell a rotation from a
//! substitution — it is classified [`Unprovenanced`] for exactly that reason,
//! and an endpoint will not confirm a change to one.
//!
//! It stays because it is the simplest illustration of what resolving a VID
//! means, one request for one document, and because the demo servers use it.
//! New deployments should use `did:webvh`.
//!
//! [`Unprovenanced`]: crate::vid::KeyStateProvenance::Unprovenanced

use crate::definitions::{VerifiedVid, VidEncryptionKeyType, VidSignatureKeyType};
use base64ct::{Base64UrlUnpadded, Encoding};
use serde::{Deserialize, Serialize};
use serde_json::json;
use url::Url;

use crate::vid::{OwnedVid, Vid, error::VidError};

pub(crate) const SCHEME: &str = "web";

const PROTOCOL: &str = "https://";
const DEFAULT_PATH: &str = ".well-known";
const DOCUMENT: &str = "did.json";

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DidDocument {
    #[serde(rename = "@context")]
    pub context: Vec<String>,
    pub authentication: Vec<String>,
    pub id: String,
    pub key_agreement: Vec<String>,
    pub service: Vec<Service>,
    pub verification_method: Vec<VerificationMethod>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Service {
    pub id: String,
    pub service_endpoint: Url,
    #[serde(rename = "type")]
    pub service_type: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct VerificationMethod {
    pub controller: String,
    pub id: String,
    pub public_key_jwk: PublicKeyJwk,
    #[serde(rename = "type")]
    pub method_type: String,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PublicKeyJwk {
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub crv: Option<Curve>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub alg: Option<Algorithm>,
    pub kty: KeyType,
    #[serde(rename = "use")]
    pub usage: Usage,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub x: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub r#pub: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub r#priv: Option<String>,
}

#[allow(dead_code)]
#[derive(Debug, Deserialize, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct PrivateKeyJwk {
    pub crv: Curve,
    pub kty: KeyType,
    #[serde(rename = "use")]
    pub usage: Usage,
    pub x: String,
    pub y: String,
}

impl From<VidEncryptionKeyType> for KeyType {
    fn from(value: VidEncryptionKeyType) -> Self {
        match value {
            VidEncryptionKeyType::X25519 => KeyType::OKP,
            VidEncryptionKeyType::MlKem768X25519 => KeyType::X25519MlKem768,
        }
    }
}

impl From<VidSignatureKeyType> for KeyType {
    fn from(value: VidSignatureKeyType) -> Self {
        match value {
            VidSignatureKeyType::Ed25519 => KeyType::OKP,
            VidSignatureKeyType::MlDsa65 => KeyType::AKP,
        }
    }
}

#[derive(Copy, Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum KeyType {
    OKP,
    /// The Algorithm Key Pair type of RFC 9964, which carries ML-DSA keys. Documents
    /// published by earlier versions of this SDK spelt it `APK`; they still resolve.
    #[serde(alias = "APK")]
    AKP,

    // Unofficial placeholder as nothing is official is assigned yet
    X25519MlKem768,
}

impl From<VidEncryptionKeyType> for Curve {
    fn from(value: VidEncryptionKeyType) -> Self {
        match value {
            VidEncryptionKeyType::X25519 => Curve::X25519,
            VidEncryptionKeyType::MlKem768X25519 => Curve::X25519,
        }
    }
}

impl From<VidSignatureKeyType> for Option<Curve> {
    fn from(value: VidSignatureKeyType) -> Self {
        match value {
            VidSignatureKeyType::Ed25519 => Some(Curve::Ed25519),
            VidSignatureKeyType::MlDsa65 => None,
        }
    }
}

impl From<VidSignatureKeyType> for Option<Algorithm> {
    fn from(value: VidSignatureKeyType) -> Self {
        match value {
            VidSignatureKeyType::Ed25519 => None,
            VidSignatureKeyType::MlDsa65 => Some(Algorithm::MlDsa65),
        }
    }
}

#[derive(Copy, Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Curve {
    X25519,
    Ed25519,
}

#[derive(Copy, Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
pub enum Algorithm {
    #[serde(rename = "ML-DSA-65")]
    MlDsa65,
}

#[derive(Copy, Clone, Debug, Deserialize, Serialize, Eq, PartialEq)]
#[serde(rename_all = "camelCase")]
pub enum Usage {
    Sig,
    Enc,
}

pub async fn resolve(id: &str, parts: Vec<&str>) -> Result<Vid, VidError> {
    #[cfg(test)]
    {
        let did_doc = std::fs::read_to_string(format!(
            "../examples/test/{}/did.json",
            parts.last().unwrap_or(&"invalid")
        ))
        .map_err(|_| VidError::ResolveVid("JSON not found in test dir"))?;

        let did_doc: DidDocument = serde_json::from_str(&did_doc).unwrap();

        resolve_document(did_doc, id)
    }

    #[cfg(not(test))]
    {
        let url = resolve_url(&parts)?;

        let client = crate::http_client::reqwest_client()
            .map_err(|e| VidError::Http(e.context.to_string(), e.source))?;

        let response = client
            .get(url.as_ref())
            .send()
            .await
            .map_err(|e| VidError::Http(url.to_string(), e))?;

        let did_document = match response.error_for_status() {
            Ok(r) => r
                .json::<DidDocument>()
                .await
                .map_err(|e| VidError::Json(url.to_string(), e))?,
            Err(e) => Err(VidError::Http(url.to_string(), e))?,
        };

        resolve_document(did_document, id)
    }
}

pub fn get_resolve_url(did: &str) -> Result<Url, VidError> {
    let parts = did.split(":").collect::<Vec<_>>();
    resolve_url(&parts)
}

fn resolve_url(parts: &[&str]) -> Result<Url, VidError> {
    match parts {
        ["did", "web", domain] => format!(
            "{PROTOCOL}{}/{DEFAULT_PATH}/{DOCUMENT}",
            domain.replace("%3A", ":")
        ),
        ["did", "web", domain, path @ ..] => {
            format!(
                "{PROTOCOL}{}/{}/{DOCUMENT}",
                domain.replace("%3A", ":"),
                path.join("/")
            )
        }
        ["did", "webvh", _scid, domain] => format!(
            "{PROTOCOL}{}/{DEFAULT_PATH}/{DOCUMENT}",
            domain.replace("%3A", ":")
        ),
        ["did", "webvh", _scid, domain, path @ ..] => {
            format!(
                "{PROTOCOL}{}/{}/{DOCUMENT}",
                domain.replace("%3A", ":"),
                path.join("/")
            )
        }
        _ => return Err(VidError::InvalidVid(parts.join(":"))),
    }
    .parse()
    .map_err(|_| VidError::InvalidVid(parts.join(":")))
}

#[allow(clippy::type_complexity)]
fn find_first_key(
    did_document: &DidDocument,
    method: &[String],
    usage: Usage,
) -> Option<(Vec<u8>, KeyType, Option<Curve>, Option<Algorithm>)> {
    method
        .iter()
        .next()
        .and_then(|id| {
            did_document
                .verification_method
                .iter()
                .find(|item| &item.id == id)
        })
        .and_then(|method| {
            if method.public_key_jwk.usage == usage {
                match method.public_key_jwk.kty {
                    KeyType::OKP | KeyType::X25519MlKem768 => {
                        if let Some(x) = &method.public_key_jwk.x {
                            Base64UrlUnpadded::decode_vec(x)
                                .map(|b| {
                                    (
                                        b,
                                        method.public_key_jwk.kty,
                                        method.public_key_jwk.crv,
                                        method.public_key_jwk.alg,
                                    )
                                })
                                .ok()
                        } else {
                            None
                        }
                    }
                    KeyType::AKP => {
                        if let Some(r#pub) = &method.public_key_jwk.r#pub {
                            Base64UrlUnpadded::decode_vec(r#pub)
                                .map(|b| {
                                    (
                                        b,
                                        method.public_key_jwk.kty,
                                        method.public_key_jwk.crv,
                                        method.public_key_jwk.alg,
                                    )
                                })
                                .ok()
                        } else {
                            None
                        }
                    }
                }
            } else {
                None
            }
        })
}

pub fn resolve_document(did_document: DidDocument, target_id: &str) -> Result<Vid, VidError> {
    if did_document.id != target_id {
        return Err(VidError::ResolveVid("Invalid id specified in DID document"));
    }

    let Some((public_sigkey, sig_key_type, sig_curve, sig_alg)) =
        find_first_key(&did_document, &did_document.authentication, Usage::Sig)
    else {
        return Err(VidError::ResolveVid(
            "No valid sign key found in DID document",
        ));
    };

    let Some((public_enckey, enc_key_type, enc_curve, enc_alg)) =
        find_first_key(&did_document, &did_document.key_agreement, Usage::Enc)
    else {
        return Err(VidError::ResolveVid(
            "No valid encryption key found in DID document",
        ));
    };

    let transport = match did_document
        .service
        .into_iter()
        .next()
        .filter(|service| service.service_type == "TSPTransport")
    {
        Some(service) => service.service_endpoint,
        None => {
            return Err(VidError::ResolveVid(
                "No transport found in the DID document",
            ));
        }
    };

    let enc_key_type = match (enc_key_type, enc_curve, enc_alg) {
        (KeyType::OKP, Some(Curve::X25519), None) => VidEncryptionKeyType::X25519,
        (KeyType::X25519MlKem768, Some(Curve::X25519), None) => {
            VidEncryptionKeyType::MlKem768X25519
        }
        _ => return Err(VidError::ResolveVid("Unsupported key type or curve")),
    };

    let sig_key_type = match (sig_key_type, sig_curve, sig_alg) {
        (KeyType::OKP, Some(Curve::Ed25519), None) => VidSignatureKeyType::Ed25519,
        (KeyType::AKP, None, Some(Algorithm::MlDsa65)) => VidSignatureKeyType::MlDsa65,
        _ => return Err(VidError::ResolveVid("Unsupported key type or curve")),
    };

    Ok(Vid {
        id: did_document.id,
        transport,
        sig_key_type,
        public_sigkey: public_sigkey.into(),
        enc_key_type,
        public_enckey: public_enckey.into(),
    })
}

pub fn vid_to_did_document(vid: &impl VerifiedVid) -> serde_json::Value {
    let id = vid.identifier();

    json!({
        "@context": [
            "https://www.w3.org/ns/did/v1",
            "https://w3id.org/security/suites/jws-2020/v1"
        ],
        "id": id,
        "verificationMethod": [
            {
                "id": format!("{id}#verification-key"),
                "type": "JsonWebKey2020",
                "controller":  id.to_string(),
                "publicKeyJwk": vid.signature_key_jwk()
            },
            {
                "id": format!("{id}#encryption-key"),
                "type": "JsonWebKey2020",
                "controller": id.to_string(),
                "publicKeyJwk": vid.encryption_key_jwk()
            },
        ],
        "authentication": [
            format!("{id}#verification-key"),
        ],
        "keyAgreement": [
            format!("{id}#encryption-key"),
        ],
        "service": [{
            "id": format!("{id}#tsp-transport"),
            "type": "TSPTransport",
            "serviceEndpoint": vid.endpoint()
        }]
    })
}

pub fn create_did_web(
    name: &str,
    domain: &str,
    transport: &str,
) -> (serde_json::Value, serde_json::Value, OwnedVid) {
    create_did_web_with_key_types(
        name,
        domain,
        transport,
        crate::crypto::default_signature_key_type(),
        crate::crypto::default_encryption_key_type(),
    )
}

/// [`create_did_web`] for an explicit pair of key types.
pub fn create_did_web_with_key_types(
    name: &str,
    domain: &str,
    transport: &str,
    sig_key_type: VidSignatureKeyType,
    enc_key_type: VidEncryptionKeyType,
) -> (serde_json::Value, serde_json::Value, OwnedVid) {
    let did = format!("did:web:{}:endpoint:{name}", domain.replace(":", "%3A"));
    let private_vid = OwnedVid::bind_with_key_types(
        did,
        Url::parse(transport).unwrap(),
        sig_key_type,
        enc_key_type,
    );
    let private_doc = serde_json::to_value(&private_vid).unwrap();
    let did_doc = vid_to_did_document(private_vid.vid());

    (did_doc, private_doc, private_vid)
}

#[cfg(test)]
mod tests {
    use super::resolve_url;
    use crate::vid::error::VidError;
    use url::Url;
    use wasm_bindgen_test::wasm_bindgen_test;

    fn resolve_did_string(did: &str) -> Result<Url, VidError> {
        let parts = did.split(':').collect::<Vec<&str>>();

        resolve_url(&parts)
    }

    #[test]
    fn test_resolve_url() {
        assert_eq!(
            resolve_did_string("did:web:example.com")
                .unwrap()
                .to_string(),
            "https://example.com/.well-known/did.json"
        );

        assert_eq!(
            resolve_did_string("did:web:example.com:endpoint:bob")
                .unwrap()
                .to_string(),
            "https://example.com/endpoint/bob/did.json"
        );

        assert!(resolve_did_string("did:web:example%20.com").is_err());
        assert!(resolve_did_string("did:web:example.com:endpoint:user:user").is_ok());
    }

    /// An ML-DSA-65 key is published as RFC 9964 has it, `kty` `AKP` with the key in `pub`,
    /// and a document from before that fix, which spelt it `APK`, still resolves.
    #[test]
    #[wasm_bindgen_test]
    fn an_ml_dsa_key_is_akp_and_the_old_apk_spelling_still_resolves() {
        use crate::{
            OwnedVid, VerifiedVid,
            definitions::{VidEncryptionKeyType, VidSignatureKeyType},
            vid::did::web::{DidDocument, resolve_document},
            vid::vid_to_did_document,
        };

        let did = "did:web:example.com:endpoint:pq";
        let owned = OwnedVid::bind_with_key_types(
            did,
            Url::parse("https://example.com/endpoint/pq").unwrap(),
            VidSignatureKeyType::MlDsa65,
            VidEncryptionKeyType::MlKem768X25519,
        );
        let document = vid_to_did_document(owned.vid());
        let jwk = &document["verificationMethod"][0]["publicKeyJwk"];
        assert_eq!(jwk["kty"], "AKP");
        assert_eq!(jwk["alg"], "ML-DSA-65");
        assert!(jwk.get("pub").is_some(), "the public key is in `pub`");

        let parsed: DidDocument = serde_json::from_value(document.clone()).unwrap();
        let resolved = resolve_document(parsed, did).unwrap();
        assert_eq!(resolved.signature_key_type(), VidSignatureKeyType::MlDsa65);
        assert_eq!(resolved.verifying_key(), owned.vid().verifying_key());

        let legacy = document.to_string().replace("\"AKP\"", "\"APK\"");
        let parsed: DidDocument = serde_json::from_str(&legacy).unwrap();
        let resolved = resolve_document(parsed, did).unwrap();
        assert_eq!(resolved.signature_key_type(), VidSignatureKeyType::MlDsa65);
    }

    #[test]
    #[wasm_bindgen_test]
    fn test_resolve_document() {
        use crate::{
            VerifiedVid,
            vid::did::web::{DidDocument, resolve_document},
        };

        let alice_did_doc = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../examples/test/alice/did.json"
        ));
        let alice_did_doc: DidDocument = serde_json::from_str(alice_did_doc).unwrap();

        let alice = resolve_document(
            alice_did_doc,
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
        );

        assert_eq!(
            alice.unwrap().identifier(),
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice"
        );

        let bob_did_doc = include_str!(concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../examples/test/bob/did.json"
        ));
        let bob_did_doc: DidDocument = serde_json::from_str(bob_did_doc).unwrap();

        let bob = resolve_document(
            bob_did_doc,
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
        );

        assert_eq!(
            bob.unwrap().identifier(),
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"
        );
    }
}
