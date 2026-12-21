//! The boundary around private keys.
//!
//! A [`SecureArea`] holds keys by name and performs the private operations on them; nothing
//! it offers returns a key. The shape is Multipaz's `SecureArea` and Apple's Secure Enclave
//! API: `sign`, `key_agreement` (X25519, the shared secret comes out and HPKE or the sealed
//! box run outside), and `kem_decapsulate` (the post-quantum KEM, which neither of those
//! has). A placement that protects keys in hardware, a phone's keystore or a cloud KMS,
//! implements the same trait; the endpoint does not notice which one it is talking to.
//!
//! [`SoftwareSecureArea`] is the in-process implementation: keys in memory, zeroised on
//! drop, and the only code in the SDK that touches key material. Its persistence is the
//! wallet's (see `secure_storage`), which is why it alone can hand its material out, and
//! only inside the crate.

use std::{
    collections::HashMap,
    sync::{Arc, RwLock},
};

use zeroize::Zeroizing;

use crate::definitions::{VidEncryptionKeyType, VidSignatureKeyType};

/// What a key is for, and therefore which of the three operations it answers.
#[cfg_attr(feature = "serialize", derive(serde::Serialize, serde::Deserialize))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum KeyType {
    Ed25519,
    MlDsa65,
    X25519,
    MlKem768X25519,
}

impl KeyType {
    /// The name a key type is stored under.
    pub fn as_str(&self) -> &'static str {
        match self {
            KeyType::Ed25519 => "Ed25519",
            KeyType::MlDsa65 => "MlDsa65",
            KeyType::X25519 => "X25519",
            KeyType::MlKem768X25519 => "MlKem768X25519",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Some(match name {
            "Ed25519" => KeyType::Ed25519,
            "MlDsa65" => KeyType::MlDsa65,
            "X25519" => KeyType::X25519,
            "MlKem768X25519" => KeyType::MlKem768X25519,
            _ => return None,
        })
    }
}

impl From<VidSignatureKeyType> for KeyType {
    fn from(t: VidSignatureKeyType) -> Self {
        match t {
            VidSignatureKeyType::Ed25519 => KeyType::Ed25519,
            VidSignatureKeyType::MlDsa65 => KeyType::MlDsa65,
        }
    }
}

impl From<VidEncryptionKeyType> for KeyType {
    fn from(t: VidEncryptionKeyType) -> Self {
        match t {
            VidEncryptionKeyType::X25519 => KeyType::X25519,
            VidEncryptionKeyType::MlKem768X25519 => KeyType::MlKem768X25519,
        }
    }
}

/// Why a private operation did not happen. `Locked` is the one the application acts on:
/// the key needs the user, or a credential, before it answers; the SDK never unlocks.
#[derive(Debug, thiserror::Error)]
pub enum SecureAreaError {
    #[error("key {name} is locked: {reason}")]
    Locked { name: String, reason: String },
    #[error("no key named {0}")]
    UnknownKey(String),
    #[error("key {0} does not perform this operation")]
    WrongKeyType(String),
    #[error("key material for {0} is malformed")]
    Malformed(String),
    #[error("cryptographic failure: {0}")]
    Crypto(String),
}

/// Bytes that are secret while they live: a shared secret, or key material on its way into
/// a secure area. Zeroised when dropped.
pub type Secret = Zeroizing<Vec<u8>>;

/// A key as the secure area names it: its name and its public half.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct KeyInfo {
    pub name: String,
    pub public: Vec<u8>,
}

/// The multikey of an Ed25519 public key: `z` + base58btc(`ed 01` ‖ key). What a did:webvh
/// log lists in `updateKeys`.
pub fn ed25519_multikey(public: &[u8]) -> String {
    let mut bytes = vec![0xed, 0x01];
    bytes.extend_from_slice(public);
    format!("z{}", bs58::encode(bytes).into_string())
}

/// The multicodec prefix of a key type as an unsigned varint, where the multicodec table
/// has one: `ed 01` for Ed25519, `ec 01` for X25519, `91 24` (`mldsa-65-pub`, 0x1211) for
/// ML-DSA-65. The ML-DSA-65 prefix is what a did:webvh log's resolver decodes an update key
/// by, so it follows the table and the resolver, not the private-use value did:peer keeps
/// for its own documents. The hybrid KEM has no code.
fn multicodec_prefix(key_type: KeyType) -> Option<&'static [u8]> {
    match key_type {
        KeyType::Ed25519 => Some(&[0xed, 0x01]),
        KeyType::X25519 => Some(&[0xec, 0x01]),
        KeyType::MlDsa65 => Some(&[0x91, 0x24]),
        KeyType::MlKem768X25519 => None,
    }
}

/// The multikey of a public key whose type has a multicodec: `z` + base58btc(prefix ‖ key).
/// `None` for the hybrid KEM, which has none.
pub fn multikey(key_type: KeyType, public: &[u8]) -> Option<String> {
    let mut bytes = multicodec_prefix(key_type)?.to_vec();
    bytes.extend_from_slice(public);
    Some(format!("z{}", bs58::encode(bytes).into_string()))
}

/// The key type a multikey names, read from its multicodec prefix; `None` for a multikey
/// that is not base58btc or whose prefix the SDK does not know.
pub fn multikey_key_type(multikey: &str) -> Option<KeyType> {
    let bytes = bs58::decode(multikey.strip_prefix('z')?).into_vec().ok()?;
    [KeyType::Ed25519, KeyType::X25519, KeyType::MlDsa65]
        .into_iter()
        .find(|t| multicodec_prefix(*t).is_some_and(|p| bytes.starts_with(p)))
}

/// `base58btc(multihash(sha256(bytes)))`.
fn multihash_b58(bytes: &[u8]) -> String {
    use sha2::Digest;
    let digest = sha2::Sha256::digest(bytes);
    let mut mh = Vec::with_capacity(34);
    mh.push(0x12);
    mh.push(0x20);
    mh.extend_from_slice(&digest);
    bs58::encode(mh).into_string()
}

/// The name of a key in any secure area: the base58btc SHA-256 multihash of its multikey
/// where its type has a multicodec, of its public bytes otherwise. For an Ed25519 or an
/// ML-DSA-65 key this is the string did:webvh publishes for it in `nextKeyHashes`. The name says nothing of
/// the key: a public key that is meant to stay unpublished is not revealed by it.
pub fn key_name(key_type: KeyType, public: &[u8]) -> String {
    match multikey(key_type, public) {
        Some(mk) => multihash_b58(mk.as_bytes()),
        None => multihash_b58(public),
    }
}

/// A secure area whose keys live elsewhere, a KMS or a hardware token, reached by a handle
/// the area keeps per name: what the software area attaches to keep the wallet in one
/// piece. The handle, not the key, is what the wallet persists. The handle is the remote's
/// own; it must not be the public key, which the name already keeps unpublished.
pub trait RemoteKeys: SecureArea {
    /// The handle the remote keeps for `name`, a KMS resource name, say.
    fn handle(&self, name: &str) -> Option<String>;

    /// Know `name` as the remote key `handle` again, after the wallet was reopened.
    fn bind(&self, name: &str, key_type: KeyType, handle: &str) -> Result<(), SecureAreaError>;
}

/// Keys by name, and the private operations on them. Nothing returns a key.
pub trait SecureArea: Send + Sync {
    /// Make a key of `key_type`, named by [`key_name`] of its public half.
    fn create_key(&self, key_type: KeyType) -> Result<KeyInfo, SecureAreaError>;

    /// Destroy a key. A key that is not there is not an error.
    fn delete_key(&self, name: &str) -> Result<(), SecureAreaError>;

    /// The public half of the key, in the encoding its type uses on the wire.
    fn public_key(&self, name: &str) -> Result<Vec<u8>, SecureAreaError>;

    fn key_type(&self, name: &str) -> Result<KeyType, SecureAreaError>;

    /// A signature over `data` by the key: 64 bytes for Ed25519, 3309 bytes for ML-DSA-65.
    ///
    /// ML-DSA-65 is used as RFC 9964 section 5 fixes it for JOSE and COSE: pure ML-DSA
    /// (FIPS 204 algorithm 2), never the pre-hash variant, with an empty context string. The
    /// software area signs with the deterministic variant (FIPS 204 section 3.4); an
    /// implementation that hedges with fresh randomness produces signatures the same
    /// verifier accepts, so the choice is invisible on the wire. The TSP specification is
    /// silent on these parameters; this is what the SDK does and what its test vectors
    /// record.
    fn sign(&self, name: &str, data: &[u8]) -> Result<Vec<u8>, SecureAreaError>;

    /// The raw X25519 shared secret between the key and `other_public`.
    fn key_agreement(&self, name: &str, other_public: &[u8]) -> Result<Secret, SecureAreaError>;

    /// The KEM shared secret for `encapsulated`, decapsulated with the key.
    fn kem_decapsulate(&self, name: &str, encapsulated: &[u8]) -> Result<Secret, SecureAreaError>;
}

struct StoredKey {
    key_type: KeyType,
    material: Secret,
    /// `None` when the material is not a key of its type: kept as it came, refused at use.
    public: Option<Vec<u8>>,
}

/// Keys in this process's memory. The import vehicle for keys that arrive as bytes (a VID
/// file, a seed for a test vector) and the wallet on a laptop.
///
/// A [`RemoteKeys`] area may be attached: every Ed25519 key created from then on is made
/// there and only its handle is kept here, so a wallet on a VM signs in a KMS while its
/// encryption keys, which no KMS does, stay in memory. Handles are persisted with the
/// wallet; a reopened wallet knows its remote keys by name and refuses to use them,
/// `Locked`, until the remote is attached again.
#[derive(Default)]
pub struct SoftwareSecureArea {
    keys: RwLock<HashMap<String, StoredKey>>,
    remote: RwLock<Option<Arc<dyn RemoteKeys>>>,
    /// name → (type, handle) of the keys that live in the remote
    remote_keys: RwLock<HashMap<String, (KeyType, String)>>,
}

impl std::fmt::Debug for SoftwareSecureArea {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let names = self.names();
        f.debug_struct("SoftwareSecureArea")
            .field("names", &names)
            .finish()
    }
}

impl SoftwareSecureArea {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn names(&self) -> Vec<String> {
        let mut all: Vec<String> = self
            .keys
            .read()
            .map(|k| k.keys().cloned().collect())
            .unwrap_or_default();
        if let Ok(r) = self.remote_keys.read() {
            all.extend(r.keys().cloned());
        }
        all
    }

    pub fn has_key(&self, name: &str) -> bool {
        self.keys.read().is_ok_and(|k| k.contains_key(name))
            || self.remote_keys.read().is_ok_and(|r| r.contains_key(name))
    }

    /// Whether `name` lives in the attached remote, by handle, rather than in memory here.
    pub fn is_remote(&self, name: &str) -> bool {
        self.remote_keys.read().is_ok_and(|r| r.contains_key(name))
    }

    /// Attach the area where signing keys are made from now on. Keys this area already
    /// knows by handle are bound into it.
    pub fn attach_remote(&self, remote: Arc<dyn RemoteKeys>) -> Result<(), SecureAreaError> {
        let known: Vec<(String, KeyType, String)> = self
            .remote_keys
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .iter()
            .map(|(a, (t, h))| (a.clone(), *t, h.clone()))
            .collect();
        for (name, key_type, handle) in known {
            remote.bind(&name, key_type, &handle)?;
        }
        *self
            .remote
            .write()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))? = Some(remote);
        Ok(())
    }

    /// Know `name` as a key held remotely under `handle`: what the wallet's storage
    /// restores. Bound into the remote now if one is attached, else when it is.
    pub fn bind_remote(
        &self,
        name: &str,
        key_type: KeyType,
        handle: &str,
    ) -> Result<(), SecureAreaError> {
        if let Some(remote) = self.remote()? {
            remote.bind(name, key_type, handle)?;
        }
        self.remote_keys
            .write()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .insert(name.to_string(), (key_type, handle.to_string()));
        Ok(())
    }

    /// Every remote key's name, type and handle, for the wallet that persists them.
    pub(crate) fn remote_handles(&self) -> Vec<(String, KeyType, String)> {
        self.remote_keys
            .read()
            .map(|r| {
                r.iter()
                    .map(|(a, (t, h))| (a.clone(), *t, h.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    fn remote(&self) -> Result<Option<Arc<dyn RemoteKeys>>, SecureAreaError> {
        Ok(self
            .remote
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .clone())
    }

    /// The attached remote, for an operation on a key that lives there; `Locked` when the
    /// key is known but the remote is not attached.
    fn remote_for(&self, name: &str) -> Result<Option<Arc<dyn RemoteKeys>>, SecureAreaError> {
        let is_remote = self
            .remote_keys
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .contains_key(name);
        if !is_remote {
            return Ok(None);
        }
        match self.remote()? {
            Some(r) => Ok(Some(r)),
            None => Err(SecureAreaError::Locked {
                name: name.to_string(),
                reason: "the key lives in a remote secure area that is not attached".into(),
            }),
        }
    }

    /// Generate a key of `key_type` in memory, whatever remote is attached.
    pub fn generate(&self, key_type: KeyType) -> Result<KeyInfo, SecureAreaError> {
        let (material, public) = generate(key_type);
        let name = key_name(key_type, &public);
        self.insert(&name, key_type, material, Some(public.clone()))?;
        Ok(KeyInfo { name, public })
    }

    /// Every key's type and material, for the wallet that persists this software area and
    /// for nothing else.
    pub(crate) fn all_material(&self) -> Vec<(String, KeyType, Secret)> {
        self.keys
            .read()
            .map(|k| {
                k.iter()
                    .map(|(a, key)| (a.clone(), key.key_type, key.material.clone()))
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Bring key material in from outside: a 32-byte seed for Ed25519, X25519 and the
    /// post-quantum KEM, the expanded key for ML-DSA-65. The key is named by its public
    /// half; material that is not a key of its type is refused, `Malformed`.
    pub fn import(&self, key_type: KeyType, material: Secret) -> Result<KeyInfo, SecureAreaError> {
        let public = public_of(key_type, &material)
            .ok_or_else(|| SecureAreaError::Malformed(key_type.as_str().into()))?;
        let name = key_name(key_type, &public);
        self.insert(&name, key_type, material, Some(public.clone()))?;
        Ok(KeyInfo { name, public })
    }

    /// Put back a key the wallet's storage holds, under the name it was stored by.
    /// Material that is not a key of its type is kept as it came and refused when used, so
    /// a wallet with one bad key still opens.
    pub(crate) fn restore(
        &self,
        name: &str,
        key_type: KeyType,
        material: Secret,
    ) -> Result<(), SecureAreaError> {
        let public = public_of(key_type, &material);
        self.insert(name, key_type, material, public)?;
        Ok(())
    }

    pub fn delete(&self, name: &str) {
        if let Ok(mut keys) = self.keys.write() {
            keys.remove(name);
        }
        let was_remote = self
            .remote_keys
            .write()
            .ok()
            .and_then(|mut r| r.remove(name))
            .is_some();
        if was_remote && let Ok(Some(remote)) = self.remote() {
            let _ = remote.delete_key(name);
        }
    }

    /// Copy one key of `other` into this area, under the same name: how a store takes on
    /// the keys of an [`crate::OwnedVid`] it is given.
    pub(crate) fn adopt_key(
        &self,
        other: &SoftwareSecureArea,
        name: &str,
    ) -> Result<(), SecureAreaError> {
        // a key that lives remotely is adopted by its handle
        let remote_entry = other
            .remote_keys
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .get(name)
            .cloned();
        if let Some((key_type, handle)) = remote_entry {
            if std::ptr::eq(self, other) {
                return Ok(());
            }
            if self.remote()?.is_none()
                && let Some(remote) = other.remote()?
            {
                *self
                    .remote
                    .write()
                    .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))? =
                    Some(remote);
            }
            return self.bind_remote(name, key_type, &handle);
        }
        let (key_type, material, public) = other.with_key(name, |k| {
            Ok((k.key_type, k.material.clone(), k.public.clone()))
        })?;
        self.insert(name, key_type, material, public)?;
        Ok(())
    }

    /// Copy every key of `other` into this area, under the same names: how a store takes
    /// on the keys of a wallet state read from storage.
    pub(crate) fn adopt(&self, other: &SoftwareSecureArea) -> Result<(), SecureAreaError> {
        let taken: Vec<(String, KeyType, Secret, Option<Vec<u8>>)> = other
            .keys
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .iter()
            .map(|(a, k)| (a.clone(), k.key_type, k.material.clone(), k.public.clone()))
            .collect();
        for (name, key_type, material, public) in taken {
            self.insert(&name, key_type, material, public)?;
        }
        for (name, key_type, handle) in other.remote_handles() {
            self.bind_remote(&name, key_type, &handle)?;
        }
        Ok(())
    }

    fn insert(
        &self,
        name: &str,
        key_type: KeyType,
        material: Secret,
        public: Option<Vec<u8>>,
    ) -> Result<Option<Vec<u8>>, SecureAreaError> {
        let mut keys = self
            .keys
            .write()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?;
        keys.insert(
            name.to_string(),
            StoredKey {
                key_type,
                material,
                public: public.clone(),
            },
        );
        Ok(public)
    }

    /// The material of a key, for the wallet that persists this software area and for
    /// nothing else. A hardware placement has no equivalent.
    pub(crate) fn material(&self, name: &str) -> Option<(KeyType, Secret)> {
        self.keys
            .read()
            .ok()?
            .get(name)
            .map(|k| (k.key_type, k.material.clone()))
    }

    fn with_key<T>(
        &self,
        name: &str,
        f: impl FnOnce(&StoredKey) -> Result<T, SecureAreaError>,
    ) -> Result<T, SecureAreaError> {
        let keys = self
            .keys
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?;
        let key = keys
            .get(name)
            .ok_or_else(|| SecureAreaError::UnknownKey(name.into()))?;
        f(key)
    }
}

impl SecureArea for SoftwareSecureArea {
    fn create_key(&self, key_type: KeyType) -> Result<KeyInfo, SecureAreaError> {
        // a signing key is made where it will live: in the remote, when one is attached
        if key_type == KeyType::Ed25519
            && let Some(remote) = self.remote()?
        {
            let info = remote.create_key(key_type)?;
            let handle = remote
                .handle(&info.name)
                .ok_or_else(|| SecureAreaError::Crypto("remote key without a handle".into()))?;
            self.remote_keys
                .write()
                .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
                .insert(info.name.clone(), (key_type, handle));
            return Ok(info);
        }
        self.generate(key_type)
    }

    fn delete_key(&self, name: &str) -> Result<(), SecureAreaError> {
        self.delete(name);
        Ok(())
    }

    fn public_key(&self, name: &str) -> Result<Vec<u8>, SecureAreaError> {
        if let Some(remote) = self.remote_for(name)? {
            return remote.public_key(name);
        }
        self.with_key(name, |k| {
            k.public
                .clone()
                .ok_or_else(|| SecureAreaError::Malformed(name.into()))
        })
    }

    fn key_type(&self, name: &str) -> Result<KeyType, SecureAreaError> {
        if let Some((key_type, _)) = self
            .remote_keys
            .read()
            .map_err(|_| SecureAreaError::Crypto("secure area lock".into()))?
            .get(name)
        {
            return Ok(*key_type);
        }
        self.with_key(name, |k| Ok(k.key_type))
    }

    fn sign(&self, name: &str, data: &[u8]) -> Result<Vec<u8>, SecureAreaError> {
        if let Some(remote) = self.remote_for(name)? {
            return remote.sign(name, data);
        }
        self.with_key(name, |k| match k.key_type {
            KeyType::Ed25519 => {
                use ed25519_dalek::Signer;
                let seed: [u8; 32] = k.material[..]
                    .try_into()
                    .map_err(|_| SecureAreaError::Malformed(name.into()))?;
                let key = ed25519_dalek::SigningKey::from_bytes(&seed);
                Ok(key.sign(data).to_bytes().to_vec())
            }
            KeyType::MlDsa65 => {
                let key = mldsa65_signing_key(&k.material)
                    .ok_or_else(|| SecureAreaError::Malformed(name.into()))?;
                // the crate's `Signer` is pure ML-DSA, deterministic, empty context
                Ok(ml_dsa::Signer::sign(&key, data).encode().to_vec())
            }
            _ => Err(SecureAreaError::WrongKeyType(name.into())),
        })
    }

    fn key_agreement(&self, name: &str, other_public: &[u8]) -> Result<Secret, SecureAreaError> {
        if let Some(remote) = self.remote_for(name)? {
            return remote.key_agreement(name, other_public);
        }
        self.with_key(name, |k| match k.key_type {
            KeyType::X25519 => {
                let scalar: [u8; 32] = k.material[..]
                    .try_into()
                    .map_err(|_| SecureAreaError::Malformed(name.into()))?;
                let other: [u8; 32] = other_public
                    .try_into()
                    .map_err(|_| SecureAreaError::Crypto("public key is not 32 bytes".into()))?;
                let secret = x25519_dalek::StaticSecret::from(scalar);
                let shared = secret.diffie_hellman(&x25519_dalek::PublicKey::from(other));
                Ok(Zeroizing::new(shared.as_bytes().to_vec()))
            }
            _ => Err(SecureAreaError::WrongKeyType(name.into())),
        })
    }

    fn kem_decapsulate(&self, name: &str, encapsulated: &[u8]) -> Result<Secret, SecureAreaError> {
        if let Some(remote) = self.remote_for(name)? {
            return remote.kem_decapsulate(name, encapsulated);
        }
        self.with_key(name, |k| match k.key_type {
            KeyType::MlKem768X25519 => {
                use hpke::{Deserializable, Kem, kem::XWing};
                let sk = <XWing as Kem>::PrivateKey::from_bytes(&k.material)
                    .map_err(|_| SecureAreaError::Malformed(name.into()))?;
                let enc = <XWing as Kem>::EncappedKey::from_bytes(encapsulated)
                    .map_err(|e| SecureAreaError::Crypto(e.to_string()))?;
                let shared = XWing::decap(&sk, None, &enc)
                    .map_err(|e| SecureAreaError::Crypto(e.to_string()))?;
                Ok(Zeroizing::new(shared.0.to_vec()))
            }
            _ => Err(SecureAreaError::WrongKeyType(name.into())),
        })
    }
}

impl<T: SecureArea + ?Sized> SecureArea for Arc<T> {
    fn create_key(&self, key_type: KeyType) -> Result<KeyInfo, SecureAreaError> {
        (**self).create_key(key_type)
    }
    fn delete_key(&self, name: &str) -> Result<(), SecureAreaError> {
        (**self).delete_key(name)
    }
    fn public_key(&self, name: &str) -> Result<Vec<u8>, SecureAreaError> {
        (**self).public_key(name)
    }
    fn key_type(&self, name: &str) -> Result<KeyType, SecureAreaError> {
        (**self).key_type(name)
    }
    fn sign(&self, name: &str, data: &[u8]) -> Result<Vec<u8>, SecureAreaError> {
        (**self).sign(name, data)
    }
    fn key_agreement(&self, name: &str, other_public: &[u8]) -> Result<Secret, SecureAreaError> {
        (**self).key_agreement(name, other_public)
    }
    fn kem_decapsulate(&self, name: &str, encapsulated: &[u8]) -> Result<Secret, SecureAreaError> {
        (**self).kem_decapsulate(name, encapsulated)
    }
}

fn mldsa65_signing_key(material: &[u8]) -> Option<ml_dsa::ExpandedSigningKey<ml_dsa::MlDsa65>> {
    let bytes = ml_dsa::ExpandedSigningKeyBytes::<ml_dsa::MlDsa65>::try_from(material).ok()?;
    #[allow(deprecated)]
    Some(ml_dsa::ExpandedSigningKey::<ml_dsa::MlDsa65>::from_expanded(&bytes))
}

/// The public half of `material`, or `None` if the material is not a key of that type.
fn public_of(key_type: KeyType, material: &[u8]) -> Option<Vec<u8>> {
    match key_type {
        KeyType::Ed25519 => {
            let seed: [u8; 32] = material.try_into().ok()?;
            Some(
                ed25519_dalek::SigningKey::from_bytes(&seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec(),
            )
        }
        KeyType::MlDsa65 => {
            let key = mldsa65_signing_key(material)?;
            Some(ml_dsa::Keypair::verifying_key(&key).encode().to_vec())
        }
        KeyType::X25519 => {
            let scalar: [u8; 32] = material.try_into().ok()?;
            let secret = x25519_dalek::StaticSecret::from(scalar);
            Some(x25519_dalek::PublicKey::from(&secret).as_bytes().to_vec())
        }
        KeyType::MlKem768X25519 => {
            use hpke::{Deserializable, Kem, Serializable, kem::XWing};
            let sk = <XWing as Kem>::PrivateKey::from_bytes(material).ok()?;
            Some(XWing::sk_to_pk(&sk).to_bytes().to_vec())
        }
    }
}

/// Fresh material and its public half, drawn by the crypto module's generators.
fn generate(key_type: KeyType) -> (Secret, Vec<u8>) {
    match key_type {
        KeyType::Ed25519 | KeyType::MlDsa65 => {
            let t = match key_type {
                KeyType::Ed25519 => VidSignatureKeyType::Ed25519,
                _ => VidSignatureKeyType::MlDsa65,
            };
            let (private, public) = crate::crypto::gen_sign_keypair_for(t);
            (
                Zeroizing::new(private.as_slice().to_vec()),
                public.as_ref().to_vec(),
            )
        }
        KeyType::X25519 | KeyType::MlKem768X25519 => {
            let t = match key_type {
                KeyType::X25519 => VidEncryptionKeyType::X25519,
                _ => VidEncryptionKeyType::MlKem768X25519,
            };
            let (private, public) = crate::crypto::gen_encrypt_keypair_for(t);
            (
                Zeroizing::new(private.as_slice().to_vec()),
                public.as_ref().to_vec(),
            )
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_multikey_names_its_key_type() {
        for (key_type, len) in [
            (KeyType::Ed25519, 32),
            (KeyType::X25519, 32),
            (KeyType::MlDsa65, 1952),
        ] {
            let mk = multikey(key_type, &vec![9u8; len]).unwrap();
            assert!(mk.starts_with('z'));
            assert_eq!(multikey_key_type(&mk), Some(key_type), "{key_type:?}");
        }
        assert_eq!(multikey(KeyType::MlKem768X25519, &[0u8; 1216]), None);
        assert_eq!(
            multikey_key_type("z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK"),
            Some(KeyType::Ed25519)
        );
        assert_eq!(multikey_key_type("u-not-base58"), None);
        assert_eq!(multikey_key_type("zzzz"), None);
    }

    #[test]
    fn a_key_signs_and_agrees_but_never_comes_out() {
        let area = SoftwareSecureArea::new();
        let sig_key = area.generate(KeyType::Ed25519).unwrap();
        assert_eq!(sig_key.name, key_name(KeyType::Ed25519, &sig_key.public));
        let sig = area.sign(&sig_key.name, b"hello").unwrap();
        let vk =
            ed25519_dalek::VerifyingKey::from_bytes(&sig_key.public.clone().try_into().unwrap())
                .unwrap();
        vk.verify_strict(
            b"hello",
            &ed25519_dalek::Signature::from_slice(&sig).unwrap(),
        )
        .unwrap();

        let enc_key = area.generate(KeyType::X25519).unwrap();
        let other = x25519_dalek::StaticSecret::random_from_rng(&mut crate::crypto::os_rng());
        let theirs = other.diffie_hellman(&x25519_dalek::PublicKey::from(
            <[u8; 32]>::try_from(enc_key.public.as_slice()).unwrap(),
        ));
        let ours = area
            .key_agreement(
                &enc_key.name,
                x25519_dalek::PublicKey::from(&other).as_bytes(),
            )
            .unwrap();
        assert_eq!(theirs.as_bytes().as_slice(), ours.as_slice());

        assert!(matches!(
            area.sign(&enc_key.name, b"x"),
            Err(SecureAreaError::WrongKeyType(_))
        ));
        // the name is the did:webvh hash of the multikey, and reveals nothing else
        assert_eq!(
            sig_key.name,
            multihash_b58(ed25519_multikey(&sig_key.public).as_bytes())
        );
        assert!(sig_key.name.starts_with("Qm"));
        assert!(matches!(
            area.import(KeyType::Ed25519, Zeroizing::new(vec![1, 2, 3])),
            Err(SecureAreaError::Malformed(_))
        ));
        assert!(matches!(
            area.sign("nope", b"x"),
            Err(SecureAreaError::UnknownKey(_))
        ));
        assert!(!format!("{area:?}").contains("material"));
    }
}
