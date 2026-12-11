// rustc 1.99's clippy flags the `clone` that pyo3 0.29's `from_py_object`
// expands to for a `Copy` enum; the expansion is outside any item we could
// attribute, so allow it crate-wide until pyo3 is upgraded.
#![allow(clippy::clone_on_copy)]

use futures::StreamExt;
use pyo3::{exceptions::PyException, prelude::*, types::PyDict};
use tsp_sdk::{AskarSecureStorage, AsyncSecureStore, SecureStorage, VerifiedVid};

#[pymodule]
fn tsp_python(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<Store>()?;
    m.add_class::<OwnedVid>()?;

    m.add_class::<CryptoType>()?;
    m.add_class::<PayloadConfidentiality>()?;
    m.add_class::<SignatureType>()?;
    m.add_class::<RelationshipForm>()?;
    m.add_class::<RelationshipDelivery>()?;
    m.add_class::<ReceivedTspMessageVariant>()?;
    m.add_class::<FlatReceivedTspMessage>()?;

    m.add_function(wrap_pyfunction!(color_print, m)?)?;

    Ok(())
}

fn py_exception<E: std::fmt::Debug>(e: E) -> PyErr {
    PyException::new_err(format!("{e:?}"))
}

/// Run async functions with blocking since PyO3 doesn't support async yet
/// https://pyo3.rs/v0.24.2/ecosystem/async-await
fn wait_for<F: std::future::Future>(future: F) -> PyResult<F::Output> {
    Ok(tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(py_exception)?
        .block_on(future))
}

#[pyfunction]
fn color_print(message: &[u8]) -> PyResult<String> {
    tsp_sdk::cesr::color_format(message).map_err(py_exception)
}

#[pyclass]
struct Store {
    inner: AsyncSecureStore,
    vault: AskarSecureStorage,
}

#[pymethods]
impl Store {
    #[new]
    #[pyo3(signature = (wallet_url = "sqlite://wallet.sqlite", wallet_password = "unsecure"))]
    fn new(wallet_url: &str, wallet_password: &str) -> PyResult<Self> {
        let wallet_password = wallet_password.as_bytes();
        wait_for(async {
            match AskarSecureStorage::open(wallet_url, wallet_password).await {
                Ok(vault) => {
                    let state = vault.read().await.map_err(py_exception)?;

                    let _ = rustls::crypto::CryptoProvider::install_default(
                        rustls::crypto::aws_lc_rs::default_provider(),
                    );
                    let inner = AsyncSecureStore::new();
                    inner.import(state).map_err(py_exception)?;

                    Ok(Self { inner, vault })
                }
                Err(_) => {
                    let vault = AskarSecureStorage::new(wallet_url, wallet_password)
                        .await
                        .map_err(py_exception)?;
                    let inner = AsyncSecureStore::default();
                    Ok(Self { inner, vault })
                }
            }
        })?
    }

    fn read_wallet(&mut self) -> PyResult<()> {
        wait_for(async {
            let state = self.vault.read().await.map_err(py_exception)?;
            self.inner.import(state).map_err(py_exception)
        })?
    }

    fn write_wallet(&self) -> PyResult<()> {
        wait_for(async {
            self.vault
                .persist(self.inner.export().map_err(py_exception)?)
                .await
                .map_err(py_exception)
        })?
    }

    fn store_kv(&self, key: &str, value: &[u8]) -> PyResult<()> {
        wait_for(async { self.vault.store_kv(key, value).await.map_err(py_exception) })?
    }

    fn get_kv(&self, key: &str) -> PyResult<Option<Vec<u8>>> {
        wait_for(async { self.vault.get_kv(key).await.map_err(py_exception) })?
    }

    fn remove_kv(&self, key: &str) -> PyResult<()> {
        wait_for(async { self.vault.remove_kv(key).await.map_err(py_exception) })?
    }

    fn resolve_alias(&self, alias: &str) -> PyResult<Option<String>> {
        self.inner.resolve_alias(alias).map_err(py_exception)
    }

    #[pyo3(signature = (vid, alias=None, metadata=None))]
    fn add_private_vid<'py>(
        &self,
        vid: OwnedVid,
        alias: Option<String>,
        metadata: Option<Bound<'py, PyDict>>,
    ) -> PyResult<()> {
        let metadata = metadata.map(|m| pythonize::depythonize(&m)).transpose()?;

        self.inner
            .add_private_vid(vid.0.clone(), metadata)
            .map_err(py_exception)?;

        if let Some(alias) = alias {
            self.inner
                .set_alias(alias, vid.identifier())
                .map_err(py_exception)?;
        }

        Ok(())
    }

    pub fn forget_vid(&self, vid: &str) -> PyResult<()> {
        self.inner.forget_vid(vid).map_err(py_exception)
    }

    #[pyo3(signature = (vid, alias=None, metadata=None))]
    fn add_verified_owned_vid<'py>(
        &self,
        vid: OwnedVid,
        alias: Option<String>,
        metadata: Option<Bound<'py, PyDict>>,
    ) -> PyResult<()> {
        let metadata = metadata.map(|m| pythonize::depythonize(&m)).transpose()?;

        self.inner
            .add_verified_vid(vid.0.clone(), metadata)
            .map_err(py_exception)?;

        if let Some(alias) = alias {
            self.inner
                .set_alias(alias, vid.identifier())
                .map_err(py_exception)?;
        }

        Ok(())
    }

    /// Verify did document, add vid to store, and return endpoint
    #[pyo3(signature = (did, alias=None))]
    fn verify_vid(&self, did: &str, alias: Option<String>) -> PyResult<String> {
        let (vid, metadata) = wait_for(tsp_sdk::vid::verify_vid(did))?.map_err(py_exception)?;
        let endpoint = vid.endpoint().to_string();

        self.inner
            .add_verified_vid(vid, metadata)
            .map_err(py_exception)?;

        if let Some(alias) = alias {
            self.inner
                .set_alias(alias, did.to_string())
                .map_err(py_exception)?;
        }

        Ok(endpoint)
    }

    fn set_route_for_vid(&self, vid: String, route: Vec<String>) -> PyResult<()> {
        let borrowed: Vec<_> = route.iter().map(|s| s.as_str()).collect();
        self.inner
            .set_route_for_vid(&vid, &borrowed)
            .map_err(py_exception)
    }

    #[pyo3(signature = (sender, receiver, message, confidentiality = None))]
    fn seal_message(
        &self,
        sender: String,
        receiver: String,
        message: Vec<u8>,
        confidentiality: Option<PayloadConfidentiality>,
    ) -> PyResult<(String, Vec<u8>)> {
        let (url, bytes) = self
            .inner
            .seal_message_with_confidentiality(
                &sender,
                &receiver,
                &message,
                confidentiality.unwrap_or_default().into(),
            )
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    #[pyo3(signature = (sender, receiver, message, confidentiality = None))]
    fn send(
        &self,
        sender: String,
        receiver: String,
        message: Vec<u8>,
        confidentiality: Option<PayloadConfidentiality>,
    ) -> PyResult<()> {
        wait_for(self.inner.send_with_confidentiality(
            &sender,
            &receiver,
            &message,
            confidentiality.unwrap_or_default().into(),
        ))?
        .map_err(py_exception)
    }

    fn receive(&mut self, vid: String) -> PyResult<Option<FlatReceivedTspMessage>> {
        wait_for(async {
            let mut messages = self.inner.receive(&vid).await.map_err(py_exception)?;
            messages
                .next()
                .await
                .map_or(Ok(None), |m| m.map(FlatReceivedTspMessage::from).map(Some))
                .map_err(py_exception)
        })?
    }

    #[pyo3(signature = (sender, receiver, route))]
    fn make_relationship_request(
        &self,
        sender: String,
        receiver: String,
        route: Option<Vec<String>>,
    ) -> PyResult<(String, Vec<u8>)> {
        let route_items: Vec<&str> = route.iter().flatten().map(|s| s.as_str()).collect();

        let (url, bytes) = self
            .inner
            .make_relationship_request(
                &sender,
                &receiver,
                route.as_ref().map(|_| route_items.as_slice()),
            )
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    #[pyo3(signature = (sender, receiver, thread_id, route))]
    fn make_relationship_accept(
        &self,
        sender: String,
        receiver: String,
        thread_id: [u8; 32],
        route: Option<Vec<String>>,
    ) -> PyResult<(String, Vec<u8>)> {
        let route_items: Vec<&str> = route.iter().flatten().map(|s| s.as_str()).collect();

        let (url, bytes) = self
            .inner
            .make_relationship_accept(
                &sender,
                &receiver,
                thread_id,
                route.as_ref().map(|_| route_items.as_slice()),
            )
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    fn make_parallel_relationship_request(
        &self,
        sender: String,
        receiver: String,
        sender_new_vid: String,
    ) -> PyResult<(String, Vec<u8>)> {
        let (url, bytes) = self
            .inner
            .make_parallel_relationship_request(&sender, &receiver, &sender_new_vid)
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    fn make_parallel_relationship_accept(
        &self,
        sender_new_vid: String,
        receiver_new_vid: String,
        thread_id: [u8; 32],
    ) -> PyResult<(String, Vec<u8>)> {
        let (url, bytes) = self
            .inner
            .make_parallel_relationship_accept(&sender_new_vid, &receiver_new_vid, thread_id)
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    #[pyo3(signature = (sender, receiver))]
    fn make_relationship_cancel(
        &self,
        sender: String,
        receiver: String,
    ) -> PyResult<(String, Vec<u8>)> {
        let (url, bytes) = self
            .inner
            .make_relationship_cancel(&sender, &receiver)
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    fn make_relationship_cancel_reply(
        &self,
        sender: String,
        receiver: String,
        thread_id: [u8; 32],
    ) -> PyResult<(String, Vec<u8>)> {
        let (url, bytes) = self
            .inner
            .make_relationship_cancel_reply(&sender, &receiver, thread_id)
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    fn make_nested_relationship_request(
        &self,
        parent_sender: String,
        receiver: String,
    ) -> PyResult<((String, Vec<u8>), OwnedVid)> {
        let ((url, bytes), vid) = self
            .inner
            .make_nested_relationship_request(&parent_sender, &receiver)
            .map_err(py_exception)?;

        Ok(((url.to_string(), bytes), OwnedVid(vid)))
    }

    fn make_nested_relationship_accept(
        &self,
        sender: String,
        receiver: String,
        thread_id: [u8; 32],
    ) -> PyResult<((String, Vec<u8>), OwnedVid)> {
        let ((url, bytes), vid) = self
            .inner
            .make_nested_relationship_accept(&sender, &receiver, thread_id)
            .map_err(py_exception)?;

        Ok(((url.to_string(), bytes), OwnedVid(vid)))
    }

    fn forward_routed_message(
        &self,
        next_hop: String,
        route: Vec<Vec<u8>>,
        opaque_payload: Vec<u8>,
    ) -> PyResult<(String, Vec<u8>)> {
        let borrowed_route: Vec<_> = route.iter().map(|v| v.as_slice()).collect();
        let (url, bytes) = self
            .inner
            .make_next_routed_message(&next_hop, borrowed_route, &opaque_payload)
            .map_err(py_exception)?;

        Ok((url.to_string(), bytes))
    }

    fn get_sender_receiver(&self, message: Vec<u8>) -> PyResult<(String, String)> {
        let Ok((sender, Some(receiver))) = tsp_sdk::cesr::get_sender_receiver(&message) else {
            return Err(PyException::new_err("Invalid message, receiver missing"));
        };

        let Ok(sender) = std::str::from_utf8(sender) else {
            return Err(PyException::new_err("Invalid sender"));
        };

        let Ok(receiver) = std::str::from_utf8(receiver) else {
            return Err(PyException::new_err("Invalid receiver"));
        };

        Ok((sender.to_string(), receiver.to_string()))
    }

    fn open_message(&self, mut message: Vec<u8>) -> PyResult<FlatReceivedTspMessage> {
        self.inner
            .open_message(&mut message)
            .map(|msg| msg.into_owned())
            .map(FlatReceivedTspMessage::from)
            .map_err(py_exception)
    }
}

#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq)]
enum ReceivedTspMessageVariant {
    GenericMessage,
    RequestRelationship,
    AcceptRelationship,
    CancelRelationship,
    ForwardRequest,
    PendingMessage,
    // appended: the discriminants above are matched by number in tsp_node
    ControlMessage,
    PaddingMessage,
}

impl From<&tsp_sdk::ReceivedTspMessage> for ReceivedTspMessageVariant {
    fn from(value: &tsp_sdk::ReceivedTspMessage) -> Self {
        match value {
            tsp_sdk::ReceivedTspMessage::GenericMessage { .. } => Self::GenericMessage,
            tsp_sdk::ReceivedTspMessage::RequestRelationship { .. } => Self::RequestRelationship,
            tsp_sdk::ReceivedTspMessage::AcceptRelationship { .. } => Self::AcceptRelationship,
            tsp_sdk::ReceivedTspMessage::CancelRelationship { .. } => Self::CancelRelationship,
            tsp_sdk::ReceivedTspMessage::ForwardRequest { .. } => Self::ForwardRequest,
            tsp_sdk::ReceivedTspMessage::PendingMessage { .. } => Self::PendingMessage,
            tsp_sdk::ReceivedTspMessage::ControlMessage { .. } => Self::ControlMessage,
            tsp_sdk::ReceivedTspMessage::PaddingMessage { .. } => Self::PaddingMessage,
        }
    }
}

#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RelationshipForm {
    Direct = 0,
    Parallel = 1,
}

#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum RelationshipDelivery {
    Direct = 0,
    Nested = 1,
    Routed = 2,
}

#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum CryptoType {
    Plaintext = 0,
    HpkeBase = 1,
    SealedBox = 2,
}

/// How an upper layer's own payload is protected. TSP's control messages are
/// always encrypted, whatever this says.
///
/// `SignedOnly` is only meaningful under nesting: the enclosing envelope is
/// confidential either way, but the payload's confidentiality then rests on the
/// enclosing relationship's keys rather than its own (spec 4).
#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, Default, PartialEq)]
pub enum PayloadConfidentiality {
    #[default]
    Confidential = 0,
    SignedOnly = 1,
}

impl From<PayloadConfidentiality> for tsp_sdk::crypto::PayloadConfidentiality {
    fn from(value: PayloadConfidentiality) -> Self {
        match value {
            PayloadConfidentiality::Confidential => Self::Confidential,
            PayloadConfidentiality::SignedOnly => Self::SignedOnly,
        }
    }
}

#[pyclass(eq, eq_int, from_py_object)]
#[derive(Debug, Clone, Copy, PartialEq)]
pub enum SignatureType {
    NoSignature = 0,
    Ed25519 = 1,
    MlDsa65 = 2,
}

#[pyclass]
#[derive(Debug)]
struct FlatReceivedTspMessage {
    #[pyo3(get, set)]
    variant: ReceivedTspMessageVariant,
    #[pyo3(get, set)]
    sender: Option<String>,
    #[pyo3(get, set)]
    receiver: Option<String>,
    #[pyo3(get, set)]
    message: Option<Vec<u8>>,
    #[pyo3(get, set)]
    crypto_type: Option<CryptoType>,
    #[pyo3(get, set)]
    signature_type: Option<SignatureType>,
    /// How the message this one arrived inside was encrypted, when it was
    /// nested; `None` otherwise. A message whose `crypto_type` is `Plaintext`
    /// but which has an enclosing type was still confidential on the wire, under
    /// the enclosing relationship's keys rather than its own (spec 4).
    #[pyo3(get, set)]
    enclosing_crypto_type: Option<CryptoType>,
    #[pyo3(get, set)]
    form: Option<RelationshipForm>,
    #[pyo3(get, set)]
    delivery: Option<RelationshipDelivery>,
    #[pyo3(get, set)]
    route: Option<Vec<Vec<u8>>>,
    #[pyo3(get, set)]
    nested_vid: Option<String>,
    #[pyo3(get, set)]
    thread_id: Option<[u8; 32]>,
    #[pyo3(get, set)]
    reply_thread_id: Option<[u8; 32]>,
    #[pyo3(get, set)]
    reply_expected: Option<bool>,
    #[pyo3(get, set)]
    next_hop: Option<String>,
    #[pyo3(get, set)]
    payload: Option<Vec<u8>>,
    #[pyo3(get, set)]
    opaque_payload: Option<Vec<u8>>,
    #[pyo3(get, set)]
    unknown_vid: Option<String>,
    #[pyo3(get, set)]
    new_vid: Option<String>,
}

#[pymethods]
impl FlatReceivedTspMessage {
    fn __repr__(&self) -> String {
        format!("{self:?}")
    }
}

fn flatten_relationship_form<Data: AsRef<[u8]>>(
    form: tsp_sdk::ReceivedRelationshipForm<Data>,
) -> (RelationshipForm, Option<String>) {
    match form {
        tsp_sdk::ReceivedRelationshipForm::Direct => (RelationshipForm::Direct, None),
        tsp_sdk::ReceivedRelationshipForm::Parallel { new_vid, .. } => {
            (RelationshipForm::Parallel, Some(new_vid))
        }
    }
}

fn flatten_relationship_delivery(
    delivery: tsp_sdk::ReceivedRelationshipDelivery,
) -> (RelationshipDelivery, Option<String>) {
    match delivery {
        tsp_sdk::ReceivedRelationshipDelivery::Direct => (RelationshipDelivery::Direct, None),
        tsp_sdk::ReceivedRelationshipDelivery::Nested { nested_vid } => {
            (RelationshipDelivery::Nested, Some(nested_vid))
        }
        tsp_sdk::ReceivedRelationshipDelivery::Routed => (RelationshipDelivery::Routed, None),
    }
}

fn signature_type(signature_type: tsp_sdk::cesr::SignatureType) -> SignatureType {
    match signature_type {
        tsp_sdk::cesr::SignatureType::NoSignature => SignatureType::NoSignature,
        tsp_sdk::cesr::SignatureType::Ed25519 => SignatureType::Ed25519,
        tsp_sdk::cesr::SignatureType::MlDsa65 => SignatureType::MlDsa65,
    }
}

fn crypto_type(crypto_type: tsp_sdk::cesr::CryptoType) -> CryptoType {
    match crypto_type {
        tsp_sdk::cesr::CryptoType::Plaintext => CryptoType::Plaintext,
        tsp_sdk::cesr::CryptoType::HpkeBase => CryptoType::HpkeBase,
        tsp_sdk::cesr::CryptoType::SealedBox => CryptoType::SealedBox,
    }
}

impl From<tsp_sdk::ReceivedTspMessage> for FlatReceivedTspMessage {
    fn from(value: tsp_sdk::ReceivedTspMessage) -> Self {
        let variant = ReceivedTspMessageVariant::from(&value);

        let mut this = FlatReceivedTspMessage {
            variant,
            sender: None,
            receiver: None,
            message: None,
            crypto_type: None,
            signature_type: None,
            enclosing_crypto_type: None,
            form: None,
            delivery: None,
            route: None,
            nested_vid: None,
            thread_id: None,
            reply_thread_id: None,
            next_hop: None,
            payload: None,
            opaque_payload: None,
            unknown_vid: None,
            new_vid: None,
            reply_expected: None,
        };

        match value {
            tsp_sdk::ReceivedTspMessage::ControlMessage {
                sender,
                receiver,
                message,
                message_type,
            } => {
                this.sender = Some(sender);
                this.receiver = receiver;
                this.message = Some(message.into());
                this.crypto_type = Some(crypto_type(message_type.crypto_type));
                this.enclosing_crypto_type = message_type.enclosing_crypto_type.map(crypto_type);
                this.signature_type = Some(signature_type(message_type.signature_type));
            }
            tsp_sdk::ReceivedTspMessage::PaddingMessage { sender, receiver } => {
                this.sender = Some(sender);
                this.receiver = receiver;
            }
            tsp_sdk::ReceivedTspMessage::GenericMessage {
                sender,
                receiver,
                message,
                message_type,
            } => {
                this.sender = Some(sender);
                this.receiver = receiver;
                this.message = Some(message.into());
                this.crypto_type = Some(crypto_type(message_type.crypto_type));
                this.enclosing_crypto_type = message_type.enclosing_crypto_type.map(crypto_type);
                this.signature_type = Some(signature_type(message_type.signature_type));
            }
            tsp_sdk::ReceivedTspMessage::RequestRelationship {
                sender,
                receiver,
                thread_id,
                form,
                delivery,
            } => {
                let (form, new_vid) = flatten_relationship_form(form);
                let (delivery, nested_vid) = flatten_relationship_delivery(delivery);
                this.sender = Some(sender);
                this.receiver = Some(receiver);
                this.form = Some(form);
                this.delivery = Some(delivery);
                this.nested_vid = nested_vid;
                this.thread_id = Some(thread_id);
                this.new_vid = new_vid;
            }
            tsp_sdk::ReceivedTspMessage::AcceptRelationship {
                sender,
                receiver,
                thread_id,
                reply_thread_id,
                form,
                delivery,
            } => {
                let (form, new_vid) = flatten_relationship_form(form);
                let (delivery, nested_vid) = flatten_relationship_delivery(delivery);
                this.sender = Some(sender);
                this.receiver = Some(receiver);
                this.form = Some(form);
                this.delivery = Some(delivery);
                this.nested_vid = nested_vid;
                this.thread_id = Some(thread_id);
                this.reply_thread_id = Some(reply_thread_id);
                this.new_vid = new_vid;
            }
            tsp_sdk::ReceivedTspMessage::CancelRelationship {
                sender,
                receiver,
                thread_id,
                reply_expected,
            } => {
                this.sender = Some(sender);
                this.receiver = Some(receiver);
                this.thread_id = Some(thread_id);
                this.reply_expected = Some(reply_expected);
            }
            tsp_sdk::ReceivedTspMessage::ForwardRequest {
                sender,
                receiver,
                next_hop,
                route,
                opaque_payload,
            } => {
                this.sender = Some(sender);
                this.receiver = Some(receiver);
                this.next_hop = Some(next_hop);
                this.route = Some(route.into_iter().map(Into::into).collect());
                this.opaque_payload = Some(opaque_payload.into());
            }
            tsp_sdk::ReceivedTspMessage::PendingMessage {
                unknown_vid,
                payload,
            } => {
                this.unknown_vid = Some(unknown_vid);
                this.payload = Some(payload.into());
            }
        };

        this
    }
}

#[pyclass(from_py_object)]
#[derive(Clone)]
struct OwnedVid(tsp_sdk::OwnedVid);

fn parse_signature_key_type(name: &str) -> PyResult<tsp_sdk::definitions::VidSignatureKeyType> {
    use tsp_sdk::definitions::VidSignatureKeyType;
    match name {
        "Ed25519" => Ok(VidSignatureKeyType::Ed25519),
        "MlDsa65" => Ok(VidSignatureKeyType::MlDsa65),
        other => Err(PyException::new_err(format!(
            "unknown signature key type {other}: expected Ed25519 or MlDsa65"
        ))),
    }
}

fn parse_key_types(
    signature_key: &str,
    encryption_key: &str,
) -> PyResult<(
    tsp_sdk::definitions::VidSignatureKeyType,
    tsp_sdk::definitions::VidEncryptionKeyType,
)> {
    use tsp_sdk::definitions::VidEncryptionKeyType;
    let sig = parse_signature_key_type(signature_key)?;
    let enc = match encryption_key {
        "X25519" => VidEncryptionKeyType::X25519,
        "MlKem768X25519" => VidEncryptionKeyType::MlKem768X25519,
        other => {
            return Err(PyException::new_err(format!(
                "unknown encryption key type {other}: expected X25519 or MlKem768X25519"
            )));
        }
    };
    Ok((sig, enc))
}

#[pymethods]
impl OwnedVid {
    #[staticmethod]
    fn new_did_peer(url: String) -> Self {
        OwnedVid(tsp_sdk::OwnedVid::new_did_peer(url.parse().unwrap()))
    }

    /// A `did:peer` with explicit key types: `signature_key` is `"Ed25519"` or `"MlDsa65"`,
    /// `encryption_key` is `"X25519"` or `"MlKem768X25519"`.
    #[staticmethod]
    fn new_did_peer_with_key_types(
        url: String,
        signature_key: &str,
        encryption_key: &str,
    ) -> PyResult<Self> {
        let (sig, enc) = parse_key_types(signature_key, encryption_key)?;
        Ok(OwnedVid(tsp_sdk::OwnedVid::new_did_peer_with_key_types(
            url.parse().map_err(py_exception)?,
            sig,
            enc,
        )))
    }

    #[staticmethod]
    fn new_did_peer_from_seed(url: String, seed: &[u8]) -> PyResult<Self> {
        let seed: [u8; 32] = seed
            .try_into()
            .map_err(|_| PyException::new_err("seed must be 32 bytes"))?;
        let url = url.parse().map_err(py_exception)?;

        Ok(OwnedVid(tsp_sdk::OwnedVid::new_did_peer_from_seed(
            url, seed,
        )))
    }

    #[staticmethod]
    fn new_did_webvh(did_name: String, transport: String) -> PyResult<(Self, String)> {
        wait_for(async {
            // the update keys are made in a throwaway area: this binding has never kept them
            let area = std::sync::Arc::new(tsp_sdk::SoftwareSecureArea::new());
            let (private_vid, history, _keys) = tsp_sdk::vid::did::webvh::create_webvh(
                &area,
                &did_name,
                transport.parse().map_err(py_exception)?,
            )
            .await
            .map_err(py_exception)?;

            Ok((
                OwnedVid(private_vid),
                serde_json::to_string(&history).map_err(py_exception)?,
            ))
        })?
    }

    /// A `did:webvh` with explicit key types: `signature_key` and `update_key` are `"Ed25519"`
    /// or `"MlDsa65"`, `encryption_key` is `"X25519"` or `"MlKem768X25519"`. `update_key` is
    /// the type of the keys that sign the log. Returns the VID and its first log entry.
    #[staticmethod]
    fn new_did_webvh_with_key_types(
        did_name: String,
        transport: String,
        signature_key: &str,
        encryption_key: &str,
        update_key: &str,
    ) -> PyResult<(Self, String)> {
        let (sig_key_type, enc_key_type) = parse_key_types(signature_key, encryption_key)?;
        let update_key_type = parse_signature_key_type(update_key)?;
        wait_for(async {
            // the update keys are made in a throwaway area: this binding has never kept them
            let area = std::sync::Arc::new(tsp_sdk::SoftwareSecureArea::new());
            let (private_vid, history, _keys) = tsp_sdk::vid::did::webvh::create_webvh_with(
                &area,
                &did_name,
                transport.parse().map_err(py_exception)?,
                tsp_sdk::vid::did::webvh::WebvhOptions {
                    sig_key_type,
                    enc_key_type,
                    update_key_type,
                    ..Default::default()
                },
            )
            .await
            .map_err(py_exception)?;

            Ok((
                OwnedVid(private_vid),
                serde_json::to_string(&history).map_err(py_exception)?,
            ))
        })?
    }

    #[staticmethod]
    fn bind(did: String, transport_url: String) -> Self {
        OwnedVid(tsp_sdk::OwnedVid::bind(did, transport_url.parse().unwrap()))
    }

    fn json(&self) -> PyResult<String> {
        serde_json::to_string(&self.0.vid()).map_err(py_exception)
    }

    fn identifier(&self) -> String {
        use tsp_sdk::VerifiedVid;
        self.0.identifier().to_string()
    }

    fn endpoint(&self) -> String {
        self.0.endpoint().to_string()
    }
}
