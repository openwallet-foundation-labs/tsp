use serde::{Deserialize, Serialize};
use serde_json::json;
use tsp_sdk::cesr::EnvelopeType;
use wasm_bindgen::prelude::*;

pub struct Error(tsp_sdk::Error);

impl From<Error> for JsValue {
    fn from(e: Error) -> Self {
        JsValue::from_str(&format!("{:?}", e.0))
    }
}

fn parse_thread_id(thread_id: &[u8]) -> Result<[u8; 32], tsp_sdk::Error> {
    thread_id.try_into().map_err(|_| {
        tsp_sdk::Error::Relationship(format!(
            "thread_id must be exactly 32 bytes, got {}",
            thread_id.len()
        ))
    })
}

#[derive(Default, Clone)]
#[wasm_bindgen]
pub struct Store(tsp_sdk::SecureStore);

#[derive(Default, Clone)]
#[wasm_bindgen]
pub struct JsonValue(serde_json::Value);

#[wasm_bindgen]
pub struct SealedMessage {
    #[wasm_bindgen(getter_with_clone)]
    pub url: String,
    #[wasm_bindgen(getter_with_clone)]
    pub sealed: Vec<u8>,
}

#[wasm_bindgen]
pub struct NestedSealedMessage {
    #[wasm_bindgen(getter_with_clone)]
    pub url: String,
    #[wasm_bindgen(getter_with_clone)]
    pub sealed: Vec<u8>,
    #[wasm_bindgen(getter_with_clone)]
    pub nested_vid: OwnedVid,
}

#[wasm_bindgen]
impl Store {
    #[wasm_bindgen(constructor)]
    pub fn new() -> Self {
        Self::default()
    }

    #[wasm_bindgen]
    pub fn add_private_vid(
        &self,
        vid: &OwnedVid,
        metadata: Option<JsonValue>,
    ) -> Result<(), Error> {
        self.0
            .add_private_vid(vid.0.clone(), metadata.map(|j| j.0))
            .map_err(Error)
    }

    #[wasm_bindgen]
    pub fn add_verified_vid(&self, vid: &Vid, metadata: Option<JsonValue>) -> Result<(), Error> {
        self.0
            .add_verified_vid(vid.0.clone(), metadata.map(|j| j.0))
            .map_err(Error)
    }

    #[wasm_bindgen]
    pub fn set_route_for_vid(&self, vid: String, route: Vec<String>) -> Result<(), Error> {
        let borrowed: Vec<_> = route.iter().map(|s| s.as_str()).collect();
        self.0.set_route_for_vid(&vid, &borrowed).map_err(Error)
    }

    #[wasm_bindgen]
    pub fn seal_message(
        &self,
        sender: String,
        receiver: String,
        message: Vec<u8>,
        confidentiality: Option<PayloadConfidentiality>,
    ) -> Result<SealedMessage, Error> {
        let (url, sealed) = self
            .0
            .seal_message_with_confidentiality(
                &sender,
                &receiver,
                &message,
                confidentiality.unwrap_or_default().into(),
            )
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    #[wasm_bindgen]
    pub fn open_message(&self, mut message: Vec<u8>) -> Result<FlatReceivedTspMessage, Error> {
        self.0
            .open_message(&mut message)
            .map(|msg| msg.into_owned())
            .map(FlatReceivedTspMessage::from)
            .map_err(Error)
    }

    #[wasm_bindgen]
    pub fn make_relationship_request(
        &self,
        sender: String,
        receiver: String,
        route: Option<Vec<String>>,
    ) -> Result<SealedMessage, Error> {
        let route_items: Vec<&str> = route.iter().flatten().map(|s| s.as_str()).collect();

        let (url, sealed) = self
            .0
            .make_relationship_request(
                &sender,
                &receiver,
                route.as_ref().map(|_| route_items.as_slice()),
            )
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    #[wasm_bindgen]
    pub fn make_relationship_accept(
        &self,
        sender: String,
        receiver: String,
        thread_id: Vec<u8>,
        route: Option<Vec<String>>,
    ) -> Result<SealedMessage, Error> {
        let route_items: Vec<&str> = route.iter().flatten().map(|s| s.as_str()).collect();
        let thread_id = parse_thread_id(&thread_id).map_err(Error)?;

        let (url, sealed) = self
            .0
            .make_relationship_accept(
                &sender,
                &receiver,
                thread_id,
                route.as_ref().map(|_| route_items.as_slice()),
            )
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    #[wasm_bindgen]
    pub fn make_parallel_relationship_request(
        &self,
        sender: String,
        receiver: String,
        sender_new_vid: String,
    ) -> Result<SealedMessage, Error> {
        let (url, sealed) = self
            .0
            .make_parallel_relationship_request(&sender, &receiver, &sender_new_vid)
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    #[wasm_bindgen]
    pub fn make_parallel_relationship_accept(
        &self,
        sender_new_vid: String,
        receiver_new_vid: String,
        thread_id: Vec<u8>,
    ) -> Result<SealedMessage, Error> {
        let thread_id = parse_thread_id(&thread_id).map_err(Error)?;
        let (url, sealed) = self
            .0
            .make_parallel_relationship_accept(&sender_new_vid, &receiver_new_vid, thread_id)
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    #[wasm_bindgen]
    pub fn make_relationship_cancel(
        &self,
        sender: String,
        receiver: String,
    ) -> Result<SealedMessage, Error> {
        let (url, sealed) = self
            .0
            .make_relationship_cancel(&sender, &receiver)
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    #[wasm_bindgen]
    pub fn make_relationship_cancel_reply(
        &self,
        sender: String,
        receiver: String,
        thread_id: Vec<u8>,
    ) -> Result<SealedMessage, Error> {
        let thread_id = thread_id
            .try_into()
            .map_err(|_| Error(tsp_sdk::Error::Relationship("invalid thread id".into())))?;
        let (url, sealed) = self
            .0
            .make_relationship_cancel_reply(&sender, &receiver, thread_id)
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }

    pub fn make_nested_relationship_request(
        &self,
        parent_sender: String,
        receiver: String,
    ) -> Result<NestedSealedMessage, Error> {
        let ((url, sealed), vid) = self
            .0
            .make_nested_relationship_request(&parent_sender, &receiver)
            .map_err(Error)?;

        Ok(NestedSealedMessage {
            url: url.to_string(),
            sealed,
            nested_vid: OwnedVid(vid),
        })
    }

    #[wasm_bindgen]
    pub fn make_nested_relationship_accept(
        &self,
        sender: String,
        receiver: String,
        thread_id: Vec<u8>,
    ) -> Result<NestedSealedMessage, Error> {
        let thread_id = parse_thread_id(&thread_id).map_err(Error)?;
        let ((url, sealed), vid) = self
            .0
            .make_nested_relationship_accept(&sender, &receiver, thread_id)
            .map_err(Error)?;

        Ok(NestedSealedMessage {
            url: url.to_string(),
            sealed,
            nested_vid: OwnedVid(vid),
        })
    }

    #[wasm_bindgen]
    pub fn forward_routed_message(
        &self,
        next_hop: String,
        route: JsValue,
        opaque_payload: Vec<u8>,
    ) -> Result<SealedMessage, Error> {
        let route = convert(route).unwrap();
        let borrowed_route: Vec<_> = route.iter().map(|v| v.as_slice()).collect();
        let (url, sealed) = self
            .0
            .forward_routed_message(&next_hop, borrowed_route, &opaque_payload)
            .map_err(Error)?;

        Ok(SealedMessage {
            url: url.to_string(),
            sealed,
        })
    }
}

fn convert(value: JsValue) -> Result<Vec<Vec<u8>>, serde_wasm_bindgen::Error> {
    match serde_wasm_bindgen::from_value(value.clone()) {
        Ok(x) => Ok(x),
        Err(_) => {
            let x: Vec<String> = serde_wasm_bindgen::from_value(value)?;
            Ok(x.into_iter().map(Vec::from).collect())
        }
    }
}

#[wasm_bindgen]
pub struct Vid(tsp_sdk::Vid);

#[wasm_bindgen]
impl Vid {
    #[wasm_bindgen]
    pub fn from_json(data: String) -> Vid {
        Vid(serde_json::from_str(&data).unwrap())
    }

    #[wasm_bindgen]
    pub fn create_clone(&self) -> Self {
        Vid(self.0.clone())
    }

    #[wasm_bindgen]
    pub fn identifier(&self) -> String {
        use tsp_sdk::VerifiedVid;
        self.0.identifier().to_string()
    }

    #[wasm_bindgen]
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.0).unwrap()
    }
}

#[wasm_bindgen]
#[derive(Clone)]
pub struct OwnedVid(tsp_sdk::OwnedVid);

#[wasm_bindgen]
impl OwnedVid {
    #[wasm_bindgen]
    pub fn from_json(data: String) -> OwnedVid {
        OwnedVid(serde_json::from_str(&data).unwrap())
    }

    #[wasm_bindgen]
    pub fn new_did_peer(url: String) -> Self {
        OwnedVid(tsp_sdk::OwnedVid::new_did_peer(url.parse().unwrap()))
    }

    /// A `did:peer` with explicit key types: `signature_key` is `"Ed25519"` or `"MlDsa65"`,
    /// `encryption_key` is `"X25519"` or `"MlKem768X25519"`.
    #[wasm_bindgen]
    pub fn new_did_peer_with_key_types(
        url: String,
        signature_key: &str,
        encryption_key: &str,
    ) -> Result<OwnedVid, JsValue> {
        use tsp_sdk::definitions::{VidEncryptionKeyType, VidSignatureKeyType};
        let sig = match signature_key {
            "Ed25519" => VidSignatureKeyType::Ed25519,
            "MlDsa65" => VidSignatureKeyType::MlDsa65,
            _ => return Err(JsValue::from_str("unknown signature key type")),
        };
        let enc = match encryption_key {
            "X25519" => VidEncryptionKeyType::X25519,
            "MlKem768X25519" => VidEncryptionKeyType::MlKem768X25519,
            _ => return Err(JsValue::from_str("unknown encryption key type")),
        };
        Ok(OwnedVid(tsp_sdk::OwnedVid::new_did_peer_with_key_types(
            url.parse().map_err(|_| JsValue::from_str("invalid url"))?,
            sig,
            enc,
        )))
    }

    #[wasm_bindgen]
    pub fn create_clone(&self) -> Self {
        OwnedVid(self.0.clone())
    }

    #[wasm_bindgen]
    pub fn identifier(&self) -> String {
        use tsp_sdk::VerifiedVid;
        self.0.identifier().to_string()
    }

    #[wasm_bindgen]
    pub fn to_json(&self) -> String {
        serde_json::to_string(&self.0).unwrap()
    }
}

// TODO return metadata
#[wasm_bindgen]
pub async fn verify_vid(did: &str) -> Result<Vid, Error> {
    tsp_sdk::vid::resolve::verify_vid(did)
        .await
        .map(|(vid, _metadata)| Vid(vid))
        .map_err(|e| Error(e.into()))
}

#[wasm_bindgen]
pub fn verify_did_peer(did: &str) -> Result<Vid, Error> {
    let parts = did.split(':').collect::<Vec<&str>>();

    tsp_sdk::vid::verify_did_peer(&parts)
        .map(Vid)
        .map_err(|e| Error(e.into()))
}

fn format_part(title: &str, part: &tsp_sdk::cesr::Part, plain: Option<&[u8]>) -> serde_json::Value {
    let full = [part.prefix, part.data].concat();

    json!({
        "title": title,
        "prefix": part.prefix.iter().map(|b| format!("{b:#04x}")).collect::<Vec<String>>().join(" "),
        "data": full,
        "plain": plain
            .and_then(|b| std::str::from_utf8(b).ok())
            .or(std::str::from_utf8(part.data).ok()),
    })
}
#[wasm_bindgen]
pub fn message_parts(message: &[u8]) -> Result<String, Error> {
    let parts = tsp_sdk::cesr::open_message_into_parts(message).map_err(|e| Error(e.into()))?;

    Ok(serde_json::to_string(&json!({
        "prefix": format_part("Prefix", &parts.prefix, None),
        "sender": format_part("Sender", &parts.sender, None),
        "receiver": parts.receiver.map(|v| format_part("Receiver", &v, None)),
        "ciphertext": parts.ciphertext.map(|v| format_part("Ciphertext", &v, None)),
        "signature": format_part("Signature", &parts.signature, None),
    }))
    .unwrap())
}

#[wasm_bindgen]
pub fn probe_message(mut message: Vec<u8>) -> Result<String, Error> {
    tsp_sdk::cesr::probe(&mut message)
        .map(|e: EnvelopeType| match e {
            EnvelopeType::EncryptedMessage { sender, receiver } => serde_json::to_string(&json!({
                "sender": String::from_utf8_lossy(sender).to_string(),
                "receiver": String::from_utf8_lossy(receiver).to_string(),
            }))
            .unwrap(),
            EnvelopeType::SignedMessage { sender, receiver } => serde_json::to_string(&json!({
                "sender": String::from_utf8_lossy(sender).to_string(),
                "receiver": String::from_utf8_lossy(receiver.unwrap_or_default()).to_string(),
            }))
            .unwrap(),
        })
        .map_err(|e| Error(e.into()))
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum ReceivedTspMessageVariant {
    GenericMessage = 0,
    RequestRelationship = 1,
    AcceptRelationship = 2,
    CancelRelationship = 3,
    ForwardRequest = 4,
    PendingMessage = 5,
    // appended: the numbers above are matched by value in tsp_node
    ControlMessage = 6,
    PaddingMessage = 7,
}

impl From<&tsp_sdk::ReceivedTspMessage> for ReceivedTspMessageVariant {
    fn from(value: &tsp_sdk::ReceivedTspMessage) -> Self {
        if value.pending_message_parts().is_some() {
            return Self::PendingMessage;
        }

        #[allow(unreachable_patterns)]
        match value {
            tsp_sdk::ReceivedTspMessage::GenericMessage { .. } => Self::GenericMessage,
            tsp_sdk::ReceivedTspMessage::RequestRelationship { .. } => Self::RequestRelationship,
            tsp_sdk::ReceivedTspMessage::AcceptRelationship { .. } => Self::AcceptRelationship,
            tsp_sdk::ReceivedTspMessage::CancelRelationship { .. } => Self::CancelRelationship,
            tsp_sdk::ReceivedTspMessage::ForwardRequest { .. } => Self::ForwardRequest,
            tsp_sdk::ReceivedTspMessage::ControlMessage { .. } => Self::ControlMessage,
            tsp_sdk::ReceivedTspMessage::PaddingMessage { .. } => Self::PaddingMessage,
            _ => unreachable!("pending messages are handled before variant flattening"),
        }
    }
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum RelationshipForm {
    Direct = 0,
    Parallel = 1,
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
pub enum RelationshipDelivery {
    Direct = 0,
    Nested = 1,
    Routed = 2,
}

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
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
#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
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

#[wasm_bindgen]
#[derive(Debug, Clone, Copy, Serialize, Deserialize)]
#[non_exhaustive]
pub enum SignatureType {
    NoSignature = 0,
    Ed25519 = 1,
    MlDsa65 = 2,
}

#[wasm_bindgen(inspectable)]
#[derive(Debug, Serialize, Deserialize)]
pub struct FlatReceivedTspMessage {
    pub variant: ReceivedTspMessageVariant,
    sender: Option<String>,
    receiver: Option<String>,
    message: Option<Vec<u8>>,
    pub crypto_type: Option<CryptoType>,
    pub signature_type: Option<SignatureType>,
    /// How the message this one arrived inside was encrypted, when it was
    /// nested; `None` otherwise. A message whose `crypto_type` is `Plaintext`
    /// but which has an enclosing type was still confidential on the wire, under
    /// the enclosing relationship's keys rather than its own (spec 4).
    pub enclosing_crypto_type: Option<CryptoType>,
    pub form: Option<RelationshipForm>,
    pub delivery: Option<RelationshipDelivery>,
    route: Option<Vec<Vec<u8>>>,
    nested_vid: Option<String>,
    thread_id: Option<Vec<u8>>,
    reply_thread_id: Option<Vec<u8>>,
    pub reply_expected: Option<bool>,
    next_hop: Option<String>,
    payload: Option<Vec<u8>>,
    opaque_payload: Option<Vec<u8>>,
    unknown_vid: Option<String>,
    new_vid: Option<String>,
}

#[wasm_bindgen]
impl FlatReceivedTspMessage {
    #[wasm_bindgen(getter)]
    pub fn sender(&self) -> Option<String> {
        self.sender.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn receiver(&self) -> Option<String> {
        self.receiver.clone()
    }

    #[wasm_bindgen(getter)]
    pub fn message(&self) -> JsValue {
        match &self.message {
            Some(data) => serde_wasm_bindgen::to_value(data).unwrap(),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn route(&self) -> JsValue {
        self.route
            .as_ref()
            .map(|routes| serde_wasm_bindgen::to_value(routes).unwrap())
            .unwrap_or(JsValue::NULL)
    }

    #[wasm_bindgen(getter)]
    pub fn nested_vid(&self) -> JsValue {
        self.nested_vid
            .as_ref()
            .map(|vid| JsValue::from_str(vid))
            .unwrap_or(JsValue::NULL)
    }

    #[wasm_bindgen(getter)]
    pub fn thread_id(&self) -> JsValue {
        match &self.thread_id {
            Some(data) => serde_wasm_bindgen::to_value(data).unwrap(),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn reply_thread_id(&self) -> JsValue {
        match &self.reply_thread_id {
            Some(data) => serde_wasm_bindgen::to_value(data).unwrap(),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn next_hop(&self) -> JsValue {
        match &self.next_hop {
            Some(next_hop) => JsValue::from_str(next_hop),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn payload(&self) -> JsValue {
        match &self.payload {
            Some(data) => serde_wasm_bindgen::to_value(data).unwrap(),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn opaque_payload(&self) -> JsValue {
        match &self.opaque_payload {
            Some(data) => serde_wasm_bindgen::to_value(data).unwrap(),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn unknown_vid(&self) -> JsValue {
        match &self.unknown_vid {
            Some(unknown_vid) => JsValue::from_str(unknown_vid),
            None => JsValue::NULL,
        }
    }

    #[wasm_bindgen(getter)]
    pub fn new_vid(&self) -> JsValue {
        self.new_vid
            .as_ref()
            .map(|new_vid| JsValue::from_str(new_vid))
            .unwrap_or(JsValue::NULL)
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

        if let Some((unknown_vid, payload)) = value.pending_message_parts() {
            this.unknown_vid = Some(unknown_vid.to_string());
            this.payload = Some(payload.to_vec());
            return this;
        }

        #[allow(unreachable_patterns)]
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
                this.thread_id = Some(thread_id.to_vec());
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
                this.thread_id = Some(thread_id.to_vec());
                this.reply_thread_id = Some(reply_thread_id.to_vec());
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
                this.thread_id = Some(thread_id.to_vec());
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
            _ => unreachable!("pending messages are handled before flattening"),
        };

        this
    }
}

#[cfg(test)]
mod tests {
    use super::parse_thread_id;

    #[test]
    fn parse_thread_id_accepts_32_bytes() {
        let thread_id = [7_u8; 32];
        assert_eq!(parse_thread_id(&thread_id).unwrap(), thread_id);
    }

    #[test]
    fn parse_thread_id_rejects_wrong_length() {
        let error = parse_thread_id(&[7_u8; 31]).unwrap_err();
        assert!(matches!(error, tsp_sdk::Error::Relationship(_)));
        assert_eq!(
            error.to_string(),
            "Relationship Error: thread_id must be exactly 32 bytes, got 31"
        );
    }
}
