use crate::{
    AskarSecureStorage, AsyncSecureStore, OwnedVid, ReceivedRelationshipDelivery,
    ReceivedRelationshipForm, RelationshipStatus, SecureStorage, VerifiedVid, test_utils::*,
};
use futures::StreamExt;

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_direct_mode() {
    // bob wallet
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    let mut bobs_messages = bob_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob")
        .await
        .unwrap();

    // alice wallet
    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();
    alice_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None)
        .await
        .unwrap();

    // send a message
    alice_db
        .send(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
            b"hello world",
        )
        .await
        .unwrap();

    // first, receive a Relationship request as this is the first contact
    let crate::definitions::ReceivedTspMessage::RequestRelationship { .. } =
        bobs_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a relationship request message")
    };

    // second, receive a generic message
    let crate::definitions::ReceivedTspMessage::GenericMessage {
        message,
        message_type,
        ..
    } = bobs_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a generic message")
    };

    assert_ne!(message_type.crypto_type, crate::cesr::CryptoType::Plaintext);
    assert_ne!(
        message_type.signature_type,
        crate::cesr::SignatureType::NoSignature
    );

    assert_eq!(message.iter().as_slice(), b"hello world");
}

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_large_messages() {
    // bob wallet
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    let mut bobs_messages = bob_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob")
        .await
        .unwrap();

    // alice wallet
    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();
    alice_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None)
        .await
        .unwrap();

    for i in 1..10 {
        let sent_message = "hello world ".repeat(i * 70);
        // send a message
        alice_db
            .send(
                "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
                "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
                sent_message.as_bytes(),
            )
            .await
            .unwrap();

        // first, receive a Relationship request as this is the first contact
        if i == 1 {
            let crate::definitions::ReceivedTspMessage::RequestRelationship { .. } =
                bobs_messages.next().await.unwrap().unwrap()
            else {
                panic!("bob did not receive a relationship request message")
            };
        }

        // second, receive a message
        let crate::definitions::ReceivedTspMessage::GenericMessage {
            message,
            message_type,
            ..
        } = bobs_messages.next().await.unwrap().unwrap()
        else {
            panic!("bob did not receive a generic message")
        };

        assert_ne!(message_type.crypto_type, crate::cesr::CryptoType::Plaintext);
        assert_ne!(
            message_type.signature_type,
            crate::cesr::SignatureType::NoSignature
        );

        assert_eq!(sent_message.as_bytes(), message);
    }
}

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_anycast() {
    // bob wallet
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    let mut bobs_messages = bob_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob")
        .await
        .unwrap();

    // alice wallet
    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();
    alice_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None)
        .await
        .unwrap();

    // send a message
    alice_db
        .send_anycast(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            &["did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"],
            b"hello world",
        )
        .await
        .unwrap();

    // receive a message
    let crate::definitions::ReceivedTspMessage::GenericMessage {
        message,
        message_type,
        ..
    } = bobs_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a broadcast message")
    };

    assert_eq!(message_type.crypto_type, crate::cesr::CryptoType::Plaintext);
    assert_ne!(
        message_type.signature_type,
        crate::cesr::SignatureType::NoSignature
    );

    assert_eq!(message.iter().as_slice(), b"hello world");
}

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_nested_mode() {
    // bob wallet
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    // alice wallet
    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();
    alice_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None)
        .await
        .unwrap();

    // create nested id's
    let nested_bob_vid = OwnedVid::new_did_peer(bob_vid.endpoint().clone());
    bob_db
        .add_private_vid(nested_bob_vid.clone(), None)
        .unwrap();
    bob_db
        .set_parent_for_vid(nested_bob_vid.identifier(), Some(bob_vid.identifier()))
        .unwrap();

    // receive a messages on inner vid
    let mut bobs_inner_messages = bob_db.receive(nested_bob_vid.identifier()).await.unwrap();

    let nested_alice_vid = OwnedVid::new_did_peer(alice_vid.endpoint().clone());
    alice_db
        .add_private_vid(nested_alice_vid.clone(), None)
        .unwrap();
    alice_db
        .set_parent_for_vid(nested_alice_vid.identifier(), Some(alice_vid.identifier()))
        .unwrap();
    // a nested VID is introduced by the form that carries its verification
    // material; its short form is what both sides use once it is known
    alice_db
        .verify_vid(&crate::vid::introduction_identifier(&nested_bob_vid), None)
        .await
        .unwrap();
    alice_db
        .set_parent_for_vid(nested_bob_vid.identifier(), Some(bob_vid.identifier()))
        .unwrap();
    alice_db
        .set_relation_and_status_for_vid(
            nested_bob_vid.identifier(),
            RelationshipStatus::Unrelated,
            nested_alice_vid.identifier(),
        )
        .unwrap();

    bob_db
        .verify_vid(
            &crate::vid::introduction_identifier(&nested_alice_vid),
            None,
        )
        .await
        .unwrap();
    bob_db
        .set_parent_for_vid(nested_alice_vid.identifier(), Some(alice_vid.identifier()))
        .unwrap();

    // send a message using inner vid
    alice_db
        .send(
            nested_alice_vid.identifier(),
            nested_bob_vid.identifier(),
            b"hello nested world",
        )
        .await
        .unwrap();

    // first, receive a Relationship request as this is the first contact
    let crate::definitions::ReceivedTspMessage::RequestRelationship { .. } =
        bobs_inner_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a relationship request message")
    };

    // second, receive a generic message using inner vid
    let crate::definitions::ReceivedTspMessage::GenericMessage {
        message,
        message_type,
        ..
    } = bobs_inner_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a generic message inner")
    };

    assert_ne!(message_type.crypto_type, crate::cesr::CryptoType::Plaintext);
    assert_ne!(
        message_type.signature_type,
        crate::cesr::SignatureType::NoSignature
    );

    assert_eq!(message.iter().as_slice(), b"hello nested world");
}

/// A nested message's inner envelope must be encrypted unless the caller asks
/// otherwise.
///
/// This looks at the bytes rather than at what `receive` reports. The receive
/// path rewrites a plaintext inner message's `crypto_type` to the outer one's
/// when the inner sender is a child of the outer sender, so a test that reads
/// `message_type` cannot tell an encrypted inner message from a signed-only
/// one — which is how a signed-only default went unnoticed.
#[tokio::test]
#[serial_test::serial(clean_wallet)]
async fn nested_inner_message_is_encrypted_unless_the_caller_asks_otherwise() {
    use crate::crypto::PayloadConfidentiality;

    let alice_db = crate::test_utils::create_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    alice_db
        .add_verified_vid(bob_vid.vid().clone(), None)
        .unwrap();

    let nested_alice = OwnedVid::new_did_peer(alice_vid.endpoint().clone());
    alice_db
        .add_private_vid(nested_alice.clone(), None)
        .unwrap();
    alice_db
        .set_parent_for_vid(nested_alice.identifier(), Some(alice_vid.identifier()))
        .unwrap();

    let nested_bob = OwnedVid::new_did_peer(bob_vid.endpoint().clone());
    alice_db
        .add_verified_vid(nested_bob.vid().clone(), None)
        .unwrap();
    alice_db
        .set_parent_for_vid(nested_bob.identifier(), Some(bob_vid.identifier()))
        .unwrap();
    alice_db
        .set_relation_and_status_for_vid(
            nested_bob.identifier(),
            crate::RelationshipStatus::Unrelated,
            nested_alice.identifier(),
        )
        .unwrap();

    // the inner message is the payload of the outer one, so opening the outer
    // message with bob's key is what puts the inner envelope in view
    let inner_crypto_type = |message: &[u8]| {
        let mut message = message.to_vec();
        let (payload, ..) = crate::crypto::open(&bob_vid, &alice_vid, &mut message).unwrap();
        let crate::definitions::Payload::NestedMessage(inner) = payload else {
            panic!("the outer payload is not a nested message")
        };
        let parts = crate::cesr::open_message_into_parts(inner).unwrap();

        parts.crypto_type
    };

    let (_, default) = alice_db
        .seal_message(
            nested_alice.identifier(),
            nested_bob.identifier(),
            b"hello nested world",
        )
        .unwrap();
    assert_ne!(
        inner_crypto_type(&default),
        crate::cesr::CryptoType::Plaintext,
        "the inner message must be encrypted by default"
    );

    let (_, signed_only) = alice_db
        .seal_message_with_confidentiality(
            nested_alice.identifier(),
            nested_bob.identifier(),
            b"hello nested world",
            PayloadConfidentiality::SignedOnly,
        )
        .unwrap();
    assert_eq!(
        inner_crypto_type(&signed_only),
        crate::cesr::CryptoType::Plaintext,
        "a caller that asks for signed-only must still get it (spec 4)"
    );
}

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_routed_mode() {
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();

    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();

    // inform bob about alice
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    // let bob listen as an intermediary
    let mut bobs_messages = bob_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob")
        .await
        .unwrap();

    // inform alice about the nodes
    alice_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None)
        .await
        .unwrap();
    alice_db
        .set_route_for_vid(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            &[
                "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
                "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
                "did:web:hidden.web:endpoint:realbob",
            ],
        )
        .unwrap();
    alice_db
        .set_relation_and_status_for_vid(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
            RelationshipStatus::Bidirectional {
                invite_digest: Default::default(),
                reply_digest: Default::default(),
                outstanding_nested_requests: vec![],
            },
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
        )
        .unwrap();
    alice_db
        .set_relation_and_status_for_vid(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            RelationshipStatus::Bidirectional {
                invite_digest: Default::default(),
                reply_digest: Default::default(),
                outstanding_nested_requests: vec![],
            },
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
        )
        .unwrap();

    // let alice send a message via bob to herself
    alice_db
        .send(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            b"hello self (via bob)",
        )
        .await
        .unwrap();

    // let bob receive the message
    let crate::definitions::ReceivedTspMessage::ForwardRequest {
        opaque_payload,
        sender,
        receiver,
        next_hop,
        route,
    } = bobs_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a forward request")
    };

    assert_eq!(
        sender,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice"
    );
    assert_eq!(
        receiver,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"
    );
    assert_eq!(
        next_hop,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice"
    );
    assert_eq!(
        route
            .iter()
            .map(|b| b.iter().as_slice())
            .collect::<Vec<_>>(),
        vec![b"did:web:hidden.web:endpoint:realbob"]
    );

    // let alice listen
    let mut alice_messages = alice_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice")
        .await
        .unwrap();

    // bob is going to forward to alice three times; once using an incorrect intermediary, once with a correct, and once without
    bob_db
        .set_relation_and_status_for_vid(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            RelationshipStatus::Unrelated,
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
        )
        .unwrap();

    // test1: alice doens't know "realbob"
    bob_db
        .forward_routed_message(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            route,
            &opaque_payload,
        )
        .await
        .unwrap();

    let crate::ReceivedTspMessage::ForwardRequest {
        next_hop,
        route,
        opaque_payload,
        ..
    } = alice_messages.next().await.unwrap().unwrap()
    else {
        panic!("alice accepted a message which she cannot handle");
    };
    assert_eq!(next_hop, "did:web:hidden.web:endpoint:realbob");
    let crate::Error::UnverifiedVid { .. } = alice_db
        .forward_routed_message(&next_hop, route, &opaque_payload)
        .await
        .unwrap_err()
    else {
        panic!("unexpected error");
    };
    let crate::Error::UnverifiedVid { .. } = alice_db
        .forward_routed_message(&next_hop, Vec::<&[u8]>::new(), &opaque_payload)
        .await
        .unwrap_err()
    else {
        panic!("unexpected error");
    };

    // test2: just use "bob"
    bob_db
        .forward_routed_message(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            vec![b"did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"],
            &opaque_payload,
        )
        .await
        .unwrap();
    let crate::definitions::ReceivedTspMessage::ForwardRequest {
        sender,
        next_hop,
        route,
        ..
    } = alice_messages.next().await.unwrap().unwrap()
    else {
        panic!("alice did not receive message");
    };
    assert_eq!(
        sender,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"
    );
    assert_eq!(
        next_hop,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"
    );
    assert!(route.is_empty());

    // test3: alice is the recipient; the exit entry of the hop list is her own
    // VID at this intermediary (spec 5.3.3), and bob delivers over the
    // relationship he holds with it
    bob_db
        .set_relation_and_status_for_vid(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            RelationshipStatus::Unrelated,
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
        )
        .unwrap();
    bob_db
        .forward_routed_message(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            Vec::<&[u8]>::new(),
            &opaque_payload,
        )
        .await
        .unwrap();
    let crate::definitions::ReceivedTspMessage::GenericMessage {
        sender,
        message,
        message_type,
        ..
    } = alice_messages.next().await.unwrap().unwrap()
    else {
        panic!("alice did not receive message");
    };

    assert_ne!(message_type.crypto_type, crate::cesr::CryptoType::Plaintext);
    assert_ne!(
        message_type.signature_type,
        crate::cesr::SignatureType::NoSignature
    );

    assert_eq!(
        sender,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice"
    );
    assert_eq!(message.iter().as_slice(), b"hello self (via bob)");
}

#[tokio::test]
async fn attack_failures() {
    // bob wallet
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();

    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    let alice = crate::vid::OwnedVid::from_file("../examples/test/alice/piv.json")
        .await
        .unwrap();

    let (bob, _metadata) = crate::vid::verify_vid(
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
    )
    .await
    .unwrap();

    let payload = b"hello world";

    for i in 0.. {
        let mut faulty_message =
            crate::crypto::seal(&alice, &bob, super::Payload::Content(payload)).unwrap();

        if i >= faulty_message.len() {
            break;
        } else {
            faulty_message[i] ^= 0x10;
        }

        // corrupting a message might only corrupt the envelope, which is something we cannot
        // detect immediately without looking up cryptographic material
        if let Ok(msg) = bob_db.open_message(&mut faulty_message) {
            let crate::ReceivedTspMessage::PendingMessage {
                unknown_vid,
                payload,
            } = msg
            else {
                panic!("a corrupted message was decoded correctly! corrupt byte: {i}",);
            };

            // confirm that the sender vid has been corrupted
            assert_ne!(
                unknown_vid,
                "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice"
            );

            // confirm that opening the pending message also fails
            // (We cannot test this exhaustively -- but because the cryptographic material for this
            // message does not belong to the corrupted vid, it should reliably always fail)
            assert!(bob_db.verify_and_open(&unknown_vid, payload).await.is_err());
        };
    }
}

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_relation_forming() {
    // bob wallet
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    let mut bobs_messages = bob_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob")
        .await
        .unwrap();

    // alice wallet
    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();
    alice_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob", None)
        .await
        .unwrap();

    // send a message
    alice_db
        .send_relationship_request(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
            None,
        )
        .await
        .unwrap();

    // receive a message
    let crate::definitions::ReceivedTspMessage::RequestRelationship {
        sender, thread_id, ..
    } = bobs_messages.next().await.unwrap().unwrap()
    else {
        panic!("bob did not receive a relation request")
    };

    // let alice listen
    let mut alice_messages = alice_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice")
        .await
        .unwrap();

    assert_eq!(
        sender,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice"
    );

    // send the reply
    bob_db
        .send_relationship_accept(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            thread_id,
            None,
        )
        .await
        .unwrap();

    let crate::definitions::ReceivedTspMessage::AcceptRelationship { sender, .. } =
        alice_messages.next().await.unwrap().unwrap()
    else {
        panic!("alice did not receive a relation accept")
    };

    assert_eq!(
        sender,
        "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob"
    );
}

#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_unverified_receiver_in_direct_mode() {
    // bob wallet (unverified receiver)
    let bob_db = create_async_test_store();
    let bob_vid = create_vid_from_file("../examples/test/bob/piv.json").await;
    bob_db.add_private_vid(bob_vid.clone(), None).unwrap();
    bob_db
        .verify_vid("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice", None)
        .await
        .unwrap();

    // bob listens
    let _ = bob_db
        .receive("did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob")
        .await
        .unwrap();

    // alice wallet
    let alice_db = create_async_test_store();
    let alice_vid = create_vid_from_file("../examples/test/alice/piv.json").await;
    alice_db.add_private_vid(alice_vid.clone(), None).unwrap();

    // send a message
    let err= alice_db
        .send(
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:alice",
            "did:web:raw.githubusercontent.com:openwallet-foundation-labs:tsp:main:examples:test:bob",
            b"hello world",
        )
        .await
        .unwrap_err();

    assert!(matches!(err, crate::Error::UnverifiedVid(_)));
}

#[tokio::test]
async fn test_prepopulated_store_import_preserves_dirty_state() {
    let dirty_store = create_prepopulated_store();
    let state = dirty_store.export().unwrap();
    let local_vid = state.aliases.get("local-owner").cloned().unwrap();

    let imported_store = create_async_test_store();
    imported_store.import(state).unwrap();

    assert_eq!(
        imported_store
            .resolve_alias("local-owner")
            .unwrap()
            .as_deref(),
        Some(local_vid.as_str())
    );
    assert!(imported_store.has_key(&fixture_key_name("test-history-key-1")));

    let mut found_unidirectional = 0_usize;
    let mut found_reverse_unidirectional = 0_usize;
    let mut found_bidirectional = 0_usize;

    for remote_vid in imported_store.list_vids().unwrap() {
        if remote_vid == local_vid {
            continue;
        }

        match imported_store
            .get_relation_status_for_vid_pair(&local_vid, &remote_vid)
            .unwrap()
        {
            RelationshipStatus::Unidirectional { .. } => found_unidirectional += 1,
            RelationshipStatus::ReverseUnidirectional { .. } => {
                found_reverse_unidirectional += 1;
            }
            RelationshipStatus::Bidirectional { .. } => found_bidirectional += 1,
            RelationshipStatus::Unrelated => {}
        }
    }

    assert!(found_unidirectional > 0);
    assert!(found_reverse_unidirectional > 0);
    assert!(found_bidirectional > 0);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_persisted_store_roundtrip_reopens_dirty_wallet() {
    let in_memory_store = create_async_test_store();
    let dirty_store = create_prepopulated_store();
    let state = dirty_store.export().unwrap();
    in_memory_store.import(state).unwrap();

    let fixture = create_persisted_store().await;
    fixture.persist_from(&in_memory_store).await;
    let reopened_store = fixture.reopen_into_store().await;

    let before = in_memory_store.export().unwrap();
    let (before_vids, before_aliases) = (before.vids, before.aliases);
    let after = reopened_store.export().unwrap();
    let (after_vids, after_aliases) = (after.vids, after.aliases);

    assert_eq!(before_vids.len(), after_vids.len());
    assert_eq!(
        before_aliases.get("local-owner"),
        after_aliases.get("local-owner")
    );
    assert!(reopened_store.has_key(&fixture_key_name("test-history-key-2")));

    let local_vid = reopened_store
        .resolve_alias("local-owner")
        .unwrap()
        .unwrap();

    let receiver_vid = after_vids
        .iter()
        .find(|exported| {
            if exported.id == local_vid {
                return false;
            }
            if exported.relation_vid.as_deref() != Some(local_vid.as_str()) {
                return false;
            }

            matches!(
                reopened_store
                    .get_relation_status_for_vid_pair(&local_vid, &exported.id)
                    .unwrap(),
                RelationshipStatus::Bidirectional { .. }
                    | RelationshipStatus::Unidirectional { .. }
                    | RelationshipStatus::ReverseUnidirectional { .. }
            )
        })
        .map(|exported| exported.id.clone())
        .unwrap();

    let (_endpoint, sealed_message) = reopened_store
        .seal_message(&local_vid, &receiver_vid, b"persisted-wallet-message")
        .unwrap();
    assert!(!sealed_message.is_empty());
}

#[tokio::test]
async fn test_resolution_context_export_import_roundtrip() {
    let store = create_async_test_store();
    let presented_did = "did:scid:vh:1:testscid";
    let context = create_test_scid_context(presented_did);

    store
        .register_resolution_context(presented_did.to_string(), context.clone())
        .unwrap();

    let state = store.export().unwrap();
    let reopened = create_async_test_store();
    reopened.import(state).unwrap();

    assert!(
        reopened
            .get_resolution_context(presented_did)
            .unwrap()
            .is_some()
    );
    assert_eq!(
        format!(
            "{:?}",
            reopened.get_resolution_context(presented_did).unwrap()
        ),
        format!("{:?}", Some(context))
    );
}

#[test]
fn test_resolution_context_json_roundtrip() {
    let presented_did = "did:scid:vh:1:testscid";
    let context = create_test_scid_context(presented_did);

    let json = serde_json::to_value(&context).expect("resolution context should serialize");
    let decoded: crate::ResolutionContext =
        serde_json::from_value(json).expect("resolution context should deserialize");

    assert_eq!(format!("{decoded:?}"), format!("{context:?}"));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_persisted_store_roundtrip_preserves_resolution_contexts() {
    let presented_did = "did:scid:vh:1:testscid";
    let store = create_async_test_store();
    store
        .add_private_vid(
            OwnedVid::bind(
                presented_did,
                "tcp://127.0.0.1:45123"
                    .parse()
                    .expect("test transport should parse"),
            ),
            None,
        )
        .unwrap();
    store
        .register_resolution_context(
            presented_did.to_string(),
            create_test_scid_context(presented_did),
        )
        .unwrap();

    let fixture = create_persisted_store().await;
    fixture.persist_from(&store).await;

    let storage = AskarSecureStorage::open(fixture.storage_url(), fixture.password())
        .await
        .expect("persisted wallet should reopen");
    let state = storage.read().await.expect("persisted wallet should read");
    let method_state = state.method_state;
    storage
        .close()
        .await
        .expect("persisted wallet should close");

    assert!(method_state.resolution_contexts.contains_key(presented_did));

    let reopened = fixture.reopen_into_store().await;

    assert!(
        reopened
            .get_resolution_context(presented_did)
            .unwrap()
            .is_some()
    );
}
fn setup_transition_pair() -> (AsyncSecureStore, String, AsyncSecureStore, String) {
    let a_store = create_async_test_store();
    let b_store = create_async_test_store();

    let a = create_test_vid();
    let b = create_test_vid();

    a_store.add_private_vid(a.clone(), None).unwrap();
    a_store.add_verified_vid(b.clone(), None).unwrap();

    b_store.add_private_vid(b.clone(), None).unwrap();
    b_store.add_verified_vid(a.clone(), None).unwrap();

    (
        a_store,
        a.identifier().to_string(),
        b_store,
        b.identifier().to_string(),
    )
}

async fn assert_storage_open_or_read_fails(url: &str, password: &[u8]) {
    let open_result = <AskarSecureStorage as SecureStorage>::open(url, password).await;
    match open_result {
        Err(_) => {}
        Ok(storage) => {
            let read_result = storage.read().await;
            assert!(
                read_result.is_err(),
                "storage opened and read unexpectedly succeeded"
            );
        }
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_dirty_roundtrip_multi_reopen_idempotent() {
    let dirty_store = create_prepopulated_store();
    let state = dirty_store.export().unwrap();
    let initial_store = create_async_test_store();
    initial_store.import(state).unwrap();

    let fixture = create_persisted_store().await;
    let baseline = export_snapshot(&initial_store);
    let reopened = persist_reopen_cycle(&initial_store, &fixture, 3).await;

    assert_eq!(baseline, export_snapshot(&reopened));
    assert!(reopened.has_key(&fixture_key_name("test-history-key-1")));
    assert!(reopened.has_key(&fixture_key_name("test-history-key-2")));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_routed_delivery_after_reopen_uses_persisted_route_metadata() {
    let topology = create_routed_dirty_topology();
    let fixture_sender = create_persisted_store().await;
    let fixture_intermediary = create_persisted_store().await;
    let fixture_receiver = create_persisted_store().await;

    let sender_baseline = export_snapshot(&topology.sender);
    let sender = persist_reopen_cycle(&topology.sender, &fixture_sender, 1).await;
    let intermediary = persist_reopen_cycle(&topology.intermediary, &fixture_intermediary, 1).await;
    let receiver = persist_reopen_cycle(&topology.receiver, &fixture_receiver, 1).await;
    assert_eq!(sender_baseline, export_snapshot(&sender));

    let mut intermediary_messages = intermediary
        .receive(&topology.intermediary_vid)
        .await
        .unwrap();
    let mut receiver_messages = receiver.receive(&topology.receiver_vid).await.unwrap();

    sender
        .send(
            &topology.sender_vid,
            &topology.receiver_vid,
            b"dirty-routed-message",
        )
        .await
        .unwrap();

    let crate::ReceivedTspMessage::ForwardRequest {
        sender: forwarded_sender,
        receiver: forwarded_receiver,
        next_hop,
        route,
        opaque_payload,
    } = intermediary_messages.next().await.unwrap().unwrap()
    else {
        panic!("intermediary did not receive routed forward request");
    };
    assert_eq!(forwarded_sender, topology.sender_vid);
    assert_eq!(forwarded_receiver, topology.intermediary_vid);
    // the exit entry names the receiver's own VID at the intermediary (spec 5.3.3)
    assert_eq!(next_hop, topology.receiver_vid);
    assert!(route.is_empty());

    let intermediary = persist_reopen_cycle(&intermediary, &fixture_intermediary, 1).await;
    intermediary
        .forward_routed_message(&next_hop, route, &opaque_payload)
        .await
        .unwrap();

    let crate::ReceivedTspMessage::GenericMessage {
        sender,
        message,
        message_type,
        ..
    } = receiver_messages.next().await.unwrap().unwrap()
    else {
        panic!("receiver did not receive forwarded routed payload");
    };

    assert_eq!(sender, topology.sender_vid);
    assert_eq!(message.iter().as_slice(), b"dirty-routed-message");
    assert_ne!(message_type.crypto_type, crate::cesr::CryptoType::Plaintext);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
#[serial_test::serial(tcp)]
async fn test_routed_failure_path_after_reopen_keeps_snapshot_stable() {
    let topology = create_routed_dirty_topology();
    let fixture_sender = create_persisted_store().await;
    let fixture_intermediary = create_persisted_store().await;

    let sender = persist_reopen_cycle(&topology.sender, &fixture_sender, 1).await;
    let intermediary = persist_reopen_cycle(&topology.intermediary, &fixture_intermediary, 1).await;

    let mut intermediary_messages = intermediary
        .receive(&topology.intermediary_vid)
        .await
        .unwrap();
    sender
        .send(
            &topology.sender_vid,
            &topology.receiver_vid,
            b"dirty-routed-message",
        )
        .await
        .unwrap();

    let crate::ReceivedTspMessage::ForwardRequest { opaque_payload, .. } =
        intermediary_messages.next().await.unwrap().unwrap()
    else {
        panic!("intermediary did not receive routed message before failure-path test");
    };

    let intermediary = persist_reopen_cycle(&intermediary, &fixture_intermediary, 1).await;
    let baseline = export_snapshot(&intermediary);
    let err = intermediary
        .forward_routed_message(
            "did:peer:missing-next-hop",
            vec![b"did:peer:tail-hop"],
            &opaque_payload,
        )
        .await
        .unwrap_err();
    assert!(matches!(err, crate::Error::UnresolvedNextHop(_)));

    let intermediary = persist_reopen_cycle(&intermediary, &fixture_intermediary, 1).await;
    assert_eq!(baseline, export_snapshot(&intermediary));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_high_entropy_dirty_store_multi_reopen_consistency() {
    let (store, seed) = create_high_entropy_dirty_store();
    let fixture = create_persisted_store().await;

    let baseline = export_snapshot(&store);
    let reopened = persist_reopen_cycle(&store, &fixture, 3).await;
    assert_eq!(baseline, export_snapshot(&reopened));

    assert_eq!(
        reopened
            .resolve_alias("high-entropy-root")
            .unwrap()
            .as_deref(),
        Some(seed.local_vid.as_str())
    );
    assert!(reopened.has_key(&fixture_key_name("high-entropy-key-00")));

    let RelationshipStatus::Bidirectional { .. } = reopened
        .get_relation_status_for_vid_pair(&seed.local_vid, &seed.bidirectional_remote_vid)
        .unwrap()
    else {
        panic!("expected bidirectional relationship missing after reopen");
    };

    let (_endpoint, sealed_message) = reopened
        .seal_message(
            &seed.local_vid,
            &seed.bidirectional_remote_vid,
            b"high-entropy-persisted-message",
        )
        .unwrap();
    assert!(!sealed_message.is_empty());
    let (_aliases, vid_rows, _keys) = export_snapshot(&reopened);
    assert!(
        vid_rows
            .iter()
            .any(|row| row.starts_with(&seed.routed_remote_vid) && row.contains('>')),
        "expected routed remote entry to retain tunnel metadata"
    );
}

/// A did:peer's direct relationship request reaches a receiver that has never
/// seen it: the envelope carries the long form, which resolves on its own.
#[test]
fn test_did_peer_introduces_itself_on_a_direct_request() {
    let a_store = crate::SecureStore::new();
    let b_store = crate::SecureStore::new();
    let a = OwnedVid::new_did_peer("tcp://127.0.0.1:1".parse().unwrap());
    let b = OwnedVid::new_did_peer("tcp://127.0.0.1:2".parse().unwrap());
    let (a_vid, b_vid) = (a.identifier().to_string(), b.identifier().to_string());
    a_store.add_verified_vid(b.vid().clone(), None).unwrap();
    a_store.add_private_vid(a, None).unwrap();
    b_store.add_private_vid(b, None).unwrap();

    let (_, mut request) = a_store
        .make_relationship_request(&a_vid, &b_vid, None)
        .unwrap();
    let crate::ReceivedTspMessage::RequestRelationship {
        sender, thread_id, ..
    } = b_store.open_message(&mut request).unwrap()
    else {
        panic!("not a relationship request");
    };
    assert_eq!(sender, a_vid, "known by the short form from here on");

    let (_, mut accept) = b_store
        .make_relationship_accept(&b_vid, &a_vid, thread_id, None)
        .unwrap();
    assert!(matches!(
        a_store.open_message(&mut accept).unwrap(),
        crate::ReceivedTspMessage::AcceptRelationship { .. }
    ));
    let (_, mut sealed) = a_store.seal_message(&a_vid, &b_vid, b"hello").unwrap();
    assert!(matches!(
        b_store.open_message(&mut sealed).unwrap(),
        crate::ReceivedTspMessage::GenericMessage { .. }
    ));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_relationship_transition_request_accept_after_reopen() {
    let (a_store, a_vid, b_store, b_vid) = setup_transition_pair();
    let fixture_a = create_persisted_store().await;
    let fixture_b = create_persisted_store().await;

    let (_endpoint, mut request_message) = a_store
        .make_relationship_request(&a_vid, &b_vid, None)
        .unwrap();

    let request_thread_id = match a_store
        .get_relation_status_for_vid_pair(&a_vid, &b_vid)
        .unwrap()
    {
        RelationshipStatus::Unidirectional {
            invite_digest: thread_id,
        } => thread_id,
        status => panic!("unexpected status after request: {status}"),
    };

    let a_store = persist_reopen_cycle(&a_store, &fixture_a, 1).await;
    let b_store = persist_reopen_cycle(&b_store, &fixture_b, 1).await;

    let crate::ReceivedTspMessage::RequestRelationship { thread_id, .. } =
        b_store.open_message(&mut request_message).unwrap()
    else {
        panic!("receiver did not decode relationship request");
    };
    assert_eq!(thread_id, request_thread_id);

    // Receiver explicitly marks the incoming request as pending relation before sending accept.
    b_store
        .set_relation_and_status_for_vid(
            &a_vid,
            RelationshipStatus::Unidirectional {
                invite_digest: thread_id,
            },
            &b_vid,
        )
        .unwrap();
    let (_endpoint, mut accept_message) = b_store
        .make_relationship_accept(&b_vid, &a_vid, thread_id, None)
        .unwrap();

    let a_store = persist_reopen_cycle(&a_store, &fixture_a, 1).await;
    let _ = persist_reopen_cycle(&b_store, &fixture_b, 1).await;

    let crate::ReceivedTspMessage::AcceptRelationship { .. } =
        a_store.open_message(&mut accept_message).unwrap()
    else {
        panic!("sender did not decode relationship accept");
    };

    let RelationshipStatus::Bidirectional {
        invite_digest: upgraded,
        ..
    } = a_store
        .get_relation_status_for_vid_pair(&a_vid, &b_vid)
        .unwrap()
    else {
        panic!("relationship was not upgraded to bidirectional");
    };
    assert_eq!(upgraded, thread_id);
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_relationship_transition_cancel_after_reopen() {
    let (store, seed) = create_dirty_store_with_transition_seed();
    let fixture = create_persisted_store().await;
    let store = persist_reopen_cycle(&store, &fixture, 1).await;

    let (_endpoint, cancel_message) = store
        .make_relationship_cancel(&seed.local_vid, &seed.remote_bidirectional_vid)
        .unwrap();
    assert!(!cancel_message.is_empty());

    let RelationshipStatus::Unrelated = store
        .get_relation_status_for_vid_pair(&seed.local_vid, &seed.remote_bidirectional_vid)
        .unwrap()
    else {
        panic!("relationship was not cancelled");
    };
    let RelationshipStatus::Unrelated = store
        .get_relation_status_for_vid_pair(&seed.local_vid, &seed.remote_unrelated_vid)
        .unwrap()
    else {
        panic!("unrelated relationship unexpectedly changed");
    };

    let store = persist_reopen_cycle(&store, &fixture, 1).await;
    let RelationshipStatus::Unrelated = store
        .get_relation_status_for_vid_pair(&seed.local_vid, &seed.remote_bidirectional_vid)
        .unwrap()
    else {
        panic!("cancelled relationship did not persist as unrelated");
    };

    let err = store
        .make_relationship_cancel(&seed.local_vid, &seed.remote_bidirectional_vid)
        .unwrap_err();
    assert!(matches!(err, crate::Error::Relationship(_)));
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_nested_relationship_transition_after_reopen() {
    let (a_store, a_vid, b_store, b_vid) = setup_transition_pair();
    let fixture_a = create_persisted_store().await;
    let fixture_b = create_persisted_store().await;

    let (_endpoint, mut request_message) = a_store
        .make_relationship_request(&a_vid, &b_vid, None)
        .unwrap();
    let thread_id = match a_store
        .get_relation_status_for_vid_pair(&a_vid, &b_vid)
        .unwrap()
    {
        RelationshipStatus::Unidirectional {
            invite_digest: thread_id,
        } => thread_id,
        _ => panic!("missing unidirectional relation before accept"),
    };
    b_store
        .set_relation_and_status_for_vid(
            &a_vid,
            RelationshipStatus::Unidirectional {
                invite_digest: thread_id,
            },
            &b_vid,
        )
        .unwrap();
    let (_endpoint, mut accept_message) = b_store
        .make_relationship_accept(&b_vid, &a_vid, thread_id, None)
        .unwrap();
    let _ = b_store.open_message(&mut request_message).unwrap();
    let _ = a_store.open_message(&mut accept_message).unwrap();

    let a_store = persist_reopen_cycle(&a_store, &fixture_a, 1).await;
    let b_store = persist_reopen_cycle(&b_store, &fixture_b, 1).await;

    let ((_endpoint, mut nested_request), nested_a_vid) = a_store
        .make_nested_relationship_request(&a_vid, &b_vid)
        .unwrap();

    let nested_thread = match a_store
        .get_relation_status_for_vid_pair(&a_vid, &b_vid)
        .unwrap()
    {
        RelationshipStatus::Bidirectional {
            outstanding_nested_requests,
            ..
        } => outstanding_nested_requests.last().unwrap().thread_id,
        _ => panic!("missing outstanding nested thread id"),
    };

    let a_store = persist_reopen_cycle(&a_store, &fixture_a, 1).await;
    let b_store = persist_reopen_cycle(&b_store, &fixture_b, 1).await;

    let crate::ReceivedTspMessage::RequestRelationship {
        thread_id,
        form,
        delivery,
        ..
    } = b_store.open_message(&mut nested_request).unwrap()
    else {
        panic!("nested relationship request was not decoded");
    };
    let ReceivedRelationshipDelivery::Nested { nested_vid } = delivery else {
        panic!("nested relationship request kind was not decoded");
    };
    assert!(matches!(form, ReceivedRelationshipForm::Direct));
    assert_eq!(nested_vid, nested_a_vid.identifier());
    assert_eq!(thread_id, nested_thread);

    let ((_endpoint, mut nested_accept), nested_b_vid) = b_store
        .make_nested_relationship_accept(&b_vid, &nested_vid, thread_id)
        .unwrap();
    let a_store = persist_reopen_cycle(&a_store, &fixture_a, 1).await;

    let crate::ReceivedTspMessage::AcceptRelationship { form, delivery, .. } =
        a_store.open_message(&mut nested_accept).unwrap()
    else {
        panic!("nested relationship accept was not decoded");
    };
    let ReceivedRelationshipDelivery::Nested {
        nested_vid: accepted_nested_vid,
    } = delivery
    else {
        panic!("nested relationship accept kind was not decoded");
    };
    assert!(matches!(form, ReceivedRelationshipForm::Direct));
    assert_eq!(accepted_nested_vid, nested_b_vid.identifier());

    let RelationshipStatus::Bidirectional {
        outstanding_nested_requests,
        ..
    } = a_store
        .get_relation_status_for_vid_pair(&a_vid, &b_vid)
        .unwrap()
    else {
        panic!("parent relation is not bidirectional after nested accept");
    };
    assert!(
        !outstanding_nested_requests
            .iter()
            .any(|pending| pending.thread_id == thread_id),
        "nested thread id was not consumed after nested accept"
    );

    let RelationshipStatus::Bidirectional { .. } = a_store
        .get_relation_status_for_vid_pair(nested_a_vid.identifier(), nested_b_vid.identifier())
        .unwrap()
    else {
        panic!("nested vid relation was not persisted as bidirectional");
    };
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_persisted_store_open_with_wrong_password_fails() {
    let fixture = create_persisted_store().await;
    let store = create_async_test_store();
    store.add_private_vid(create_test_vid(), None).unwrap();
    fixture.persist_from(&store).await;

    assert_storage_open_or_read_fails(fixture.storage_url(), b"definitely-wrong-password").await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn test_persisted_store_open_with_corrupted_file_fails() {
    let fixture = create_persisted_store().await;
    let store = create_async_test_store();
    store.add_private_vid(create_test_vid(), None).unwrap();
    fixture.persist_from(&store).await;

    corrupt_sqlite_file(fixture.sqlite_path());

    assert_storage_open_or_read_fails(fixture.storage_url(), fixture.password()).await;
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn a_key_deleted_from_the_secure_area_does_not_come_back_from_storage() {
    let store = create_async_test_store();
    let kept = store.create_key(crate::KeyType::Ed25519).unwrap();
    let retired = store.create_key(crate::KeyType::Ed25519).unwrap();
    let fixture = create_persisted_store().await;
    fixture.persist_from(&store).await;
    store.delete_key(&retired.name).unwrap();
    fixture.persist_from(&store).await;

    let reopened = fixture.reopen_into_store().await;
    assert!(reopened.has_key(&kept.name));
    assert!(
        !reopened.has_key(&retired.name),
        "the retired key came back"
    );
}

/// A remote that holds Ed25519 keys by handle, in memory: what any KMS looks like to the
/// wallet. Counts its signatures.
#[cfg(not(target_arch = "wasm32"))]
struct FakeRemote {
    keys: std::sync::Mutex<std::collections::HashMap<String, (String, ed25519_dalek::SigningKey)>>,
    signatures: std::sync::atomic::AtomicUsize,
}

#[cfg(not(target_arch = "wasm32"))]
impl FakeRemote {
    fn new() -> std::sync::Arc<Self> {
        std::sync::Arc::new(Self {
            keys: Default::default(),
            signatures: Default::default(),
        })
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl crate::SecureArea for std::sync::Arc<FakeRemote> {
    fn create_key(
        &self,
        key_type: crate::KeyType,
    ) -> Result<crate::KeyInfo, crate::SecureAreaError> {
        assert_eq!(key_type, crate::KeyType::Ed25519);
        let key = ed25519_dalek::SigningKey::generate(&mut crate::crypto::os_rng());
        let public = key.verifying_key().to_bytes().to_vec();
        let name = crate::secure_area::key_name(key_type, &public);
        // the remote's own handle, not the public key
        let handle = format!("remote/{}", self.keys.lock().unwrap().len());
        self.keys
            .lock()
            .unwrap()
            .insert(name.clone(), (handle, key));
        Ok(crate::KeyInfo { name, public })
    }
    fn delete_key(&self, alias: &str) -> Result<(), crate::SecureAreaError> {
        self.keys.lock().unwrap().remove(alias);
        Ok(())
    }
    fn public_key(&self, alias: &str) -> Result<Vec<u8>, crate::SecureAreaError> {
        self.keys
            .lock()
            .unwrap()
            .get(alias)
            .map(|(_, k)| k.verifying_key().to_bytes().to_vec())
            .ok_or_else(|| crate::SecureAreaError::UnknownKey(alias.into()))
    }
    fn key_type(&self, _: &str) -> Result<crate::KeyType, crate::SecureAreaError> {
        Ok(crate::KeyType::Ed25519)
    }
    fn sign(&self, alias: &str, data: &[u8]) -> Result<Vec<u8>, crate::SecureAreaError> {
        use ed25519_dalek::Signer;
        self.signatures
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        self.keys
            .lock()
            .unwrap()
            .get(alias)
            .map(|(_, k)| k.sign(data).to_bytes().to_vec())
            .ok_or_else(|| crate::SecureAreaError::UnknownKey(alias.into()))
    }
    fn key_agreement(
        &self,
        alias: &str,
        _: &[u8],
    ) -> Result<crate::secure_area::Secret, crate::SecureAreaError> {
        Err(crate::SecureAreaError::WrongKeyType(alias.into()))
    }
    fn kem_decapsulate(
        &self,
        alias: &str,
        _: &[u8],
    ) -> Result<crate::secure_area::Secret, crate::SecureAreaError> {
        Err(crate::SecureAreaError::WrongKeyType(alias.into()))
    }
}

#[cfg(not(target_arch = "wasm32"))]
impl crate::RemoteKeys for std::sync::Arc<FakeRemote> {
    fn handle(&self, alias: &str) -> Option<String> {
        self.keys.lock().unwrap().get(alias).map(|(h, _)| h.clone())
    }
    fn bind(
        &self,
        alias: &str,
        _: crate::KeyType,
        handle: &str,
    ) -> Result<(), crate::SecureAreaError> {
        // the key is found by its handle, whatever alias the wallet gives it
        let mut keys = self.keys.lock().unwrap();
        let found = keys
            .iter()
            .find(|(_, (h, _))| h == handle)
            .map(|(a, (h, k))| (a.clone(), h.clone(), k.clone()));
        let (old, h, k) = found.ok_or_else(|| crate::SecureAreaError::UnknownKey(alias.into()))?;
        keys.remove(&old);
        keys.insert(alias.to_string(), (h, k));
        Ok(())
    }
}

#[cfg(not(target_arch = "wasm32"))]
#[tokio::test]
async fn a_wallet_whose_signing_keys_live_remotely_reopens_and_signs_once_the_remote_is_attached() {
    use std::sync::Arc;

    let remote = FakeRemote::new();
    let store = create_async_test_store();
    store
        .secure_area()
        .attach_remote(Arc::new(remote.clone()))
        .unwrap();

    // an identity made in this wallet: its signing key remote, its encryption key here
    use crate::SecureArea as _;
    let area = store.secure_area().clone();
    let sig = area.create_key(crate::KeyType::Ed25519).unwrap();
    let enc = area.create_key(crate::KeyType::X25519).unwrap();
    let vid = crate::OwnedVid::in_area(
        crate::vid::Vid::new(
            "did:peer:test",
            "tcp://127.0.0.1:1".parse().unwrap(),
            crate::definitions::VidSignatureKeyType::Ed25519,
            sig.public.into(),
            crate::definitions::VidEncryptionKeyType::X25519,
            enc.public.into(),
        ),
        area,
    )
    .unwrap();
    store.add_private_vid(vid.clone(), None).unwrap();
    let signed = store.sign_raw("did:peer:test", b"hello").unwrap();
    assert_eq!(
        remote.signatures.load(std::sync::atomic::Ordering::SeqCst),
        1,
        "signed remotely"
    );
    let update = store.create_key(crate::KeyType::Ed25519).unwrap();
    assert_eq!(store.secure_area().remote_handles().len(), 2);

    let fixture = create_persisted_store().await;
    fixture.persist_from(&store).await;
    let reopened = fixture.reopen_into_store().await;

    // known by handle, locked until the remote is attached, then signing as before
    assert!(reopened.has_private_vid("did:peer:test").unwrap());
    assert!(matches!(
        reopened.sign_raw("did:peer:test", b"hello"),
        Err(crate::Error::Crypto(_))
    ));
    reopened
        .secure_area()
        .attach_remote(Arc::new(remote.clone()))
        .unwrap();
    let again = reopened.sign_raw("did:peer:test", b"hello").unwrap();
    assert_eq!(signed, again, "the same key, remote, signs the same");
    assert!(reopened.has_key(&update.name));
    assert!(reopened.sign_with_key(&update.name, b"x").is_ok());
}
