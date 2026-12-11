const assert = require('assert');

const tsp = require('./tsp');
const {
    Store,
    OwnedVid,
    CryptoType,
    SignatureType,
    RelationshipForm,
    RelationshipDelivery,
    GenericMessage,
    RequestRelationship,
    AcceptRelationship,
    CancelRelationship,
    ForwardRequest,
} = tsp;

function new_vid() {
    return OwnedVid.new_did_peer("tcp://127.0.0.1:1337");
}

function establishOuterRelationship(store, alice, bob) {
    let { sealed } = store.make_relationship_request(alice.identifier(), bob.identifier(), null);
    let received = store.open_message(sealed);

    if (received instanceof RequestRelationship) {
        assert.strictEqual(received.sender, alice.identifier());
        assert.strictEqual(received.receiver, bob.identifier());
    } else {
        assert.fail(`Unexpected message type: ${received}`);
    }

    ({ sealed } = store.make_relationship_accept(bob.identifier(), alice.identifier(), received.thread_id, null));
    received = store.open_message(sealed);

    if (received instanceof AcceptRelationship) {
        assert.strictEqual(received.sender, bob.identifier());
        assert.strictEqual(received.receiver, alice.identifier());
    } else {
        assert.fail(`Unexpected message type: ${received}`);
    }
}

describe('tsp node tests', function() {
    it("open and seal", function() {
        let store = new Store();

        let alice = new_vid();
        let bob = new_vid();

        let alice_identifier = alice.identifier();
        let bob_identifier = bob.identifier();

        store.add_private_vid(alice);
        store.add_private_vid(bob);

        // an application message is only accepted inside a relationship, and a
        // sender forms one with its first message (spec 3.6, 7.2.2)
        let { sealed: request } = store.make_relationship_request(alice_identifier, bob_identifier, null);
        store.open_message(request);

        let message = "hello world";

        let { url, sealed } = store.seal_message(alice_identifier, bob_identifier, message);

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        let received = store.open_message(sealed);

        if (received instanceof GenericMessage) {
            const { sender, message: messageBytes, crypto_type, signature_type } = received;
            assert.strictEqual(sender, alice_identifier, "Sender does not match Alice's identifier");
            let receivedMessage = String.fromCharCode.apply(null, messageBytes);
            assert.strictEqual(receivedMessage, message, "Received message does not match");
            assert.notStrictEqual(crypto_type, CryptoType.Plaintext, "Crypto type should not be Plaintext");
            assert.notStrictEqual(signature_type, SignatureType.NoSignature, "Signature type should not be NoSignature");
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }
    });

    it("post-quantum vids need no build flag", function() {
        // key types are chosen per VID; each direction takes its KEM from the
        // receiver and its signature from the sender
        let store = new Store();

        let pq = OwnedVid.new_did_peer_with_key_types("tcp://127.0.0.1:1337", "MlDsa65", "MlKem768X25519");
        let classical = new_vid();
        store.add_private_vid(pq);
        store.add_private_vid(classical);

        assert.throws(() => OwnedVid.new_did_peer_with_key_types("tcp://127.0.0.1:1337", "Rsa", "X25519"));

        let { sealed: request } = store.make_relationship_request(pq.identifier(), classical.identifier(), null);
        store.open_message(request);

        for (const [sender, receiver, signature] of [
            [pq, classical, SignatureType.MlDsa65],
            [classical, pq, SignatureType.Ed25519],
        ]) {
            let { sealed } = store.seal_message(sender.identifier(), receiver.identifier(), "across the suites");
            let received = store.open_message(sealed);

            if (received instanceof GenericMessage) {
                assert.strictEqual(received.sender, sender.identifier());
                assert.strictEqual(String.fromCharCode.apply(null, received.message), "across the suites");
                assert.strictEqual(received.crypto_type, CryptoType.HpkeBase);
                assert.strictEqual(received.signature_type, signature);
            } else {
                assert.fail(`Unexpected message type: ${received}`);
            }
        }
    });

    it("relationship accept", function() {
        let store = new Store();
        let alice = new_vid();
        let bob = new_vid();

        store.add_private_vid(alice);
        store.add_private_vid(bob);

        // Alice wants to establish a relationship
        let { url, sealed } = store.make_relationship_request(alice.identifier(), bob.identifier(), null);

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        let received = store.open_message(sealed);

        if (received instanceof RequestRelationship) {
            const { sender, thread_id } = received;
            assert.strictEqual(sender, alice.identifier());
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }

        // Bob accepts the relationship
        ({ url, sealed } = store.make_relationship_accept(bob.identifier(), alice.identifier(), received.thread_id, null));

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        received = store.open_message(sealed);

        if (received instanceof AcceptRelationship) {
            const { sender } = received;
            assert.strictEqual(sender, bob.identifier());
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }
    });

    it("parallel relationship accept", function() {
        let store = new Store();
        let alice = new_vid();
        let bob = new_vid();
        let aliceParallel = new_vid();
        let bobParallel = new_vid();

        store.add_private_vid(alice);
        store.add_private_vid(bob);
        store.add_private_vid(aliceParallel);
        store.add_private_vid(bobParallel);
        establishOuterRelationship(store, alice, bob);

        let { url, sealed } = store.make_parallel_relationship_request(
            alice.identifier(),
            bob.identifier(),
            aliceParallel.identifier(),
        );

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        let received = store.open_message(sealed);

        if (received instanceof RequestRelationship) {
            assert.strictEqual(received.sender, alice.identifier());
            assert.strictEqual(received.receiver, bob.identifier());
            assert.strictEqual(received.form, RelationshipForm.Parallel);
            assert.strictEqual(received.delivery, RelationshipDelivery.Direct);
            assert.strictEqual(received.nested_vid, null);
            assert.strictEqual(received.new_vid, aliceParallel.identifier());
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }

        const requestThreadId = received.thread_id;

        ({ url, sealed } = store.make_parallel_relationship_accept(
            bobParallel.identifier(),
            aliceParallel.identifier(),
            requestThreadId,
        ));

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        received = store.open_message(sealed);

        if (received instanceof AcceptRelationship) {
            // the accept travels the new relationship, so bob's new VID is the
            // sender rather than a payload field
            assert.strictEqual(received.sender, bobParallel.identifier());
            assert.strictEqual(received.receiver, aliceParallel.identifier());
            assert.deepStrictEqual(received.thread_id, requestThreadId);
            assert.strictEqual(received.form, RelationshipForm.Direct);
            assert.strictEqual(received.delivery, RelationshipDelivery.Direct);
            assert.strictEqual(received.nested_vid, null);
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }
    });

    it("relationship cancel", function() {
        let store = new Store();
        let alice = new_vid();
        let bob = new_vid();

        store.add_private_vid(alice);
        store.add_private_vid(bob);

        // Alice wants to establish a relationship
        let { url, sealed } = store.make_relationship_request(alice.identifier(), bob.identifier(), null);

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        let received = store.open_message(sealed);

        if (received instanceof RequestRelationship) {
            const { sender, thread_id } = received;
            assert.strictEqual(sender, alice.identifier());
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }

        // Bob accepts the relationship
        ({ url, sealed } = store.make_relationship_accept(bob.identifier(), alice.identifier(), received.thread_id, null));

        assert.strictEqual(url, "tcp://127.0.0.1:1337");

        received = store.open_message(sealed);

        if (received instanceof AcceptRelationship) {
            const { sender } = received;
            assert.strictEqual(sender, bob.identifier());
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }

        // now bob cancels the relation
        ({ url, sealed } = store.make_relationship_cancel(bob.identifier(), alice.identifier()));

        assert.strictEqual(url, "tcp://127.0.0.1:1337");
        received = store.open_message(sealed);

        if (received instanceof CancelRelationship ) {
            const { sender, thread_id } = received;
            assert.strictEqual(sender, bob.identifier());

            // the cancellation can be replied to, echoing its digest
            ({ url, sealed } = store.make_relationship_cancel_reply(
                alice.identifier(), bob.identifier(), thread_id));
            assert.strictEqual(url, "tcp://127.0.0.1:1337");
        } else {
            assert.fail(`Unexpected message type: ${received}`);
        }
    });

    // Doesn't for right now, but does not have a priority to be fixed
    it.skip("routed", function() {
        // Create stores and identities
        let a_store = new Store();
        let b_store = new Store();
        let c_store = new Store();
        let d_store = new Store();

        let nette_a = new_vid();
        let sneaky_a = new_vid();

        let b = new_vid();

        let mailbox_c = new_vid();
        let c = new_vid();

        let sneaky_d = new_vid();
        let nette_d = new_vid();

        // Add identities to stores
        a_store.add_private_vid(nette_a);
        a_store.add_private_vid(sneaky_a);
        b_store.add_private_vid(b);
        c_store.add_private_vid(mailbox_c);
        c_store.add_private_vid(c);
        d_store.add_private_vid(sneaky_d);
        d_store.add_private_vid(nette_d);

        // Set verified relations
        a_store.add_private_vid(b);
        a_store.add_private_vid(sneaky_d);
        b_store.add_private_vid(nette_a);
        b_store.add_private_vid(c);
        c_store.add_private_vid(b);
        c_store.add_private_vid(nette_d);
        d_store.add_private_vid(sneaky_a);
        d_store.add_private_vid(mailbox_c);

        // Set relations and routes
        a_store.make_relationship_request(nette_a.identifier(), b.identifier());
        a_store.make_relationship_request(sneaky_a.identifier(), sneaky_d.identifier());
        // the exit entry is the destination's own VID at its intermediary
        a_store.set_route_for_vid(sneaky_d.identifier(), [b.identifier(), c.identifier(), nette_d.identifier()]);

        b_store.make_relationship_request(b.identifier(), c.identifier());

        c_store.make_relationship_request(mailbox_c.identifier(), nette_d.identifier());

        // the destination has an endpoint-to-endpoint relationship with the source
        d_store.make_relationship_request(sneaky_d.identifier(), sneaky_a.identifier());

        // Prepare a message to be sent from a_store
        let hello_world = "hello world";

        // Seal the message from a_store
        let { url, sealed } = a_store.seal_message(sneaky_a.identifier(), sneaky_d.identifier(), Buffer.from(hello_world));

        // Open the sealed message in b_store
        let received = b_store.open_message(sealed);

        // Check the received message in b_store
        if (received instanceof ForwardRequest) {
            const { sender, next_hop, route, opaque_payload } = received;
            assert.strictEqual(sender, nette_a.identifier());

            // Forward the routed message from b_store to c_store
            let { url, sealed } = b_store.forward_routed_message(next_hop, route.map(s => Buffer.from(s)), opaque_payload);

            // Open the sealed message in c_store
            received = c_store.open_message(sealed);

            // Check the received message in c_store
            if (received instanceof ForwardRequest) {
                const { sender, next_hop, route, opaque_payload } = received;
                assert.strictEqual(sender, b.identifier());

                // Forward the routed message from c_store to d_store
                let { url, sealed } = c_store.forward_routed_message(next_hop, route.map(s => Buffer.from(s)), opaque_payload);

                // Open the sealed message in d_store
                received = d_store.open_message(sealed);

                // Check the final received message in d_store
                if (received instanceof GenericMessage) {
                    const { sender, message: messageBytes, crypto_type, signature_type } = received;
                    assert.strictEqual(sender, sneaky_a.identifier());
                    message = String.fromCharCode.apply(null, messageBytes);
                    assert.strictEqual(message, hello_world, "Received message does not match");
                    assert.notStrictEqual(crypto_type, CryptoType.Plaintext, "Crypto type should not be Plaintext");
                    assert.notStrictEqual(signature_type, SignatureType.NoSignature, "Signature type should not be NoSignature");
                } else {
                    assert.fail(`Unexpected message type in d_store: ${received.type}`);
                }
            } else {
                assert.fail(`Unexpected message type in c_store: ${received.type}`);
            }
        } else {
            assert.fail(`Unexpected message type in b_store: ${received.type}`);
        }
    });

    it("nested automatic", function() {
        // Create stores and VIDs
        let a_store = new Store();
        let b_store = new Store();

        let a = new_vid();
        let b = new_vid();

        // Add private and verified VIDs
        a_store.add_private_vid(a);
        b_store.add_private_vid(b);

        a_store.add_private_vid(b);
        b_store.add_private_vid(a);

        // Make relationship request from 'a' to 'b'
        let {url, sealed} = a_store.make_relationship_request(a.identifier(), b.identifier(), null);
        let received = b_store.open_message(sealed);

        // Pattern match for RequestRelationship in received message
        if (received instanceof RequestRelationship) {
            let { thread_id } = received;

            // Make relationship accept from 'b' to 'a'
            ({url, sealed} = b_store.make_relationship_accept(b.identifier(), a.identifier(), thread_id, null));
            received = a_store.open_message(sealed);

            // Pattern match for AcceptRelationship in received message
            if (received instanceof AcceptRelationship) {
                // Make nested relationship request from 'a' to 'b'
                ({url, sealed} = a_store.make_nested_relationship_request(a.identifier(), b.identifier()));
                let received_1 = b_store.open_message(sealed);

                // Pattern match for RequestRelationship with nested_vid in received message
                if (received_1 instanceof RequestRelationship) {
                    let { nested_vid: nested_vid_1, thread_id: thread_id_1 } = received_1;

                    // Make nested relationship accept from 'b' with nested_vid_1 to 'a'
                    ({url, sealed} = b_store.make_nested_relationship_accept(b.identifier(), nested_vid_1, thread_id_1));
                    let received_2 = a_store.open_message(sealed);

                    // Pattern match for AcceptRelationship with nested_vid in received message
                    if (received_2 instanceof AcceptRelationship) {
                        let { nested_vid: nested_vid_2 } = received_2;

                        // Seal and open a message from 'a' to 'b'
                        let hello_world = "hello world";
                        ({ url: _, sealed: sealed_hello_world } = a_store.seal_message(
                            nested_vid_1,
                            nested_vid_2,
                            hello_world,
                        ));

                        let received_3 = b_store.open_message(sealed_hello_world);

                        // Pattern match for GenericMessage in received message
                        if (received_3 instanceof GenericMessage) {
                            let { sender, message: messageBytes, crypto_type, signature_type } = received_3;

                            // Assertions for GenericMessage
                            assert.strictEqual(sender, nested_vid_1);
                            message = String.fromCharCode.apply(null, messageBytes);
                            assert.strictEqual(message, hello_world, "Received message does not match");
                            assert.notStrictEqual(crypto_type, CryptoType.Plaintext, "Crypto type should not be Plaintext");
                            assert.notStrictEqual(signature_type, SignatureType.NoSignature, "Signature type should not be NoSignature");
                        } else {
                            throw new Error("Unexpected message type");
                        }
                    } else {
                        throw new Error("Expected AcceptRelationship with nested_vid in received message");
                    }
                } else {
                    throw new Error("Expected RequestRelationship with nested_vid in received message");
                }
            } else {
                throw new Error("Expected AcceptRelationship in received message");
            }
        } else {
            throw new Error("Expected RequestRelationship in received message");
        }
    });
});
