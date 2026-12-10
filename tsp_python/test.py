import json
import os
import unittest

import tsp_python as tsp


def new_vid():
    return tsp.OwnedVid.new_did_peer("tcp://127.0.0.1:1337")


class AliceBob(unittest.TestCase):
    def setUp(self):
        self.store = tsp.SecureStore(wallet_url="sqlite://test_wallet.sqlite")
        self.alice = new_vid()
        self.bob = new_vid()

        self.store.add_private_vid(self.alice)
        self.store.add_private_vid(self.bob)

    def tearDown(self):
        os.remove("test_wallet.sqlite")

    def establish_outer_relationship(self):
        _url, sealed = self.store.make_relationship_request(
            self.alice.identifier(), self.bob.identifier(), None
        )

        received = self.store.open_message(sealed)
        match received:
            case tsp.RequestRelationship(sender, receiver, thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())
            case other:
                self.fail(f"unexpected message type {other}")

        _url, sealed = self.store.make_relationship_accept(
            self.bob.identifier(), self.alice.identifier(), thread_id, None
        )

        received = self.store.open_message(sealed)
        match received:
            case tsp.AcceptRelationship(sender, receiver, _thread_id, _reply_thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.bob.identifier())
                self.assertEqual(receiver, self.alice.identifier())
            case other:
                self.fail(f"unexpected message type {other}")

    def test_open_seal(self):
        message = b"hello world"

        # an application message is only accepted inside a relationship, and a
        # sender forms one with its first message (spec 3.6, 7.2.2)
        _url, request = self.store.make_relationship_request(
            self.alice.identifier(), self.bob.identifier(), None
        )
        self.store.open_message(request)

        url, sealed = self.store.seal_message(
            self.alice.identifier(), self.bob.identifier(), message
        )

        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)

        match received:
            case tsp.GenericMessage(
                sender, receiver, received_message, crypto_type, signature_type
            ):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())
                self.assertEqual(received_message, message)
                self.assertNotEqual(crypto_type, tsp.CryptoType.Plaintext)
                self.assertNotEqual(signature_type, tsp.SignatureType.NoSignature)

            case other:
                self.fail(f"unexpected message type {other}")

    def test_post_quantum_vids_need_no_build_flag(self):
        # key types are chosen per VID; a post-quantum peer and a classical one
        # exchange messages, each direction taking its KEM from the receiver and
        # its signature from the sender
        pq = tsp.OwnedVid.new_did_peer_with_key_types(
            "tcp://127.0.0.1:1337", "MlDsa65", "MlKem768X25519"
        )
        self.store.add_private_vid(pq)
        with self.assertRaises(Exception):
            tsp.OwnedVid.new_did_peer_with_key_types(
                "tcp://127.0.0.1:1337", "Rsa", "X25519"
            )

        _url, request = self.store.make_relationship_request(
            pq.identifier(), self.alice.identifier(), None
        )
        self.store.open_message(request)

        for sender, receiver, signature in [
            (pq, self.alice, tsp.SignatureType.MlDsa65),
            (self.alice, pq, tsp.SignatureType.Ed25519),
        ]:
            _url, sealed = self.store.seal_message(
                sender.identifier(), receiver.identifier(), b"across the suites"
            )
            match self.store.open_message(sealed):
                case tsp.GenericMessage(
                    got_sender, _receiver, received_message, crypto_type, signature_type
                ):
                    self.assertEqual(got_sender, sender.identifier())
                    self.assertEqual(received_message, b"across the suites")
                    self.assertEqual(crypto_type, tsp.CryptoType.HpkeBase)
                    self.assertEqual(signature_type, signature)
                case other:
                    self.fail(f"unexpected message type {other}")

    def test_post_quantum_did_webvh(self):
        # a did:webvh whose message keys and log-signing keys are all post-quantum
        vid, history = tsp.OwnedVid.new_did_webvh_with_key_types(
            "example.com/endpoint/pq",
            "tcp://127.0.0.1:1337",
            "MlDsa65",
            "MlKem768X25519",
            "MlDsa65",
        )
        self.assertTrue(vid.identifier().startswith("did:webvh:"))
        genesis = json.loads(history)
        self.assertEqual(genesis["proof"][0]["cryptosuite"], "mldsa65-jcs-2024")
        self.assertEqual(
            genesis["state"]["verificationMethod"][0]["publicKeyJwk"]["kty"], "AKP"
        )
        with self.assertRaises(Exception):
            tsp.OwnedVid.new_did_webvh_with_key_types(
                "example.com/endpoint/pq", "tcp://127.0.0.1:1337", "Ed25519", "X25519", "Rsa"
            )

    def test_make_relationship_request(self):
        url, sealed = self.store.make_relationship_request(
            self.alice.identifier(), self.bob.identifier(), None
        )

        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)

        match received:
            case tsp.RequestRelationship(sender, receiver, _thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

    def test_make_parallel_relationship_request(self):
        alice_parallel = new_vid()
        self.store.add_private_vid(alice_parallel)
        self.establish_outer_relationship()

        url, sealed = self.store.make_parallel_relationship_request(
            self.alice.identifier(),
            self.bob.identifier(),
            alice_parallel.identifier(),
        )

        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)

        match received:
            case tsp.RequestRelationship(sender, receiver, _thread_id, form, delivery, nested_vid, parallel_vid):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())
                self.assertEqual(form, tsp.RelationshipForm.Parallel)
                self.assertEqual(delivery, tsp.RelationshipDelivery.Direct)
                self.assertIsNone(nested_vid)
                self.assertEqual(parallel_vid, alice_parallel.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

    def test_make_parallel_relationship_accept(self):
        alice_parallel = new_vid()
        bob_parallel = new_vid()
        self.store.add_private_vid(alice_parallel)
        self.store.add_private_vid(bob_parallel)
        self.establish_outer_relationship()

        _url, sealed = self.store.make_parallel_relationship_request(
            self.alice.identifier(),
            self.bob.identifier(),
            alice_parallel.identifier(),
        )

        received = self.store.open_message(sealed)
        match received:
            case tsp.RequestRelationship(sender, receiver, thread_id, form, delivery, nested_vid, parallel_vid):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())
                self.assertEqual(form, tsp.RelationshipForm.Parallel)
                self.assertEqual(delivery, tsp.RelationshipDelivery.Direct)
                self.assertIsNone(nested_vid)
                self.assertEqual(parallel_vid, alice_parallel.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        url, sealed = self.store.make_parallel_relationship_accept(
            bob_parallel.identifier(), alice_parallel.identifier(), thread_id
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)
        match received:
            case tsp.AcceptRelationship(sender, receiver, received_thread_id, _reply_thread_id, form, delivery, nested_vid, _parallel_vid):
                # the accept travels the new relationship, so bob's new VID is
                # the sender rather than a payload field
                self.assertEqual(sender, bob_parallel.identifier())
                self.assertEqual(receiver, alice_parallel.identifier())
                self.assertEqual(received_thread_id, thread_id)
                self.assertEqual(form, tsp.RelationshipForm.Direct)
                self.assertEqual(delivery, tsp.RelationshipDelivery.Direct)
                self.assertIsNone(nested_vid)

            case other:
                self.fail(f"unexpected message type {other}")

    def test_make_relationship_accept(self):
        url, sealed = self.store.make_relationship_request(
            self.alice.identifier(), self.bob.identifier(), None
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)
        match received:
            case tsp.RequestRelationship(sender, receiver, thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        url, sealed = self.store.make_relationship_accept(
            self.bob.identifier(), self.alice.identifier(), thread_id, None
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)
        match received:
            case tsp.AcceptRelationship(sender, receiver, _thread_id, _reply_thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.bob.identifier())
                self.assertEqual(receiver, self.alice.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

    def test_make_relationship_cancel(self):
        url, sealed = self.store.make_relationship_request(
            self.alice.identifier(), self.bob.identifier(), None
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)
        match received:
            case tsp.RequestRelationship(sender, receiver, thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.alice.identifier())
                self.assertEqual(receiver, self.bob.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        url, sealed = self.store.make_relationship_accept(
            self.bob.identifier(), self.alice.identifier(), thread_id, None
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)
        match received:
            case tsp.AcceptRelationship(sender, receiver, _thread_id, _reply_thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, self.bob.identifier())
                self.assertEqual(receiver, self.alice.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        url, sealed = self.store.make_relationship_cancel(
            self.bob.identifier(), self.alice.identifier()
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = self.store.open_message(sealed)
        match received:
            case tsp.CancelRelationship(sender, receiver, thread_id):
                self.assertEqual(sender, self.bob.identifier())
                self.assertEqual(receiver, self.alice.identifier())

                # the cancellation can be replied to, echoing its digest
                url, sealed = self.store.make_relationship_cancel_reply(
                    self.alice.identifier(), self.bob.identifier(), thread_id
                )
                self.assertEqual(url, "tcp://127.0.0.1:1337")

            case other:
                self.fail(f"unexpected message type {other}")

    def test_routed(self):
        a_store = tsp.SecureStore(wallet_url="sqlite://test_wallet_a.sqlite")
        b_store = tsp.SecureStore(wallet_url="sqlite://test_wallet_b.sqlite")
        c_store = tsp.SecureStore(wallet_url="sqlite://test_wallet_c.sqlite")
        d_store = tsp.SecureStore(wallet_url="sqlite://test_wallet_d.sqlite")

        nette_a = new_vid()
        sneaky_a = new_vid()

        b = new_vid()

        mailbox_c = new_vid()
        c = new_vid()

        sneaky_d = new_vid()
        nette_d = new_vid()

        a_store.add_private_vid(nette_a)
        a_store.add_private_vid(sneaky_a)
        b_store.add_private_vid(b)
        c_store.add_private_vid(mailbox_c)
        c_store.add_private_vid(c)
        d_store.add_private_vid(sneaky_d)
        d_store.add_private_vid(nette_d)

        a_store.add_verified_owned_vid(b)
        a_store.add_verified_owned_vid(sneaky_d)

        b_store.add_verified_owned_vid(nette_a)
        b_store.add_verified_owned_vid(c)

        c_store.add_verified_owned_vid(b)
        c_store.add_verified_owned_vid(nette_d)

        d_store.add_verified_owned_vid(sneaky_a)
        d_store.add_verified_owned_vid(mailbox_c)

        # relations

        a_store.make_relationship_request(nette_a.identifier(), b.identifier(), None)

        a_store.make_relationship_request(
            sneaky_a.identifier(), sneaky_d.identifier(), None
        )

        # the exit entry is the destination's own VID at its intermediary
        a_store.set_route_for_vid(
            sneaky_d.identifier(),
            [b.identifier(), c.identifier(), nette_d.identifier()],
        )

        b_store.make_relationship_request(b.identifier(), c.identifier(), None)

        c_store.make_relationship_request(
            mailbox_c.identifier(), nette_d.identifier(), None
        )

        # the destination has an endpoint-to-endpoint relationship with the source
        d_store.make_relationship_request(
            sneaky_d.identifier(), sneaky_a.identifier(), None
        )

        # that was all the setup, now let's run some things

        hello_world = b"hello world"
        _, sealed = a_store.seal_message(
            sneaky_a.identifier(), sneaky_d.identifier(), hello_world
        )
        received = b_store.open_message(sealed)

        match received:
            case tsp.ForwardRequest(sender, receiver, next_hop, route, opaque_payload):
                self.assertEqual(sender, nette_a.identifier())
                self.assertEqual(receiver, b.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        _url, sealed = b_store.forward_routed_message(next_hop, route, opaque_payload)
        received = c_store.open_message(sealed)

        match received:
            case tsp.ForwardRequest(sender, receiver, next_hop, route, opaque_payload):
                self.assertEqual(sender, b.identifier())
                self.assertEqual(receiver, c.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        _url, sealed = c_store.forward_routed_message(next_hop, route, opaque_payload)
        received = d_store.open_message(sealed)

        os.remove("test_wallet_a.sqlite")
        os.remove("test_wallet_b.sqlite")
        os.remove("test_wallet_c.sqlite")
        os.remove("test_wallet_d.sqlite")

        match received:
            case tsp.GenericMessage(
                sender,
                receiver,
                message,
                crypto_type,
                signature_type,
            ):
                self.assertEqual(sender, sneaky_a.identifier())
                self.assertEqual(receiver, sneaky_d.identifier())
                self.assertEqual(message, hello_world)
                self.assertNotEqual(crypto_type, tsp.CryptoType.Plaintext)
                self.assertNotEqual(signature_type, tsp.SignatureType.NoSignature)

            case other:
                self.fail(f"unexpected message type {other}")

    def test_nested_automatic(self):
        a_store = tsp.SecureStore(wallet_url="sqlite://test_wallet_a.sqlite")
        b_store = tsp.SecureStore(wallet_url="sqlite://test_wallet_b.sqlite")

        a = new_vid()
        b = new_vid()

        a_store.add_private_vid(a)
        b_store.add_private_vid(b)

        a_store.add_verified_owned_vid(b)
        b_store.add_verified_owned_vid(a)

        url, sealed = a_store.make_relationship_request(
            a.identifier(), b.identifier(), None
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = b_store.open_message(sealed)
        match received:
            case tsp.RequestRelationship(sender, receiver, thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, a.identifier())
                self.assertEqual(receiver, b.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        url, sealed = b_store.make_relationship_accept(
            b.identifier(), a.identifier(), thread_id, None
        )
        self.assertEqual(url, "tcp://127.0.0.1:1337")

        received = a_store.open_message(sealed)
        match received:
            case tsp.AcceptRelationship(sender, receiver, _thread_id, _reply_thread_id, _form, _delivery, _nested_vid, _new_vid):
                self.assertEqual(sender, b.identifier())
                self.assertEqual(receiver, a.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        (_url, sealed), nested_a = a_store.make_nested_relationship_request(
            a.identifier(), b.identifier()
        )

        match b_store.open_message(sealed):
            case tsp.RequestRelationship(sender, receiver, thread_id, _form, _delivery, nested_vid_1, _new_vid):
                self.assertEqual(sender, a.identifier())
                self.assertEqual(receiver, b.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        (_url, sealed), nested_b = b_store.make_nested_relationship_accept(
            b.identifier(), nested_vid_1, thread_id
        )

        match a_store.open_message(sealed):
            case tsp.AcceptRelationship(sender, receiver, _thread_id, _reply_thread_id, _form, _delivery, nested_vid_2, _new_vid):
                self.assertEqual(sender, b.identifier())

            case other:
                self.fail(f"unexpected message type {other}")

        self.assertEqual(nested_a.identifier(), nested_vid_1)
        self.assertEqual(nested_b.identifier(), nested_vid_2)
        hello_world = b"hello world"
        _url, sealed = a_store.seal_message(
            nested_a.identifier(), nested_b.identifier(), hello_world
        )

        received = b_store.open_message(sealed)

        os.remove("test_wallet_a.sqlite")
        os.remove("test_wallet_b.sqlite")

        match received:
            case tsp.GenericMessage(
                sender, receiver, received_message, crypto_type, signature_type
            ):
                self.assertEqual(sender, nested_a.identifier())
                self.assertEqual(receiver, nested_b.identifier())
                self.assertEqual(received_message, hello_world)
                self.assertNotEqual(crypto_type, tsp.CryptoType.Plaintext)
                self.assertNotEqual(signature_type, tsp.SignatureType.NoSignature)

            case other:
                self.fail(f"unexpected message type {other}")

    def test_custom_kv_store(self):
        self.assertIsNone(self.store.get_kv("test_key"))
        self.store.store_kv("test_key", b"test_value")
        self.assertEqual(self.store.get_kv("test_key"), b"test_value")
        self.store.remove_kv("test_key")
        self.assertIsNone(self.store.get_kv("test_key"))


class TestTestVectors(unittest.TestCase):
    def test_new_did_peer_from_seed(self):
        seed = bytes([0xA0 | 1] + [0] * 31)
        vid = tsp.OwnedVid.new_did_peer_from_seed("tsp://", seed)
        self.assertEqual(
            vid.identifier(),
            "did:peer:4zQmUL61Nc1F7ioiKxHNqwnJXX4srhFsKKPo6TrCmhM3dfpq",
        )
        self.assertEqual(vid.endpoint(), "tsp://")

    def test_rev3_json_vectors(self):
        import base64
        import json
        import re

        vector_file = os.path.join(
            os.path.dirname(__file__), "..", "tsp_sdk", "test_vectors", "rev3.json"
        )
        with open(vector_file, "r") as f:
            data = json.load(f)
        self.assertEqual(data["tsp_version"], "1.0")
        vectors = data["vectors"]
        self.assertGreater(len(vectors), 0)
        for v in vectors:
            with self.subTest(v["name"]):
                text = v["message"]
                raw_bytes = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
                # color_print parses the message first and raises if it is not valid TSP
                formatted = tsp.color_print(raw_bytes)
                drawn = re.findall(r"\x1b\[\d+;\d+m(.*?)\x1b\[0m", formatted)
                self.assertEqual(drawn, [s["text"] for s in v["segments"]])

    def test_color_print_rejects_invalid_message(self):
        with self.assertRaises(Exception):
            tsp.color_print(b"not a tsp message")


if __name__ == "__main__":
    unittest.main()

