# tsp_webvh

`did:webvh` behind one interface. The crate builds and signs log entries for a controller,
whose keys stay in its own secure area and are asked only for signatures, and verifies logs
for a resolver, through the `Verifier` trait. Two implementations stand behind that trait:
the SDK's own verifier (to come) and Affinidi's `didwebvh-rs` (feature `backend-didwebvh-rs`,
on by default). Below both, the `crypto` module is the one place a hash or a signature check
is computed, so the cryptography can be swapped on its own.

Nothing here is specific to TSP: the SDK's `did:webvh` glue (fetching the served files,
mapping a VID to a DID document, the wallet's keys) lives in `tsp_sdk`. The design and its
status are in `specs/PQ_VID_HANDOFF.md`, section 18, beside this repository.
