# Changelog

## 0.17.0

Post-quantum VIDs, and did:webvh as a crate of its own.

- Key types are chosen per VID at creation (`--signature-key`, `--encryption-key`,
  `--update-key`; `WebvhOptions`; `new_did_peer_with_key_types`, `new_did_webvh_with_key_types`
  in Python). The `pq` build feature is gone. JWK `kty` is `AKP`; `APK` still reads.
- did:webvh logs can be signed with ML-DSA-65 (`mldsa65-jcs-2024`), witnessed by ML-DSA-65
  keys, and moved from Ed25519 to ML-DSA-65 (`update --update-key`). did:scid inherits.
- New crate `tsp_webvh` 0.1.0: building and signing entries, and verifying logs behind a `Verifier`
  trait with a `Policy` of admitted cryptosuites. Backends: the crate's own verifier
  (default), Affinidi's `didwebvh-rs` (`backend-didwebvh-rs`). Cryptography is swappable:
  RustCrypto (default), AWS-LC (`crypto-aws-lc-rs`, FIPS module with `crypto-aws-lc-rs-fips`).
  The DIF did:webvh test suite's vectors run against every backend.
- Fetching did:webvh files and watcher copies: no redirects, no proxy, timeouts, a 5 MiB cap,
  public hosts and localhost only unless `HostPolicy::AllowPrivate` (`--allow-private-hosts`).
- `didwebvh-rs` 0.1.10 to 0.9; MSRV 1.95.
- Breaking: `WebvhOptions` and `VerifyVidOptions` gained fields; struct literals need
  `..Default::default()`. The `pq` feature no longer exists.
