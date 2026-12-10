# DIF did:webvh test-suite fixtures

The `vectors/` tree is a copy of `vectors/` from
https://github.com/decentralized-identity/didwebvh-test-suite at commit
435139032d93903859fc090cbf2ee2100a2e45ff (2026-11-04), Apache-2.0 (see `LICENSE`
beside it). Each scenario has a `script.yaml` and, per implementation that produced it, a
`did.jsonl`, an optional `did-witness.json` and the `resolutionResult.json` that
implementation expects. `tests/dif_fixtures.rs` resolves every committed log with every
backend this crate enables and compares the outcome with the committed baseline for that
backend; a change in a baseline is a finding about the backend or the fixture, to be looked
at, never silently accepted.

## Known differences in `baseline-didwebvh-rs.txt`

- `witness-update/python`, `witness-update/ts`: after an entry that changes the witness
  parameter from 2-of-2 to 1-of-1, those producers report the new set as the tip's
  `witness` metadata, while `didwebvh-rs` reports the set that was in force to verify that
  entry (witness changes take effect on the next entry). Both are readings of 1.0; the
  native verifier has to choose one and say so.
- The seven `negative-*` scenarios marked `SKIP url-only` have an empty `did.jsonl`: the
  DID string itself is what is under test, and they wait for the crate's own `url` module.
- Every producer's resolver adds the implicit `#files` and `#whois` services to the
  document it returns; this crate returns the log's `state` as written, so the comparison
  sets those services aside. Whether the crate should add them is open.

## Known differences in `baseline-native.txt`

- `witness-update/rust`: the native verifier reports the witness list as the tip's
  parameters leave it (the set that witnesses the next entry), as Python and TypeScript
  do; `didwebvh-rs` reports the set that verified the tip entry. The choice and its reason
  are in `specs/PQ_VID_HANDOFF.md`, section 18.
- The seven `negative-*` URL-only scenarios are `SKIP` here as for every backend; the
  `url` module they test is covered by `the_url_scenarios_pass`, which reads every
  `resolve-did` step of every script (the four positive URL scenarios included).
