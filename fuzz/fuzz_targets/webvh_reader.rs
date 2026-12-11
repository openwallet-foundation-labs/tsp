#![no_main]

//! The did:webvh verifier over garbage: a log of arbitrary lines, a witness file of
//! arbitrary JSON, an identifier of arbitrary text. Errors are the expected outcome; the
//! fuzzer looks for panics.

use libfuzzer_sys::fuzz_target;
use tsp_webvh::{crypto::RustCrypto, url, verify, Policy, Reader};

fuzz_target!(|data: &[u8]| {
    let text = match std::str::from_utf8(data) {
        Ok(text) => text,
        Err(_) => return,
    };
    let _ = url::parse(text);
    let _ = url::parse(&format!("did:webvh:QmScid:{text}"));

    // the lines as a log, read entry by entry, and the whole as a witness file
    let mut lines = text.lines().filter(|l| !l.trim().is_empty());
    if let Some(first) = lines.next() {
        if let Ok(value) = serde_json::from_str::<serde_json::Value>(first) {
            if let Ok(mut reader) =
                Reader::first(RustCrypto, Policy::default(), &value, 1_900_000_000)
            {
                for line in lines {
                    let value = match serde_json::from_str::<serde_json::Value>(line) {
                        Ok(value) => value,
                        Err(_) => break,
                    };
                    if reader.apply(&value).is_err() {
                        break;
                    }
                }
                let witness = serde_json::from_str::<serde_json::Value>(text).ok();
                let _ = reader.check_witnesses(witness.as_ref(), 1);
                let _ = reader.resolution(reader.did());
            }
        }
    }
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(text) {
        let suites = Policy::default().witness_suites;
        let _ = verify::witness::signers(
            &RustCrypto,
            &value,
            "1-x",
            &["did:key:z6Mk".to_string()],
            &suites,
        );
        if let Some(object) = value.as_object() {
            let _ = verify::proof::verify_all(&RustCrypto, object, &suites);
        }
    }
});
