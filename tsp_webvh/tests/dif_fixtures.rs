//! The DIF did:webvh test suite's committed logs, resolved by every backend this crate
//! enables and compared with the baseline recorded for that backend. See
//! `tests/fixtures/dif/README.md`. Set `UPDATE_DIF_BASELINE=1` to rewrite a baseline after
//! looking at every change.

use serde_json::Value;
use std::fmt::Write as _;
use std::path::{Path, PathBuf};
use tsp_webvh::{Policy, Verifier};

const FIXTURES: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/tests/fixtures/dif");

/// One committed log: a scenario, the implementation that produced it, and its files.
struct Fixture {
    scenario: String,
    producer: String,
    log: String,
    witness: Option<String>,
    expected: Value,
}

fn fixtures() -> Vec<Fixture> {
    let mut found = Vec::new();
    let vectors = Path::new(FIXTURES).join("vectors");
    let mut scenarios: Vec<PathBuf> = std::fs::read_dir(&vectors)
        .expect("the vendored vectors")
        .map(|e| e.unwrap().path())
        .filter(|p| p.is_dir())
        .collect();
    scenarios.sort();
    for scenario in scenarios {
        let mut producers: Vec<PathBuf> = std::fs::read_dir(&scenario)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.is_dir() && p.join("did.jsonl").exists())
            .collect();
        producers.sort();
        for producer in producers {
            let read = |name: &str| std::fs::read_to_string(producer.join(name)).ok();
            let Some(expected) = read("resolutionResult.json") else {
                continue;
            };
            found.push(Fixture {
                scenario: scenario.file_name().unwrap().to_string_lossy().into_owned(),
                producer: producer.file_name().unwrap().to_string_lossy().into_owned(),
                log: read("did.jsonl").unwrap(),
                witness: read("did-witness.json"),
                expected: serde_json::from_str(&expected).expect("resolutionResult.json is JSON"),
            });
        }
    }
    found
}

/// The DID a log is for: the `id` of its first entry's document.
fn did_of(log: &str) -> Option<String> {
    let first: Value = serde_json::from_str(log.lines().next()?).ok()?;
    first["state"]["id"].as_str().map(str::to_string)
}

/// What a backend made of a fixture against what the producer expected: `PASS` (resolved
/// and the document and metadata agree, or refused as expected), `DIFF` (resolved but
/// differently), `FAIL` (refused a log the producer resolves, or the reverse), `SKIP` (a
/// URL-only scenario, whose log is empty: the DID itself is what is under test).
///
/// Producers differ in what their resolvers add or leave out, so the comparison is of what
/// the log says, not of each resolver's presentation: the implicit `#files` and `#whois`
/// services a resolver adds are set aside, a metadata field the producer leaves absent,
/// null, `{}` or `[]` is not compared, and a producer that returns no document for a
/// deactivated DID agrees with one that returns it with `deactivated: true`.
async fn outcome<V: Verifier>(v: &V, f: &Fixture) -> String {
    if f.log.trim().is_empty() {
        return "SKIP url-only".into();
    }
    let Some(did) = did_of(&f.log) else {
        return "FAIL no DID in the first entry".into();
    };
    let theirs = &f.expected["didDocumentMetadata"];
    let expected_refusal = f.expected["didDocument"].is_null() && theirs["deactivated"] != true;
    match v
        .verify(&did, &f.log, f.witness.as_deref(), &Policy::default())
        .await
    {
        // the reason is not recorded: its wording changes, the outcome must not
        Err(_) if expected_refusal => "PASS refused".into(),
        Err(e) => format!("FAIL refused: {}", first_line(&e.to_string())),
        Ok(_) if expected_refusal => {
            format!(
                "FAIL resolved; expected {}",
                f.expected["didResolutionMetadata"]["error"]
            )
        }
        Ok(r) => {
            let mut diffs = Vec::new();
            if !f.expected["didDocument"].is_null()
                && without_implicit_services(&r.document)
                    != without_implicit_services(&f.expected["didDocument"])
            {
                diffs.push("document");
            }
            let ours = serde_json::to_value(&r.metadata).unwrap();
            for field in [
                "versionId",
                "versionNumber",
                "versionTime",
                "created",
                "updated",
                "scid",
                "portable",
                "deactivated",
                "witness",
                "watchers",
            ] {
                let given = &theirs[field];
                let absent = given.is_null()
                    || given.as_object().is_some_and(|o| o.is_empty())
                    || given.as_array().is_some_and(|a| a.is_empty());
                if !absent && ours[field] != *given {
                    diffs.push(field);
                }
            }
            if diffs.is_empty() {
                "PASS".into()
            } else {
                format!("DIFF {}", diffs.join(","))
            }
        }
    }
}

/// The document without the services a resolver adds on its own (`#files`, `#whois`), so
/// that what the log says is compared and not what each resolver presents.
fn without_implicit_services(document: &Value) -> Value {
    let mut d = document.clone();
    if let Some(services) = d.get_mut("service").and_then(Value::as_array_mut) {
        services.retain(|s| {
            !s["id"]
                .as_str()
                .is_some_and(|id| id.ends_with("#files") || id.ends_with("#whois"))
        });
        if services.is_empty() {
            d.as_object_mut().unwrap().remove("service");
        }
    }
    d
}

fn first_line(s: &str) -> &str {
    s.lines().next().unwrap_or("").trim()
}

async fn run<V: Verifier>(v: &V, backend: &str) {
    let mut report = String::new();
    for f in fixtures() {
        let _ = writeln!(
            report,
            "{}/{}: {}",
            f.scenario,
            f.producer,
            outcome(v, &f).await
        );
    }
    let baseline = Path::new(FIXTURES).join(format!("baseline-{backend}.txt"));
    if std::env::var_os("UPDATE_DIF_BASELINE").is_some() {
        std::fs::write(&baseline, &report).unwrap();
        println!("baseline written to {}", baseline.display());
        return;
    }
    let recorded = std::fs::read_to_string(&baseline).unwrap_or_else(|_| {
        panic!(
            "no baseline at {}; run with UPDATE_DIF_BASELINE=1",
            baseline.display()
        )
    });
    if recorded != report {
        let changed: Vec<String> = recorded
            .lines()
            .zip(report.lines())
            .filter(|(a, b)| a != b)
            .map(|(a, b)| format!("  was: {a}\n  now: {b}"))
            .collect();
        panic!(
            "the {backend} backend's outcomes on the DIF fixtures changed:\n{}\n(a change is a finding; rerun with UPDATE_DIF_BASELINE=1 once it is understood)",
            changed.join("\n")
        );
    }
}

#[cfg(feature = "backend-didwebvh-rs")]
#[tokio::test]
async fn the_affinidi_backend_matches_its_dif_baseline() {
    run(&tsp_webvh::AffinidiVerifier, "didwebvh-rs").await;
}

#[cfg(feature = "backend-native")]
#[tokio::test]
async fn the_native_verifier_matches_its_dif_baseline() {
    run(&tsp_webvh::NativeVerifier::new(), "native").await;
}

/// The URL scenarios: `resolve-did` steps in the scripts give a DID and either the
/// `did.jsonl` URL it must map to or `invalidDid`. These test the crate's `url` module,
/// which every backend shares, so they run once.
#[test]
fn the_url_scenarios_pass() {
    let vectors = Path::new(FIXTURES).join("vectors");
    let mut checked = 0;
    for scenario in std::fs::read_dir(&vectors).unwrap() {
        let scenario = scenario.unwrap().path();
        let Ok(script) = std::fs::read_to_string(scenario.join("script.yaml")) else {
            continue;
        };
        let name = scenario.file_name().unwrap().to_string_lossy().into_owned();
        // a minimal reading of the script: each `- op: resolve-did` step's `did` and its
        // `expectFetchUrl` or `expectError`
        let mut did: Option<String> = None;
        let yaml_value = |line: &str, key: &str| -> Option<String> {
            line.trim()
                .strip_prefix(key)
                .map(|v| v.trim().trim_matches('"').to_string())
        };
        for line in script.lines() {
            if let Some(d) = yaml_value(line, "did:") {
                did = Some(d);
            } else if let Some(expected) = yaml_value(line, "expectFetchUrl:") {
                let d = did.take().expect("a did before expectFetchUrl");
                let got = tsp_webvh::url::served_urls(&d)
                    .unwrap_or_else(|e| panic!("{name}: {d} refused: {e}"))
                    .log
                    .to_string();
                assert_eq!(got, expected, "{name}: {d}");
                checked += 1;
            } else if let Some(error) = yaml_value(line, "expectError:") {
                let Some(d) = did.take() else { continue };
                if error == "invalidDid" {
                    assert!(
                        matches!(
                            tsp_webvh::url::served_urls(&d),
                            Err(tsp_webvh::Error::InvalidDid(_))
                        ),
                        "{name}: {d} should be refused as an invalid DID"
                    );
                    checked += 1;
                }
            }
        }
    }
    assert!(checked >= 20, "only {checked} URL steps found");
}

/// Over AWS-LC the native verifier's outcomes are the native baseline's: the cryptography
/// changes nothing a fixture can see.
#[cfg(all(feature = "backend-native", feature = "crypto-aws-lc-rs"))]
#[tokio::test]
async fn the_native_verifier_over_aws_lc_matches_the_native_baseline() {
    run(
        &tsp_webvh::NativeVerifier::with_crypto(tsp_webvh::crypto::AwsLcCrypto),
        "native",
    )
    .await;
}
