//! fit_check engine. `fit_check_returns_unknown_when_data_missing` is a required test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use pq_embed_core::data::Dataset;
use pq_embed_core::fit::{
    Budgets, Candidate, FitError, FitInput, FitOutput, SchemeResult, fit_check,
};
use pq_embed_core::model::{NumKind, Status};

fn run(profile: &str) -> FitOutput {
    let ds = Dataset::embedded().unwrap();
    fit_check(
        &ds,
        &FitInput {
            target_profile: profile.into(),
            candidate_schemes: None,
            verify_clock_hz: None,
            budgets: None,
        },
    )
    .unwrap()
}

fn get<'a>(out: &'a FitOutput, scheme: &str) -> &'a SchemeResult {
    out.results.iter().find(|r| r.scheme == scheme).unwrap()
}

fn all_numbers(r: &SchemeResult) -> Vec<&pq_embed_core::model::Number> {
    let m = &r.metrics;
    vec![
        &m.verify_code_bytes,
        &m.verify_stack_bytes,
        &m.verify_ram_bytes,
        &m.signature_bytes,
        &m.public_key_bytes,
        &m.verify_cycles,
        &m.verify_time_ms,
    ]
}

/// Required test: with no benchmark data at all, every result and number is unknown.
#[test]
fn fit_check_returns_unknown_when_data_missing() {
    let mut ds = Dataset::embedded().unwrap();
    ds.benchmarks.clear();
    for p in ds.profiles.clone() {
        let out = fit_check(
            &ds,
            &FitInput {
                target_profile: p.id.clone(),
                candidate_schemes: None,
                verify_clock_hz: None,
                budgets: None,
            },
        )
        .unwrap();
        assert_eq!(out.results.len(), 6);
        for r in &out.results {
            assert_eq!(r.result, Status::Unknown, "{} on {}", r.scheme, p.id);
            for n in all_numbers(r) {
                assert_eq!(n.value, None, "{} on {} invented a number", r.scheme, p.id);
                assert_eq!(n.kind, NumKind::Unknown);
            }
        }
    }
}

#[test]
fn every_known_number_has_source_and_every_estimate_has_formula() {
    let ds = Dataset::embedded().unwrap();
    for p in &ds.profiles {
        let out = run(&p.id);
        for r in &out.results {
            for n in all_numbers(r) {
                if n.kind != NumKind::Unknown {
                    assert!(n.value.is_some());
                    assert!(
                        n.source.is_some(),
                        "{} {}: number without source",
                        p.id,
                        r.scheme
                    );
                    assert!(n.platform.is_some());
                } else {
                    assert!(n.value.is_none());
                }
                if n.kind == NumKind::ScaledEstimate {
                    assert!(
                        n.formula.is_some(),
                        "{} {}: estimate without formula",
                        p.id,
                        r.scheme
                    );
                }
            }
        }
    }
}

#[test]
fn stm32l4r5_ml_dsa_65_is_clock_scaled_from_pqm4() {
    let out = run("stm32l4r5");
    let r = get(&out, "ml-dsa-65");
    assert_eq!(r.implementation.as_deref(), Some("pqm4/m4f"));
    assert_eq!(r.result, Status::Pass);
    let t = &r.metrics.verify_time_ms;
    assert_eq!(t.kind, NumKind::ScaledEstimate);
    assert_eq!(t.value, Some(20.13));
    assert_eq!(
        t.formula.as_deref(),
        Some("2415782 cycles / 120000000 Hz * 1000 = 20.13 ms")
    );
    assert_eq!(
        r.metrics.verify_ram_bytes.value,
        Some(9888.0 + 1952.0 + 3309.0)
    );
    assert_eq!(r.metrics.signature_bytes.kind, NumKind::Published);
}

#[test]
fn same_chip_same_clock_is_published_not_estimated() {
    let ds = Dataset::embedded().unwrap();
    let out = fit_check(
        &ds,
        &FitInput {
            target_profile: "stm32l4r5".into(),
            candidate_schemes: Some(vec![Candidate::MlDsa44]),
            verify_clock_hz: Some(20_000_000),
            budgets: None,
        },
    )
    .unwrap();
    let r = &out.results[0];
    assert_eq!(r.metrics.verify_cycles.kind, NumKind::Published);
    assert_eq!(r.metrics.verify_time_ms.kind, NumKind::Published);
    assert_eq!(r.metrics.verify_stack_bytes.kind, NumKind::Published);
}

#[test]
fn esp32_s3_time_is_unknown_without_xtensa_data() {
    let out = run("esp32-s3");
    for scheme in [
        "ml-dsa-44",
        "ml-dsa-65",
        "ml-dsa-87",
        "slh-dsa-sha2-128s",
        "lms-sha256-h10-w8",
    ] {
        let r = get(&out, scheme);
        assert_eq!(r.metrics.verify_time_ms.kind, NumKind::Unknown, "{scheme}");
        assert_ne!(r.result, Status::Pass, "{scheme}");
    }
    // ISA-specific m4f code is never used for Xtensa.
    let r = get(&out, "ml-dsa-65");
    assert_eq!(r.implementation.as_deref(), Some("pqm4/clean"));
}

#[test]
fn rp2040_stack_carried_from_portable_code_with_formula() {
    let out = run("rp2040");
    let r = get(&out, "ml-dsa-44");
    assert_eq!(r.implementation.as_deref(), Some("pqm4/clean"));
    let s = &r.metrics.verify_stack_bytes;
    assert_eq!(s.kind, NumKind::ScaledEstimate);
    assert_eq!(
        s.formula.as_deref(),
        Some(
            "stack = 36304 bytes * 1.0 (from STM32L4R5ZI (nucleo-l4r5zi), cortex-m4, 20 MHz; portable C carried across ISA, buffers dominate stack)"
        )
    );
    assert_eq!(r.metrics.verify_code_bytes.kind, NumKind::Unknown);
    assert_eq!(r.metrics.verify_cycles.kind, NumKind::Unknown);
}

#[test]
fn esp32_c6_uses_esp_pqc_published_cycles_as_estimate() {
    let out = run("esp32-c6");
    let r = get(&out, "ml-dsa-65");
    assert_eq!(r.implementation.as_deref(), Some("esp-pqc/liboqs"));
    let t = &r.metrics.verify_time_ms;
    assert_eq!(t.kind, NumKind::ScaledEstimate);
    assert_eq!(
        t.formula.as_deref(),
        Some("3533980 cycles / 80000000 Hz * 1000 = 44.17 ms")
    );
    // Stack for this implementation is not in the dataset, so the result stays unknown.
    assert_eq!(r.result, Status::Unknown);
}

#[test]
fn esp32_h2_does_not_borrow_esp_pqc_cycles() {
    let out = run("esp32-h2");
    assert_eq!(
        get(&out, "ml-dsa-65").metrics.verify_time_ms.kind,
        NumKind::Unknown
    );
}

#[test]
fn hybrid_is_unknown_but_can_fail_on_lower_bound() {
    let out = run("stm32l4r5");
    let r = get(&out, "hybrid-ecdsa-p256-ml-dsa-65");
    assert_eq!(r.result, Status::Unknown);
    assert_eq!(r.metrics.verify_time_ms.kind, NumKind::Unknown);
    assert_eq!(r.metrics.signature_bytes.value, Some(64.0 + 3309.0));
    assert_eq!(r.metrics.public_key_bytes.value, Some(64.0 + 1952.0));

    let ds = Dataset::embedded().unwrap();
    let tight = fit_check(
        &ds,
        &FitInput {
            target_profile: "stm32l4r5".into(),
            candidate_schemes: Some(vec![Candidate::HybridEcdsaP256MlDsa65]),
            verify_clock_hz: None,
            budgets: Some(Budgets {
                ram_bytes: None,
                verify_time_ms: Some(1.0),
                code_bytes: None,
            }),
        },
    )
    .unwrap();
    assert_eq!(tight.results[0].result, Status::Fail);
}

#[test]
fn lms_has_sizes_but_unknown_performance() {
    let out = run("stm32l4r5");
    let r = get(&out, "lms-sha256-h10-w8");
    assert_eq!(r.result, Status::Unknown);
    assert_eq!(r.metrics.signature_bytes.value, Some(1456.0));
    assert_eq!(r.metrics.public_key_bytes.value, Some(60.0));
    assert_eq!(r.metrics.verify_cycles.kind, NumKind::Unknown);
    assert!(r.implementation.is_none());
}

#[test]
fn slh_dsa_is_reference_point_only() {
    let out = run("stm32l4r5");
    assert!(get(&out, "slh-dsa-sha2-128s").reference_point);
    assert!(!get(&out, "ml-dsa-65").reference_point);
}

#[test]
fn caller_budgets_and_clock_are_recorded_and_applied() {
    let ds = Dataset::embedded().unwrap();
    let out = fit_check(
        &ds,
        &FitInput {
            target_profile: "stm32l4r5".into(),
            candidate_schemes: Some(vec![Candidate::MlDsa87]),
            verify_clock_hz: Some(80_000_000),
            budgets: Some(Budgets {
                ram_bytes: Some(8 * 1024),
                verify_time_ms: Some(500.0),
                code_bytes: Some(100_000),
            }),
        },
    )
    .unwrap();
    let v = serde_json::to_value(&out).unwrap();
    assert_eq!(v["verify_clock_hz"]["origin"], "caller");
    assert!(
        v["budgets"]
            .as_array()
            .unwrap()
            .iter()
            .all(|b| b["origin"] == "caller")
    );
    let r = &out.results[0];
    // 8 KiB cannot hold ML-DSA-87 key + signature (2592 + 4627) plus any stack.
    assert_eq!(r.result, Status::Fail);
    // Code size is scheme-only, so it can never be "pass".
    let code = r
        .checks
        .iter()
        .find(|c| format!("{:?}", c.metric) == "VerifyCodeBytes")
        .unwrap();
    assert_eq!(code.status, Status::Unknown);
}

#[test]
fn default_ram_budget_is_flagged_as_upper_bound() {
    let out = run("esp32-c6");
    let v = serde_json::to_value(&out).unwrap();
    let ram = v["budgets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["metric"] == "verify_ram_bytes")
        .unwrap();
    assert_eq!(ram["origin"], "profile");
    assert!(ram["note"].as_str().unwrap().contains("upper bound"));
    let t = v["budgets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|b| b["metric"] == "verify_time_ms")
        .unwrap();
    assert_eq!(t["origin"], "policy_default");
}

#[test]
fn unknown_profile_lists_valid_ids() {
    let ds = Dataset::embedded().unwrap();
    let err = fit_check(
        &ds,
        &FitInput {
            target_profile: "esp8266".into(),
            candidate_schemes: None,
            verify_clock_hz: None,
            budgets: None,
        },
    )
    .unwrap_err();
    match err {
        FitError::UnknownProfile { valid, .. } => assert!(valid.contains("esp32-c6")),
        other => panic!("{other:?}"),
    }
}

#[test]
fn input_schema_rejects_unknown_fields_and_schemes() {
    assert!(serde_json::from_str::<FitInput>(r#"{"target_profile":"x","foo":1}"#).is_err());
    assert!(
        serde_json::from_str::<FitInput>(r#"{"target_profile":"x","candidate_schemes":["rsa"]}"#)
            .is_err()
    );
}

#[test]
fn outputs_conform_to_schema_and_snapshot() {
    let ds = Dataset::embedded().unwrap();
    for p in &ds.profiles {
        let out = run(&p.id);
        let v = serde_json::to_value(&out).unwrap();
        common::assert_conforms("tools/fit_check.output.json", &v);
        insta::assert_json_snapshot!(format!("fit_{}", p.id), v);
    }
}
