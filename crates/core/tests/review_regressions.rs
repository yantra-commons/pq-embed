//! Regression tests for security review findings (docs/security/review-2026-12.md).
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use pq_embed_core::data::{Dataset, parse_benchmark_file};
use pq_embed_core::detect::{
    Confidence, DetectInput, ErrorKind, Platform, Scheme, detect_boot_scheme,
};
use pq_embed_core::fit::{Candidate, FitInput, fit_check};
use pq_embed_core::ingest::{parse_lines, to_entries, write_measured};
use pq_embed_core::report::{ReportInput, migration_report};
use std::path::PathBuf;

fn tmpdir(tag: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("pq-reg-{tag}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn fx(p: &str) -> PathBuf {
    common::repo_root().join("tests/fixtures").join(p)
}

/// Security #4: a PQ flag in sdkconfig is not a PQ signature when the image has none.
#[test]
fn esp_config_pq_flag_without_block_is_not_reported() {
    let d = tmpdir("esp-pqflag");
    std::fs::write(
        d.join("sdkconfig"),
        "CONFIG_IDF_TARGET=\"esp32c6\"\nCONFIG_SECURE_BOOT_V2_ENABLED=y\nCONFIG_SECURE_SIGNED_APPS_RSA_SCHEME=y\nCONFIG_PQC_SECURE_BOOT_ENABLED=y\n",
    )
    .unwrap();
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(d.clone()),
        image_path: Some(fx("esp/esp32c6_sbv2_rsa3072.bin")),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&d).ok();
    assert!(out.pq_signatures.is_empty());
    assert!(out.warnings.iter().any(|w| w.contains("no esp-pqc block")));
    assert_eq!(out.chain[1].scheme, Scheme::Rsa3072);
}

/// Edge #7: an empty or garbage sdkconfig is not ESP-IDF evidence.
#[test]
fn empty_sdkconfig_is_not_esp_idf() {
    let d = tmpdir("empty-sdk");
    std::fs::write(d.join("sdkconfig"), "").unwrap();
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(d.clone()),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&d).ok();
    assert_eq!(out.platform, Platform::Unknown);
    assert_eq!(out.confidence, Confidence::Low);
}

/// Security #13: with secure boot off, the chain does not claim ROM verification.
#[test]
fn unsigned_esp_chain_does_not_claim_rom_verification() {
    let out = detect_boot_scheme(&DetectInput {
        image_path: Some(fx("esp/esp32c6_unsigned.bin")),
        ..Default::default()
    })
    .unwrap();
    let v = serde_json::to_value(&out.chain[0]).unwrap();
    assert_eq!(v["verified_by"], "unknown");
    assert_eq!(v["mutable"], "unknown");
}

/// Edge #6: a wolfBoot image cut short is flagged, not trusted.
#[test]
fn truncated_wolfboot_image_is_flagged() {
    let d = tmpdir("wb-trunc");
    let mut data = std::fs::read(fx("wolfboot/hybrid_mldsa65_ecc256_v1_signed.bin")).unwrap();
    data.truncate(data.len() - 4096);
    let p = d.join("cut.bin");
    std::fs::write(&p, &data).unwrap();
    let out = detect_boot_scheme(&DetectInput {
        image_path: Some(p),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&d).ok();
    assert_eq!(out.confidence, Confidence::Low);
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("probably truncated"))
    );
}

/// Edge #14: a protected TLV area smaller than its header is rejected precisely.
#[test]
fn mcuboot_tiny_protected_area_is_out_of_bounds() {
    let mut d = std::fs::read(fx("mcuboot/signed_ecdsa-p256.bin")).unwrap();
    d[10..12].copy_from_slice(&2u16.to_le_bytes());
    let tlv = 0x20 + 0x800;
    d[tlv..tlv + 2].copy_from_slice(&0x6908u16.to_le_bytes());
    d[tlv + 2..tlv + 4].copy_from_slice(&2u16.to_le_bytes());
    let err = pq_embed_core::detect::mcuboot::parse_image(&d).unwrap_err();
    assert_eq!(err.kind, ErrorKind::OutOfBounds, "{err}");
}

/// Edge #1: lifetimes beyond 50 years are rejected, not wrapped.
#[test]
fn report_rejects_huge_lifetime() {
    let ds = Dataset::embedded().unwrap();
    let r = migration_report(
        &ds,
        &ReportInput {
            project_dir: fx("esp/project_rsa"),
            image_path: None,
            target_profile: "esp32-c6".into(),
            device_lifetime_years: u32::MAX,
            deployment_year: Some(2026),
            deprecate_year: None,
            disallow_year: None,
            confine_to: None,
        },
        2026,
    );
    assert!(r.is_err());
}

/// Edge #8, #9: clock above the profile maximum is rejected; duplicate candidates collapse.
#[test]
fn fit_clock_cap_and_dedup() {
    let ds = Dataset::embedded().unwrap();
    let mk = |clock, schemes| FitInput {
        target_profile: "esp32-c6".into(),
        candidate_schemes: schemes,
        verify_clock_hz: clock,
        budgets: None,
    };
    assert!(fit_check(&ds, &mk(Some(u64::MAX), None)).is_err());
    let out = fit_check(
        &ds,
        &mk(None, Some(vec![Candidate::MlDsa65, Candidate::MlDsa65])),
    )
    .unwrap();
    assert_eq!(out.results.len(), 1);
}

/// Edge #3, #12: absurd values and malformed URLs never enter the dataset.
#[test]
fn absurd_values_and_bad_urls_are_rejected() {
    let base = |value: f64, url: &str| {
        serde_json::json!({"schema_version":1,"source_id":"t","description":"t","entries":[{
            "id":"t.x","scheme":"ml-dsa-65","implementation":"x","portable":true,
            "metric":"verify_cycles","value":value,"unit":"cycles","stat":"single","scope":"full",
            "kind":"published","platform":{"core_family":"cortex-m4","chip":null,"board":null,"clock_hz":null,"toolchain":null},
            "source":{"url":url}}]})
        .to_string()
    };
    assert!(parse_benchmark_file("t", &base(1e308, "https://example.invalid/a")).is_err());
    assert!(parse_benchmark_file("t", &base(10.0, "http://x y z")).is_err());
    assert!(parse_benchmark_file("t", &base(10.0, "https:///nohost")).is_err());
    assert!(parse_benchmark_file("t", &base(10.0, "https://example.invalid/a")).is_ok());
}

const LINE: &str = r#"{"pq_embed_harness":1,"scheme":"ml-dsa-65","implementation":"x","chip":"ESP32-C6","board":null,"clock_hz":160000000,"iterations":1,"verify_cycles_mean":5,"verify_stack_bytes":6,"verify_code_bytes":null,"toolchain":null}"#;

/// Edge #4 / security #15: duplicate lines in one batch are an error, ids carry full Hz.
#[test]
fn ingest_rejects_duplicates_in_batch() {
    let ds = Dataset::embedded().unwrap();
    let recs = parse_lines(&format!("{LINE}\n{LINE}\n")).unwrap();
    assert!(to_entries(&ds, &recs, "https://example.invalid/x", None, "2026").is_err());
    let recs = parse_lines(LINE).unwrap();
    let e = to_entries(&ds, &recs, "https://example.invalid/x", None, "2026").unwrap();
    assert!(e[0].id.contains(".160000000hz."));
}

/// Security #5: ingest validates the whole overlay, so a conflict with another overlay file
/// is refused before anything is written.
#[test]
fn ingest_checks_full_overlay_before_writing() {
    let d = tmpdir("ingest-overlay");
    let ds = Dataset::embedded().unwrap();
    let entries = to_entries(
        &ds,
        &parse_lines(LINE).unwrap(),
        "https://example.invalid/x",
        None,
        "2026",
    )
    .unwrap();
    std::fs::create_dir_all(d.join("benchmarks")).unwrap();
    let other = serde_json::json!({"schema_version":1,"source_id":"other","description":"d","entries":[entries[0]]});
    std::fs::write(d.join("benchmarks/other.json"), other.to_string()).unwrap();
    let err = write_measured(&d, entries);
    let measured_exists = d.join("benchmarks/measured.json").exists();
    let leftovers: Vec<_> = std::fs::read_dir(d.join("benchmarks"))
        .unwrap()
        .filter_map(Result::ok)
        .map(|e| e.file_name().to_string_lossy().into_owned())
        .filter(|n| n.ends_with(".tmp"))
        .collect();
    std::fs::remove_dir_all(&d).ok();
    assert!(err.is_err());
    assert!(!measured_exists);
    assert!(leftovers.is_empty());
    assert!(!d.join(".pq-embed-ingest-check").exists());
}

/// Edge #5: a missing data directory is an error, not silently ignored.
#[test]
fn missing_overlay_dir_is_an_error() {
    assert!(
        Dataset::with_overlay(&std::env::temp_dir().join("pq-embed-does-not-exist-xyz")).is_err()
    );
}

/// Security #1: with confinement, a config symlinked outside the root is not read.
#[cfg(unix)]
#[test]
fn confined_config_symlink_escape_is_refused() {
    let root = tmpdir("confine");
    let outside = tmpdir("confine-outside");
    std::fs::write(outside.join("secret"), "SIGN=TOPSECRET\n").unwrap();
    std::fs::create_dir_all(root.join("proj")).unwrap();
    std::os::unix::fs::symlink(outside.join("secret"), root.join("proj/.config")).unwrap();
    let r = detect_boot_scheme(&DetectInput {
        project_dir: Some(root.join("proj")),
        confine_to: Some(root.canonicalize().unwrap()),
        ..Default::default()
    });
    std::fs::remove_dir_all(&root).ok();
    std::fs::remove_dir_all(&outside).ok();
    let err = r.unwrap_err();
    assert!(err.message.contains("outside the allowed root"), "{err}");
}
