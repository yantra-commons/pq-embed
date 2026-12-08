//! migration_report. All tests pass an explicit deployment year so results do not depend on the clock.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use pq_embed_core::data::Dataset;
use pq_embed_core::report::{
    Backend, MigrationReport, ReportInput, RiskLevel, Severity, current_year, migration_report,
};
use std::path::PathBuf;

fn fx(p: &str) -> PathBuf {
    common::repo_root().join("tests/fixtures").join(p)
}

fn report(project: &str, image: Option<&str>, profile: &str, years: u32) -> MigrationReport {
    let ds = Dataset::embedded().unwrap();
    migration_report(
        &ds,
        &ReportInput {
            project_dir: fx(project),
            image_path: image.map(fx),
            target_profile: profile.into(),
            device_lifetime_years: years,
            deployment_year: Some(2026),
            deprecate_year: None,
            disallow_year: None,
            confine_to: None,
        },
        2026,
    )
    .unwrap()
}

#[test]
fn esp_rsa_on_c6_with_15_years_is_critical() {
    let r = report(
        "esp/project_rsa",
        Some("esp/esp32c6_sbv2_rsa3072.bin"),
        "esp32-c6",
        15,
    );
    assert_eq!(r.risk_level, RiskLevel::Critical);
    assert_eq!(r.end_of_life_year, 2041);
    assert_eq!(r.recommended_backend, Some(Backend::EspPqc));
    assert!(
        r.blockers
            .iter()
            .any(|b| b.id == "ESP-BOOTLOADER-NOT-UPDATABLE" && b.severity == Severity::Blocking)
    );
    assert!(r.blockers.iter().any(|b| b.id == "ESP-ROM-CLASSICAL"));
    assert!(r.blockers.iter().any(|b| b.id == "ESP-PQC-EVALUATION"));
    // C6 is an esp-pqc target, so no target blocker.
    assert!(!r.blockers.iter().any(|b| b.id == "ESP-PQC-TARGET"));
    // Fit on C6 is unknown for every supported scheme, so the recommendation is unconfirmed.
    assert!(!r.recommendation_confirmed);
    assert!(r.blockers.iter().any(|b| b.id == "FIT-UNCONFIRMED"));
    // Blockers are ordered by severity.
    assert!(
        r.blockers
            .windows(2)
            .all(|w| w[0].severity <= w[1].severity)
    );
}

#[test]
fn esp_s3_flags_non_target_chip() {
    let r = report("esp/project_rsa", None, "esp32-s3", 5);
    assert_eq!(r.risk_level, RiskLevel::Medium); // 2031 is after 2030 but not after 2035
    assert!(r.blockers.iter().any(|b| b.id == "ESP-PQC-TARGET"));
}

#[test]
fn esp_pqc_image_is_low_risk_with_enforcement_caveat() {
    let r = report(
        "esp/project_rsa",
        Some("esp/esp32c6_sbv2_rsa3072_pqc_mldsa65.bin"),
        "esp32-c6",
        20,
    );
    assert_eq!(r.risk_level, RiskLevel::Low);
    assert!(r.risk_reasons.iter().any(|x| x.contains("does not prove")));
    assert!(
        r.hardware_tests
            .iter()
            .any(|t| t.contains("corrupted PQ signature"))
    );
}

#[test]
fn mcuboot_on_stm32_recommends_with_blocker() {
    let r = report(
        "mcuboot/zephyr_project",
        Some("mcuboot/signed_ecdsa-p256.bin"),
        "stm32l4r5",
        10,
    );
    assert_eq!(r.recommended_backend, Some(Backend::Mcuboot));
    assert!(
        r.blockers
            .iter()
            .any(|b| b.id == "MCUBOOT-NO-PQ" && b.severity == Severity::Blocking)
    );
    // mcuboot only lists LMS (pending), which has unknown performance data.
    assert_eq!(r.recommended_scheme.as_deref(), Some("lms-sha256-h10-w8"));
    assert!(!r.recommendation_confirmed);
    assert!(r.blockers.iter().any(|b| b.id == "LMS-STATEFUL"));
    // 2026 + 10 = 2036 is past 2035, and the key is changeable only by bootloader update.
    assert_eq!(r.risk_level, RiskLevel::High);
}

#[test]
fn wolfboot_ml_dsa_is_low_risk_and_confirmed_on_stm32() {
    let r = report(
        "wolfboot/project",
        Some("wolfboot/mldsa65_v1_signed.bin"),
        "stm32l4r5",
        15,
    );
    assert_eq!(r.risk_level, RiskLevel::Low);
    assert_eq!(r.recommended_backend, Some(Backend::Wolfboot));
    // Hybrid is unknown (no ECDSA data); ML-DSA-65 passes on the pqm4 chip.
    assert_eq!(r.recommended_scheme.as_deref(), Some("ml-dsa-65"));
    assert!(r.recommendation_confirmed);
}

#[test]
fn wolfboot_small_header_is_a_blocker() {
    let dir = std::env::temp_dir().join(format!("pq-embed-wb-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(
        dir.join(".config"),
        "SIGN?=ECC256\nIMAGE_HEADER_SIZE?=256\n",
    )
    .unwrap();
    let ds = Dataset::embedded().unwrap();
    let r = migration_report(
        &ds,
        &ReportInput {
            project_dir: dir.clone(),
            image_path: None,
            target_profile: "stm32l4r5".into(),
            device_lifetime_years: 12,
            deployment_year: Some(2026),
            deprecate_year: None,
            disallow_year: None,
            confine_to: None,
        },
        2026,
    )
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(r.risk_level, RiskLevel::High);
    assert!(
        r.blockers.iter().any(|b| b.id == "WOLFBOOT-HEADER-SIZE"),
        "{:?}",
        r.blockers
    );
}

#[test]
fn short_lifetime_is_low_risk() {
    let r = report("esp/project_rsa", None, "esp32-c6", 3);
    assert_eq!(r.risk_level, RiskLevel::Low);
}

#[test]
fn configurable_years_change_the_risk() {
    let ds = Dataset::embedded().unwrap();
    let r = migration_report(
        &ds,
        &ReportInput {
            project_dir: fx("esp/project_rsa"),
            image_path: None,
            target_profile: "esp32-c6".into(),
            device_lifetime_years: 3,
            deployment_year: Some(2026),
            deprecate_year: Some(2027),
            disallow_year: Some(2028),
            confine_to: None,
        },
        2026,
    )
    .unwrap();
    assert_eq!(r.risk_level, RiskLevel::Critical);
}

#[test]
fn default_deployment_year_uses_the_clock() {
    let ds = Dataset::embedded().unwrap();
    let r = migration_report(
        &ds,
        &ReportInput {
            project_dir: fx("esp/project_rsa"),
            image_path: None,
            target_profile: "esp32-c6".into(),
            device_lifetime_years: 1,
            deployment_year: None,
            deprecate_year: None,
            disallow_year: None,
            confine_to: None,
        },
        current_year(),
    )
    .unwrap();
    assert_eq!(r.end_of_life_year, current_year() + 1);
}

/// Output vocabulary rule (ADR-004): no safety or compliance claims.
#[test]
fn report_vocabulary() {
    for r in [
        report(
            "esp/project_rsa",
            Some("esp/esp32c6_sbv2_rsa3072.bin"),
            "esp32-c6",
            15,
        ),
        report("mcuboot/zephyr_project", None, "stm32l4r5", 10),
        report(
            "wolfboot/project",
            Some("wolfboot/mldsa65_v1_signed.bin"),
            "stm32l4r5",
            15,
        ),
    ] {
        let text = serde_json::to_string(&r).unwrap().to_lowercase();
        let words: Vec<&str> = text.split(|c: char| !c.is_ascii_alphanumeric()).collect();
        for banned in [
            "safe",
            "safely",
            "compliant",
            "compliance",
            "guaranteed",
            "unbreakable",
        ] {
            assert!(!words.contains(&banned), "report contains '{banned}'");
        }
        for phrase in [
            "is secure",
            "are secure",
            "fully secure",
            "quantum-safe",
            "quantum safe",
            "quantum-proof",
        ] {
            assert!(!text.contains(phrase), "report contains '{phrase}'");
        }
        assert!(r.markdown.contains("## What this does not check"));
        assert!(r.markdown.contains("## Sources"));
    }
}

#[test]
fn outputs_conform_to_schema_and_snapshot() {
    for (name, project, image, profile, years) in [
        (
            "esp_c6_rsa_15y",
            "esp/project_rsa",
            Some("esp/esp32c6_sbv2_rsa3072.bin"),
            "esp32-c6",
            15,
        ),
        (
            "mcuboot_stm32_10y",
            "mcuboot/zephyr_project",
            Some("mcuboot/signed_ecdsa-p256.bin"),
            "stm32l4r5",
            10,
        ),
        (
            "wolfboot_mldsa_stm32_15y",
            "wolfboot/project",
            Some("wolfboot/mldsa65_v1_signed.bin"),
            "stm32l4r5",
            15,
        ),
    ] {
        let r = report(project, image, profile, years);
        let mut v = serde_json::to_value(&r).unwrap();
        common::assert_conforms("tools/migration_report.output.json", &v);
        common::assert_conforms("tools/detect_boot_scheme.output.json", &v["detection"]);
        common::assert_conforms("tools/fit_check.output.json", &v["fit"]);
        common::redact_paths(&mut v);
        let md = v["markdown"].as_str().unwrap().to_string();
        insta::assert_snapshot!(format!("report_{name}_md"), md);
    }
}
