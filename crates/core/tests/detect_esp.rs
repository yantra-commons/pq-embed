//! ESP-IDF detection. Fixtures come from espsecure and esp-pqc's pqc_sign.py via
//! scripts/gen_fixtures.py.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use pq_embed_core::detect::esp::parse_image;
use pq_embed_core::detect::{
    Confidence, DetectInput, ErrorKind, Mutability, Platform, PlatformSel, Scheme,
    detect_boot_scheme,
};
use proptest::prelude::*;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU32, Ordering};

fn fixture(name: &str) -> PathBuf {
    common::repo_root().join("tests/fixtures/esp").join(name)
}

fn detect_image(name: &str) -> pq_embed_core::detect::DetectOutput {
    detect_boot_scheme(&DetectInput {
        image_path: Some(fixture(name)),
        ..Default::default()
    })
    .unwrap()
}

fn project_with(sdkconfig: &str) -> PathBuf {
    static NEXT: AtomicU32 = AtomicU32::new(0);
    let dir = std::env::temp_dir().join(format!(
        "pq-embed-esp-{}-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed),
        sdkconfig.replace('.', "_")
    ));
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::copy(fixture(sdkconfig), dir.join("sdkconfig")).unwrap();
    dir
}

#[test]
fn esp32s3_rsa3072_image() {
    let out = detect_image("esp32s3_sbv2_rsa3072.bin");
    assert_eq!(out.platform, Platform::EspIdf);
    assert_eq!(out.chip.as_deref(), Some("esp32s3"));
    assert_eq!(out.scheme, Scheme::Rsa3072);
    assert_eq!(out.key_size_bits, Some(3072));
    assert_eq!(out.hash.as_deref(), Some("sha256"));
    assert_eq!(out.confidence, Confidence::High);
    assert!(out.pq_signatures.is_empty());
    let sbv2 = out
        .evidence
        .iter()
        .find(|e| e.excerpt.contains("SBV2 block"))
        .unwrap();
    assert_eq!(sbv2.byte_offset, Some(8192));
    assert_eq!(out.field_changeable, Mutability::Limited);
    assert_eq!(out.chain[0].mutable, Mutability::No);
}

#[test]
fn esp32c6_ecdsa_p256_image() {
    let out = detect_image("esp32c6_sbv2_ecdsa256.bin");
    assert_eq!(out.chip.as_deref(), Some("esp32c6"));
    assert_eq!(out.scheme, Scheme::EcdsaP256);
    assert_eq!(out.key_size_bits, Some(256));
}

#[test]
fn esp_pqc_block_is_detected_as_pq_signature() {
    let out = detect_image("esp32c6_sbv2_rsa3072_pqc_mldsa65.bin");
    assert_eq!(out.scheme, Scheme::Rsa3072);
    assert_eq!(out.pq_signatures.len(), 1);
    assert_eq!(out.pq_signatures[0].scheme, Scheme::MlDsa65);
    assert_eq!(out.pq_signatures[0].evidence.byte_offset, Some(8192 + 4096));
    assert_eq!(out.chain[1].scheme, Scheme::MlDsa65);
}

#[test]
fn unsigned_image_reports_none() {
    let out = detect_image("esp32c6_unsigned.bin");
    assert_eq!(out.scheme, Scheme::None);
    assert_eq!(out.key_size_bits, None);
}

#[test]
fn sdkconfig_rsa_with_line_evidence() {
    let dir = project_with("sdkconfig.rsa");
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(dir.clone()),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.scheme, Scheme::Rsa3072);
    assert_eq!(out.chip.as_deref(), Some("esp32s3"));
    assert_eq!(out.confidence, Confidence::Medium);
    let line = out
        .evidence
        .iter()
        .find(|e| e.excerpt.contains("RSA_SCHEME"))
        .unwrap();
    assert_eq!(line.line, Some(5));
}

#[test]
fn sdkconfig_crlf_ecdsa() {
    let dir = project_with("sdkconfig.ecdsa_crlf");
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(dir.clone()),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.scheme, Scheme::EcdsaP256);
    assert_eq!(out.chip.as_deref(), Some("esp32c6"));
    assert!(out.evidence.iter().all(|e| !e.excerpt.contains('\r')));
}

#[test]
fn sdkconfig_without_secure_boot() {
    let dir = project_with("sdkconfig.nosb");
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(dir.clone()),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.scheme, Scheme::None);
}

#[test]
fn image_wins_over_config_with_warning() {
    let dir = project_with("sdkconfig.ecdsa_crlf");
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(dir.clone()),
        image_path: Some(fixture("esp32c6_sbv2_rsa3072.bin")),
        platform: PlatformSel::Auto,
        confine_to: None,
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.scheme, Scheme::Rsa3072);
    assert!(
        out.warnings
            .iter()
            .any(|w| w.contains("image evidence wins"))
    );
}

#[test]
fn empty_project_is_unknown_not_error() {
    let dir = std::env::temp_dir().join(format!("pq-embed-empty-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(dir.clone()),
        ..Default::default()
    })
    .unwrap();
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(out.platform, Platform::Unknown);
    assert_eq!(out.scheme, Scheme::Unknown);
    assert_eq!(out.confidence, Confidence::Low);
    assert!(!out.warnings.is_empty());
}

fn signed() -> Vec<u8> {
    std::fs::read(fixture("esp32c6_sbv2_rsa3072_pqc_mldsa65.bin")).unwrap()
}

/// Required test: corrupted images fail cleanly with a useful, typed error.
#[test]
fn corrupted_esp_image_fails_cleanly() {
    let good = signed();
    let cases: Vec<(&str, Vec<u8>, ErrorKind)> = vec![
        ("empty", vec![], ErrorKind::Truncated),
        ("short header", good[..10].to_vec(), ErrorKind::Truncated),
        (
            "bad magic",
            {
                let mut d = good.clone();
                d[0] = 0x00;
                d
            },
            ErrorKind::BadMagic,
        ),
        (
            "zero segments",
            {
                let mut d = good.clone();
                d[1] = 0;
                d
            },
            ErrorKind::OutOfBounds,
        ),
        (
            "huge segment length",
            {
                let mut d = good.clone();
                d[28..32].copy_from_slice(&0xFFFF_FFF0u32.to_le_bytes());
                d
            },
            ErrorKind::Truncated,
        ),
        (
            "truncated inside SBV2 sector",
            good[..8192 + 100].to_vec(),
            ErrorKind::Truncated,
        ),
        (
            "SBV2 CRC mismatch",
            {
                let mut d = good.clone();
                d[8192 + 50] ^= 0xFF;
                d
            },
            ErrorKind::BadChecksum,
        ),
        (
            "SBV2 unknown version",
            {
                let mut d = good.clone();
                d[8192 + 1] = 0x09;
                // keep the CRC valid so the version check is reached
                let crc = pq_embed_core::detect::bytes::crc32_ieee(&d[8192..8192 + 1196]);
                d[8192 + 1196..8192 + 1200].copy_from_slice(&crc.to_le_bytes());
                d
            },
            ErrorKind::Unsupported,
        ),
        (
            "truncated PQC block",
            good[..12288 + 500].to_vec(),
            ErrorKind::Truncated,
        ),
        (
            "PQC CRC mismatch",
            {
                let mut d = good.clone();
                d[12288 + 100] ^= 0xFF;
                d
            },
            ErrorKind::BadChecksum,
        ),
        (
            "PQC bad algorithm",
            {
                let mut d = good.clone();
                d[12288 + 2] = 9;
                d
            },
            ErrorKind::Unsupported,
        ),
    ];
    for (name, data, kind) in cases {
        let err = parse_image(&data).expect_err(name);
        assert_eq!(err.kind, kind, "{name}: {err}");
        assert!(!err.message.is_empty(), "{name}: empty message");
        if kind != ErrorKind::Truncated || !data.is_empty() {
            assert!(err.offset.is_some(), "{name}: no offset in {err}");
        }
    }
}

#[test]
fn unrecognised_file_fails_with_bad_magic() {
    let p = std::env::temp_dir().join(format!("pq-embed-junk-{}.bin", std::process::id()));
    std::fs::write(&p, b"hello world, not firmware").unwrap();
    let err = detect_boot_scheme(&DetectInput {
        image_path: Some(p.clone()),
        ..Default::default()
    })
    .unwrap_err();
    std::fs::remove_file(&p).ok();
    assert_eq!(err.kind, ErrorKind::BadMagic);
    assert!(err.message.contains("unrecognised image magic"));
}

#[test]
fn outputs_conform_to_schema_and_snapshot() {
    for name in [
        "esp32s3_sbv2_rsa3072.bin",
        "esp32c6_sbv2_ecdsa256.bin",
        "esp32c6_sbv2_rsa3072_pqc_mldsa65.bin",
        "esp32c6_unsigned.bin",
    ] {
        let mut v = serde_json::to_value(detect_image(name)).unwrap();
        common::assert_conforms("tools/detect_boot_scheme.output.json", &v);
        common::redact_paths(&mut v);
        insta::assert_json_snapshot!(format!("esp_{name}"), v);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Required: the parser never panics on arbitrary bytes.
    #[test]
    fn esp_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..20000)) {
        let _ = parse_image(&data);
    }

    /// Mutations of a real signed image never panic either.
    #[test]
    fn esp_parser_never_panics_on_mutated_fixture(
        flips in proptest::collection::vec((0usize..20480, any::<u8>()), 1..16),
        cut in 0usize..20481,
    ) {
        let mut d = signed();
        for (i, v) in flips { if let Some(b) = d.get_mut(i) { *b = v; } }
        d.truncate(cut);
        let _ = parse_image(&d);
    }
}
