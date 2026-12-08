//! wolfBoot detection. Fixtures come from refs/wolfBoot/tools/keytools (sign, keygen)
//! via scripts/gen_fixtures.py.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use pq_embed_core::detect::wolfboot::parse_image;
use pq_embed_core::detect::{
    Confidence, DetectInput, DetectOutput, ErrorKind, Platform, Scheme, detect_boot_scheme,
};
use proptest::prelude::*;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    common::repo_root()
        .join("tests/fixtures/wolfboot")
        .join(name)
}

fn detect(name: &str) -> DetectOutput {
    detect_boot_scheme(&DetectInput {
        image_path: Some(fixture(name)),
        ..Default::default()
    })
    .unwrap()
}

#[test]
fn classical_images() {
    let out = detect("ecc256_v1_signed.bin");
    assert_eq!(out.platform, Platform::Wolfboot);
    assert_eq!(out.scheme, Scheme::EcdsaP256);
    assert_eq!(out.hash.as_deref(), Some("sha256"));
    assert!(out.pq_signatures.is_empty());
    assert_eq!(out.confidence, Confidence::High);
    // ED25519 and ECC256 both have 64-byte signatures; the auth byte tells them apart.
    assert_eq!(detect("ed25519_v1_signed.bin").scheme, Scheme::Ed25519);
}

#[test]
fn ml_dsa_level_is_inferred_from_signature_length() {
    for (file, scheme) in [
        ("mldsa65_v1_signed.bin", Scheme::MlDsa65),
        ("mldsa44_v1_signed.bin", Scheme::MlDsa44),
    ] {
        let out = detect(file);
        assert_eq!(out.scheme, scheme, "{file}");
        assert_eq!(out.pq_signatures.len(), 1);
        assert!(
            out.evidence
                .iter()
                .any(|e| e.excerpt.contains("inferred from signature length")),
            "{file}"
        );
    }
}

#[test]
fn lms_image() {
    let out = detect("lms_h10_w8_v1_signed.bin");
    assert_eq!(out.scheme, Scheme::Lms);
    assert!(out.evidence.iter().any(|e| e.excerpt.contains("1456")));
}

#[test]
fn hybrid_image_reports_both() {
    let out = detect("hybrid_mldsa65_ecc256_v1_signed.bin");
    assert_eq!(out.scheme, Scheme::MlDsa65);
    assert!(
        out.evidence
            .iter()
            .any(|e| e.excerpt.contains("hybrid with ecdsa-p256"))
    );
    assert_eq!(out.pq_signatures[0].scheme, Scheme::MlDsa65);
}

#[test]
fn project_config_is_read() {
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(fixture("project")),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(out.platform, Platform::Wolfboot);
    assert_eq!(out.scheme, Scheme::MlDsa65);
    assert_eq!(out.confidence, Confidence::Medium);
}

fn good() -> Vec<u8> {
    std::fs::read(fixture("hybrid_mldsa65_ecc256_v1_signed.bin")).unwrap()
}

/// Required test: corrupted images fail cleanly with a useful, typed error.
#[test]
fn corrupted_wolfboot_image_fails_cleanly() {
    let g = good();
    let cases: Vec<(&str, Vec<u8>, ErrorKind)> = vec![
        ("short", g[..6].to_vec(), ErrorKind::Truncated),
        (
            "bad magic",
            {
                let mut d = g.clone();
                d[0] = b'X';
                d
            },
            ErrorKind::BadMagic,
        ),
        (
            "payload larger than file",
            {
                let mut d = g.clone();
                d[4..8].copy_from_slice(&0x0100_0000u32.to_le_bytes());
                d
            },
            ErrorKind::Truncated,
        ),
        (
            "implausible header size",
            g[..g.len() - 100].to_vec(),
            ErrorKind::Unsupported,
        ),
        (
            "tag overruns header",
            {
                let mut d = g.clone();
                // signature tag length field
                let pos = 0xac;
                assert_eq!(&d[pos..pos + 2], &[0x20, 0x00]);
                d[pos + 2..pos + 4].copy_from_slice(&0xF000u16.to_le_bytes());
                d
            },
            ErrorKind::OutOfBounds,
        ),
        (
            "unknown auth",
            {
                let mut d = g.clone();
                d[0x25] = 0x42;
                d
            },
            ErrorKind::Unsupported,
        ),
    ];
    for (name, data, kind) in cases {
        let err = match parse_image(&data) {
            Err(e) => e,
            Ok(_) => {
                // auth errors surface in analysis, not parsing
                let p = std::env::temp_dir()
                    .join(format!("pq-wb-{}-{name}.bin", std::process::id()).replace(' ', "_"));
                std::fs::write(&p, &data).unwrap();
                let r = detect_boot_scheme(&DetectInput {
                    image_path: Some(p.clone()),
                    ..Default::default()
                });
                std::fs::remove_file(&p).ok();
                r.expect_err(name)
            }
        };
        assert_eq!(err.kind, kind, "{name}: {err}");
        assert!(!err.message.is_empty());
    }
}

#[test]
fn outputs_conform_to_schema_and_snapshot() {
    for name in [
        "ecc256_v1_signed.bin",
        "mldsa65_v1_signed.bin",
        "lms_h10_w8_v1_signed.bin",
        "hybrid_mldsa65_ecc256_v1_signed.bin",
    ] {
        let mut v = serde_json::to_value(detect(name)).unwrap();
        common::assert_conforms("tools/detect_boot_scheme.output.json", &v);
        common::redact_paths(&mut v);
        insta::assert_json_snapshot!(format!("wolfboot_{name}"), v);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Required: the parser never panics on arbitrary bytes.
    #[test]
    fn wolfboot_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..10000)) {
        let _ = parse_image(&data);
    }

    #[test]
    fn wolfboot_parser_never_panics_on_mutated_fixture(
        flips in proptest::collection::vec((0usize..12288, any::<u8>()), 1..16),
        cut in 0usize..12289,
    ) {
        let mut d = good();
        for (i, v) in flips { if let Some(b) = d.get_mut(i) { *b = v; } }
        d.truncate(cut);
        let _ = parse_image(&d);
    }
}
