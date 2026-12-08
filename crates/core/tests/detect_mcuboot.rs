//! mcuboot detection. Fixtures come from refs/mcuboot/scripts/imgtool.py via
//! scripts/gen_fixtures.py.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod common;

use pq_embed_core::detect::mcuboot::parse_image;
use pq_embed_core::detect::{
    Confidence, DetectInput, DetectOutput, ErrorKind, KeyLocationKind, Platform, Scheme,
    detect_boot_scheme,
};
use proptest::prelude::*;
use std::path::PathBuf;

fn fixture(name: &str) -> PathBuf {
    common::repo_root()
        .join("tests/fixtures/mcuboot")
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
fn each_imgtool_scheme_is_detected() {
    for (file, scheme, bits, hash) in [
        ("signed_ecdsa-p256.bin", Scheme::EcdsaP256, 256, "sha256"),
        ("signed_ecdsa-p384.bin", Scheme::EcdsaP384, 384, "sha384"),
        ("signed_rsa-2048.bin", Scheme::Rsa2048, 2048, "sha256"),
        ("signed_rsa-3072.bin", Scheme::Rsa3072, 3072, "sha256"),
        ("signed_ed25519.bin", Scheme::Ed25519, 256, "sha256"),
    ] {
        let out = detect(file);
        assert_eq!(out.platform, Platform::Mcuboot, "{file}");
        assert_eq!(out.scheme, scheme, "{file}");
        assert_eq!(out.key_size_bits, Some(bits), "{file}");
        assert_eq!(out.hash.as_deref(), Some(hash), "{file}");
        assert_eq!(out.confidence, Confidence::High, "{file}");
        assert_eq!(
            out.key_digest_location.kind,
            KeyLocationKind::BootloaderImage,
            "{file}"
        );
        assert!(
            out.evidence
                .iter()
                .any(|e| e.excerpt.contains("signature TLV") && e.byte_offset.is_some()),
            "{file}"
        );
    }
}

#[test]
fn full_public_key_means_hw_key_mode() {
    let out = detect("signed_ecdsa-p256_fullkey.bin");
    assert_eq!(out.scheme, Scheme::EcdsaP256);
    assert_eq!(out.key_digest_location.kind, KeyLocationKind::Otp);
    assert!(
        out.evidence
            .iter()
            .any(|e| e.excerpt.contains("PUBKEY TLV"))
    );
}

#[test]
fn hash_only_image_is_unsigned() {
    let out = detect("unsigned_hash_only.bin");
    assert_eq!(out.scheme, Scheme::None);
}

#[test]
fn zephyr_prj_conf_is_read() {
    let out = detect_boot_scheme(&DetectInput {
        project_dir: Some(fixture("zephyr_project")),
        ..Default::default()
    })
    .unwrap();
    assert_eq!(out.platform, Platform::Mcuboot);
    assert_eq!(out.scheme, Scheme::EcdsaP256);
    assert_eq!(out.confidence, Confidence::Medium);
    assert_eq!(out.evidence[0].line, Some(3));
}

fn good() -> Vec<u8> {
    std::fs::read(fixture("signed_ecdsa-p256.bin")).unwrap()
}

/// Required test: corrupted images fail cleanly with a useful, typed error.
#[test]
fn corrupted_mcuboot_image_fails_cleanly() {
    let g = good();
    let tlv_off = 0x20 + 0x800;
    let cases: Vec<(&str, Vec<u8>, ErrorKind)> = vec![
        ("short", g[..16].to_vec(), ErrorKind::Truncated),
        (
            "bad magic",
            {
                let mut d = g.clone();
                d[0] = 0;
                d
            },
            ErrorKind::BadMagic,
        ),
        (
            "hdr_size too small",
            {
                let mut d = g.clone();
                d[8..10].copy_from_slice(&8u16.to_le_bytes());
                d
            },
            ErrorKind::OutOfBounds,
        ),
        (
            "img_size beyond file",
            {
                let mut d = g.clone();
                d[12..16].copy_from_slice(&0x00FF_FFFFu32.to_le_bytes());
                d
            },
            ErrorKind::Truncated,
        ),
        (
            "img_size overflow",
            {
                let mut d = g.clone();
                d[12..16].copy_from_slice(&u32::MAX.to_le_bytes());
                d
            },
            ErrorKind::Truncated,
        ),
        (
            "bad TLV magic",
            {
                let mut d = g.clone();
                d[tlv_off] = 0;
                d
            },
            ErrorKind::BadMagic,
        ),
        (
            "TLV area longer than file",
            {
                let mut d = g.clone();
                d[tlv_off + 2..tlv_off + 4].copy_from_slice(&0x7000u16.to_le_bytes());
                d
            },
            ErrorKind::Truncated,
        ),
        (
            "TLV entry overruns area",
            {
                let mut d = g.clone();
                d[tlv_off + 6..tlv_off + 8].copy_from_slice(&0x0400u16.to_le_bytes());
                d
            },
            ErrorKind::OutOfBounds,
        ),
        (
            "protected size mismatch",
            {
                let mut d = g.clone();
                d[10..12].copy_from_slice(&8u16.to_le_bytes());
                d
            },
            ErrorKind::BadMagic,
        ),
        (
            "truncated TLVs",
            g[..tlv_off + 10].to_vec(),
            ErrorKind::Truncated,
        ),
    ];
    for (name, data, kind) in cases {
        let err = parse_image(&data).expect_err(name);
        assert_eq!(err.kind, kind, "{name}: {err}");
        assert!(err.offset.is_some(), "{name}: no offset");
    }
}

#[test]
fn outputs_conform_to_schema_and_snapshot() {
    for name in [
        "signed_ecdsa-p256.bin",
        "signed_rsa-3072.bin",
        "signed_ed25519.bin",
        "signed_ecdsa-p256_fullkey.bin",
    ] {
        let mut v = serde_json::to_value(detect(name)).unwrap();
        common::assert_conforms("tools/detect_boot_scheme.output.json", &v);
        common::redact_paths(&mut v);
        insta::assert_json_snapshot!(format!("mcuboot_{name}"), v);
    }
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(2000))]

    /// Required: the parser never panics on arbitrary bytes.
    #[test]
    fn mcuboot_parser_never_panics(data in proptest::collection::vec(any::<u8>(), 0..6000)) {
        let _ = parse_image(&data);
    }

    #[test]
    fn mcuboot_parser_never_panics_on_mutated_fixture(
        flips in proptest::collection::vec((0usize..2600, any::<u8>()), 1..16),
        cut in 0usize..2600,
    ) {
        let mut d = good();
        for (i, v) in flips { if let Some(b) = d.get_mut(i) { *b = v; } }
        d.truncate(cut);
        let _ = parse_image(&d);
    }
}
