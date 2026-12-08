//! CLI integration tests: every subcommand, exit codes 0/1/2/3, ingest round trip.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn fx(p: &str) -> String {
    root().join("tests/fixtures").join(p).display().to_string()
}

fn run(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_pq-embed"))
        .args(args)
        .env_remove("PQ_EMBED_DATA_DIR")
        .output()
        .unwrap()
}

fn code(o: &Output) -> i32 {
    o.status.code().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

#[test]
fn detect_json_all_platforms() {
    for (img, scheme) in [
        ("esp/esp32s3_sbv2_rsa3072.bin", "rsa-3072"),
        ("mcuboot/signed_ed25519.bin", "ed25519"),
        ("wolfboot/lms_h10_w8_v1_signed.bin", "lms"),
    ] {
        let o = run(&["detect", "--image", &fx(img), "--json"]);
        assert_eq!(code(&o), 0, "{img}: {}", String::from_utf8_lossy(&o.stderr));
        let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
        assert_eq!(v["scheme"], scheme);
    }
}

#[test]
fn detect_without_inputs_is_usage_error() {
    assert_eq!(code(&run(&["detect"])), 1);
}

#[test]
fn unknown_flag_is_usage_error() {
    assert_eq!(code(&run(&["fit", "--nope"])), 1);
}

#[test]
fn help_and_version_exit_zero() {
    assert_eq!(code(&run(&["--help"])), 0);
    assert_eq!(code(&run(&["--version"])), 0);
}

#[test]
fn corrupt_image_is_input_error() {
    let p = std::env::temp_dir().join(format!("pq-cli-corrupt-{}.bin", std::process::id()));
    let mut d = std::fs::read(fx("esp/esp32s3_sbv2_rsa3072.bin")).unwrap();
    d.truncate(9000);
    std::fs::write(&p, d).unwrap();
    let o = run(&["detect", "--image", &p.display().to_string()]);
    std::fs::remove_file(&p).ok();
    assert_eq!(code(&o), 2);
    assert!(String::from_utf8_lossy(&o.stderr).contains("Truncated"));
}

#[test]
fn fit_text_and_json() {
    let o = run(&[
        "fit",
        "--profile",
        "stm32l4r5",
        "--schemes",
        "ml-dsa-65,lms-sha256-h10-w8",
    ]);
    assert_eq!(code(&o), 0);
    let s = stdout(&o);
    assert!(s.contains("20.13 ms"), "{s}");
    assert!(s.contains("unknown"));
    let o = run(&["fit", "--profile", "esp32-c6", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["results"].as_array().unwrap().len(), 6);
}

#[test]
fn fit_bad_inputs_are_usage_errors() {
    assert_eq!(code(&run(&["fit", "--profile", "nope"])), 1);
    assert_eq!(
        code(&run(&["fit", "--profile", "esp32-c6", "--schemes", "rsa"])),
        1
    );
}

#[test]
fn report_markdown_json_and_fail_on() {
    let args = [
        "report",
        "--project",
        &fx("esp/project_rsa"),
        "--image",
        &fx("esp/esp32c6_sbv2_rsa3072.bin"),
        "--profile",
        "esp32-c6",
        "--lifetime",
        "15",
        "--deployment-year",
        "2026",
    ];
    let o = run(&args);
    assert_eq!(code(&o), 0);
    assert!(stdout(&o).contains("Risk level: **critical**"));
    let mut j = args.to_vec();
    j.extend(["--format", "json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&run(&j))).unwrap();
    assert_eq!(v["risk_level"], "critical");
    let mut f = args.to_vec();
    f.extend(["--fail-on", "high"]);
    assert_eq!(code(&run(&f)), 3);
    let mut low = args.to_vec();
    let n = low.len();
    low[n - 3] = "1"; // lifetime 1 year -> low risk
    low.extend(["--fail-on", "high"]);
    assert_eq!(code(&run(&low)), 0);
}

#[test]
fn profiles_and_benchmarks() {
    let o = run(&["profiles", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["profiles"].as_array().unwrap().len(), 5);
    let o = run(&["benchmarks", "--scheme", "ml-dsa-65", "--json"]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert!(
        v["entries"]
            .as_array()
            .unwrap()
            .iter()
            .all(|e| e["scheme"] == "ml-dsa-65")
    );
}

/// SYNTHETIC test data: these numbers are invented for the test only and are written to a
/// temporary directory, never to data/.
const SYNTHETIC_LINE: &str = r#"I (1234) harness: {"pq_embed_harness":1,"scheme":"ml-dsa-65","implementation":"esp-pqc/liboqs","chip":"ESP32-C6","board":"test-board","clock_hz":160000000,"iterations":10,"verify_cycles_mean":1000,"verify_cycles_min":900,"verify_cycles_max":1100,"verify_stack_bytes":2000,"verify_code_bytes":null,"toolchain":"test"}"#;

#[test]
fn ingest_round_trip_changes_fit() {
    let dir = std::env::temp_dir().join(format!("pq-cli-ingest-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("serial.log");
    std::fs::write(&log, format!("boot noise\n{SYNTHETIC_LINE}\nmore noise\n")).unwrap();
    let d = dir.display().to_string();
    let l = log.display().to_string();

    // Missing --source-url is a usage error.
    assert_eq!(code(&run(&["--data-dir", &d, "ingest", &l])), 1);
    // --check validates without writing.
    let o = run(&[
        "ingest",
        &l,
        "--source-url",
        "https://example.invalid/ci/1",
        "--check",
    ]);
    assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    assert!(!dir.join("benchmarks/measured.json").exists());
    // Write, twice (idempotent ids).
    for _ in 0..2 {
        let o = run(&[
            "--data-dir",
            &d,
            "ingest",
            &l,
            "--source-url",
            "https://example.invalid/ci/1",
        ]);
        assert_eq!(code(&o), 0, "{}", String::from_utf8_lossy(&o.stderr));
    }
    let o = run(&[
        "--data-dir",
        &d,
        "benchmarks",
        "--kind",
        "measured",
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 2);
    // With measured cycles and stack on the C6 itself, ML-DSA-65 now has a full measured result.
    let o = run(&[
        "--data-dir",
        &d,
        "fit",
        "--profile",
        "esp32-c6",
        "--schemes",
        "ml-dsa-65",
        "--clock-hz",
        "160000000",
        "--json",
    ]);
    let v: serde_json::Value = serde_json::from_str(&stdout(&o)).unwrap();
    let r = &v["results"][0];
    assert_eq!(r["metrics"]["verify_cycles"]["kind"], "measured", "{r}");
    assert_eq!(r["metrics"]["verify_stack_bytes"]["kind"], "measured");
    assert_eq!(r["result"], "pass");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn ingest_rejects_garbage() {
    let dir = std::env::temp_dir().join(format!("pq-cli-garbage-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("bad.log");
    std::fs::write(&log, "{\"pq_embed_harness\":1,\"scheme\":\"rsa-9\"}\n").unwrap();
    let o = run(&[
        "--data-dir",
        &dir.display().to_string(),
        "ingest",
        &log.display().to_string(),
        "--source-url",
        "https://example.invalid/x",
    ]);
    std::fs::remove_dir_all(&dir).ok();
    assert_eq!(code(&o), 2);
}

#[test]
fn review_regressions_cli() {
    // Lifetime beyond 50 years is a usage error instead of wrapping around.
    let o = run(&[
        "report",
        "--project",
        &fx("esp/project_rsa"),
        "--profile",
        "esp32-c6",
        "--lifetime",
        "4294967295",
    ]);
    assert_eq!(code(&o), 1);
    // A missing data directory is an input error, not silently ignored.
    assert_eq!(
        code(&run(&["--data-dir", "/definitely/not/here", "profiles"])),
        2
    );
    // Clock above the chip maximum is rejected.
    assert_eq!(
        code(&run(&[
            "fit",
            "--profile",
            "esp32-c6",
            "--clock-hz",
            "18446744073709551615"
        ])),
        1
    );
}
