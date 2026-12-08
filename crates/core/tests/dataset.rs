//! Dataset invariants. `every_benchmark_entry_has_source_and_kind` is a required test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pq_embed_core::data::{DataError, Dataset, parse_benchmark_file};
use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn sample_entry() -> serde_json::Value {
    serde_json::json!({
        "id": "test.ml-dsa-65.verify_cycles",
        "scheme": "ml-dsa-65",
        "implementation": "pqm4/m4f",
        "portable": false,
        "metric": "verify_cycles",
        "value": 1,
        "unit": "cycles",
        "stat": "mean",
        "scope": "full",
        "kind": "published",
        "platform": { "core_family": "cortex-m4", "chip": null, "board": null, "clock_hz": null, "toolchain": null },
        "source": { "url": "https://example.invalid/x" }
    })
}

fn file_with(entries: Vec<serde_json::Value>) -> String {
    serde_json::json!({
        "schema_version": 1, "source_id": "test", "description": "test", "entries": entries
    })
    .to_string()
}

/// Required test: every shipped benchmark entry has a source URL and a kind.
#[test]
fn every_benchmark_entry_has_source_and_kind() {
    let dir = repo_root().join("data/benchmarks");
    let mut count = 0;
    for entry in std::fs::read_dir(&dir).unwrap() {
        let path = entry.unwrap().path();
        let raw: serde_json::Value =
            serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
        for e in raw["entries"].as_array().unwrap() {
            count += 1;
            let id = e["id"].as_str().unwrap_or("<no id>");
            let url = e["source"]["url"].as_str().unwrap_or("");
            assert!(
                url.starts_with("https://"),
                "{id} in {path:?} has no source url"
            );
            let kind = e["kind"].as_str().unwrap_or("");
            assert!(
                kind == "measured" || kind == "published",
                "{id} in {path:?} has kind {kind:?}"
            );
        }
    }
    assert!(count > 0, "no benchmark entries found");
    // And the loader accepts the shipped data.
    let ds = Dataset::embedded().unwrap();
    assert_eq!(ds.benchmarks.len(), count);
}

#[test]
fn rejects_missing_source() {
    let mut e = sample_entry();
    e.as_object_mut().unwrap().remove("source");
    let err = parse_benchmark_file("t.json", &file_with(vec![e])).unwrap_err();
    assert!(matches!(err, DataError::Parse { .. }), "{err:?}");
}

#[test]
fn rejects_empty_source_url() {
    let mut e = sample_entry();
    e["source"]["url"] = "".into();
    let err = parse_benchmark_file("t.json", &file_with(vec![e])).unwrap_err();
    assert!(matches!(err, DataError::Invalid { .. }), "{err:?}");
}

#[test]
fn rejects_missing_kind() {
    let mut e = sample_entry();
    e.as_object_mut().unwrap().remove("kind");
    assert!(parse_benchmark_file("t.json", &file_with(vec![e])).is_err());
}

#[test]
fn rejects_stored_scaled_estimate() {
    let mut e = sample_entry();
    e["kind"] = "scaled_estimate".into();
    assert!(parse_benchmark_file("t.json", &file_with(vec![e])).is_err());
}

#[test]
fn rejects_unknown_fields() {
    let mut e = sample_entry();
    e["confidence"] = "high".into();
    assert!(parse_benchmark_file("t.json", &file_with(vec![e])).is_err());
}

#[test]
fn rejects_future_schema_version() {
    let text = serde_json::json!({
        "schema_version": 2, "source_id": "t", "description": "t", "entries": []
    })
    .to_string();
    let err = parse_benchmark_file("t.json", &text).unwrap_err();
    assert_eq!(
        err,
        DataError::Version {
            file: "t.json".into(),
            found: 2
        }
    );
}

#[test]
fn rejects_measured_without_chip_and_clock() {
    let mut e = sample_entry();
    e["kind"] = "measured".into();
    let err = parse_benchmark_file("t.json", &file_with(vec![e])).unwrap_err();
    assert!(matches!(err, DataError::Invalid { .. }), "{err:?}");
}

#[test]
fn rejects_wrong_unit() {
    let mut e = sample_entry();
    e["unit"] = "bytes".into();
    assert!(parse_benchmark_file("t.json", &file_with(vec![e])).is_err());
}

#[test]
fn rejects_duplicate_ids_across_overlay() {
    let tmp = std::env::temp_dir().join(format!("pq-embed-dup-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("benchmarks")).unwrap();
    let mut e = sample_entry();
    e["id"] = "pqm4.ml-dsa-65.m4f.verify_cycles".into();
    std::fs::write(tmp.join("benchmarks/dup.json"), file_with(vec![e])).unwrap();
    let err = Dataset::with_overlay(&tmp).unwrap_err();
    std::fs::remove_dir_all(&tmp).ok();
    assert!(
        matches!(err, DataError::Invalid { ref message, .. } if message.contains("duplicate")),
        "{err:?}"
    );
}

#[test]
fn overlay_adds_entries() {
    let tmp = std::env::temp_dir().join(format!("pq-embed-ovl-{}", std::process::id()));
    std::fs::create_dir_all(tmp.join("benchmarks")).unwrap();
    std::fs::write(
        tmp.join("benchmarks/extra.json"),
        file_with(vec![sample_entry()]),
    )
    .unwrap();
    let base = Dataset::embedded().unwrap().benchmarks.len();
    let ds = Dataset::with_overlay(&tmp).unwrap();
    std::fs::remove_dir_all(&tmp).ok();
    assert_eq!(ds.benchmarks.len(), base + 1);
}

/// The Rust entry type and the JSON Schema agree on property names.
#[test]
fn entry_type_matches_schema_properties() {
    let schema: serde_json::Value = serde_json::from_str(
        &std::fs::read_to_string(repo_root().join("schemas/data/benchmark_file.json")).unwrap(),
    )
    .unwrap();
    let entry = &schema["$defs"]["entry"];
    let mut props: Vec<String> = entry["properties"]
        .as_object()
        .unwrap()
        .keys()
        .cloned()
        .collect();
    props.sort();
    let ds = Dataset::embedded().unwrap();
    let with_notes = ds.benchmarks.iter().find(|e| e.notes.is_some()).unwrap();
    let v = serde_json::to_value(with_notes).unwrap();
    let mut keys: Vec<String> = v.as_object().unwrap().keys().cloned().collect();
    keys.sort();
    assert_eq!(keys, props);
    for req in entry["required"].as_array().unwrap() {
        assert!(
            v.get(req.as_str().unwrap()).is_some(),
            "missing required {req}"
        );
    }
}

/// Every seed value that cites a line in refs/ appears on that line (skipped without refs/).
#[test]
fn seed_values_match_refs() {
    let root = repo_root();
    if !root.join("refs").is_dir() {
        eprintln!("refs/ not present; skipping seed_values_match_refs");
        return;
    }
    let ds = Dataset::embedded().unwrap();
    let mut checked = 0;
    for e in &ds.benchmarks {
        let (Some(file), Some(line)) = (&e.source.file, e.source.line) else {
            continue;
        };
        let path = root.join(file);
        if !path.exists() {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        let src_line = text.lines().nth(line as usize - 1).unwrap_or("");
        let plain = format!("{}", e.value as u64);
        let grouped = group_thousands(e.value as u64);
        assert!(
            src_line.contains(&plain) || src_line.contains(&grouped),
            "{}: value {} not on {}:{} ({src_line:?})",
            e.id,
            e.value,
            file,
            line
        );
        checked += 1;
    }
    assert!(checked >= 30, "only {checked} entries checked");
}

fn group_thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i) % 3 == 0 {
            out.push(',');
        }
        out.push(c);
    }
    out
}
