//! Repository-level invariants that must always hold.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use std::path::{Path, PathBuf};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

/// Returns (schema relative path, JSON text) for every `<!-- schema:PATH -->` block in SPEC.md.
fn spec_schema_blocks(spec: &str) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let marker = "<!-- schema:";
    let mut rest = spec;
    while let Some(start) = rest.find(marker) {
        let after = &rest[start + marker.len()..];
        let end = after.find(" -->").expect("unterminated schema marker");
        let path = after[..end].to_string();
        let body_start = after.find("```json\n").expect("marker without json block") + 8;
        let body = &after[body_start..];
        let body_end = body.find("\n```").expect("unterminated json block");
        out.push((path, body[..body_end].to_string()));
        rest = &body[body_end..];
    }
    out
}

#[test]
fn spec_schemas_match_files() {
    let root = repo_root();
    let spec = std::fs::read_to_string(root.join("SPEC.md")).unwrap();
    let blocks = spec_schema_blocks(&spec);
    let mut expected: Vec<String> = Vec::new();
    for dir in ["tools", "data"] {
        for entry in std::fs::read_dir(root.join("schemas").join(dir)).unwrap() {
            let name = entry.unwrap().file_name().into_string().unwrap();
            expected.push(format!("{dir}/{name}"));
        }
    }
    expected.sort();
    let mut seen: Vec<String> = blocks.iter().map(|(p, _)| p.clone()).collect();
    seen.sort();
    assert_eq!(
        seen, expected,
        "SPEC.md must embed every schema file exactly once"
    );
    for (path, body) in blocks {
        let in_spec: serde_json::Value = serde_json::from_str(&body)
            .unwrap_or_else(|e| panic!("SPEC block {path} is not JSON: {e}"));
        let file = std::fs::read_to_string(root.join("schemas").join(&path)).unwrap();
        let on_disk: serde_json::Value = serde_json::from_str(&file).unwrap();
        assert_eq!(
            in_spec, on_disk,
            "SPEC.md block for {path} differs; run python scripts/sync_spec.py"
        );
    }
}

#[test]
fn core_has_no_adapter_deps() {
    let manifest =
        std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("Cargo.toml")).unwrap();
    for forbidden in ["clap", "rmcp", "tokio"] {
        let found = manifest.lines().map(str::trim).any(|l| {
            l.starts_with(forbidden) && l[forbidden.len()..].trim_start().starts_with(['=', '.'])
        });
        assert!(!found, "crates/core must not depend on {forbidden}");
    }
}
