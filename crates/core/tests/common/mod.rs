//! Test helpers shared by integration tests.
#![allow(
    dead_code,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use serde_json::Value;
use std::path::{Path, PathBuf};

pub fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

pub fn load_schema(rel: &str) -> Value {
    serde_json::from_str(&std::fs::read_to_string(repo_root().join("schemas").join(rel)).unwrap())
        .unwrap()
}

/// Minimal JSON Schema checker for the subset used in schemas/: type (incl. arrays of types),
/// const, enum, properties, required, additionalProperties=false, items, $ref (local),
/// anyOf, minimum. Returns a list of violations.
pub fn check(schema: &Value, value: &Value) -> Vec<String> {
    let mut errs = Vec::new();
    walk(schema, schema, value, "$", &mut errs);
    errs
}

fn resolve<'a>(root: &'a Value, s: &'a Value) -> &'a Value {
    if let Some(r) = s.get("$ref").and_then(Value::as_str) {
        let path = r.trim_start_matches("#/");
        let mut cur = root;
        for part in path.split('/') {
            cur = &cur[part];
        }
        cur
    } else {
        s
    }
}

fn type_ok(t: &str, v: &Value) -> bool {
    match t {
        "object" => v.is_object(),
        "array" => v.is_array(),
        "string" => v.is_string(),
        "integer" => v.as_i64().is_some() || v.as_u64().is_some(),
        "number" => v.is_number(),
        "boolean" => v.is_boolean(),
        "null" => v.is_null(),
        _ => false,
    }
}

fn walk(root: &Value, s: &Value, v: &Value, at: &str, errs: &mut Vec<String>) {
    let s = resolve(root, s);
    if let Some(t) = s.get("type") {
        let ok = match t {
            Value::String(t) => type_ok(t, v),
            Value::Array(ts) => ts.iter().any(|t| type_ok(t.as_str().unwrap(), v)),
            _ => true,
        };
        if !ok {
            errs.push(format!("{at}: type {t} expected, got {v}"));
            return;
        }
    }
    if let Some(c) = s.get("const") {
        if c != v {
            errs.push(format!("{at}: const {c} expected, got {v}"));
        }
    }
    if let Some(e) = s.get("enum").and_then(Value::as_array) {
        if !e.contains(v) {
            errs.push(format!("{at}: {v} not in enum {e:?}"));
        }
    }
    if let (Some(min), Some(n)) = (s.get("minimum").and_then(Value::as_f64), v.as_f64()) {
        if n < min {
            errs.push(format!("{at}: {n} < minimum {min}"));
        }
    }
    if let Some(any) = s.get("anyOf").and_then(Value::as_array) {
        if !any.iter().any(|sub| check_sub(root, sub, v)) {
            errs.push(format!("{at}: matches none of anyOf"));
        }
    }
    if let Some(obj) = v.as_object() {
        let props = s.get("properties").and_then(Value::as_object);
        if let Some(req) = s.get("required").and_then(Value::as_array) {
            for r in req {
                if !obj.contains_key(r.as_str().unwrap()) {
                    errs.push(format!("{at}: missing required {r}"));
                }
            }
        }
        for (k, val) in obj {
            match props.and_then(|p| p.get(k)) {
                Some(ps) => walk(root, ps, val, &format!("{at}.{k}"), errs),
                None => {
                    if s.get("additionalProperties") == Some(&Value::Bool(false)) {
                        errs.push(format!("{at}: unexpected property {k}"));
                    }
                }
            }
        }
    }
    if let (Some(items), Some(arr)) = (s.get("items"), v.as_array()) {
        for (i, el) in arr.iter().enumerate() {
            walk(root, items, el, &format!("{at}[{i}]"), errs);
        }
    }
}

fn check_sub(root: &Value, sub: &Value, v: &Value) -> bool {
    let mut e = Vec::new();
    walk(root, sub, v, "$", &mut e);
    e.is_empty()
}

pub fn assert_conforms(schema_rel: &str, value: &Value) {
    let schema = load_schema(schema_rel);
    let errs = check(&schema, value);
    assert!(
        errs.is_empty(),
        "{schema_rel} violations:\n{}",
        errs.join("\n")
    );
}

/// Replaces absolute paths in evidence with repo-relative ones so snapshots are portable.
pub fn redact_paths(v: &mut Value) {
    let root = repo_root().display().to_string();
    let tmp = std::env::temp_dir().display().to_string();
    match v {
        Value::String(s) => {
            let t = s
                .replace(&root, "<repo>")
                .replace(&tmp, "<tmp>")
                .replace('\\', "/");
            *s = t;
        }
        Value::Array(a) => a.iter_mut().for_each(redact_paths),
        Value::Object(o) => o.values_mut().for_each(redact_paths),
        _ => {}
    }
}
