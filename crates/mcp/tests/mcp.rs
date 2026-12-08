//! MCP server tests. `mcp_tool_schemas_match_spec` is a required test.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pq_embed_core::data::Dataset;
use pq_embed_mcp::{PqEmbedServer, tools};
use serde_json::{Map, Value, json};
use std::io::{BufRead, BufReader, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn server() -> PqEmbedServer {
    PqEmbedServer::new(&root().join("tests/fixtures"), Dataset::embedded().unwrap()).unwrap()
}

fn args(v: Value) -> Map<String, Value> {
    v.as_object().unwrap().clone()
}

/// Required test: the advertised tool schemas are exactly the SPEC/schemas files, and the
/// whole tools/list payload is snapshotted.
#[test]
fn mcp_tool_schemas_match_spec() {
    let list = tools();
    let names: Vec<&str> = list.iter().map(|t| t.name.as_ref()).collect();
    assert_eq!(
        names,
        [
            "detect_boot_scheme",
            "fit_check",
            "migration_report",
            "list_profiles",
            "list_benchmarks"
        ]
    );
    for t in &list {
        for (kind, got) in [
            ("input", Some(&t.input_schema)),
            ("output", t.output_schema.as_ref()),
        ] {
            let file = root().join(format!("schemas/tools/{}.{kind}.json", t.name));
            let want: Value =
                serde_json::from_str(&std::fs::read_to_string(&file).unwrap()).unwrap();
            let got = Value::Object(got.unwrap().as_ref().clone());
            assert_eq!(
                got,
                want,
                "{} {kind} schema differs from {}",
                t.name,
                file.display()
            );
        }
        let ann = t.annotations.as_ref().unwrap();
        assert_eq!(
            ann.read_only_hint,
            Some(true),
            "{} must be read-only",
            t.name
        );
        assert!(
            t.description.as_ref().unwrap().len() > 80,
            "{} needs an agent-oriented description",
            t.name
        );
    }
    insta::assert_json_snapshot!("tools_list", serde_json::to_value(&list).unwrap());
}

#[test]
fn detect_and_report_via_call() {
    let s = server();
    let v = s
        .call(
            "detect_boot_scheme",
            args(json!({"image_path": "esp/esp32c6_sbv2_rsa3072_pqc_mldsa65.bin"})),
        )
        .unwrap();
    assert_eq!(v["scheme"], "rsa-3072");
    assert_eq!(v["pq_signatures"][0]["scheme"], "ml-dsa-65");
    // Paths are reported relative to the root, not as host paths.
    let p = v["evidence"][0]["path"].as_str().unwrap();
    assert!(p.starts_with('.'), "{p}");
    let r = s
        .call(
            "migration_report",
            args(json!({"project_dir": "wolfboot/project", "image_path": "wolfboot/mldsa65_v1_signed.bin",
                        "target_profile": "stm32l4r5", "device_lifetime_years": 15, "deployment_year": 2026})),
        )
        .unwrap();
    assert_eq!(r["risk_level"], "low");
    assert!(
        r["markdown"]
            .as_str()
            .unwrap()
            .contains("What this does not check")
    );
}

#[test]
fn fit_and_lists_via_call() {
    let s = server();
    let v = s
        .call("fit_check", args(json!({"target_profile": "esp32-s3"})))
        .unwrap();
    assert_eq!(v["results"].as_array().unwrap().len(), 6);
    let v = s.call("list_profiles", Map::new()).unwrap();
    assert_eq!(v["profiles"].as_array().unwrap().len(), 5);
    let v = s
        .call("list_benchmarks", args(json!({"kind": "measured"})))
        .unwrap();
    assert_eq!(v["entries"].as_array().unwrap().len(), 0);
}

#[test]
fn bad_arguments_are_tool_errors() {
    let s = server();
    assert!(
        s.call(
            "fit_check",
            args(json!({"target_profile": "x", "extra": 1}))
        )
        .is_err()
    );
    assert!(
        s.call(
            "detect_boot_scheme",
            args(json!({"image_path": "esp/x.bin", "foo": 1}))
        )
        .is_err()
    );
    assert!(s.call("migration_report", args(json!({"project_dir": "esp/project_rsa", "target_profile": "esp32-c6", "device_lifetime_years": 99}))).is_err());
    assert!(s.call("nope", Map::new()).is_err());
    let e = s
        .call(
            "detect_boot_scheme",
            args(json!({"image_path": "esp/sdkconfig.rsa"})),
        )
        .unwrap_err();
    assert!(e.0.contains("BadMagic"), "{}", e.0);
}

#[test]
fn path_traversal_is_rejected() {
    let s = server();
    for p in [
        "../Cargo.toml",
        "esp/../../Cargo.toml",
        "../../../../../../../../etc/passwd",
    ] {
        let e = s.resolve(p).unwrap_err();
        assert!(
            e.0.contains("outside the server root") || e.0.contains("path"),
            "{p}: {}",
            e.0
        );
        assert!(
            s.call("detect_boot_scheme", args(json!({"image_path": p})))
                .is_err()
        );
    }
    // Absolute path outside the root.
    let outside = root().join("Cargo.toml").display().to_string();
    assert!(
        s.resolve(&outside)
            .unwrap_err()
            .0
            .contains("outside the server root")
    );
    // Absolute path inside the root is allowed.
    let inside = root()
        .join("tests/fixtures/esp/sdkconfig.rsa")
        .display()
        .to_string();
    assert!(s.resolve(&inside).is_ok());
    assert!(s.resolve("").is_err());
}

#[cfg(unix)]
#[test]
fn symlink_escape_is_rejected() {
    let dir = std::env::temp_dir().join(format!("pq-mcp-root-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("escape");
    let _ = std::fs::remove_file(&link);
    std::os::unix::fs::symlink(root().join("Cargo.toml"), &link).unwrap();
    let s = PqEmbedServer::new(&dir, Dataset::embedded().unwrap()).unwrap();
    assert!(
        s.resolve("escape")
            .unwrap_err()
            .0
            .contains("outside the server root")
    );
    std::fs::remove_dir_all(&dir).ok();
}

/// End to end over stdio with raw JSON-RPC, exactly as an MCP client would.
#[test]
fn stdio_protocol_round_trip() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_pq-embed-mcp"))
        .args([
            "--root",
            &root().join("tests/fixtures").display().to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut out = BufReader::new(child.stdout.take().unwrap());
    let mut send = |v: Value| {
        writeln!(stdin, "{v}").unwrap();
        stdin.flush().unwrap();
    };
    let mut recv = || -> Value {
        let mut line = String::new();
        out.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    send(
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"0"}}}),
    );
    let init = recv();
    assert_eq!(init["result"]["serverInfo"]["name"], "pq-embed", "{init}");
    send(json!({"jsonrpc":"2.0","method":"notifications/initialized"}));
    send(json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}));
    let list = recv();
    assert_eq!(
        list["result"]["tools"].as_array().unwrap().len(),
        5,
        "{list}"
    );
    send(
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{
        "name":"detect_boot_scheme","arguments":{"image_path":"mcuboot/signed_rsa-3072.bin"}}}),
    );
    let call = recv();
    assert_eq!(
        call["result"]["structuredContent"]["scheme"], "rsa-3072",
        "{call}"
    );
    send(
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{
        "name":"detect_boot_scheme","arguments":{"image_path":"../../Cargo.toml"}}}),
    );
    let err = recv();
    assert_eq!(err["result"]["isError"], true, "{err}");
    drop(stdin);
    let _ = child.wait();
}

/// Streamable HTTP: binds loopback, answers initialize over HTTP POST.
#[test]
fn http_transport_answers_initialize() {
    use std::io::Read;
    let mut child = Command::new(env!("CARGO_BIN_EXE_pq-embed-mcp"))
        .args([
            "--root",
            &root().join("tests/fixtures").display().to_string(),
            "--http",
            "127.0.0.1:0",
        ])
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let mut err = BufReader::new(child.stderr.take().unwrap());
    let mut addr = String::new();
    for _ in 0..5 {
        let mut line = String::new();
        err.read_line(&mut line).unwrap();
        if let Some(rest) = line
            .trim()
            .strip_prefix("pq-embed-mcp: streamable HTTP on http://")
        {
            addr = rest.trim_end_matches("/mcp").to_string();
            break;
        }
    }
    assert!(
        addr.starts_with("127.0.0.1:"),
        "no listen line, got {addr:?}"
    );
    let body = json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{
        "protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"0"}}})
    .to_string();
    let mut s = std::net::TcpStream::connect(&addr).unwrap();
    s.set_read_timeout(Some(std::time::Duration::from_secs(10)))
        .unwrap();
    write!(
        s,
        "POST /mcp HTTP/1.1\r\nHost: {addr}\r\nContent-Type: application/json\r\nAccept: application/json, text/event-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .unwrap();
    let mut resp = Vec::new();
    let _ = s.read_to_end(&mut resp);
    let text = String::from_utf8_lossy(&resp);
    let _ = child.kill();
    let _ = child.wait();
    assert!(text.starts_with("HTTP/1.1 200"), "{text}");
    assert!(text.contains("pq-embed"), "{text}");
}

/// Review regressions: UNC paths, missing files outside the root and bad years.
#[test]
fn review_regressions_paths_and_years() {
    let s = server();
    // UNC/network paths are refused lexically (no SMB connection is attempted).
    for p in [
        r"\\attacker.invalid\share\x.bin",
        "//attacker.invalid/share/x.bin",
    ] {
        assert!(
            s.resolve(p)
                .unwrap_err()
                .0
                .contains("outside the server root"),
            "{p}"
        );
    }
    // No existence oracle: a missing file above the root gets the same error as an existing one.
    let a = s.resolve("../does-not-exist-anywhere.bin").unwrap_err().0;
    let b = s.resolve("../Cargo.toml").unwrap_err().0;
    assert!(a.contains("outside the server root") && b.contains("outside the server root"));
    // Years are range checked, never truncated; wrong types are errors.
    let base = || {
        args(
            json!({"project_dir": "esp/project_rsa", "target_profile": "esp32-c6", "device_lifetime_years": 15}),
        )
    };
    let mut big = base();
    big.insert("deployment_year".into(), json!(4_294_969_296i64));
    assert!(s.call("migration_report", big).is_err());
    let mut text = base();
    text.insert("deployment_year".into(), json!("2000"));
    assert!(s.call("migration_report", text).is_err());
    let mut ok = base();
    ok.insert("deployment_year".into(), json!(2026));
    assert!(s.call("migration_report", ok).is_ok());
}
