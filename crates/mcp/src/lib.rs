//! pq-embed MCP server: tool definitions, root-confined path handling and dispatch.
//!
//! Tool input and output schemas are the files in `schemas/tools/`, served verbatim, so the
//! advertised schemas are exactly the ones in SPEC.md (test `mcp_tool_schemas_match_spec`).

use pq_embed_core::data::{BenchmarkKind, Dataset};
use pq_embed_core::detect::{DetectInput, PlatformSel, detect_boot_scheme};
use pq_embed_core::fit::{FitInput, fit_check};
use pq_embed_core::report::{ReportInput, current_year, migration_report};
use rmcp::model::{
    CallToolRequestParams, CallToolResponse, CallToolResult, ContentBlock, Implementation,
    ListToolsResult, PaginatedRequestParams, ServerCapabilities, ServerConfig, Tool,
    ToolAnnotations,
};
use rmcp::service::{RequestContext, RoleServer};
use rmcp::{ErrorData, ServerHandler};
use serde_json::{Map, Value, json};
use std::path::{Component, Path, PathBuf};
use std::sync::Arc;

type JsonObject = Map<String, Value>;

struct ToolDef {
    name: &'static str,
    title: &'static str,
    description: &'static str,
    input: &'static str,
    output: &'static str,
}

const TOOLS: [ToolDef; 5] = [
    ToolDef {
        name: "detect_boot_scheme",
        title: "Detect boot signing scheme",
        description: "Identify how a firmware project or signed image is verified at boot today: signature scheme, key size, where the key or its digest is anchored (eFuse, OTP, bootloader), whether that anchor can change in the field, and the chain of trust (ROM -> bootloader -> app). Supports ESP-IDF (sdkconfig, signed app .bin incl. esp-pqc ML-DSA blocks), mcuboot (imgtool images, Zephyr prj.conf) and wolfBoot (*_signed.bin, .config). Call this first. Every finding carries evidence (file + line or byte offset). platform=unknown with confidence=low is a normal answer when nothing is recognised. Paths are relative to the server root. Read only; performs no cryptography and does not check signature validity.",
        input: include_str!("../../../schemas/tools/detect_boot_scheme.input.json"),
        output: include_str!("../../../schemas/tools/detect_boot_scheme.output.json"),
    },
    ToolDef {
        name: "fit_check",
        title: "Check PQ verify fit on a target",
        description: "Estimate whether post-quantum signature verification (LMS h10 w8, ML-DSA-44/65/87, hybrid ECDSA-P256 + ML-DSA-65, SLH-DSA-128s as a reference) fits a target chip profile (see list_profiles). Every number has value, source, platform and kind = measured | published | scaled_estimate | unknown; estimates include their formula. Expect many 'unknown' results: the tool never scales cycle counts across CPU families and never guesses. 'pass' only means the cited numbers fit the stated budgets (RAM defaults to physical SRAM, an upper bound; time defaults to a 1000 ms policy budget); pass budgets for a meaningful check. Read only.",
        input: include_str!("../../../schemas/tools/fit_check.input.json"),
        output: include_str!("../../../schemas/tools/fit_check.output.json"),
    },
    ToolDef {
        name: "migration_report",
        title: "PQ secure boot migration report",
        description: "Produce a migration plan for moving a project's secure boot to post-quantum signatures: risk level (from device end-of-life vs classical signature deprecation 2030 / disallow 2035, configurable), recommended scheme and backend (esp-pqc, wolfBoot or mcuboot), ordered steps, blockers (e.g. ROM verifies the bootloader classically, digest burned in eFuse, bootloader not field-updatable), hardware tests, and a 'What this does not check' list. Returns JSON plus a Markdown rendering in `markdown`. recommendation_confirmed=false means the resource fit is unknown and must be measured. Read only.",
        input: include_str!("../../../schemas/tools/migration_report.input.json"),
        output: include_str!("../../../schemas/tools/migration_report.output.json"),
    },
    ToolDef {
        name: "list_profiles",
        title: "List target profiles",
        description: "List target chip profiles usable as target_profile (id, core, core family, max clock, SRAM, flash, boot family). Values are cited from datasheets. Read only.",
        input: include_str!("../../../schemas/tools/list_profiles.input.json"),
        output: include_str!("../../../schemas/tools/list_profiles.output.json"),
    },
    ToolDef {
        name: "list_benchmarks",
        title: "List benchmark data",
        description: "List the cited benchmark entries behind fit_check (verify cycles, stack, code size, key and signature sizes), optionally filtered by scheme, core_family or kind (measured = pq-embed hardware harness, published = third-party source). Each entry has a source URL. Read only.",
        input: include_str!("../../../schemas/tools/list_benchmarks.input.json"),
        output: include_str!("../../../schemas/tools/list_benchmarks.output.json"),
    },
];

/// Parses an embedded schema file into a JSON object.
fn schema(text: &str) -> Arc<JsonObject> {
    match serde_json::from_str::<Value>(text) {
        Ok(Value::Object(o)) => Arc::new(o),
        _ => Arc::new(JsonObject::new()),
    }
}

/// The tool list as advertised over MCP.
pub fn tools() -> Vec<Tool> {
    TOOLS
        .iter()
        .map(|d| {
            let mut t = Tool::new(d.name, d.description, schema(d.input));
            t.title = Some(d.title.to_string());
            t.output_schema = Some(schema(d.output));
            let mut ann = ToolAnnotations::default();
            ann.title = Some(d.title.to_string());
            ann.read_only_hint = Some(true);
            ann.destructive_hint = Some(false);
            ann.idempotent_hint = Some(true);
            ann.open_world_hint = Some(false);
            t.annotations = Some(ann);
            t
        })
        .collect()
}

/// A tool failure reported to the caller as an error result.
#[derive(Debug, PartialEq)]
pub struct ToolError(pub String);

/// The server state.
#[derive(Clone)]
pub struct PqEmbedServer {
    root: PathBuf,
    ds: Arc<Dataset>,
    /// Bounds concurrent tool calls (each may hold a 64 MiB image in memory).
    permits: Arc<tokio::sync::Semaphore>,
}

/// Maximum concurrent tool calls per server.
pub const MAX_CONCURRENT_CALLS: usize = 4;

/// `\\?\C:\x` becomes `C:\x`. Windows canonical paths are verbatim; user input usually is not.
fn strip_verbatim(p: &Path) -> PathBuf {
    let s = p.display().to_string();
    match s.strip_prefix(r"\\?\") {
        Some(rest) if !rest.starts_with("UNC") => PathBuf::from(rest),
        _ => p.to_path_buf(),
    }
}

impl PqEmbedServer {
    /// Creates a server confined to `root` (canonicalised).
    pub fn new(root: &Path, ds: Dataset) -> std::io::Result<Self> {
        Ok(PqEmbedServer {
            root: root.canonicalize()?,
            ds: Arc::new(ds),
            permits: Arc::new(tokio::sync::Semaphore::new(MAX_CONCURRENT_CALLS)),
        })
    }

    /// The canonical root.
    pub fn root(&self) -> &Path {
        &self.root
    }

    /// Resolves a caller path inside the root. Rejects anything outside it, including `..`
    /// escapes, absolute paths elsewhere, UNC/device paths and symlinks that leave the root
    ///. Lexical checks run before any filesystem access, so rejected paths are never
    /// touched (no SMB connection for UNC paths, no file-existence oracle).
    pub fn resolve(&self, p: &str) -> Result<PathBuf, ToolError> {
        let outside = || {
            ToolError(format!(
                "path '{p}' is outside the server root; pq-embed-mcp only reads files under --root"
            ))
        };
        if p.is_empty() || p.contains('\0') {
            return Err(ToolError("empty or invalid path".into()));
        }
        if (p.starts_with(r"\\") || p.starts_with("//")) && !Path::new(p).starts_with(&self.root) {
            return Err(outside());
        }
        let given = Path::new(p);
        let joined = if given.is_absolute() {
            if !(given.starts_with(&self.root) || given.starts_with(strip_verbatim(&self.root))) {
                return Err(outside());
            }
            given.to_path_buf()
        } else {
            if given
                .components()
                .any(|c| matches!(c, Component::Prefix(_) | Component::RootDir))
            {
                return Err(outside());
            }
            // Lexical containment: `..` may never climb above the root.
            let mut depth: i64 = 0;
            for c in given.components() {
                match c {
                    Component::ParentDir => depth -= 1,
                    Component::Normal(_) => depth += 1,
                    _ => {}
                }
                if depth < 0 {
                    return Err(outside());
                }
            }
            self.root.join(given)
        };
        let canon = joined
            .canonicalize()
            .map_err(|e| ToolError(format!("path '{p}': {e}")))?;
        if !canon.starts_with(&self.root) {
            return Err(outside());
        }
        Ok(canon)
    }

    /// Rewrites the root prefix to `.`. Never rewrites bare separators (e.g. `--root /`).
    fn rel(&self, s: &str) -> String {
        let mut out = s.to_string();
        for r in [
            self.root.display().to_string(),
            strip_verbatim(&self.root).display().to_string(),
        ] {
            if r.len() > 3 {
                out = out.replace(&r, ".");
            }
        }
        out
    }

    /// Dispatches a tool call. Returns the structured result.
    pub fn call(&self, name: &str, args: JsonObject) -> Result<Value, ToolError> {
        let args = Value::Object(args);
        let str_arg = |k: &str| args.get(k).and_then(Value::as_str);
        match name {
            "detect_boot_scheme" => {
                check_keys(&args, &["project_dir", "image_path", "platform"])?;
                let project_dir = str_arg("project_dir")
                    .map(|p| self.resolve(p))
                    .transpose()?;
                let image_path = str_arg("image_path").map(|p| self.resolve(p)).transpose()?;
                let platform = match str_arg("platform").unwrap_or("auto") {
                    "auto" => PlatformSel::Auto,
                    "esp-idf" => PlatformSel::EspIdf,
                    "mcuboot" => PlatformSel::Mcuboot,
                    "wolfboot" => PlatformSel::Wolfboot,
                    other => return Err(ToolError(format!("unknown platform '{other}'"))),
                };
                let out = detect_boot_scheme(&DetectInput {
                    project_dir,
                    image_path,
                    platform,
                    confine_to: Some(self.root.clone()),
                })
                .map_err(|e| ToolError(self.rel(&e.to_string())))?;
                let mut v = to_value(&out)?;
                self.relativize(&mut v);
                Ok(v)
            }
            "fit_check" => {
                let input: FitInput = serde_json::from_value(args)
                    .map_err(|e| ToolError(format!("invalid arguments: {e}")))?;
                let out = fit_check(&self.ds, &input).map_err(|e| ToolError(e.to_string()))?;
                to_value(&out)
            }
            "migration_report" => {
                check_keys(
                    &args,
                    &[
                        "project_dir",
                        "image_path",
                        "target_profile",
                        "device_lifetime_years",
                        "deployment_year",
                        "deprecate_year",
                        "disallow_year",
                    ],
                )?;
                let project_dir = self.resolve(
                    str_arg("project_dir")
                        .ok_or_else(|| ToolError("project_dir is required".into()))?,
                )?;
                let image_path = str_arg("image_path").map(|p| self.resolve(p)).transpose()?;
                let int = |k: &str| args.get(k).and_then(Value::as_i64);
                let lifetime = int("device_lifetime_years")
                    .filter(|v| (0..=50).contains(v))
                    .ok_or_else(|| {
                        ToolError("device_lifetime_years must be an integer 0..=50".into())
                    })?;
                let input = ReportInput {
                    project_dir,
                    image_path,
                    target_profile: str_arg("target_profile")
                        .ok_or_else(|| ToolError("target_profile is required".into()))?
                        .to_string(),
                    device_lifetime_years: lifetime as u32,
                    deployment_year: year(&args, "deployment_year")?,
                    deprecate_year: year(&args, "deprecate_year")?,
                    disallow_year: year(&args, "disallow_year")?,
                    confine_to: Some(self.root.clone()),
                };
                let out = migration_report(&self.ds, &input, current_year())
                    .map_err(|e| ToolError(self.rel(&e.to_string())))?;
                let mut v = to_value(&out)?;
                self.relativize(&mut v);
                Ok(v)
            }
            "list_profiles" => {
                check_keys(&args, &[])?;
                Ok(json!({
                    "schema_version": "1",
                    "profiles": self.ds.profiles.iter().map(|p| json!({
                        "id": p.id, "name": p.name, "core": p.core, "core_family": p.core_family,
                        "max_clock_hz": p.max_clock_hz, "sram_bytes": p.sram_bytes,
                        "flash_bytes": p.flash_bytes, "boot_family": p.boot_family,
                    })).collect::<Vec<_>>(),
                }))
            }
            "list_benchmarks" => {
                check_keys(&args, &["scheme", "core_family", "kind"])?;
                let scheme = str_arg("scheme");
                let fam = str_arg("core_family");
                let kind = match str_arg("kind") {
                    None => None,
                    Some("measured") => Some(BenchmarkKind::Measured),
                    Some("published") => Some(BenchmarkKind::Published),
                    Some(o) => return Err(ToolError(format!("unknown kind '{o}'"))),
                };
                let entries: Vec<_> = self
                    .ds
                    .benchmarks
                    .iter()
                    .filter(|e| scheme.is_none_or(|s| e.scheme.as_str() == s))
                    .filter(|e| fam.is_none_or(|f| e.platform.core_family == f))
                    .filter(|e| kind.is_none_or(|k| e.kind == k))
                    .collect();
                Ok(json!({"schema_version": "1", "entries": entries}))
            }
            other => Err(ToolError(format!("unknown tool '{other}'"))),
        }
    }

    /// Rewrites absolute paths under the root to `./...` so outputs do not leak host layout.
    fn relativize(&self, v: &mut Value) {
        match v {
            Value::String(s) => *s = self.rel(s),
            Value::Array(a) => a.iter_mut().for_each(|x| self.relativize(x)),
            Value::Object(o) => o.values_mut().for_each(|x| self.relativize(x)),
            _ => {}
        }
    }
}

/// Optional year argument; rejects non-integers and out-of-range values instead of truncating.
fn year(args: &Value, k: &str) -> Result<Option<i32>, ToolError> {
    match args.get(k) {
        None | Some(Value::Null) => Ok(None),
        Some(v) => v
            .as_i64()
            .and_then(|y| i32::try_from(y).ok())
            .filter(|y| (1970..=2200).contains(y))
            .map(Some)
            .ok_or_else(|| ToolError(format!("{k} must be an integer year between 1970 and 2200"))),
    }
}

fn check_keys(args: &Value, allowed: &[&str]) -> Result<(), ToolError> {
    if let Some(o) = args.as_object() {
        for k in o.keys() {
            if !allowed.contains(&k.as_str()) {
                return Err(ToolError(format!("unknown argument '{k}'")));
            }
        }
    }
    Ok(())
}

fn to_value<T: serde::Serialize>(v: &T) -> Result<Value, ToolError> {
    serde_json::to_value(v).map_err(|e| ToolError(e.to_string()))
}

const INSTRUCTIONS: &str = "pq-embed answers: can this device move its secure boot and OTA signing to post-quantum signatures, which scheme fits, and what is the migration plan. Typical flow: detect_boot_scheme on the project/image, list_profiles to pick the chip, then migration_report. 'unknown' is an honest, expected answer; never present unknown numbers as known. All tools are read only and paths are relative to the server root.";

impl ServerHandler for PqEmbedServer {
    fn get_info(&self) -> ServerConfig {
        ServerConfig::new(ServerCapabilities::builder().enable_tools().build())
            .with_server_info(Implementation::new("pq-embed", env!("CARGO_PKG_VERSION")))
            .with_instructions(INSTRUCTIONS)
    }

    async fn list_tools(
        &self,
        _request: Option<PaginatedRequestParams>,
        _context: RequestContext<RoleServer>,
    ) -> Result<ListToolsResult, ErrorData> {
        Ok(ListToolsResult {
            tools: tools(),
            ..Default::default()
        })
    }

    fn get_tool(&self, name: &str) -> Option<Tool> {
        tools().into_iter().find(|t| t.name == name)
    }

    async fn call_tool(
        &self,
        request: CallToolRequestParams,
        _context: RequestContext<RoleServer>,
    ) -> Result<CallToolResponse, ErrorData> {
        let args = request.arguments.unwrap_or_default();
        let _permit = self
            .permits
            .acquire()
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        let this = self.clone();
        let name = request.name.to_string();
        // Parsing reads files; keep it off the async executor threads.
        let res = tokio::task::spawn_blocking(move || this.call(&name, args))
            .await
            .map_err(|e| ErrorData::internal_error(e.to_string(), None))?;
        Ok(match res {
            Ok(v) => CallToolResult::structured(v).into(),
            Err(ToolError(m)) => CallToolResult::error(vec![ContentBlock::text(m)]).into(),
        })
    }
}
