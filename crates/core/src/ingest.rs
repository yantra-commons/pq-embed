//! `ingest`: turn hardware-harness JSON lines into `measured` dataset entries.
//!
//! Harness line format (one JSON object per line, see docs/hardware-measurements.md):
//! ```json
//! {"pq_embed_harness":1,"scheme":"ml-dsa-65","implementation":"esp-pqc/liboqs",
//!  "chip":"ESP32-C6","board":"ESP32-C6-DevKitC-1","clock_hz":160000000,
//!  "iterations":100,"verify_cycles_mean":123,"verify_cycles_min":120,"verify_cycles_max":130,
//!  "verify_stack_bytes":4567,"verify_code_bytes":null,"toolchain":"ESP-IDF v6.0"}
//! ```

use crate::data::{
    BenchmarkEntry, BenchmarkFile, BenchmarkKind, DataScheme, Dataset, Metric, Platform, Profile,
    Scope, Source, Stat, Unit,
};
use serde::Deserialize;
use std::path::{Path, PathBuf};

/// Maximum accepted line length.
pub const MAX_LINE_BYTES: usize = 64 * 1024;

/// One harness record.
#[derive(Debug, Clone, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct HarnessRecord {
    pub pq_embed_harness: u32,
    pub scheme: DataScheme,
    pub implementation: String,
    pub chip: String,
    #[serde(default)]
    pub board: Option<String>,
    pub clock_hz: u64,
    pub iterations: u32,
    pub verify_cycles_mean: Option<f64>,
    #[serde(default)]
    pub verify_cycles_min: Option<f64>,
    #[serde(default)]
    pub verify_cycles_max: Option<f64>,
    pub verify_stack_bytes: Option<f64>,
    #[serde(default)]
    pub verify_code_bytes: Option<f64>,
    #[serde(default)]
    pub toolchain: Option<String>,
    #[serde(default)]
    pub portable: Option<bool>,
}

/// Ingest errors.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum IngestError {
    #[error("line {line}: {message}")]
    Line { line: usize, message: String },
    #[error("{0}")]
    Invalid(String),
    #[error("{path}: {message}")]
    Io { path: String, message: String },
}

fn slug(s: &str) -> String {
    let mut out: String = s
        .to_ascii_lowercase()
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '.' || c == '-' {
                c
            } else {
                '-'
            }
        })
        .collect();
    while out.contains("--") {
        out = out.replace("--", "-");
    }
    out.trim_matches('-').to_string()
}

/// Parses harness output. Lines that do not start with `{` are ignored, so a raw serial log
/// can be passed directly.
pub fn parse_lines(text: &str) -> Result<Vec<HarnessRecord>, IngestError> {
    let mut out = Vec::new();
    for (i, raw) in text.lines().enumerate() {
        let line = raw.trim();
        let Some(start) = line.find("{\"pq_embed_harness\"") else {
            continue;
        };
        let json = line.get(start..).unwrap_or("");
        if json.len() > MAX_LINE_BYTES {
            return Err(IngestError::Line {
                line: i + 1,
                message: format!("longer than {MAX_LINE_BYTES} bytes"),
            });
        }
        let rec: HarnessRecord = serde_json::from_str(json).map_err(|e| IngestError::Line {
            line: i + 1,
            message: e.to_string(),
        })?;
        if rec.pq_embed_harness != 1 {
            return Err(IngestError::Line {
                line: i + 1,
                message: format!(
                    "unsupported harness format version {}",
                    rec.pq_embed_harness
                ),
            });
        }
        if rec.clock_hz == 0 || rec.iterations == 0 {
            return Err(IngestError::Line {
                line: i + 1,
                message: "clock_hz and iterations must be positive".into(),
            });
        }
        out.push(rec);
    }
    if out.is_empty() {
        return Err(IngestError::Invalid(
            "no {\"pq_embed_harness\":1,...} lines found in the input".into(),
        ));
    }
    Ok(out)
}

/// Finds the profile for a chip name (case-insensitive) unless one is given.
pub fn profile_for<'a>(
    ds: &'a Dataset,
    chip: &str,
    explicit: Option<&str>,
) -> Result<&'a Profile, IngestError> {
    if let Some(id) = explicit {
        return ds
            .profile(id)
            .ok_or_else(|| IngestError::Invalid(format!("unknown profile '{id}'")));
    }
    let matches: Vec<&Profile> = ds
        .profiles
        .iter()
        .filter(|p| p.chip.eq_ignore_ascii_case(chip) || p.id.eq_ignore_ascii_case(chip))
        .collect();
    if matches.len() > 1 {
        return Err(IngestError::Invalid(format!(
            "chip '{chip}' matches several profiles ({}); pass --profile",
            matches
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        )));
    }
    matches.into_iter().next().ok_or_else(|| {
        IngestError::Invalid(format!(
            "no profile matches chip '{chip}'; pass --profile with one of: {}",
            ds.profiles
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ))
    })
}

/// Converts records into `measured` entries.
pub fn to_entries(
    ds: &Dataset,
    records: &[HarnessRecord],
    source_url: &str,
    profile: Option<&str>,
    retrieved: &str,
) -> Result<Vec<BenchmarkEntry>, IngestError> {
    let mut out = Vec::new();
    for r in records {
        let p = profile_for(ds, &r.chip, profile)?;
        let base = format!(
            "measured.{}.{}.{}.{}hz",
            slug(&p.chip),
            r.scheme.as_str(),
            slug(&r.implementation),
            r.clock_hz
        );
        let platform = Platform {
            core_family: p.core_family.clone(),
            chip: Some(p.chip.clone()),
            board: r.board.clone(),
            clock_hz: Some(r.clock_hz),
            toolchain: r.toolchain.clone(),
        };
        let mk =
            |metric: Metric, value: f64, stat: Stat, scope: Scope, suffix: &str, notes: String| {
                BenchmarkEntry {
                    id: format!("{base}.{suffix}"),
                    scheme: r.scheme,
                    implementation: r.implementation.clone(),
                    portable: r.portable.unwrap_or(true),
                    metric,
                    value,
                    unit: if metric == Metric::VerifyCycles {
                        Unit::Cycles
                    } else {
                        Unit::Bytes
                    },
                    stat,
                    scope,
                    kind: BenchmarkKind::Measured,
                    platform: platform.clone(),
                    source: Source {
                        url: source_url.to_string(),
                        file: None,
                        line: None,
                        retrieved: Some(retrieved.to_string()),
                    },
                    notes: Some(notes),
                }
            };
        if let Some(v) = r.verify_cycles_mean {
            out.push(mk(
                Metric::VerifyCycles,
                v,
                Stat::Mean,
                Scope::Full,
                "verify_cycles",
                format!(
                    "pq-embed harness, mean over {} verifications{}",
                    r.iterations,
                    match (r.verify_cycles_min, r.verify_cycles_max) {
                        (Some(a), Some(b)) => format!(" (min {a}, max {b})"),
                        _ => String::new(),
                    }
                ),
            ));
        }
        if let Some(v) = r.verify_stack_bytes {
            out.push(mk(
                Metric::VerifyStackBytes,
                v,
                Stat::Max,
                Scope::Full,
                "verify_stack_bytes",
                "pq-embed harness, stack high-water mark of the verify task".into(),
            ));
        }
        if let Some(v) = r.verify_code_bytes {
            out.push(mk(
                Metric::VerifyCodeBytes,
                v,
                Stat::Single,
                Scope::Full,
                "verify_code_bytes",
                "pq-embed harness, verify-path code size from the build size report".into(),
            ));
        }
    }
    let mut seen = std::collections::HashSet::new();
    for e in &out {
        e.validate()
            .map_err(|m| IngestError::Invalid(format!("{}: {m}", e.id)))?;
        if !seen.insert(e.id.clone()) {
            return Err(IngestError::Invalid(format!(
                "duplicate measurement {} in one input; keep one line per chip, scheme, implementation and clock",
                e.id
            )));
        }
    }
    Ok(out)
}

/// Merges entries into `<data_dir>/benchmarks/measured.json` (replacing equal ids) and checks
/// the whole dataset still validates before replacing the file. Returns the file path.
pub fn write_measured(
    data_dir: &Path,
    entries: Vec<BenchmarkEntry>,
) -> Result<PathBuf, IngestError> {
    let dir = data_dir.join("benchmarks");
    std::fs::create_dir_all(&dir).map_err(|e| IngestError::Io {
        path: dir.display().to_string(),
        message: e.to_string(),
    })?;
    let path = dir.join("measured.json");
    let mut file = if path.exists() {
        let text = std::fs::read_to_string(&path).map_err(|e| IngestError::Io {
            path: path.display().to_string(),
            message: e.to_string(),
        })?;
        crate::data::parse_benchmark_file(&path.display().to_string(), &text)
            .map_err(|e| IngestError::Invalid(e.to_string()))?
    } else {
        BenchmarkFile {
            schema_version: 1,
            source_id: "measured".into(),
            description: "Measurements ingested from the pq-embed hardware harness.".into(),
            entries: Vec::new(),
        }
    };
    for e in entries {
        file.entries.retain(|x| x.id != e.id);
        file.entries.push(e);
    }
    let text = serde_json::to_string_pretty(&file)
        .map_err(|e| IngestError::Invalid(e.to_string()))?
        + "\n";
    // Validate the complete resulting overlay (embedded data, every other overlay file and
    // the new measured.json) before anything is written.
    Dataset::with_overlay_replacing(data_dir, Some(("measured.json", &text)))
        .map_err(|e| IngestError::Invalid(e.to_string()))?;
    let tmp = dir.join(format!("measured.json.{}.tmp", std::process::id()));
    std::fs::write(&tmp, &text).map_err(|e| IngestError::Io {
        path: tmp.display().to_string(),
        message: e.to_string(),
    })?;
    std::fs::rename(&tmp, &path).map_err(|e| IngestError::Io {
        path: path.display().to_string(),
        message: e.to_string(),
    })?;
    Ok(path)
}
