//! Benchmark and profile dataset: types, loading (embedded + overlay) and validation.

mod benchmark;
mod profile;

pub use benchmark::{
    BenchmarkEntry, BenchmarkFile, BenchmarkKind, DataScheme, Metric, Platform, Scope, Source,
    Stat, Unit,
};
pub use profile::{BootFamily, Profile, ProfileFact};

use std::collections::HashSet;
use std::path::{Path, PathBuf};

/// Highest data `schema_version` this build understands.
pub const DATA_SCHEMA_VERSION: u64 = 1;

/// Maximum size of one data file read from an overlay directory.
pub const MAX_DATA_FILE_BYTES: u64 = 4 * 1024 * 1024;

/// Maximum number of overlay files loaded from a data directory.
pub const MAX_OVERLAY_FILES: usize = 256;

/// Data files compiled into the binary: (logical name, JSON text).
const EMBEDDED_BENCHMARKS: &[(&str, &str)] = &[
    (
        "benchmarks/pqm4.json",
        include_str!("../../../../data/benchmarks/pqm4.json"),
    ),
    (
        "benchmarks/esp-pqc.json",
        include_str!("../../../../data/benchmarks/esp-pqc.json"),
    ),
    (
        "benchmarks/sizes.json",
        include_str!("../../../../data/benchmarks/sizes.json"),
    ),
];

const EMBEDDED_PROFILES: &[(&str, &str)] = &profile::EMBEDDED;

/// Errors raised while loading or validating data.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum DataError {
    /// The file is not valid JSON or does not match the expected structure.
    #[error("{file}: invalid data: {message}")]
    Parse { file: String, message: String },
    /// The file declares a schema version this build does not support.
    #[error("{file}: schema_version {found} is not supported (max {DATA_SCHEMA_VERSION})")]
    Version { file: String, found: u64 },
    /// A semantic rule failed.
    #[error("{file}: entry {id}: {message}")]
    Invalid {
        file: String,
        id: String,
        message: String,
    },
    /// Reading an overlay file failed.
    #[error("{file}: {message}")]
    Io { file: String, message: String },
}

/// The loaded dataset.
#[derive(Debug, Clone, Default)]
pub struct Dataset {
    /// All benchmark entries, embedded first then overlay.
    pub benchmarks: Vec<BenchmarkEntry>,
    /// All profiles, embedded first then overlay.
    pub profiles: Vec<Profile>,
}

impl Dataset {
    /// Loads the embedded dataset only.
    pub fn embedded() -> Result<Self, DataError> {
        let mut ds = Dataset::default();
        for (name, text) in EMBEDDED_BENCHMARKS {
            ds.benchmarks
                .extend(parse_benchmark_file(name, text)?.entries);
        }
        for (name, text) in EMBEDDED_PROFILES {
            ds.profiles.push(parse_profile(name, text)?);
        }
        ds.validate()?;
        Ok(ds)
    }

    /// Loads the embedded dataset plus every `*.json` file under `dir/benchmarks` and
    /// `dir/profiles` (both optional).
    pub fn with_overlay(dir: &Path) -> Result<Self, DataError> {
        Self::with_overlay_replacing(dir, None)
    }

    /// Like [`Dataset::with_overlay`], but `replace = Some((file_name, text))` substitutes the
    /// content of `dir/benchmarks/<file_name>` (or adds it if absent) without touching disk.
    /// Used by ingest to validate the full resulting overlay before writing.
    pub fn with_overlay_replacing(
        dir: &Path,
        replace: Option<(&str, &str)>,
    ) -> Result<Self, DataError> {
        if !dir.is_dir() {
            return Err(DataError::Io {
                file: dir.display().to_string(),
                message: "data directory does not exist or is not a directory".into(),
            });
        }
        let mut ds = Self::embedded()?;
        let bench = json_files(&dir.join("benchmarks"))?;
        let profiles = json_files(&dir.join("profiles"))?;
        if bench.len() + profiles.len() > MAX_OVERLAY_FILES {
            return Err(DataError::Io {
                file: dir.display().to_string(),
                message: format!("more than {MAX_OVERLAY_FILES} overlay files"),
            });
        }
        if let Some((name, text)) = replace {
            ds.benchmarks
                .extend(parse_benchmark_file(name, text)?.entries);
        }
        for path in bench {
            if let Some((name, _)) = replace {
                if path.file_name().is_some_and(|f| f == name) {
                    continue;
                }
            }
            let (name, text) = read_capped(&path)?;
            ds.benchmarks
                .extend(parse_benchmark_file(&name, &text)?.entries);
        }
        for path in profiles {
            let (name, text) = read_capped(&path)?;
            ds.profiles.push(parse_profile(&name, &text)?);
        }
        ds.validate()?;
        Ok(ds)
    }

    /// Cross-file rules: unique entry ids and unique profile ids.
    pub fn validate(&self) -> Result<(), DataError> {
        let mut ids = HashSet::new();
        for e in &self.benchmarks {
            if !ids.insert(e.id.as_str()) {
                return Err(DataError::Invalid {
                    file: "<dataset>".into(),
                    id: e.id.clone(),
                    message: "duplicate benchmark id".into(),
                });
            }
        }
        let mut pids = HashSet::new();
        for p in &self.profiles {
            if !pids.insert(p.id.as_str()) {
                return Err(DataError::Invalid {
                    file: "<dataset>".into(),
                    id: p.id.clone(),
                    message: "duplicate profile id".into(),
                });
            }
        }
        Ok(())
    }

    /// Finds a profile by id.
    pub fn profile(&self, id: &str) -> Option<&Profile> {
        self.profiles.iter().find(|p| p.id == id)
    }
}

fn json_files(dir: &Path) -> Result<Vec<PathBuf>, DataError> {
    if !dir.is_dir() {
        return Ok(Vec::new());
    }
    let rd = std::fs::read_dir(dir).map_err(|e| DataError::Io {
        file: dir.display().to_string(),
        message: e.to_string(),
    })?;
    let mut out: Vec<PathBuf> = rd
        .filter_map(Result::ok)
        .map(|e| e.path())
        .filter(|p| p.extension().is_some_and(|x| x == "json") && p.is_file())
        .collect();
    out.sort();
    Ok(out)
}

fn read_capped(path: &Path) -> Result<(String, String), DataError> {
    let name = path.display().to_string();
    let meta = std::fs::metadata(path).map_err(|e| DataError::Io {
        file: name.clone(),
        message: e.to_string(),
    })?;
    if meta.len() > MAX_DATA_FILE_BYTES {
        return Err(DataError::Io {
            file: name,
            message: format!("file larger than {MAX_DATA_FILE_BYTES} bytes"),
        });
    }
    let text = std::fs::read_to_string(path).map_err(|e| DataError::Io {
        file: name.clone(),
        message: e.to_string(),
    })?;
    Ok((name, text))
}

fn check_version(file: &str, text: &str) -> Result<(), DataError> {
    let v: serde_json::Value = serde_json::from_str(text).map_err(|e| DataError::Parse {
        file: file.into(),
        message: e.to_string(),
    })?;
    let found = v
        .get("schema_version")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| DataError::Parse {
            file: file.into(),
            message: "missing integer schema_version".into(),
        })?;
    if found != DATA_SCHEMA_VERSION {
        return Err(DataError::Version {
            file: file.into(),
            found,
        });
    }
    Ok(())
}

/// Parses and validates one benchmark file.
pub fn parse_benchmark_file(file: &str, text: &str) -> Result<BenchmarkFile, DataError> {
    check_version(file, text)?;
    let parsed: BenchmarkFile = serde_json::from_str(text).map_err(|e| DataError::Parse {
        file: file.into(),
        message: e.to_string(),
    })?;
    for e in &parsed.entries {
        e.validate().map_err(|message| DataError::Invalid {
            file: file.into(),
            id: e.id.clone(),
            message,
        })?;
    }
    Ok(parsed)
}

/// Parses and validates one profile file.
pub fn parse_profile(file: &str, text: &str) -> Result<Profile, DataError> {
    check_version(file, text)?;
    let p: Profile = serde_json::from_str(text).map_err(|e| DataError::Parse {
        file: file.into(),
        message: e.to_string(),
    })?;
    p.validate().map_err(|message| DataError::Invalid {
        file: file.into(),
        id: p.id.clone(),
        message,
    })?;
    Ok(p)
}
