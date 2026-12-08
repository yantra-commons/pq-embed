//! Benchmark entry types (schemas/data/benchmark_file.json).

use serde::{Deserialize, Serialize};

/// A benchmark data file.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkFile {
    /// Always 1 in this version.
    pub schema_version: u64,
    /// Short id of the data source, e.g. `pqm4`.
    pub source_id: String,
    /// Human description of the source.
    pub description: String,
    /// The entries.
    pub entries: Vec<BenchmarkEntry>,
}

/// Schemes that data can be recorded for.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum DataScheme {
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "slh-dsa-sha2-128s")]
    SlhDsaSha2_128s,
    #[serde(rename = "lms-sha256-h10-w8")]
    LmsSha256H10W8,
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
    #[serde(rename = "rsa-3072")]
    Rsa3072,
}

impl DataScheme {
    /// Stable string id.
    pub fn as_str(self) -> &'static str {
        match self {
            DataScheme::MlDsa44 => "ml-dsa-44",
            DataScheme::MlDsa65 => "ml-dsa-65",
            DataScheme::MlDsa87 => "ml-dsa-87",
            DataScheme::SlhDsaSha2_128s => "slh-dsa-sha2-128s",
            DataScheme::LmsSha256H10W8 => "lms-sha256-h10-w8",
            DataScheme::EcdsaP256 => "ecdsa-p256",
            DataScheme::Rsa3072 => "rsa-3072",
        }
    }
}

/// What was measured.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Hash)]
#[serde(rename_all = "snake_case")]
pub enum Metric {
    VerifyCycles,
    VerifyStackBytes,
    VerifyCodeBytes,
    SignatureBytes,
    PublicKeyBytes,
}

/// Unit of `value`.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Unit {
    Cycles,
    Bytes,
}

/// Statistic the value represents.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stat {
    Mean,
    Min,
    Max,
    Single,
    Constant,
}

/// Whether a code size covers everything needed or only the scheme itself.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Scope {
    Full,
    SchemeOnly,
}

/// Provenance of a stored number. `scaled_estimate` is never stored (ADR-006).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum BenchmarkKind {
    Measured,
    Published,
}

/// Where a number was measured.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Platform {
    /// Core family used for scaling decisions, `any` for size constants.
    pub core_family: String,
    pub chip: Option<String>,
    pub board: Option<String>,
    pub clock_hz: Option<u64>,
    pub toolchain: Option<String>,
}

/// Citation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Source {
    pub url: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub retrieved: Option<String>,
}

/// One cited number.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BenchmarkEntry {
    pub id: String,
    pub scheme: DataScheme,
    pub implementation: String,
    pub portable: bool,
    pub metric: Metric,
    pub value: f64,
    pub unit: Unit,
    pub stat: Stat,
    pub scope: Scope,
    pub kind: BenchmarkKind,
    pub platform: Platform,
    pub source: Source,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl BenchmarkEntry {
    /// Per-entry rules. Returns a message on failure.
    pub fn validate(&self) -> Result<(), String> {
        let id_ok = !self.id.is_empty()
            && self.id.chars().all(|c| {
                c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-')
            });
        if !id_ok {
            return Err("id must match ^[a-z0-9][a-z0-9._-]*$".into());
        }
        let url = self.source.url.trim();
        if url.len() < 8 || !(url.starts_with("https://") || url.starts_with("http://")) {
            return Err("source.url must be an http(s) URL".into());
        }
        if !self.value.is_finite() || self.value < 0.0 || self.value > 1e12 {
            return Err("value must be a finite number between 0 and 1e12".into());
        }
        if url.chars().any(char::is_whitespace)
            || url
                .split("://")
                .nth(1)
                .is_none_or(|rest| rest.split('/').next().is_none_or(str::is_empty))
        {
            return Err("source.url must be a well-formed http(s) URL with a host".into());
        }
        let expected_unit = match self.metric {
            Metric::VerifyCycles => Unit::Cycles,
            _ => Unit::Bytes,
        };
        if self.unit != expected_unit {
            return Err(format!(
                "unit for {:?} must be {expected_unit:?}",
                self.metric
            ));
        }
        if self.platform.core_family.trim().is_empty() {
            return Err("platform.core_family must not be empty".into());
        }
        if self.kind == BenchmarkKind::Measured
            && (self.platform.chip.is_none() || self.platform.clock_hz.is_none())
        {
            return Err("measured entries need platform.chip and platform.clock_hz".into());
        }
        if self.metric == Metric::VerifyCycles && self.platform.core_family == "any" {
            return Err("cycle counts need a concrete core_family".into());
        }
        Ok(())
    }
}
