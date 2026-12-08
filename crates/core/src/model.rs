//! Output value types shared by the tools.

use serde::{Deserialize, Serialize};

/// Three-valued result. `unknown` is a first-class answer.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Status {
    Pass,
    Unknown,
    Fail,
}

/// Provenance of an output number.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum NumKind {
    Measured,
    Published,
    ScaledEstimate,
    Unknown,
}

/// A number with provenance (SPEC section 4).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Number {
    pub value: Option<f64>,
    pub unit: String,
    pub kind: NumKind,
    pub source: Option<String>,
    pub platform: Option<String>,
    pub formula: Option<String>,
    pub note: Option<String>,
}

impl Number {
    /// An unknown value with a reason.
    pub fn unknown(unit: &str, why: impl Into<String>) -> Self {
        Number {
            value: None,
            unit: unit.into(),
            kind: NumKind::Unknown,
            source: None,
            platform: None,
            formula: None,
            note: Some(why.into()),
        }
    }

    /// True if a value is present.
    pub fn is_known(&self) -> bool {
        self.value.is_some() && self.kind != NumKind::Unknown
    }
}

/// Rounds to two decimals for deterministic output.
pub fn round2(x: f64) -> f64 {
    (x * 100.0).round() / 100.0
}
