//! Target profile types (schemas/data/profile.json).

use serde::{Deserialize, Serialize};

/// Profiles compiled into the binary.
pub(super) const EMBEDDED: [(&str, &str); 5] = [
    (
        "profiles/esp32-s3.json",
        include_str!("../../../../data/profiles/esp32-s3.json"),
    ),
    (
        "profiles/esp32-c6.json",
        include_str!("../../../../data/profiles/esp32-c6.json"),
    ),
    (
        "profiles/esp32-h2.json",
        include_str!("../../../../data/profiles/esp32-h2.json"),
    ),
    (
        "profiles/stm32l4r5.json",
        include_str!("../../../../data/profiles/stm32l4r5.json"),
    ),
    (
        "profiles/rp2040.json",
        include_str!("../../../../data/profiles/rp2040.json"),
    ),
];

/// A cited fact backing a profile field.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProfileFact {
    /// Profile field the fact supports, e.g. `max_clock_hz`.
    pub field: String,
    /// Verbatim quote from the source.
    pub quote: String,
    /// Source URL.
    pub url: String,
}

/// Boot chain family of a profile.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum BootFamily {
    #[serde(rename = "esp-idf")]
    EspIdf,
    #[serde(rename = "generic-mcu")]
    GenericMcu,
}

/// A target chip profile.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Profile {
    pub schema_version: u64,
    pub id: String,
    pub name: String,
    pub chip: String,
    pub core: String,
    pub core_family: String,
    /// Benchmark core families whose cycle counts may be clock-scaled to this profile.
    pub cycle_compatible_core_families: Vec<String>,
    pub max_clock_hz: u64,
    pub sram_bytes: u64,
    pub flash_bytes: Option<u64>,
    pub boot_family: BootFamily,
    pub default_verify_clock_hz: u64,
    pub default_verify_clock_note: String,
    pub facts: Vec<ProfileFact>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notes: Option<String>,
}

impl Profile {
    /// Per-profile rules.
    pub fn validate(&self) -> Result<(), String> {
        if self.id.is_empty()
            || !self
                .id
                .chars()
                .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-')
        {
            return Err("id must match ^[a-z0-9][a-z0-9-]*$".into());
        }
        if self.max_clock_hz == 0 || self.sram_bytes == 0 || self.default_verify_clock_hz == 0 {
            return Err("clock and memory values must be positive".into());
        }
        if self.default_verify_clock_hz > self.max_clock_hz {
            return Err("default_verify_clock_hz exceeds max_clock_hz".into());
        }
        let mut cited = vec!["max_clock_hz", "sram_bytes", "core"];
        if self.flash_bytes.is_some() {
            cited.push("flash_bytes");
        }
        for field in cited {
            let ok = self
                .facts
                .iter()
                .any(|f| f.field == field && !f.quote.is_empty() && f.url.starts_with("https://"));
            if !ok {
                return Err(format!("field {field} needs a cited fact"));
            }
        }
        if !self.cycle_compatible_core_families.is_empty()
            && self.notes.as_deref().unwrap_or("").is_empty()
        {
            return Err("cycle_compatible_core_families needs a justification in notes".into());
        }
        Ok(())
    }
}
