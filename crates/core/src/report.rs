//! migration_report (SPEC 6.3, ADR-004, ADR-007).

use crate::OUTPUT_SCHEMA_VERSION;
use crate::data::{BootFamily, Dataset};
use crate::detect::{
    DetectError, DetectInput, DetectOutput, Mutability, Platform, PlatformSel, Scheme, Stage,
    detect_boot_scheme,
};
use crate::fit::{Candidate, FitError, FitInput, FitOutput, SchemeResult, fit_check};
use crate::model::Status;
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Default deprecation year (NIST IR 8547 ipd, docs/research/external.md).
pub const DEFAULT_DEPRECATE_YEAR: i32 = 2030;
/// Default disallow year (NIST IR 8547 ipd).
pub const DEFAULT_DISALLOW_YEAR: i32 = 2035;

/// migration_report input.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ReportInput {
    pub project_dir: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<PathBuf>,
    pub target_profile: String,
    pub device_lifetime_years: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deployment_year: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub deprecate_year: Option<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub disallow_year: Option<i32>,
    /// When set (MCP server), every file read must resolve inside this canonical directory.
    #[serde(skip)]
    pub confine_to: Option<PathBuf>,
}

/// Risk levels.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum RiskLevel {
    Low,
    Medium,
    High,
    Critical,
}

impl RiskLevel {
    /// Stable id.
    pub fn as_str(self) -> &'static str {
        match self {
            RiskLevel::Low => "low",
            RiskLevel::Medium => "medium",
            RiskLevel::High => "high",
            RiskLevel::Critical => "critical",
        }
    }
}

/// Backends.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Backend {
    EspPqc,
    Wolfboot,
    Mcuboot,
}

impl Backend {
    fn as_str(self) -> &'static str {
        match self {
            Backend::EspPqc => "esp-pqc",
            Backend::Wolfboot => "wolfboot",
            Backend::Mcuboot => "mcuboot",
        }
    }

    /// Candidates the backend can verify, in preference order (SPEC 6.3 matrix).
    fn supported(self) -> &'static [Candidate] {
        match self {
            Backend::EspPqc | Backend::Wolfboot => &[
                Candidate::HybridEcdsaP256MlDsa65,
                Candidate::MlDsa65,
                Candidate::MlDsa44,
                Candidate::MlDsa87,
                Candidate::Lms,
            ],
            Backend::Mcuboot => &[Candidate::Lms],
        }
    }

    fn supports(self, c: Candidate) -> bool {
        match (self, c) {
            (Backend::EspPqc, Candidate::Lms) => false,
            _ => self.supported().contains(&c),
        }
    }
}

/// One migration step.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Step {
    pub order: u32,
    pub title: String,
    pub detail: String,
}

/// Blocker severity.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Severity {
    Blocking,
    Major,
    Minor,
}

/// A blocker.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Blocker {
    pub id: String,
    pub severity: Severity,
    pub title: String,
    pub detail: String,
}

/// migration_report output.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct MigrationReport {
    pub schema_version: String,
    pub risk_level: RiskLevel,
    pub risk_reasons: Vec<String>,
    pub end_of_life_year: i32,
    pub recommended_scheme: Option<String>,
    pub recommendation_confirmed: bool,
    pub recommended_backend: Option<Backend>,
    pub backend_maturity: String,
    pub steps: Vec<Step>,
    pub blockers: Vec<Blocker>,
    pub hardware_tests: Vec<String>,
    pub not_checked: Vec<String>,
    pub detection: DetectOutput,
    pub fit: FitOutput,
    pub markdown: String,
}

/// Report errors.
#[derive(Debug, thiserror::Error)]
pub enum ReportError {
    #[error("detection failed: {0}")]
    Detect(#[from] DetectError),
    #[error("fit_check failed: {0}")]
    Fit(#[from] FitError),
    #[error("invalid input: {0}")]
    Input(String),
}

/// Fixed list of what pq-embed does not check (ADR-004).
pub const NOT_CHECKED: [&str; 7] = [
    "Whether any signature is valid. pq-embed parses structure only and performs no cryptography.",
    "Side-channel and fault-injection resistance of the verifier implementation.",
    "Correctness of the PQ library (esp-pqc/liboqs, wolfCrypt) or of its integration.",
    "Key generation, storage, signing infrastructure and LMS/XMSS state management processes.",
    "Anti-rollback, flash encryption, debug port locking and other device hardening.",
    "TLS, KEM and any non-boot use of cryptography.",
    "Real RAM, flash and time budgets on your board. Resource checks use cited numbers, not your build.",
];

const SBV2_DOC: &str = "https://github.com/espressif/esp-idf/blob/69535ea1d4c87a04e97fe6a3976f86b3cad2eade/docs/en/security/secure-boot-v2.rst?plain=1";
const ESP_PQC_TARGETS: [&str; 3] = ["ESP32-C3", "ESP32-C5", "ESP32-C6"];

/// Current calendar year from the system clock (UTC).
pub fn current_year() -> i32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    year_from_unix_days((secs / 86_400) as i64)
}

/// Civil year from days since 1970-01-01 (Howard Hinnant's algorithm).
pub fn year_from_unix_days(days: i64) -> i32 {
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }) as i32
}

/// Builds the migration report. `current_year` is passed in for determinism.
pub fn migration_report(
    ds: &Dataset,
    input: &ReportInput,
    current_year: i32,
) -> Result<MigrationReport, ReportError> {
    let profile = ds
        .profile(&input.target_profile)
        .ok_or_else(|| FitError::UnknownProfile {
            id: input.target_profile.clone(),
            valid: ds
                .profiles
                .iter()
                .map(|p| p.id.as_str())
                .collect::<Vec<_>>()
                .join(", "),
        })?;
    let deprecate = input.deprecate_year.unwrap_or(DEFAULT_DEPRECATE_YEAR);
    let disallow = input.disallow_year.unwrap_or(DEFAULT_DISALLOW_YEAR);
    if input.device_lifetime_years > 50 {
        return Err(ReportError::Input(
            "device_lifetime_years must be between 0 and 50".into(),
        ));
    }
    if deprecate > disallow {
        return Err(ReportError::Input(
            "deprecate_year must not be later than disallow_year".into(),
        ));
    }
    let detection = detect_boot_scheme(&DetectInput {
        project_dir: Some(input.project_dir.clone()),
        image_path: input.image_path.clone(),
        platform: PlatformSel::Auto,
        confine_to: input.confine_to.clone(),
    })?;
    let fit = fit_check(
        ds,
        &FitInput {
            target_profile: profile.id.clone(),
            candidate_schemes: None,
            verify_clock_hz: None,
            budgets: None,
        },
    )?;
    let deployment_year = input.deployment_year.unwrap_or(current_year);
    let eol = deployment_year
        .saturating_add(i32::try_from(input.device_lifetime_years).unwrap_or(i32::MAX));

    // Backend.
    let backend = match detection.platform {
        Platform::EspIdf => Backend::EspPqc,
        Platform::Wolfboot => Backend::Wolfboot,
        Platform::Mcuboot => Backend::Mcuboot,
        Platform::Unknown => match profile.boot_family {
            BootFamily::EspIdf => Backend::EspPqc,
            BootFamily::GenericMcu => Backend::Wolfboot,
        },
    };
    let backend_maturity = match backend {
        Backend::EspPqc => "Evaluation grade. esp-pqc states it is \"for experimentation and evaluation only. It is not a production solution\" (https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/README.md?plain=1#L10-L16). The pqc_boot_verify example targets ESP32-C3, C5 and C6 and needs ESP-IDF >= 6.0.".to_string(),
        Backend::Wolfboot => "wolfBoot ships ML-DSA-44/65/87, LMS, XMSS and hybrid (SIGN_SECONDARY) verification (https://github.com/wolfSSL/wolfBoot/blob/957ebf44182c5ab9e11df15e6dd4754f5237a880/docs/PQ.md).".to_string(),
        Backend::Mcuboot => "No PQ signature support is merged in mcuboot (docs/research/mcuboot.md section 3); an LMS pull request is pending upstream (https://github.com/mcu-tools/mcuboot/pulls).".to_string(),
    };

    // Recommendation.
    let by_id = |c: Candidate| fit.results.iter().find(|r| r.scheme == c.as_str());
    // On esp-pqc the deployed hybrid is ML-DSA plus the device's existing SBV2 scheme, so the
    // ECDSA-P256 hybrid candidate only applies when SBV2 already uses ECDSA-P256.
    let esp_hybrid_ok = detection.scheme == Scheme::EcdsaP256;
    let supported: Vec<(Candidate, &SchemeResult)> = backend
        .supported()
        .iter()
        .copied()
        .filter(|c| backend.supports(*c))
        .filter(|c| {
            !(backend == Backend::EspPqc
                && *c == Candidate::HybridEcdsaP256MlDsa65
                && !esp_hybrid_ok)
        })
        .filter_map(|c| by_id(c).map(|r| (c, r)))
        .collect();
    let pick = supported
        .iter()
        .find(|(_, r)| r.result == Status::Pass)
        .map(|(c, _)| (*c, true))
        .or_else(|| {
            supported
                .iter()
                .find(|(_, r)| r.result == Status::Unknown)
                .map(|(c, _)| (*c, false))
        });
    let (recommended_scheme, confirmed) = match pick {
        Some((c, ok)) => (Some(c.as_str().to_string()), ok),
        None => (None, false),
    };

    // Risk (ADR-007).
    let mut risk_reasons = Vec::new();
    let pq_present = !detection.pq_signatures.is_empty();
    let bootloader_immutable = detection
        .chain
        .iter()
        .any(|l| l.stage == Stage::Bootloader && l.mutable == Mutability::No);
    let anchor_immutable = detection.field_changeable == Mutability::No || bootloader_immutable;
    risk_reasons.push(format!(
        "End of life {eol} = deployment year {deployment_year} + lifetime {} years; classical signatures deprecated after {deprecate} and disallowed after {disallow} (NIST IR 8547 ipd defaults, configurable).",
        input.device_lifetime_years
    ));
    let risk = if pq_present {
        risk_reasons.push(format!(
            "A PQ signature ({}) is already present in the analysed artifacts. Presence does not prove the bootloader enforces it.",
            detection
                .pq_signatures
                .iter()
                .map(|p| p.scheme.as_str())
                .collect::<Vec<_>>()
                .join(", ")
        ));
        RiskLevel::Low
    } else if detection.platform == Platform::Unknown {
        risk_reasons.push("The chain of trust could not be determined from the artifacts.".into());
        if eol > deprecate {
            RiskLevel::High
        } else {
            RiskLevel::Medium
        }
    } else if eol <= deprecate {
        risk_reasons.push(format!("Devices reach end of life by {deprecate}."));
        RiskLevel::Low
    } else if eol <= disallow {
        risk_reasons.push(format!(
            "Devices stay in the field past {deprecate} but not past {disallow}."
        ));
        RiskLevel::Medium
    } else if anchor_immutable {
        risk_reasons.push(format!(
            "Devices stay in the field past {disallow} and the link that verifies the application cannot receive a PQ verifier in the field."
        ));
        RiskLevel::Critical
    } else {
        risk_reasons.push(format!(
            "Devices stay in the field past {disallow}; a bootloader update path is needed before then."
        ));
        RiskLevel::High
    };

    // Blockers.
    let mut blockers = Vec::new();
    let mut add = |id: &str, severity: Severity, title: &str, detail: String| {
        blockers.push(Blocker {
            id: id.into(),
            severity,
            title: title.into(),
            detail,
        });
    };
    if detection.scheme == Scheme::None && !pq_present {
        add("NO-SECURE-BOOT", Severity::Major, "Signature verification is not enabled",
            "The analysed artifacts show no signature verification. Enable secure boot before planning a PQ migration.".into());
    }
    match detection.platform {
        Platform::EspIdf => {
            add(
                "ESP-ROM-CLASSICAL",
                Severity::Major,
                "ROM verifies the bootloader classically",
                format!(
                    "The ROM is immutable and only verifies RSA-3072/ECDSA SBV2 blocks ({SBV2_DOC}#L70). PQ verification can only cover the bootloader-to-app step; this residual risk remains on current silicon."
                ),
            );
            if !pq_present && detection.scheme != Scheme::None {
                add(
                    "ESP-BOOTLOADER-NOT-UPDATABLE",
                    Severity::Blocking,
                    "Deployed devices cannot gain a PQ verifier",
                    format!(
                        "The second stage bootloader is non-OTA upgradeable ({SBV2_DOC}#L704), so devices already in the field keep their classical-only bootloader. Migration applies to new production."
                    ),
                );
            }
            add("ESP-EFUSE-CLASSICAL", Severity::Minor, "eFuse holds only classical key digests",
                "eFuse key slots hold 32-byte digests of classical keys; the PQ public key must be compiled into the bootloader (https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/README.md?plain=1#L12-L14).".into());
        }
        Platform::Mcuboot => {
            add("MCUBOOT-NO-PQ", Severity::Blocking, "mcuboot has no merged PQ signature support",
                "Use wolfBoot, or track the pending mcuboot LMS pull request (simulator only, Mbed TLS 4.1). Keys are compiled into the bootloader, so either path needs a bootloader update.".into());
        }
        Platform::Unknown => {
            add("PLATFORM-UNKNOWN", Severity::Major, "Boot chain not recognised",
                "pq-embed found no sdkconfig, mcuboot/Zephyr config, wolfBoot .config or recognised image. Re-run with --image on a signed image.".into());
        }
        Platform::Wolfboot => {}
    }
    if backend == Backend::EspPqc {
        add(
            "ESP-PQC-EVALUATION",
            Severity::Major,
            "esp-pqc is evaluation grade",
            backend_maturity.clone(),
        );
        if !ESP_PQC_TARGETS.contains(&profile.chip.as_str()) {
            add(
                "ESP-PQC-TARGET",
                Severity::Major,
                "Chip is not an esp-pqc pqc_boot_verify target",
                format!(
                    "{} is not among the example's targets ({}) per https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/examples/pqc_boot_verify/README.md?plain=1#L1; porting the bootloader component is required.",
                    profile.chip,
                    ESP_PQC_TARGETS.join(", ")
                ),
            );
        }
    }
    if backend == Backend::Wolfboot {
        if let Some(rec) = recommended_scheme.as_deref() {
            let needed = match rec {
                "ml-dsa-87" => Some(12288),
                "ml-dsa-44" | "ml-dsa-65" | "hybrid-ecdsa-p256-ml-dsa-65" => Some(8192),
                "lms-sha256-h10-w8" => Some(4096),
                _ => None,
            };
            let configured = detection.evidence.iter().find_map(|e| {
                let t = e.excerpt.trim();
                t.strip_prefix("IMAGE_HEADER_SIZE").and_then(|r| {
                    r.trim_start_matches(['?', ':', '=', ' '])
                        .trim()
                        .parse::<u64>()
                        .ok()
                })
            });
            if let (Some(n), Some(c)) = (needed, configured) {
                if c < n {
                    add(
                        "WOLFBOOT-HEADER-SIZE",
                        Severity::Blocking,
                        "IMAGE_HEADER_SIZE too small",
                        format!(
                            "The project sets IMAGE_HEADER_SIZE={c}; wolfBoot's example configs for {rec} use {n} (https://github.com/wolfSSL/wolfBoot/blob/957ebf44182c5ab9e11df15e6dd4754f5237a880/config/examples). Partition layouts must account for the larger header."
                        ),
                    );
                }
            }
        }
    }
    match (recommended_scheme.as_deref(), confirmed) {
        (None, _) => add("NO-FITTING-SCHEME", Severity::Blocking, "No supported scheme fits",
            "Every scheme the backend supports fails the resource checks on this profile with the given budgets.".into()),
        (Some(s), false) => add("FIT-UNCONFIRMED", Severity::Major, "Resource fit is not confirmed",
            format!("{s} has unknown verify time, RAM or code size on {} in the dataset. Measure it with the pq-embed hardware harness (docs/hardware-measurements.md) and ingest the result.", profile.name)),
        _ => {}
    }
    if recommended_scheme.as_deref() == Some("lms-sha256-h10-w8") {
        add("LMS-STATEFUL", Severity::Major, "LMS keys are stateful",
            "Each LMS signature consumes key state; signing needs atomic, durable state storage (e.g. an HSM). H10 allows 1024 signatures per key.".into());
    }
    blockers.sort_by_key(|b| b.severity);

    // Steps.
    let rec = recommended_scheme
        .clone()
        .unwrap_or_else(|| "a PQ scheme".into());
    let mut steps: Vec<(String, String)> = Vec::new();
    match backend {
        Backend::EspPqc => {
            steps.push(("Prototype on a supported dev board".into(), format!("Build the esp-pqc example examples/pqc_boot_verify (https://github.com/espressif/esp-pqc) on an ESP32-C3/C5/C6 board with ESP-IDF >= 6.0 and confirm boot with {rec}. The example verifies ML-DSA-65 in the second stage bootloader before the existing SBV2 check.")));
            steps.push(("Measure on your target".into(), "Run the pq-embed harness (docs/hardware-measurements.md) to measure ML-DSA verify cycles, stack high-water mark and code size, then `pq-embed ingest` the JSON line.".into()));
            if detection.scheme == Scheme::None {
                steps.push(("Enable Secure Boot V2 first".into(), "The analysed artifacts show no Secure Boot V2 signature. Enable it (RSA-3072 or ECDSA) before adding the esp-pqc PQ block; esp-pqc's boot verification depends on SBV2 (PQC_SECURE_BOOT_ENABLED requires SECURE_BOOT_V2_ENABLED).".into()));
            }
            steps.push(("Keep the classical SBV2 check".into(), format!("Ship as a hybrid of {} and the existing SBV2 {} signature: the esp-pqc block is appended after the 4 KB SBV2 sector and its digest covers the classical sector, so both signatures must verify.", rec, detection.scheme.as_str())));
            steps.push(("Plan the key".into(), "Generate the ML-DSA key in your signing infrastructure; the public key is compiled into the bootloader (no eFuse slot), so the bootloader build is part of the trust chain.".into()));
            steps.push(("Update the signing pipeline".into(), "Sign each release with espsecure (SBV2) and then pqc_sign.py (or an equivalent HSM-backed flow) to append the 8 KB PQC block; budget OTA partition space for the extra 8 KB PQC block per image (on top of the existing 4 KB SBV2 sector).".into()));
            steps.push(("Apply to new production".into(), format!("Flash the PQ-capable bootloader on new units before burning secure boot eFuses. Installed units keep their bootloader ({SBV2_DOC}#L704).")));
        }
        Backend::Wolfboot => {
            steps.push(("Choose the configuration".into(), format!("Start from https://github.com/wolfSSL/wolfBoot/blob/957ebf44182c5ab9e11df15e6dd4754f5237a880/config/examples (sim-ml-dsa.config, sim-ml-dsa-ecc-hybrid.config, sim-lms.config) for {rec}; set SIGN, ML_DSA_LEVEL or LMS_* and IMAGE_HEADER_SIZE accordingly.")));
            steps.push(("Generate keys and keystore".into(), "Run tools/keytools/keygen (both keys at once for hybrid) to produce the keystore compiled into the bootloader.".into()));
            steps.push(("Measure on your target".into(), "Run the verify path on hardware and record cycles, stack and code size; ingest the numbers with `pq-embed ingest`.".into()));
            steps.push(("Update partitions and OTA".into(), "Grow the manifest header and update partitions for the larger header and signature.".into()));
            steps.push(("Roll out the bootloader".into(), "Deploy the new bootloader through your bootloader update path (wolfBoot self-update or factory); images signed for the new keystore must not reach devices that lack it.".into()));
        }
        Backend::Mcuboot => {
            steps.push(("Decide the path".into(), "Either evaluate the pending mcuboot LMS work (simulator only) or move to wolfBoot, which ships ML-DSA, LMS and hybrid verification today.".into()));
            steps.push(("Plan a bootloader update".into(), "mcuboot keys are compiled into bootutil_keys[]; any PQ key means a new bootloader build and a way to deliver it.".into()));
            steps.push((
                "Measure on your target".into(),
                "Measure verify cost on hardware and ingest it with `pq-embed ingest`.".into(),
            ));
        }
    }
    let steps = steps
        .into_iter()
        .enumerate()
        .map(|(i, (title, detail))| Step {
            order: i as u32 + 1,
            title,
            detail,
        })
        .collect::<Vec<_>>();

    // Hardware tests.
    let mut hardware_tests = vec![
        "Measure verify time at the bootloader's real clock and compare with the time budget.".to_string(),
        "Measure stack high-water mark of the verifier and the bootloader's real RAM budget (fit_check used physical SRAM as an upper bound).".to_string(),
        "Measure added code size in the bootloader partition.".to_string(),
        "Boot-time regression: cold boot time before and after.".to_string(),
        "OTA end to end with the larger signed image, including rollback.".to_string(),
        "Power loss during update leaves a bootable device.".to_string(),
    ];
    if pq_present || recommended_scheme.is_some() {
        hardware_tests.push("Confirm the bootloader rejects an image with a corrupted PQ signature block and one with the PQ block removed.".into());
    }

    let not_checked: Vec<String> = NOT_CHECKED.iter().map(|s| s.to_string()).collect();
    let mut report = MigrationReport {
        schema_version: OUTPUT_SCHEMA_VERSION.into(),
        risk_level: risk,
        risk_reasons,
        end_of_life_year: eol,
        recommended_scheme,
        recommendation_confirmed: confirmed,
        recommended_backend: Some(backend),
        backend_maturity,
        steps,
        blockers,
        hardware_tests,
        not_checked,
        detection,
        fit,
        markdown: String::new(),
    };
    report.markdown = render_markdown(&report, &profile.name);
    Ok(report)
}

fn fmt_num(n: &crate::model::Number) -> String {
    match n.value {
        Some(v) if n.unit == "ms" => format!("{v:.2} ms ({})", kind_str(n)),
        Some(v) => format!("{} {} ({})", v as u64, n.unit, kind_str(n)),
        None => "unknown".into(),
    }
}

fn kind_str(n: &crate::model::Number) -> &'static str {
    match n.kind {
        crate::model::NumKind::Measured => "measured",
        crate::model::NumKind::Published => "published",
        crate::model::NumKind::ScaledEstimate => "scaled estimate",
        crate::model::NumKind::Unknown => "unknown",
    }
}

fn status_str(s: Status) -> &'static str {
    match s {
        Status::Pass => "pass",
        Status::Fail => "fail",
        Status::Unknown => "unknown",
    }
}

/// Renders the Markdown report.
pub fn render_markdown(r: &MigrationReport, profile_name: &str) -> String {
    let d = &r.detection;
    let mut s = String::new();
    s.push_str("# PQ secure boot migration report\n\n");
    s.push_str("## Summary\n\n");
    s.push_str(&format!("- Target: {profile_name}\n"));
    s.push_str(&format!("- Risk level: **{}**\n", r.risk_level.as_str()));
    for why in &r.risk_reasons {
        s.push_str(&format!("  - {why}\n"));
    }
    s.push_str(&format!(
        "- Current scheme: {}{}\n",
        d.scheme.as_str(),
        d.key_size_bits
            .map(|b| format!(" ({b}-bit)"))
            .unwrap_or_default()
    ));
    s.push_str(&format!(
        "- Recommended scheme: {}{}\n",
        r.recommended_scheme.as_deref().unwrap_or("none"),
        if r.recommendation_confirmed {
            ""
        } else {
            " (not confirmed: resource fit unknown, measure on hardware)"
        }
    ));
    s.push_str(&format!(
        "- Recommended backend: {}\n- Backend maturity: {}\n\n",
        r.recommended_backend.map(|b| b.as_str()).unwrap_or("none"),
        r.backend_maturity
    ));

    s.push_str("## Chain of trust\n\n| Stage | Verified by | Scheme | Key location | Field changeable | Note |\n|---|---|---|---|---|---|\n");
    for l in &d.chain {
        s.push_str(&format!(
            "| {:?} | {:?} | {} | {} | {:?} | {} |\n",
            l.stage,
            l.verified_by,
            l.scheme.as_str(),
            l.key_location,
            l.mutable,
            l.note
        ));
    }
    s.push_str(&format!(
        "\nKey digest location: {}\n\n",
        d.key_digest_location.detail
    ));
    if !d.evidence.is_empty() {
        s.push_str("Evidence:\n\n");
        for e in &d.evidence {
            let at = match (e.line, e.byte_offset) {
                (Some(l), _) => format!("line {l}"),
                (_, Some(o)) => format!("byte {o}"),
                _ => String::new(),
            };
            s.push_str(&format!("- `{}` {at}: {}\n", e.path, e.excerpt));
        }
        s.push('\n');
    }
    if !d.warnings.is_empty() {
        s.push_str("Warnings:\n\n");
        for w in &d.warnings {
            s.push_str(&format!("- {w}\n"));
        }
        s.push('\n');
    }

    s.push_str(&format!(
        "## Fit on {profile_name} at {} MHz\n\n| Scheme | Result | Implementation | Verify time | Verify RAM | Signature | Public key |\n|---|---|---|---|---|---|---|\n",
        r.fit.verify_clock_hz.value as f64 / 1e6
    ));
    for x in &r.fit.results {
        s.push_str(&format!(
            "| {}{} | {} | {} | {} | {} | {} | {} |\n",
            x.scheme,
            if x.reference_point {
                " (reference)"
            } else {
                ""
            },
            status_str(x.result),
            x.implementation.as_deref().unwrap_or("none"),
            fmt_num(&x.metrics.verify_time_ms),
            fmt_num(&x.metrics.verify_ram_bytes),
            fmt_num(&x.metrics.signature_bytes),
            fmt_num(&x.metrics.public_key_bytes),
        ));
    }
    s.push_str("\nBudgets:\n\n");
    for b in &r.fit.budgets {
        s.push_str(&format!(
            "- {:?}: {} ({:?}). {}\n",
            b.metric, b.value, b.origin, b.note
        ));
    }
    s.push_str("\n`pass` means only that the cited numbers fit the stated budgets. `unknown` means the dataset has no applicable number.\n\n");

    s.push_str("## Blockers\n\n");
    if r.blockers.is_empty() {
        s.push_str("None found.\n\n");
    }
    for b in &r.blockers {
        s.push_str(&format!(
            "- **[{:?}] {}** ({}): {}\n",
            b.severity, b.title, b.id, b.detail
        ));
    }
    s.push_str("\n## Steps\n\n");
    for st in &r.steps {
        s.push_str(&format!("{}. **{}**: {}\n", st.order, st.title, st.detail));
    }
    s.push_str("\n## Hardware tests\n\n");
    for t in &r.hardware_tests {
        s.push_str(&format!("- {t}\n"));
    }
    s.push_str("\n## What this does not check\n\n");
    for t in &r.not_checked {
        s.push_str(&format!("- {t}\n"));
    }
    s.push_str("\n## Sources\n\n");
    let mut srcs: Vec<String> = r
        .fit
        .results
        .iter()
        .flat_map(|x| {
            [
                &x.metrics.verify_time_ms,
                &x.metrics.verify_ram_bytes,
                &x.metrics.signature_bytes,
                &x.metrics.public_key_bytes,
            ]
            .into_iter()
            .filter_map(|n| n.source.clone())
            .collect::<Vec<_>>()
        })
        .flat_map(|s| s.split(" ; ").map(str::to_string).collect::<Vec<_>>())
        .collect();
    srcs.sort();
    srcs.dedup();
    for src in srcs {
        s.push_str(&format!("- {src}\n"));
    }
    s.push_str("- NIST IR 8547 ipd: https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf (superseded by the final version, https://csrc.nist.gov/pubs/ir/8547/final)\n");
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn year_from_days() {
        assert_eq!(year_from_unix_days(0), 1970);
        assert_eq!(year_from_unix_days(20_430), 2025); // 2025-12-08
        assert_eq!(year_from_unix_days(20_795), 2026); // 2026-12-08
        assert_eq!(year_from_unix_days(-1), 1969);
    }
}
