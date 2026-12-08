//! fit_check engine (SPEC 6.2, ADR-003, ADR-005, ADR-006, ADR-008).
//!
//! The engine never mixes numbers from different implementations, never scales cycle
//! counts across core families, and returns `unknown` whenever a gating metric is missing.

use crate::OUTPUT_SCHEMA_VERSION;
use crate::data::{BenchmarkEntry, BenchmarkKind, DataScheme, Dataset, Metric, Profile, Scope};
use crate::model::{NumKind, Number, Status, round2};
use serde::{Deserialize, Serialize};

/// Default verify-time budget (policy, ADR-005).
pub const DEFAULT_TIME_BUDGET_MS: f64 = 1000.0;

/// fit_check candidates.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Candidate {
    #[serde(rename = "lms-sha256-h10-w8")]
    Lms,
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "hybrid-ecdsa-p256-ml-dsa-65")]
    HybridEcdsaP256MlDsa65,
    #[serde(rename = "slh-dsa-sha2-128s")]
    SlhDsa128s,
}

impl Candidate {
    /// All candidates in SPEC order.
    pub const ALL: [Candidate; 6] = [
        Candidate::Lms,
        Candidate::MlDsa44,
        Candidate::MlDsa65,
        Candidate::MlDsa87,
        Candidate::HybridEcdsaP256MlDsa65,
        Candidate::SlhDsa128s,
    ];

    /// Stable id.
    pub fn as_str(self) -> &'static str {
        match self {
            Candidate::Lms => "lms-sha256-h10-w8",
            Candidate::MlDsa44 => "ml-dsa-44",
            Candidate::MlDsa65 => "ml-dsa-65",
            Candidate::MlDsa87 => "ml-dsa-87",
            Candidate::HybridEcdsaP256MlDsa65 => "hybrid-ecdsa-p256-ml-dsa-65",
            Candidate::SlhDsa128s => "slh-dsa-sha2-128s",
        }
    }

    /// Parses an id.
    pub fn parse(s: &str) -> Option<Self> {
        Self::ALL.into_iter().find(|c| c.as_str() == s)
    }
}

/// Caller budgets.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Budgets {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ram_bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_time_ms: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code_bytes: Option<u64>,
}

/// fit_check input (schemas/tools/fit_check.input.json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FitInput {
    pub target_profile: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub candidate_schemes: Option<Vec<Candidate>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verify_clock_hz: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub budgets: Option<Budgets>,
}

/// Where a budget or clock came from.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Origin {
    Profile,
    PolicyDefault,
    Caller,
}

/// Output metric names.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum OutMetric {
    VerifyCodeBytes,
    VerifyStackBytes,
    VerifyRamBytes,
    SignatureBytes,
    PublicKeyBytes,
    VerifyCycles,
    VerifyTimeMs,
}

/// Profile summary.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ProfileRef {
    pub id: String,
    pub name: String,
    pub core_family: String,
}

/// Clock used for time estimates.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ClockOut {
    pub value: u64,
    pub origin: Origin,
    pub note: String,
}

/// One applied budget.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct BudgetOut {
    pub metric: OutMetric,
    pub value: f64,
    pub origin: Origin,
    pub note: String,
}

/// Metrics block.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Metrics {
    pub verify_code_bytes: Number,
    pub verify_stack_bytes: Number,
    pub verify_ram_bytes: Number,
    pub signature_bytes: Number,
    pub public_key_bytes: Number,
    pub verify_cycles: Number,
    pub verify_time_ms: Number,
}

/// One gating check.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Check {
    pub metric: OutMetric,
    pub budget: f64,
    pub status: Status,
}

/// Another implementation that was evaluated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Alternative {
    pub implementation: String,
    pub result: Status,
}

/// Result for one candidate.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct SchemeResult {
    pub scheme: String,
    pub implementation: Option<String>,
    pub result: Status,
    pub reference_point: bool,
    pub metrics: Metrics,
    pub checks: Vec<Check>,
    pub reasons: Vec<String>,
    pub alternatives: Vec<Alternative>,
}

/// fit_check output (schemas/tools/fit_check.output.json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct FitOutput {
    pub schema_version: String,
    pub profile: ProfileRef,
    pub verify_clock_hz: ClockOut,
    pub budgets: Vec<BudgetOut>,
    pub results: Vec<SchemeResult>,
}

/// fit_check errors.
#[derive(Debug, thiserror::Error, PartialEq)]
pub enum FitError {
    #[error("unknown profile '{id}'; valid profiles: {valid}")]
    UnknownProfile { id: String, valid: String },
    #[error("invalid input: {0}")]
    InvalidInput(String),
}

struct Ctx<'a> {
    ds: &'a Dataset,
    profile: &'a Profile,
    clock_hz: u64,
    ram_budget: f64,
    time_budget: f64,
    code_budget: Option<f64>,
}

/// Runs fit_check.
pub fn fit_check(ds: &Dataset, input: &FitInput) -> Result<FitOutput, FitError> {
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
    let budgets = input.budgets.clone().unwrap_or_default();
    let (clock_hz, clock_origin, clock_note) = match input.verify_clock_hz {
        Some(0) => return Err(FitError::InvalidInput("verify_clock_hz must be > 0".into())),
        Some(hz) if hz > profile.max_clock_hz => {
            return Err(FitError::InvalidInput(format!(
                "verify_clock_hz {hz} exceeds the {} maximum clock of {} Hz",
                profile.name, profile.max_clock_hz
            )));
        }
        Some(hz) => (hz, Origin::Caller, "Clock given by the caller.".to_string()),
        None => (
            profile.default_verify_clock_hz,
            Origin::Profile,
            profile.default_verify_clock_note.clone(),
        ),
    };
    if budgets.ram_bytes == Some(0)
        || budgets.code_bytes == Some(0)
        || budgets
            .verify_time_ms
            .is_some_and(|t| !t.is_finite() || !(0.001..=1e9).contains(&t))
    {
        return Err(FitError::InvalidInput("budgets must be positive".into()));
    }
    let mut budget_out = Vec::new();
    let ram_budget = match budgets.ram_bytes {
        Some(b) => {
            budget_out.push(BudgetOut {
                metric: OutMetric::VerifyRamBytes,
                value: b as f64,
                origin: Origin::Caller,
                note: "RAM budget given by the caller.".into(),
            });
            b as f64
        }
        None => {
            budget_out.push(BudgetOut {
                metric: OutMetric::VerifyRamBytes,
                value: profile.sram_bytes as f64,
                origin: Origin::Profile,
                note: "Physical SRAM of the chip: an upper bound only. The bootloader's real RAM budget is smaller; pass budgets.ram_bytes for a meaningful check.".into(),
            });
            profile.sram_bytes as f64
        }
    };
    let time_budget = match budgets.verify_time_ms {
        Some(t) => {
            budget_out.push(BudgetOut {
                metric: OutMetric::VerifyTimeMs,
                value: t,
                origin: Origin::Caller,
                note: "Verify time budget given by the caller.".into(),
            });
            t
        }
        None => {
            budget_out.push(BudgetOut {
                metric: OutMetric::VerifyTimeMs,
                value: DEFAULT_TIME_BUDGET_MS,
                origin: Origin::PolicyDefault,
                note: "pq-embed default policy (ADR-005), not a property of the chip.".into(),
            });
            DEFAULT_TIME_BUDGET_MS
        }
    };
    let code_budget = budgets.code_bytes.map(|c| {
        budget_out.push(BudgetOut {
            metric: OutMetric::VerifyCodeBytes,
            value: c as f64,
            origin: Origin::Caller,
            note: "Code size budget given by the caller.".into(),
        });
        c as f64
    });
    let ctx = Ctx {
        ds,
        profile,
        clock_hz,
        ram_budget,
        time_budget,
        code_budget,
    };
    let mut candidates = Vec::new();
    for c in input
        .candidate_schemes
        .clone()
        .unwrap_or_else(|| Candidate::ALL.to_vec())
    {
        if !candidates.contains(&c) {
            candidates.push(c);
        }
    }
    let results = candidates
        .into_iter()
        .map(|c| evaluate_candidate(&ctx, c))
        .collect();
    Ok(FitOutput {
        schema_version: OUTPUT_SCHEMA_VERSION.into(),
        profile: ProfileRef {
            id: profile.id.clone(),
            name: profile.name.clone(),
            core_family: profile.core_family.clone(),
        },
        verify_clock_hz: ClockOut {
            value: clock_hz,
            origin: clock_origin,
            note: clock_note,
        },
        budgets: budget_out,
        results,
    })
}

fn evaluate_candidate(ctx: &Ctx, c: Candidate) -> SchemeResult {
    match c {
        Candidate::Lms => single(ctx, c, DataScheme::LmsSha256H10W8),
        Candidate::MlDsa44 => single(ctx, c, DataScheme::MlDsa44),
        Candidate::MlDsa65 => single(ctx, c, DataScheme::MlDsa65),
        Candidate::MlDsa87 => single(ctx, c, DataScheme::MlDsa87),
        Candidate::SlhDsa128s => single(ctx, c, DataScheme::SlhDsaSha2_128s),
        Candidate::HybridEcdsaP256MlDsa65 => hybrid(ctx),
    }
}

fn platform_str(e: &BenchmarkEntry) -> String {
    let p = &e.platform;
    if p.core_family == "any" {
        return "any (standard constant)".into();
    }
    let mut s = p.chip.clone().unwrap_or_else(|| "chip not stated".into());
    if let Some(b) = &p.board {
        s.push_str(&format!(" ({b})"));
    }
    s.push_str(&format!(", {}", p.core_family));
    if let Some(hz) = p.clock_hz {
        s.push_str(&format!(", {} MHz", fmt_mhz(hz)));
    }
    s
}

fn fmt_mhz(hz: u64) -> String {
    let mhz = hz as f64 / 1e6;
    if mhz.fract() == 0.0 {
        format!("{mhz:.0}")
    } else {
        format!("{mhz}")
    }
}

fn kind_of(k: BenchmarkKind) -> NumKind {
    match k {
        BenchmarkKind::Measured => NumKind::Measured,
        BenchmarkKind::Published => NumKind::Published,
    }
}

fn from_entry(e: &BenchmarkEntry, unit: &str) -> Number {
    Number {
        value: Some(e.value),
        unit: unit.into(),
        kind: kind_of(e.kind),
        source: Some(e.source.url.clone()),
        platform: Some(platform_str(e)),
        formula: None,
        note: e.notes.clone(),
    }
}

/// Picks the preferred entry: measured over published, then exact chip, then newest file order.
fn best<'a>(mut v: Vec<&'a BenchmarkEntry>, profile: &Profile) -> Option<&'a BenchmarkEntry> {
    v.sort_by_key(|e| {
        (
            e.kind != BenchmarkKind::Measured,
            e.platform.chip.as_deref() != Some(profile.chip.as_str()),
        )
    });
    v.into_iter().next()
}

fn size_number(ctx: &Ctx, scheme: DataScheme, metric: Metric) -> Number {
    let v: Vec<&BenchmarkEntry> = ctx
        .ds
        .benchmarks
        .iter()
        .filter(|e| e.scheme == scheme && e.metric == metric)
        .collect();
    match best(v, ctx.profile) {
        Some(e) => from_entry(e, "bytes"),
        None => Number::unknown(
            "bytes",
            format!("no {metric:?} entry for {}", scheme.as_str()),
        ),
    }
}

/// How an entry's core family relates to the profile.
#[derive(PartialEq, Eq, Clone, Copy)]
enum Rel {
    SameChip,
    Compatible,
    Foreign,
}

fn relation(ctx: &Ctx, e: &BenchmarkEntry) -> Rel {
    if e.platform.chip.as_deref() == Some(ctx.profile.chip.as_str())
        && e.platform.core_family == ctx.profile.core_family
    {
        Rel::SameChip
    } else if e.platform.core_family == ctx.profile.core_family
        || ctx
            .profile
            .cycle_compatible_core_families
            .iter()
            .any(|f| f == &e.platform.core_family)
    {
        Rel::Compatible
    } else {
        Rel::Foreign
    }
}

struct ImplEval {
    implementation: String,
    metrics: Metrics,
    checks: Vec<Check>,
    result: Status,
    reasons: Vec<String>,
}

fn single(ctx: &Ctx, c: Candidate, scheme: DataScheme) -> SchemeResult {
    let sig = size_number(ctx, scheme, Metric::SignatureBytes);
    let pk = size_number(ctx, scheme, Metric::PublicKeyBytes);
    let mut impls: Vec<String> = ctx
        .ds
        .benchmarks
        .iter()
        .filter(|e| {
            e.scheme == scheme
                && matches!(
                    e.metric,
                    Metric::VerifyCycles | Metric::VerifyStackBytes | Metric::VerifyCodeBytes
                )
        })
        .map(|e| e.implementation.clone())
        .collect();
    impls.sort();
    impls.dedup();
    let mut evals: Vec<ImplEval> = Vec::new();
    let mut skipped: Vec<String> = Vec::new();
    for imp in &impls {
        match eval_impl(ctx, scheme, imp, &sig, &pk) {
            Some(ev) => evals.push(ev),
            None => skipped.push(imp.clone()),
        }
    }
    let reference_point = c == Candidate::SlhDsa128s;
    if evals.is_empty() {
        let why = if impls.is_empty() {
            format!(
                "No verify benchmark exists for {} in the dataset.",
                scheme.as_str()
            )
        } else {
            format!(
                "Only ISA-specific implementations exist ({}) and none was measured on a core family compatible with {}.",
                skipped.join(", "),
                ctx.profile.core_family
            )
        };
        let metrics = Metrics {
            verify_code_bytes: Number::unknown("bytes", why.clone()),
            verify_stack_bytes: Number::unknown("bytes", why.clone()),
            verify_ram_bytes: Number::unknown("bytes", "verify stack unknown"),
            signature_bytes: sig,
            public_key_bytes: pk,
            verify_cycles: Number::unknown("cycles", why.clone()),
            verify_time_ms: Number::unknown("ms", why.clone()),
        };
        let checks = gating_checks(ctx, &metrics, None);
        return SchemeResult {
            scheme: c.as_str().into(),
            implementation: None,
            result: combine_checks(&checks),
            reference_point,
            metrics,
            checks,
            reasons: vec![
                why,
                "Measure on hardware with the pq-embed hardware harness and ingest the result."
                    .into(),
            ],
            alternatives: Vec::new(),
        };
    }
    let chosen_idx = choose(&evals);
    let mut alternatives = Vec::new();
    let mut chosen = None;
    for (i, ev) in evals.into_iter().enumerate() {
        if i == chosen_idx {
            chosen = Some(ev);
        } else {
            alternatives.push(Alternative {
                implementation: ev.implementation,
                result: ev.result,
            });
        }
    }
    for s in skipped {
        alternatives.push(Alternative {
            implementation: s,
            result: Status::Unknown,
        });
    }
    match chosen {
        Some(ev) => SchemeResult {
            scheme: c.as_str().into(),
            implementation: Some(ev.implementation),
            result: ev.result,
            reference_point,
            metrics: ev.metrics,
            checks: ev.checks,
            reasons: ev.reasons,
            alternatives,
        },
        None => SchemeResult {
            scheme: c.as_str().into(),
            implementation: None,
            result: Status::Unknown,
            reference_point,
            metrics: Metrics {
                verify_code_bytes: Number::unknown("bytes", "internal: no implementation chosen"),
                verify_stack_bytes: Number::unknown("bytes", "internal: no implementation chosen"),
                verify_ram_bytes: Number::unknown("bytes", "internal: no implementation chosen"),
                signature_bytes: sig,
                public_key_bytes: pk,
                verify_cycles: Number::unknown("cycles", "internal: no implementation chosen"),
                verify_time_ms: Number::unknown("ms", "internal: no implementation chosen"),
            },
            checks: Vec::new(),
            reasons: Vec::new(),
            alternatives,
        },
    }
}

/// Chooses: fastest pass; else the implementation with the most known gating metrics (an
/// implementation without data never hides a data-backed result), then fewest fails.
fn choose(evals: &[ImplEval]) -> usize {
    let time = |ev: &ImplEval| ev.metrics.verify_time_ms.value.unwrap_or(f64::INFINITY);
    let known = |ev: &ImplEval| {
        ev.checks
            .iter()
            .filter(|c| c.status != Status::Unknown)
            .count()
    };
    let fails = |ev: &ImplEval| {
        ev.checks
            .iter()
            .filter(|c| c.status == Status::Fail)
            .count()
    };
    let mut idx: Vec<usize> = (0..evals.len()).collect();
    idx.sort_by(|&a, &b| {
        let (ea, eb) = match (evals.get(a), evals.get(b)) {
            (Some(x), Some(y)) => (x, y),
            _ => return std::cmp::Ordering::Equal,
        };
        (ea.result != Status::Pass)
            .cmp(&(eb.result != Status::Pass))
            .then(known(eb).cmp(&known(ea)))
            .then(fails(ea).cmp(&fails(eb)))
            .then(time(ea).total_cmp(&time(eb)))
            .then(ea.implementation.cmp(&eb.implementation))
    });
    idx.first().copied().unwrap_or(0)
}

fn eval_impl(
    ctx: &Ctx,
    scheme: DataScheme,
    imp: &str,
    sig: &Number,
    pk: &Number,
) -> Option<ImplEval> {
    let entries: Vec<&BenchmarkEntry> = ctx
        .ds
        .benchmarks
        .iter()
        .filter(|e| e.scheme == scheme && e.implementation == imp)
        .collect();
    let portable = entries.iter().all(|e| e.portable);
    let usable = |e: &&BenchmarkEntry| relation(ctx, e) != Rel::Foreign;
    if !portable && !entries.iter().any(usable) {
        return None;
    }
    let rank = |e: &BenchmarkEntry| match relation(ctx, e) {
        Rel::SameChip => 0u8,
        Rel::Compatible => 1,
        Rel::Foreign => 2,
    };
    // Prefer same chip, then compatible family, then (if allowed) foreign; measured first.
    let pick = |m: Metric, allow_foreign: bool| -> Option<&BenchmarkEntry> {
        entries
            .iter()
            .copied()
            .filter(|e| e.metric == m && (allow_foreign || relation(ctx, e) != Rel::Foreign))
            .min_by_key(|e| (rank(e), e.kind != BenchmarkKind::Measured))
    };
    let mut reasons = Vec::new();

    // Cycles and time: never across core families.
    let (cycles, time) = match pick(Metric::VerifyCycles, false) {
        Some(e) => {
            let rel = relation(ctx, e);
            let same_clock = e.platform.clock_hz == Some(ctx.clock_hz);
            let mut cyc = from_entry(e, "cycles");
            if !(rel == Rel::SameChip && same_clock) {
                cyc.kind = NumKind::ScaledEstimate;
                cyc.formula = Some(format!(
                    "cycles = {} (from {}; cycle count assumed unchanged at {} MHz on {})",
                    e.value as u64,
                    platform_str(e),
                    fmt_mhz(ctx.clock_hz),
                    ctx.profile.chip
                ));
                if e.platform.core_family != ctx.profile.core_family {
                    reasons.push(format!(
                        "Cycle count comes from core family '{}', accepted as compatible by the {} profile; indicative only until measured.",
                        e.platform.core_family, ctx.profile.id
                    ));
                }
            }
            let ms = round2(e.value / ctx.clock_hz as f64 * 1000.0);
            if !ms.is_finite() || !e.value.is_finite() {
                let why = "cycle count or clock produced a non-finite time".to_string();
                return Some(ImplEval {
                    implementation: imp.to_string(),
                    metrics: Metrics {
                        verify_code_bytes: Number::unknown("bytes", why.clone()),
                        verify_stack_bytes: Number::unknown("bytes", why.clone()),
                        verify_ram_bytes: Number::unknown("bytes", why.clone()),
                        signature_bytes: sig.clone(),
                        public_key_bytes: pk.clone(),
                        verify_cycles: Number::unknown("cycles", why.clone()),
                        verify_time_ms: Number::unknown("ms", why.clone()),
                    },
                    checks: Vec::new(),
                    result: Status::Unknown,
                    reasons: vec![why],
                });
            }
            let t = Number {
                value: Some(ms),
                unit: "ms".into(),
                kind: if cyc.kind == NumKind::ScaledEstimate {
                    NumKind::ScaledEstimate
                } else {
                    cyc.kind
                },
                source: cyc.source.clone(),
                platform: cyc.platform.clone(),
                formula: Some(format!(
                    "{} cycles / {} Hz * 1000 = {ms:.2} ms",
                    e.value as u64, ctx.clock_hz
                )),
                note: Some(
                    "Ignores flash wait states and cache effects at the target clock.".into(),
                ),
            };
            (cyc, t)
        }
        None => {
            let why = format!(
                "No {imp} cycle count for a core family compatible with {} ({}); cycle counts are never scaled across core families (ADR-003).",
                ctx.profile.chip, ctx.profile.core_family
            );
            (
                Number::unknown("cycles", why.clone()),
                Number::unknown("ms", why),
            )
        }
    };

    // Stack: across core families only for portable code, factor 1.0.
    let stack = match pick(Metric::VerifyStackBytes, portable) {
        Some(e) => {
            let rel = relation(ctx, e);
            let mut n = from_entry(e, "bytes");
            if rel != Rel::SameChip {
                n.kind = NumKind::ScaledEstimate;
                n.formula = Some(format!(
                    "stack = {} bytes * 1.0 (from {}{})",
                    e.value as u64,
                    platform_str(e),
                    if rel == Rel::Foreign {
                        "; portable C carried across ISA, buffers dominate stack"
                    } else {
                        ""
                    }
                ));
            }
            n
        }
        None => Number::unknown(
            "bytes",
            format!("No {imp} verify stack figure in the dataset."),
        ),
    };

    // Code size: never across core families.
    let code = match pick(Metric::VerifyCodeBytes, false) {
        Some(e) => {
            let mut n = from_entry(e, "bytes");
            if relation(ctx, e) != Rel::SameChip {
                n.kind = NumKind::ScaledEstimate;
                n.formula = Some(format!(
                    "code = {} bytes * 1.0 (from {}, same core family)",
                    e.value as u64,
                    platform_str(e)
                ));
            }
            if e.scope == Scope::SchemeOnly {
                let extra =
                    "Scheme code only; shared hash code is excluded, so this is a lower bound.";
                n.note = Some(match n.note {
                    Some(prev) => format!("{prev} {extra}"),
                    None => extra.into(),
                });
            }
            n
        }
        None => Number::unknown(
            "bytes",
            format!(
                "No {imp} code size for a core family compatible with {}; code size is never carried across ISAs (ADR-003).",
                ctx.profile.core_family
            ),
        ),
    };
    let code_scheme_only =
        pick(Metric::VerifyCodeBytes, false).is_some_and(|e| e.scope == Scope::SchemeOnly);

    let ram = ram_number(&stack, pk, sig);
    let metrics = Metrics {
        verify_code_bytes: code,
        verify_stack_bytes: stack,
        verify_ram_bytes: ram,
        signature_bytes: sig.clone(),
        public_key_bytes: pk.clone(),
        verify_cycles: cycles,
        verify_time_ms: time,
    };
    let checks = gating_checks(ctx, &metrics, Some(code_scheme_only));
    let result = combine_checks(&checks);
    for ch in &checks {
        if ch.status == Status::Unknown {
            reasons.push(format!(
                "{:?} is unknown, so the result cannot be pass.",
                ch.metric
            ));
        } else if ch.status == Status::Fail {
            reasons.push(format!(
                "{:?} exceeds the budget of {}.",
                ch.metric, ch.budget
            ));
        }
    }
    Some(ImplEval {
        implementation: imp.to_string(),
        metrics,
        checks,
        result,
        reasons,
    })
}

fn weakest(kinds: &[NumKind]) -> NumKind {
    kinds.iter().copied().max().unwrap_or(NumKind::Unknown)
}

fn ram_number(stack: &Number, pk: &Number, sig: &Number) -> Number {
    match (stack.value, pk.value, sig.value) {
        (Some(s), Some(p), Some(g))
            if stack.is_known() && pk.is_known() && sig.is_known() && (s + p + g).is_finite() =>
        {
            let total = s + p + g;
            let kind = weakest(&[stack.kind, pk.kind, sig.kind]);
            Number {
                value: Some(total),
                unit: "bytes".into(),
                kind,
                source: stack.source.clone(),
                platform: stack.platform.clone(),
                formula: Some(format!(
                    "ram = stack {} + public key {} + signature {} = {} bytes",
                    s as u64, p as u64, g as u64, total as u64
                )),
                note: Some("Assumes key and signature are copied into RAM; pqm4 stack excludes these buffers.".into()),
            }
        }
        _ => Number::unknown("bytes", "verify stack or a buffer size is unknown"),
    }
}

/// Gating checks (ADR-005). `code_scheme_only` = Some(true) means code size is a lower bound.
fn gating_checks(ctx: &Ctx, m: &Metrics, code_scheme_only: Option<bool>) -> Vec<Check> {
    let mut checks = vec![
        Check {
            metric: OutMetric::VerifyRamBytes,
            budget: ctx.ram_budget,
            status: status_for(&m.verify_ram_bytes, ctx.ram_budget, false),
        },
        Check {
            metric: OutMetric::VerifyTimeMs,
            budget: ctx.time_budget,
            status: status_for(&m.verify_time_ms, ctx.time_budget, false),
        },
    ];
    if let Some(cb) = ctx.code_budget {
        checks.push(Check {
            metric: OutMetric::VerifyCodeBytes,
            budget: cb,
            status: status_for(&m.verify_code_bytes, cb, code_scheme_only.unwrap_or(true)),
        });
    }
    checks
}

fn status_for(n: &Number, budget: f64, lower_bound_only: bool) -> Status {
    match n.value {
        Some(v) if n.is_known() => {
            if v > budget {
                Status::Fail
            } else if lower_bound_only {
                Status::Unknown
            } else {
                Status::Pass
            }
        }
        _ => Status::Unknown,
    }
}

fn combine_checks(checks: &[Check]) -> Status {
    if checks.iter().any(|c| c.status == Status::Fail) {
        Status::Fail
    } else if !checks.is_empty() && checks.iter().all(|c| c.status == Status::Pass) {
        Status::Pass
    } else {
        Status::Unknown
    }
}

fn add_sizes(a: &Number, b: &Number, label_a: &str, label_b: &str) -> Number {
    match (a.value, b.value) {
        (Some(x), Some(y)) if a.is_known() && b.is_known() => Number {
            value: Some(x + y),
            unit: a.unit.clone(),
            kind: weakest(&[a.kind, b.kind]),
            source: Some(format!(
                "{} ; {}",
                a.source.clone().unwrap_or_default(),
                b.source.clone().unwrap_or_default()
            )),
            platform: Some("any (standard constants)".into()),
            formula: Some(format!(
                "{label_a} {} + {label_b} {} = {}",
                x as u64,
                y as u64,
                (x + y) as u64
            )),
            note: None,
        },
        _ => Number::unknown(&a.unit, "a component size is unknown"),
    }
}

/// Hybrid ECDSA-P256 + ML-DSA-65 (ADR-008): sizes add, time adds, stack is the max.
/// Unknown components make the total unknown, but a known component alone can prove `fail`.
fn hybrid(ctx: &Ctx) -> SchemeResult {
    let ml = single(ctx, Candidate::MlDsa65, DataScheme::MlDsa65);
    let ec_sig = size_number(ctx, DataScheme::EcdsaP256, Metric::SignatureBytes);
    let ec_pk = size_number(ctx, DataScheme::EcdsaP256, Metric::PublicKeyBytes);
    let ec_has_perf = ctx.ds.benchmarks.iter().any(|e| {
        e.scheme == DataScheme::EcdsaP256
            && e.metric == Metric::VerifyCycles
            && relation(ctx, e) != Rel::Foreign
    });
    let ec_why = if ec_has_perf {
        "ECDSA-P256 verify data exists but hybrid combination of measured ECDSA figures is not modelled yet."
    } else {
        "No ECDSA-P256 verify cycles, stack or code size for this core family in the dataset (ADR-008)."
    };
    let sig = add_sizes(
        &ec_sig,
        &ml.metrics.signature_bytes,
        "ecdsa-p256 sig",
        "ml-dsa-65 sig",
    );
    let pk = add_sizes(
        &ec_pk,
        &ml.metrics.public_key_bytes,
        "ecdsa-p256 pk",
        "ml-dsa-65 pk",
    );
    let metrics = Metrics {
        verify_code_bytes: Number::unknown("bytes", ec_why),
        verify_stack_bytes: Number::unknown("bytes", ec_why),
        verify_ram_bytes: Number::unknown("bytes", ec_why),
        signature_bytes: sig.clone(),
        public_key_bytes: pk.clone(),
        verify_cycles: Number::unknown("cycles", ec_why),
        verify_time_ms: Number::unknown("ms", ec_why),
    };
    // Lower bounds from the ML-DSA-65 part alone.
    let mut reasons = vec![ec_why.to_string()];
    let ram_lb = match (ml.metrics.verify_stack_bytes.value, pk.value, sig.value) {
        (Some(s), Some(p), Some(g)) if ml.metrics.verify_stack_bytes.is_known() => Some(s + p + g),
        _ => None,
    };
    let time_lb = ml
        .metrics
        .verify_time_ms
        .value
        .filter(|_| ml.metrics.verify_time_ms.is_known());
    let lb_status = |lb: Option<f64>, budget: f64| match lb {
        Some(v) if v > budget => Status::Fail,
        _ => Status::Unknown,
    };
    let mut checks = vec![
        Check {
            metric: OutMetric::VerifyRamBytes,
            budget: ctx.ram_budget,
            status: lb_status(ram_lb, ctx.ram_budget),
        },
        Check {
            metric: OutMetric::VerifyTimeMs,
            budget: ctx.time_budget,
            status: lb_status(time_lb, ctx.time_budget),
        },
    ];
    if let Some(cb) = ctx.code_budget {
        let code_lb = ml
            .metrics
            .verify_code_bytes
            .value
            .filter(|_| ml.metrics.verify_code_bytes.is_known());
        checks.push(Check {
            metric: OutMetric::VerifyCodeBytes,
            budget: cb,
            status: lb_status(code_lb, cb),
        });
    }
    if let Some(t) = time_lb {
        reasons.push(format!(
            "ML-DSA-65 part alone: {t:.2} ms (lower bound for the hybrid)."
        ));
    }
    if let Some(r) = ram_lb {
        reasons.push(format!(
            "ML-DSA-65 stack plus both keys and signatures: {} bytes (lower bound for the hybrid).",
            r as u64
        ));
    }
    SchemeResult {
        scheme: Candidate::HybridEcdsaP256MlDsa65.as_str().into(),
        implementation: Some(format!(
            "ecdsa-p256: no data + ml-dsa-65: {}",
            ml.implementation.unwrap_or_else(|| "no data".into())
        )),
        result: combine_checks(&checks),
        reference_point: false,
        metrics,
        checks,
        reasons,
        alternatives: Vec::new(),
    }
}
