//! pq-embed command line interface (SPEC section 8).
//!
//! Exit codes: 0 success, 1 usage error, 2 input error, 3 policy failure (`--fail-on`).

use clap::{Parser, Subcommand, ValueEnum};
use pq_embed_core::data::{BenchmarkKind, Dataset};
use pq_embed_core::detect::{DetectInput, DetectOutput, PlatformSel, detect_boot_scheme};
use pq_embed_core::fit::{Budgets, Candidate, FitInput, FitOutput, fit_check};
use pq_embed_core::ingest;
use pq_embed_core::model::Status;
use pq_embed_core::report::{ReportInput, RiskLevel, current_year, migration_report};
use std::path::PathBuf;
use std::process::ExitCode;

#[derive(Parser)]
#[command(
    name = "pq-embed",
    version,
    about = "Can this device move its secure boot to post-quantum signatures? Detects the current scheme, checks PQ verify fit with cited numbers, and writes a migration plan.",
    after_help = "Exit codes: 0 success, 1 usage error, 2 input error, 3 policy failure (--fail-on)."
)]
struct Cli {
    /// Extra data directory with benchmarks/ and profiles/ overlays (also PQ_EMBED_DATA_DIR).
    #[arg(long, global = true, env = "PQ_EMBED_DATA_DIR")]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Clone, Copy, ValueEnum)]
enum PlatformArg {
    Auto,
    EspIdf,
    Mcuboot,
    Wolfboot,
}

#[derive(Clone, Copy, ValueEnum, PartialEq)]
enum Format {
    Md,
    Json,
}

#[derive(Clone, Copy, ValueEnum)]
enum FailOn {
    Medium,
    High,
    Critical,
}

#[derive(Clone, Copy, ValueEnum)]
enum KindArg {
    Measured,
    Published,
}

#[derive(Subcommand)]
enum Cmd {
    /// Detect the current boot signing scheme and chain of trust.
    Detect {
        /// Firmware project directory (sdkconfig, prj.conf, wolfBoot .config).
        #[arg(long)]
        project: Option<PathBuf>,
        /// Signed image file.
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long, value_enum, default_value_t = PlatformArg::Auto)]
        platform: PlatformArg,
        /// Print JSON (schemas/tools/detect_boot_scheme.output.json).
        #[arg(long)]
        json: bool,
    },
    /// Check whether PQ signature verification fits a target profile.
    Fit {
        #[arg(long)]
        profile: String,
        /// Comma-separated candidates (default: all six).
        #[arg(long, value_delimiter = ',')]
        schemes: Vec<String>,
        #[arg(long)]
        clock_hz: Option<u64>,
        /// RAM budget for verify stack + key + signature, bytes.
        #[arg(long)]
        ram_budget: Option<u64>,
        #[arg(long)]
        time_budget_ms: Option<f64>,
        #[arg(long)]
        code_budget: Option<u64>,
        #[arg(long)]
        json: bool,
    },
    /// Write a migration report (Markdown or JSON).
    Report {
        #[arg(long)]
        project: PathBuf,
        #[arg(long)]
        image: Option<PathBuf>,
        #[arg(long)]
        profile: String,
        /// Device lifetime in years from deployment.
        #[arg(long, value_parser = clap::value_parser!(u32).range(0..=50))]
        lifetime: u32,
        #[arg(long)]
        deployment_year: Option<i32>,
        #[arg(long)]
        deprecate_year: Option<i32>,
        #[arg(long)]
        disallow_year: Option<i32>,
        #[arg(long, value_enum, default_value_t = Format::Md)]
        format: Format,
        /// Exit with code 3 when the risk level is at or above this level.
        #[arg(long, value_enum)]
        fail_on: Option<FailOn>,
    },
    /// List target profiles.
    Profiles {
        #[arg(long)]
        json: bool,
    },
    /// List benchmark entries.
    Benchmarks {
        #[arg(long)]
        scheme: Option<String>,
        #[arg(long)]
        core_family: Option<String>,
        #[arg(long, value_enum)]
        kind: Option<KindArg>,
        #[arg(long)]
        json: bool,
    },
    /// Add hardware-harness measurements (JSON lines or a raw serial log) as `measured` entries.
    Ingest {
        /// File with harness output; `-` reads stdin.
        file: PathBuf,
        /// URL where the measurement can be checked (CI log, commit, issue). Required.
        #[arg(long)]
        source_url: Option<String>,
        /// Profile id if the chip name does not match a profile.
        #[arg(long)]
        profile: Option<String>,
        /// Validate and print entries without writing.
        #[arg(long)]
        check: bool,
    },
}

enum CliError {
    Usage(String),
    Input(String),
}

fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(c) => c,
        Err(e) => {
            let code = match e.kind() {
                clap::error::ErrorKind::DisplayHelp
                | clap::error::ErrorKind::DisplayVersion
                | clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand => 0,
                _ => 1,
            };
            let _ = e.print();
            return ExitCode::from(code);
        }
    };
    match run(cli) {
        Ok(code) => ExitCode::from(code),
        Err(CliError::Usage(m)) => {
            eprintln!("error: {m}");
            ExitCode::from(1)
        }
        Err(CliError::Input(m)) => {
            eprintln!("error: {m}");
            ExitCode::from(2)
        }
    }
}

fn load(data_dir: &Option<PathBuf>) -> Result<Dataset, CliError> {
    match data_dir {
        Some(d) => Dataset::with_overlay(d),
        None => Dataset::embedded(),
    }
    .map_err(|e| CliError::Input(e.to_string()))
}

fn json<T: serde::Serialize>(v: &T) -> Result<String, CliError> {
    serde_json::to_string_pretty(v).map_err(|e| CliError::Input(e.to_string()))
}

fn run(cli: Cli) -> Result<u8, CliError> {
    match cli.cmd {
        Cmd::Detect {
            project,
            image,
            platform,
            json: as_json,
        } => {
            if project.is_none() && image.is_none() {
                return Err(CliError::Usage("give --project, --image or both".into()));
            }
            let out = detect_boot_scheme(&DetectInput {
                project_dir: project,
                image_path: image,
                platform: match platform {
                    PlatformArg::Auto => PlatformSel::Auto,
                    PlatformArg::EspIdf => PlatformSel::EspIdf,
                    PlatformArg::Mcuboot => PlatformSel::Mcuboot,
                    PlatformArg::Wolfboot => PlatformSel::Wolfboot,
                },
                confine_to: None,
            })
            .map_err(|e| CliError::Input(e.to_string()))?;
            if as_json {
                println!("{}", json(&out)?);
            } else {
                print_detect(&out);
            }
            Ok(0)
        }
        Cmd::Fit {
            profile,
            schemes,
            clock_hz,
            ram_budget,
            time_budget_ms,
            code_budget,
            json: as_json,
        } => {
            let ds = load(&cli.data_dir)?;
            let candidate_schemes = if schemes.is_empty() {
                None
            } else {
                Some(
                    schemes
                        .iter()
                        .map(|s| {
                            Candidate::parse(s.trim()).ok_or_else(|| {
                                CliError::Usage(format!(
                                    "unknown scheme '{s}'; valid: {}",
                                    Candidate::ALL.map(|c| c.as_str()).join(", ")
                                ))
                            })
                        })
                        .collect::<Result<Vec<_>, _>>()?,
                )
            };
            let budgets =
                (ram_budget.is_some() || time_budget_ms.is_some() || code_budget.is_some())
                    .then_some(Budgets {
                        ram_bytes: ram_budget,
                        verify_time_ms: time_budget_ms,
                        code_bytes: code_budget,
                    });
            let out = fit_check(
                &ds,
                &FitInput {
                    target_profile: profile,
                    candidate_schemes,
                    verify_clock_hz: clock_hz,
                    budgets,
                },
            )
            .map_err(|e| CliError::Usage(e.to_string()))?;
            if as_json {
                println!("{}", json(&out)?);
            } else {
                print_fit(&out);
            }
            Ok(0)
        }
        Cmd::Report {
            project,
            image,
            profile,
            lifetime,
            deployment_year,
            deprecate_year,
            disallow_year,
            format,
            fail_on,
        } => {
            let ds = load(&cli.data_dir)?;
            let r = migration_report(
                &ds,
                &ReportInput {
                    project_dir: project,
                    image_path: image,
                    target_profile: profile,
                    device_lifetime_years: lifetime,
                    deployment_year,
                    deprecate_year,
                    disallow_year,
                    confine_to: None,
                },
                current_year(),
            )
            .map_err(|e| match e {
                pq_embed_core::report::ReportError::Fit(f) => CliError::Usage(f.to_string()),
                other => CliError::Input(other.to_string()),
            })?;
            if format == Format::Json {
                println!("{}", json(&r)?);
            } else {
                print!("{}", r.markdown);
            }
            let threshold = fail_on.map(|f| match f {
                FailOn::Medium => RiskLevel::Medium,
                FailOn::High => RiskLevel::High,
                FailOn::Critical => RiskLevel::Critical,
            });
            if let Some(t) = threshold {
                if r.risk_level >= t {
                    eprintln!(
                        "pq-embed: risk level {} is at or above --fail-on {}",
                        r.risk_level.as_str(),
                        t.as_str()
                    );
                    return Ok(3);
                }
            }
            Ok(0)
        }
        Cmd::Profiles { json: as_json } => {
            let ds = load(&cli.data_dir)?;
            if as_json {
                let v = serde_json::json!({
                    "schema_version": "1",
                    "profiles": ds.profiles.iter().map(|p| serde_json::json!({
                        "id": p.id, "name": p.name, "core": p.core, "core_family": p.core_family,
                        "max_clock_hz": p.max_clock_hz, "sram_bytes": p.sram_bytes,
                        "flash_bytes": p.flash_bytes, "boot_family": p.boot_family,
                    })).collect::<Vec<_>>(),
                });
                println!("{}", json(&v)?);
            } else {
                println!(
                    "{:<11} {:<44} {:>8} {:>9}  core family",
                    "id", "name", "MHz", "SRAM KiB"
                );
                for p in &ds.profiles {
                    println!(
                        "{:<11} {:<44} {:>8} {:>9}  {}",
                        p.id,
                        p.name,
                        p.max_clock_hz / 1_000_000,
                        p.sram_bytes / 1024,
                        p.core_family
                    );
                }
            }
            Ok(0)
        }
        Cmd::Benchmarks {
            scheme,
            core_family,
            kind,
            json: as_json,
        } => {
            let ds = load(&cli.data_dir)?;
            let entries: Vec<_> = ds
                .benchmarks
                .iter()
                .filter(|e| scheme.as_deref().is_none_or(|s| e.scheme.as_str() == s))
                .filter(|e| {
                    core_family
                        .as_deref()
                        .is_none_or(|f| e.platform.core_family == f)
                })
                .filter(|e| match kind {
                    Some(KindArg::Measured) => e.kind == BenchmarkKind::Measured,
                    Some(KindArg::Published) => e.kind == BenchmarkKind::Published,
                    None => true,
                })
                .collect();
            if as_json {
                println!(
                    "{}",
                    json(&serde_json::json!({"schema_version": "1", "entries": entries}))?
                );
            } else {
                for e in entries {
                    println!(
                        "{:<55} {:>10} {:<6} {:?}  {}",
                        e.id,
                        e.value,
                        if e.unit == pq_embed_core::data::Unit::Cycles {
                            "cycles"
                        } else {
                            "bytes"
                        },
                        e.kind,
                        e.source.url
                    );
                }
            }
            Ok(0)
        }
        Cmd::Ingest {
            file,
            source_url,
            profile,
            check,
        } => {
            let ds = load(&cli.data_dir)?;
            let text = if file.as_os_str() == "-" {
                let mut s = String::new();
                std::io::Read::read_to_string(&mut std::io::stdin(), &mut s)
                    .map_err(|e| CliError::Input(e.to_string()))?;
                s
            } else {
                let bytes = pq_embed_core::detect::read_capped(&file, 16 * 1024 * 1024)
                    .map_err(|e| CliError::Input(e.to_string()))?;
                String::from_utf8_lossy(&bytes).into_owned()
            };
            let Some(url) = source_url else {
                return Err(CliError::Usage(
                    "--source-url is required: every measured number must cite where it can be checked (for example your CI log or commit URL)".into(),
                ));
            };
            let records = ingest::parse_lines(&text).map_err(|e| CliError::Input(e.to_string()))?;
            let today = format!("{}", current_year());
            let entries = ingest::to_entries(&ds, &records, &url, profile.as_deref(), &today)
                .map_err(|e| CliError::Input(e.to_string()))?;
            if check {
                println!("{}", json(&entries)?);
                eprintln!("{} entries valid (not written: --check)", entries.len());
                return Ok(0);
            }
            let Some(dir) = cli.data_dir else {
                return Err(CliError::Usage(
                    "--data-dir (or PQ_EMBED_DATA_DIR) is required to write measurements; the embedded dataset is never modified".into(),
                ));
            };
            let n = entries.len();
            let path = ingest::write_measured(&dir, entries)
                .map_err(|e| CliError::Input(e.to_string()))?;
            println!("wrote {n} measured entries to {}", path.display());
            Ok(0)
        }
    }
}

fn print_detect(o: &DetectOutput) {
    println!("platform:          {:?}", o.platform);
    println!(
        "chip:              {}",
        o.chip.as_deref().unwrap_or("unknown")
    );
    println!(
        "scheme:            {}{}",
        o.scheme.as_str(),
        o.key_size_bits
            .map(|b| format!(" ({b}-bit)"))
            .unwrap_or_default()
    );
    for p in &o.pq_signatures {
        println!("pq signature:      {}", p.scheme.as_str());
    }
    println!(
        "key anchor:        {:?}: {}",
        o.key_digest_location.kind, o.key_digest_location.detail
    );
    println!(
        "field changeable:  {:?}: {}",
        o.field_changeable, o.field_changeable_reason
    );
    println!("confidence:        {:?}", o.confidence);
    println!("evidence:");
    for e in &o.evidence {
        let at = match (e.line, e.byte_offset) {
            (Some(l), _) => format!("line {l}"),
            (_, Some(b)) => format!("byte {b}"),
            _ => String::new(),
        };
        println!("  {} {at}: {}", e.path, e.excerpt);
    }
    for w in &o.warnings {
        println!("warning: {w}");
    }
}

fn print_fit(o: &FitOutput) {
    println!(
        "profile: {} ({}), verify clock {} MHz ({:?})",
        o.profile.name,
        o.profile.core_family,
        o.verify_clock_hz.value as f64 / 1e6,
        o.verify_clock_hz.origin
    );
    for b in &o.budgets {
        println!(
            "budget {:?} = {} ({:?}): {}",
            b.metric, b.value, b.origin, b.note
        );
    }
    println!();
    println!(
        "{:<30} {:<8} {:<18} {:>14} {:>14} {:>8} {:>8}",
        "scheme", "result", "implementation", "time", "ram", "sig", "pk"
    );
    for r in &o.results {
        let n = |x: &pq_embed_core::model::Number| match x.value {
            Some(v) if x.unit == "ms" => format!("{v:.2} ms"),
            Some(v) => format!("{}", v as u64),
            None => "unknown".into(),
        };
        println!(
            "{:<30} {:<8} {:<18} {:>14} {:>14} {:>8} {:>8}",
            format!(
                "{}{}",
                r.scheme,
                if r.reference_point { " (ref)" } else { "" }
            ),
            match r.result {
                Status::Pass => "pass",
                Status::Fail => "fail",
                Status::Unknown => "unknown",
            },
            r.implementation
                .as_deref()
                .unwrap_or("none")
                .chars()
                .take(18)
                .collect::<String>(),
            n(&r.metrics.verify_time_ms),
            n(&r.metrics.verify_ram_bytes),
            n(&r.metrics.signature_bytes),
            n(&r.metrics.public_key_bytes),
        );
    }
    println!("\nUse --json for sources, platforms and formulas behind every number.");
}
