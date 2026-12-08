//! detect_boot_scheme (SPEC 6.1): identify the signing scheme and chain of trust from project
//! configuration and/or a signed image. Parsing is bounds-checked and panic-free.

pub mod bytes;
pub mod config;
pub mod esp;
pub mod mcuboot;
pub mod wolfboot;

use crate::OUTPUT_SCHEMA_VERSION;
use config::Config;
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

/// Maximum image size accepted.
pub const MAX_IMAGE_BYTES: u64 = 64 * 1024 * 1024;
/// Maximum configuration file size accepted.
pub const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// Error kinds (SPEC 6.1).
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum ErrorKind {
    Truncated,
    BadMagic,
    BadChecksum,
    OutOfBounds,
    Unsupported,
    Io,
    TooLarge,
}

/// A clean, typed detection error.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("{kind:?} at {}: {message}", offset.map(|o| format!("byte offset {o}")).unwrap_or_else(|| "file level".into()))]
pub struct DetectError {
    pub kind: ErrorKind,
    pub offset: Option<u64>,
    pub message: String,
}

impl DetectError {
    /// Creates an error.
    pub fn new(kind: ErrorKind, offset: Option<u64>, message: impl Into<String>) -> Self {
        DetectError {
            kind,
            offset,
            message: message.into(),
        }
    }
}

/// Platform selector.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, Default)]
#[serde(rename_all = "kebab-case")]
pub enum PlatformSel {
    #[default]
    Auto,
    EspIdf,
    Mcuboot,
    Wolfboot,
}

/// detect_boot_scheme input.
#[derive(Debug, Clone, Default, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DetectInput {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_dir: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub image_path: Option<PathBuf>,
    #[serde(default)]
    pub platform: PlatformSel,
    /// When set (MCP server), every file read must resolve inside this canonical directory.
    #[serde(skip)]
    pub confine_to: Option<PathBuf>,
}

/// Detected platform.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum Platform {
    EspIdf,
    Mcuboot,
    Wolfboot,
    Unknown,
}

/// Signature schemes reported by detection.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub enum Scheme {
    #[serde(rename = "rsa-2048")]
    Rsa2048,
    #[serde(rename = "rsa-3072")]
    Rsa3072,
    #[serde(rename = "rsa-4096")]
    Rsa4096,
    #[serde(rename = "ecdsa-p192")]
    EcdsaP192,
    #[serde(rename = "ecdsa-p256")]
    EcdsaP256,
    #[serde(rename = "ecdsa-p384")]
    EcdsaP384,
    #[serde(rename = "ecdsa-p521")]
    EcdsaP521,
    #[serde(rename = "ed25519")]
    Ed25519,
    #[serde(rename = "ed448")]
    Ed448,
    #[serde(rename = "ml-dsa-44")]
    MlDsa44,
    #[serde(rename = "ml-dsa-65")]
    MlDsa65,
    #[serde(rename = "ml-dsa-87")]
    MlDsa87,
    #[serde(rename = "lms")]
    Lms,
    #[serde(rename = "xmss")]
    Xmss,
    #[serde(rename = "none")]
    None,
    #[serde(rename = "unknown")]
    Unknown,
}

impl Scheme {
    /// True for post-quantum schemes.
    pub fn is_pq(self) -> bool {
        matches!(
            self,
            Scheme::MlDsa44 | Scheme::MlDsa65 | Scheme::MlDsa87 | Scheme::Lms | Scheme::Xmss
        )
    }

    /// Stable id.
    pub fn as_str(self) -> &'static str {
        match self {
            Scheme::Rsa2048 => "rsa-2048",
            Scheme::Rsa3072 => "rsa-3072",
            Scheme::Rsa4096 => "rsa-4096",
            Scheme::EcdsaP192 => "ecdsa-p192",
            Scheme::EcdsaP256 => "ecdsa-p256",
            Scheme::EcdsaP384 => "ecdsa-p384",
            Scheme::EcdsaP521 => "ecdsa-p521",
            Scheme::Ed25519 => "ed25519",
            Scheme::Ed448 => "ed448",
            Scheme::MlDsa44 => "ml-dsa-44",
            Scheme::MlDsa65 => "ml-dsa-65",
            Scheme::MlDsa87 => "ml-dsa-87",
            Scheme::Lms => "lms",
            Scheme::Xmss => "xmss",
            Scheme::None => "none",
            Scheme::Unknown => "unknown",
        }
    }
}

/// Mutability of a trust anchor.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Mutability {
    Yes,
    No,
    Limited,
    Unknown,
}

/// Evidence for a finding: a file line or a byte offset.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct Evidence {
    pub path: String,
    pub line: Option<usize>,
    pub byte_offset: Option<u64>,
    pub excerpt: String,
}

impl Evidence {
    /// Evidence pointing at a config line.
    pub fn line(path: &Path, line: usize, excerpt: &str) -> Self {
        Evidence {
            path: path.display().to_string(),
            line: Some(line),
            byte_offset: None,
            excerpt: excerpt.chars().take(200).collect(),
        }
    }

    /// Evidence pointing at a byte offset.
    pub fn at(path: &Path, offset: u64, excerpt: impl Into<String>) -> Self {
        Evidence {
            path: path.display().to_string(),
            line: None,
            byte_offset: Some(offset),
            excerpt: excerpt.into(),
        }
    }
}

/// A PQ signature found in the artifact.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct PqSignature {
    pub scheme: Scheme,
    pub evidence: Evidence,
}

/// Where the verification key (or its digest) is anchored.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct KeyDigestLocation {
    pub kind: KeyLocationKind,
    pub detail: String,
}

/// Key anchor kinds.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum KeyLocationKind {
    Efuse,
    BootloaderImage,
    Otp,
    ImageTlv,
    Unknown,
}

/// Chain stage.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    Bootloader,
    App,
}

/// Who verifies a stage.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Verifier {
    Rom,
    Bootloader,
    Unknown,
}

/// One link in the chain of trust.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct ChainLink {
    pub stage: Stage,
    pub verified_by: Verifier,
    pub scheme: Scheme,
    pub key_location: String,
    pub mutable: Mutability,
    pub note: String,
}

/// Confidence of the detection.
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Confidence {
    Low,
    Medium,
    High,
}

/// detect_boot_scheme output (schemas/tools/detect_boot_scheme.output.json).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
#[serde(deny_unknown_fields)]
pub struct DetectOutput {
    pub schema_version: String,
    pub platform: Platform,
    pub chip: Option<String>,
    pub scheme: Scheme,
    pub key_size_bits: Option<u32>,
    pub hash: Option<String>,
    pub pq_signatures: Vec<PqSignature>,
    pub key_digest_location: KeyDigestLocation,
    pub field_changeable: Mutability,
    pub field_changeable_reason: String,
    pub chain: Vec<ChainLink>,
    pub evidence: Vec<Evidence>,
    pub confidence: Confidence,
    pub warnings: Vec<String>,
}

impl DetectOutput {
    /// The "nothing recognised" result.
    pub fn unknown(warning: impl Into<String>) -> Self {
        DetectOutput {
            schema_version: OUTPUT_SCHEMA_VERSION.into(),
            platform: Platform::Unknown,
            chip: None,
            scheme: Scheme::Unknown,
            key_size_bits: None,
            hash: None,
            pq_signatures: Vec::new(),
            key_digest_location: KeyDigestLocation {
                kind: KeyLocationKind::Unknown,
                detail: "No recognised artifact.".into(),
            },
            field_changeable: Mutability::Unknown,
            field_changeable_reason: "No recognised artifact.".into(),
            chain: Vec::new(),
            evidence: Vec::new(),
            confidence: Confidence::Low,
            warnings: vec![warning.into()],
        }
    }
}

/// A configuration file found in a project.
pub struct ConfigFile {
    pub path: PathBuf,
    pub config: Config,
}

/// Reads a file with a size cap.
pub fn read_capped(path: &Path, cap: u64) -> Result<Vec<u8>, DetectError> {
    read_capped_in(path, cap, None)
}

/// Reads a file with a size cap. When `root` is given (the MCP server root, canonical), the
/// file's canonical path must lie inside it, so symlinked config files cannot escape.
/// The cap is enforced on the bytes actually read, not only on metadata.
pub fn read_capped_in(path: &Path, cap: u64, root: Option<&Path>) -> Result<Vec<u8>, DetectError> {
    use std::io::Read;
    let io = |e: std::io::Error| {
        DetectError::new(ErrorKind::Io, None, format!("{}: {e}", path.display()))
    };
    if let Some(r) = root {
        let canon = path.canonicalize().map_err(io)?;
        if !canon.starts_with(r) {
            return Err(DetectError::new(
                ErrorKind::Io,
                None,
                format!("{}: resolves outside the allowed root", path.display()),
            ));
        }
    }
    let meta = std::fs::metadata(path).map_err(io)?;
    if !meta.is_file() {
        return Err(DetectError::new(
            ErrorKind::Io,
            None,
            format!("{}: not a regular file", path.display()),
        ));
    }
    let too_large = |n: u64| {
        DetectError::new(
            ErrorKind::TooLarge,
            None,
            format!(
                "{}: more than {cap} bytes (limit {cap}, saw {n})",
                path.display()
            ),
        )
    };
    if meta.len() > cap {
        return Err(too_large(meta.len()));
    }
    let mut buf = Vec::new();
    std::fs::File::open(path)
        .map_err(io)?
        .take(cap.saturating_add(1))
        .read_to_end(&mut buf)
        .map_err(io)?;
    if buf.len() as u64 > cap {
        return Err(too_large(buf.len() as u64));
    }
    Ok(buf)
}

fn read_config(path: &Path, root: Option<&Path>) -> Result<Option<ConfigFile>, DetectError> {
    if !path.is_file() {
        return Ok(None);
    }
    let bytes = read_capped_in(path, MAX_CONFIG_BYTES, root)?;
    let text = String::from_utf8_lossy(&bytes);
    Ok(Some(ConfigFile {
        path: path.to_path_buf(),
        config: Config::parse(&text),
    }))
}

/// Detects the platform of an image from its magic bytes.
pub fn sniff_image(data: &[u8]) -> Platform {
    match data {
        [0xE9, ..] => Platform::EspIdf,
        [0x3D, 0xB8, 0xF3, 0x96, ..] => Platform::Mcuboot,
        [b'W', b'O', b'L', b'F', ..] => Platform::Wolfboot,
        _ => Platform::Unknown,
    }
}

struct ProjectConfigs {
    esp: Option<ConfigFile>,
    mcuboot: Option<ConfigFile>,
    wolfboot: Option<ConfigFile>,
}

fn find_configs(dir: &Path, root: Option<&Path>) -> Result<ProjectConfigs, DetectError> {
    if !dir.is_dir() {
        return Err(DetectError::new(
            ErrorKind::Io,
            None,
            format!("{}: not a directory", dir.display()),
        ));
    }
    // An sdkconfig only counts as ESP-IDF evidence if it names an IDF target.
    let esp = read_config(&dir.join("sdkconfig"), root)?
        .filter(|c| c.config.get("CONFIG_IDF_TARGET").is_some());
    let mut mcuboot = None;
    for rel in ["build/zephyr/.config", "prj.conf", "mcuboot.conf"] {
        if let Some(c) = read_config(&dir.join(rel), root)? {
            if c.config
                .settings
                .iter()
                .any(|s| s.key.starts_with("CONFIG_BOOT_SIGNATURE_TYPE"))
            {
                mcuboot = Some(c);
                break;
            }
        }
    }
    let mut wolfboot = None;
    if let Some(c) = read_config(&dir.join(".config"), root)? {
        if c.config.get("SIGN").is_some() {
            wolfboot = Some(c);
        } else if mcuboot.is_none()
            && c.config
                .settings
                .iter()
                .any(|s| s.key.starts_with("CONFIG_BOOT_SIGNATURE_TYPE"))
        {
            mcuboot = Some(c);
        }
    }
    Ok(ProjectConfigs {
        esp,
        mcuboot,
        wolfboot,
    })
}

/// Runs detection.
pub fn detect_boot_scheme(input: &DetectInput) -> Result<DetectOutput, DetectError> {
    if input.project_dir.is_none() && input.image_path.is_none() {
        return Err(DetectError::new(
            ErrorKind::Unsupported,
            None,
            "provide project_dir, image_path, or both",
        ));
    }
    let image = match &input.image_path {
        Some(p) => Some((
            p.clone(),
            read_capped_in(p, MAX_IMAGE_BYTES, input.confine_to.as_deref())?,
        )),
        None => None,
    };
    let configs = match &input.project_dir {
        Some(d) => Some(find_configs(d, input.confine_to.as_deref())?),
        None => None,
    };
    let image_platform = image
        .as_ref()
        .map(|(_, d)| sniff_image(d))
        .unwrap_or(Platform::Unknown);
    let config_platform = configs.as_ref().map(|c| {
        if c.esp.is_some() {
            Platform::EspIdf
        } else if c.wolfboot.is_some() {
            Platform::Wolfboot
        } else if c.mcuboot.is_some() {
            Platform::Mcuboot
        } else {
            Platform::Unknown
        }
    });
    let platform = match input.platform {
        PlatformSel::EspIdf => Platform::EspIdf,
        PlatformSel::Mcuboot => Platform::Mcuboot,
        PlatformSel::Wolfboot => Platform::Wolfboot,
        PlatformSel::Auto => {
            if image_platform != Platform::Unknown {
                image_platform
            } else {
                config_platform.unwrap_or(Platform::Unknown)
            }
        }
    };
    let mut warnings = Vec::new();
    if let (Some(cp), true) = (config_platform, image_platform != Platform::Unknown) {
        if cp != Platform::Unknown && cp != image_platform {
            warnings.push(format!(
                "Project configuration looks like {cp:?} but the image looks like {image_platform:?}; image evidence wins."
            ));
        }
    }
    if let Some((p, d)) = &image {
        if image_platform == Platform::Unknown && input.platform == PlatformSel::Auto {
            let magic: Vec<String> = d.iter().take(4).map(|b| format!("{b:02x}")).collect();
            return Err(DetectError::new(
                ErrorKind::BadMagic,
                Some(0),
                format!(
                    "{}: unrecognised image magic [{}]; expected ESP (e9), mcuboot (3d b8 f3 96) or wolfBoot (\"WOLF\")",
                    p.display(),
                    magic.join(" ")
                ),
            ));
        }
    }
    let img = image.as_ref().map(|(p, d)| (p.as_path(), d.as_slice()));
    let mut out = match platform {
        Platform::EspIdf => esp::analyse(img, configs.as_ref().and_then(|c| c.esp.as_ref()))?,
        Platform::Mcuboot => {
            mcuboot::analyse(img, configs.as_ref().and_then(|c| c.mcuboot.as_ref()))?
        }
        Platform::Wolfboot => {
            wolfboot::analyse(img, configs.as_ref().and_then(|c| c.wolfboot.as_ref()))?
        }
        Platform::Unknown => DetectOutput::unknown(
            "No sdkconfig, mcuboot/Zephyr config, wolfBoot .config or recognised image found.",
        ),
    };
    warnings.append(&mut out.warnings);
    out.warnings = warnings;
    Ok(out)
}
