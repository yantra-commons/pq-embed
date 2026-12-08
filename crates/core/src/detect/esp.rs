//! ESP-IDF detection: app image (0xE9), Secure Boot V2 sector (0xE7 blocks), esp-pqc block
//! (0xE8), and sdkconfig. Layouts: docs/research/esp.md sections 1, 2, 5 and
//! "Implications for a parser/detector".

use super::bytes::{Bytes, crc32_ieee, round_up};
use super::{
    ChainLink, Confidence, ConfigFile, DetectError, DetectOutput, ErrorKind, Evidence,
    KeyDigestLocation, KeyLocationKind, Mutability, PqSignature, Scheme, Stage, Verifier,
};
use crate::OUTPUT_SCHEMA_VERSION;
use std::path::Path;

const IMAGE_MAGIC: u8 = 0xE9;
const HEADER_LEN: usize = 24;
const MAX_SEGMENTS: u8 = 16;
const SBV2_MAGIC: u8 = 0xE7;
const SBV2_BLOCK_LEN: usize = 1216;
const SBV2_CRC_LEN: usize = 1196;
const SBV2_SECTOR_LEN: usize = 4096;
const SBV2_MAX_BLOCKS: usize = 3;
const PQC_MAGIC: u8 = 0xE8;
const PQC_BLOCK_LEN: usize = 8192;
const PQC_CRC_LEN: usize = 7263;

/// Chip name from esp_chip_id_t (docs/research/esp.md section 2).
pub fn chip_name(id: u16) -> Option<&'static str> {
    Some(match id {
        0x0000 => "esp32",
        0x0002 => "esp32s2",
        0x0005 => "esp32c3",
        0x0009 => "esp32s3",
        0x000C => "esp32c2",
        0x000D => "esp32c6",
        0x0010 => "esp32h2",
        0x0012 => "esp32p4",
        0x0014 => "esp32c61",
        0x0017 => "esp32c5",
        0x0019 => "esp32h21",
        0x001C => "esp32h4",
        0x0020 => "esp32s31",
        _ => return None,
    })
}

/// One parsed SBV2 signature block.
#[derive(Debug, Clone, PartialEq)]
pub struct Sbv2Block {
    pub offset: u64,
    pub version: u8,
    pub scheme: Scheme,
    pub key_bits: u32,
    pub hash: &'static str,
}

/// Parsed esp-pqc block.
#[derive(Debug, Clone, PartialEq)]
pub struct PqcBlock {
    pub offset: u64,
    pub scheme: Scheme,
    pub public_key_len: u32,
    pub signature_len: u32,
}

/// Parsed ESP image.
#[derive(Debug, Clone, PartialEq)]
pub struct EspImage {
    pub chip_id: u16,
    pub chip: Option<&'static str>,
    pub segment_count: u8,
    pub hash_appended: bool,
    /// End of image content (after checksum and optional appended hash).
    pub image_len: u64,
    pub sbv2_offset: Option<u64>,
    pub sbv2_blocks: Vec<Sbv2Block>,
    pub pqc: Option<PqcBlock>,
    pub warnings: Vec<String>,
}

/// Parses an ESP app or bootloader image. Never panics.
pub fn parse_image(data: &[u8]) -> Result<EspImage, DetectError> {
    let b = Bytes::new(data);
    if b.len() < HEADER_LEN {
        return Err(DetectError::new(
            ErrorKind::Truncated,
            Some(b.len() as u64),
            format!(
                "ESP image header needs {HEADER_LEN} bytes, input has {}",
                b.len()
            ),
        ));
    }
    let magic = b.u8(0, "image magic")?;
    if magic != IMAGE_MAGIC {
        return Err(DetectError::new(
            ErrorKind::BadMagic,
            Some(0),
            format!("ESP image magic is 0x{magic:02x}, expected 0xe9"),
        ));
    }
    let segment_count = b.u8(1, "segment_count")?;
    if segment_count == 0 || segment_count > MAX_SEGMENTS {
        return Err(DetectError::new(
            ErrorKind::OutOfBounds,
            Some(1),
            format!("segment_count {segment_count} outside 1..={MAX_SEGMENTS}"),
        ));
    }
    let chip_id = b.u16le(12, "chip_id")?;
    let hash_appended = b.u8(23, "hash_appended")? == 1;
    let mut warnings = Vec::new();
    let chip = chip_name(chip_id);
    if chip.is_none() {
        warnings.push(format!(
            "Unknown ESP chip id 0x{chip_id:04x} at byte offset 12."
        ));
    }

    let mut pos = HEADER_LEN;
    for i in 0..segment_count {
        let len = b.u32le(pos + 4, "segment header")? as usize;
        let data_start = pos + 8;
        let end = data_start.checked_add(len).ok_or_else(|| {
            DetectError::new(
                ErrorKind::OutOfBounds,
                Some(b.abs(pos + 4)),
                "segment length overflow",
            )
        })?;
        if end > b.len() {
            return Err(DetectError::new(
                ErrorKind::Truncated,
                Some(b.abs(pos + 4)),
                format!(
                    "segment {i} declares {len} bytes at offset {data_start}, but the file ends at {}",
                    b.len()
                ),
            ));
        }
        pos = end;
    }
    // Checksum byte: round (len + 1) up to 16 (docs/research/esp.md "End of image").
    let mut image_len = round_up(pos + 1, 16).ok_or_else(|| {
        DetectError::new(ErrorKind::OutOfBounds, Some(pos as u64), "length overflow")
    })?;
    if hash_appended {
        image_len += 32;
    }
    if image_len > b.len() {
        return Err(DetectError::new(
            ErrorKind::Truncated,
            Some(b.len() as u64),
            format!(
                "image needs {image_len} bytes including checksum/hash, input has {}",
                b.len()
            ),
        ));
    }

    let mut img = EspImage {
        chip_id,
        chip,
        segment_count,
        hash_appended,
        image_len: image_len as u64,
        sbv2_offset: None,
        sbv2_blocks: Vec::new(),
        pqc: None,
        warnings,
    };

    let sector = round_up(image_len, SBV2_SECTOR_LEN)
        .ok_or_else(|| DetectError::new(ErrorKind::OutOfBounds, None, "length overflow"))?;
    if sector >= b.len() {
        if b.len() > image_len
            && b.raw(image_len, b.len() - image_len, "tail")?
                .iter()
                .any(|&x| x != 0xFF && x != 0)
        {
            img.warnings.push(format!(
                "{} bytes follow the image but no Secure Boot V2 sector fits at offset {sector}.",
                b.len() - image_len
            ));
        }
        return Ok(img);
    }
    if b.u8(sector, "SBV2 magic")? != SBV2_MAGIC {
        img.warnings.push(format!(
            "Data follows the image but byte {sector} is not the SBV2 magic 0xe7; treated as unsigned."
        ));
        return Ok(img);
    }
    let sec = b.slice(sector, SBV2_SECTOR_LEN, "Secure Boot V2 signature sector")?;
    img.sbv2_offset = Some(sector as u64);
    for i in 0..SBV2_MAX_BLOCKS {
        let off = i * SBV2_BLOCK_LEN;
        let blk = sec.slice(off, SBV2_BLOCK_LEN, "SBV2 block")?;
        if blk.u8(0, "SBV2 block magic")? != SBV2_MAGIC {
            break;
        }
        let stored = blk.u32le(SBV2_CRC_LEN, "SBV2 block_crc")?;
        let computed = crc32_ieee(blk.raw(0, SBV2_CRC_LEN, "SBV2 block")?);
        if stored != computed {
            if i == 0 {
                return Err(DetectError::new(
                    ErrorKind::BadChecksum,
                    Some(blk.abs(SBV2_CRC_LEN)),
                    format!(
                        "SBV2 block 0 CRC mismatch: stored 0x{stored:08x}, computed 0x{computed:08x}"
                    ),
                ));
            }
            img.warnings.push(format!(
                "SBV2 block {i} at offset {} has a bad CRC and is ignored, as the ROM would.",
                blk.abs(0)
            ));
            break;
        }
        let version = blk.u8(1, "SBV2 version")?;
        let (scheme, key_bits, hash) = match version {
            0x02 => (Scheme::Rsa3072, 3072, "sha256"),
            0x03 => {
                let sha_version = blk.u8(2, "SBV2 sha_version")?;
                if sha_version == 1 {
                    match blk.u8(52, "SBV2 P-384 curve id")? {
                        3 => (Scheme::EcdsaP384, 384, "sha384"),
                        c => {
                            return Err(DetectError::new(
                                ErrorKind::Unsupported,
                                Some(blk.abs(52)),
                                format!("SBV2 ECDSA SHA-384 block with curve id {c}, expected 3"),
                            ));
                        }
                    }
                } else {
                    match blk.u8(36, "SBV2 curve id")? {
                        1 => (Scheme::EcdsaP192, 192, "sha256"),
                        2 => (Scheme::EcdsaP256, 256, "sha256"),
                        c => {
                            return Err(DetectError::new(
                                ErrorKind::Unsupported,
                                Some(blk.abs(36)),
                                format!("SBV2 ECDSA curve id {c} is not 1 (P-192) or 2 (P-256)"),
                            ));
                        }
                    }
                }
            }
            v => {
                return Err(DetectError::new(
                    ErrorKind::Unsupported,
                    Some(blk.abs(1)),
                    format!("SBV2 block version 0x{v:02x} is not 0x02 (RSA) or 0x03 (ECDSA)"),
                ));
            }
        };
        img.sbv2_blocks.push(Sbv2Block {
            offset: blk.abs(0),
            version,
            scheme,
            key_bits,
            hash,
        });
    }

    let pqc_off = sector + SBV2_SECTOR_LEN;
    if pqc_off < b.len() {
        if b.u8(pqc_off, "esp-pqc magic")? == PQC_MAGIC {
            img.pqc = Some(parse_pqc(&b, pqc_off)?);
        } else {
            img.warnings.push(format!(
                "{} bytes follow the SBV2 sector without the esp-pqc magic 0xe8.",
                b.len() - pqc_off
            ));
        }
    }
    Ok(img)
}

fn parse_pqc(b: &Bytes, off: usize) -> Result<PqcBlock, DetectError> {
    let blk = b.slice(off, PQC_BLOCK_LEN, "esp-pqc signature block")?;
    let version = blk.u8(1, "esp-pqc version")?;
    if version != 0x01 {
        return Err(DetectError::new(
            ErrorKind::Unsupported,
            Some(blk.abs(1)),
            format!("esp-pqc block version 0x{version:02x}, expected 0x01"),
        ));
    }
    let alg = blk.u8(2, "esp-pqc algorithm_id")?;
    let (scheme, pk_expected, sig_max) = match alg {
        1 => (Scheme::MlDsa44, 1312, 2420),
        2 => (Scheme::MlDsa65, 1952, 3309),
        3 => (Scheme::MlDsa87, 2592, 4627),
        a => {
            return Err(DetectError::new(
                ErrorKind::Unsupported,
                Some(blk.abs(2)),
                format!("esp-pqc algorithm_id {a} is not 1, 2 or 3 (ML-DSA-44/65/87)"),
            ));
        }
    };
    let pk_len = blk.u32le(36, "esp-pqc public_key_len")?;
    let sig_len = blk.u32le(40, "esp-pqc signature_len")?;
    if pk_len != pk_expected || sig_len == 0 || sig_len > sig_max {
        return Err(DetectError::new(
            ErrorKind::OutOfBounds,
            Some(blk.abs(36)),
            format!(
                "esp-pqc lengths pk={pk_len} sig={sig_len} do not match {} (pk {pk_expected}, sig <= {sig_max})",
                scheme.as_str()
            ),
        ));
    }
    let stored = blk.u32le(PQC_CRC_LEN, "esp-pqc block_crc")?;
    let computed = crc32_ieee(blk.raw(0, PQC_CRC_LEN, "esp-pqc block")?);
    if stored != computed {
        return Err(DetectError::new(
            ErrorKind::BadChecksum,
            Some(blk.abs(PQC_CRC_LEN)),
            format!("esp-pqc block CRC mismatch: stored 0x{stored:08x}, computed 0x{computed:08x}"),
        ));
    }
    Ok(PqcBlock {
        offset: blk.abs(0),
        scheme,
        public_key_len: pk_len,
        signature_len: sig_len,
    })
}

const SBV2_DOC: &str = "https://github.com/espressif/esp-idf/blob/69535ea1d4c87a04e97fe6a3976f86b3cad2eade/docs/en/security/secure-boot-v2.rst?plain=1";

/// Builds the detection output for ESP-IDF.
pub fn analyse(
    image: Option<(&Path, &[u8])>,
    config: Option<&ConfigFile>,
) -> Result<DetectOutput, DetectError> {
    let mut evidence = Vec::new();
    let mut warnings = Vec::new();
    let mut chip: Option<String> = None;
    let mut scheme = Scheme::Unknown;
    let mut key_bits = None;
    let mut hash = None;
    let mut pq_signatures = Vec::new();
    let mut confidence = Confidence::Low;

    // Configuration first; image evidence overrides on conflict.
    let mut cfg_scheme = None;
    if let Some(cf) = config {
        let c = &cf.config;
        if let Some(s) = c.get("CONFIG_IDF_TARGET") {
            chip = s.value.clone();
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
        }
        let sb = c.get("CONFIG_SECURE_BOOT_V2_ENABLED");
        if c.is_y("CONFIG_SECURE_BOOT_V2_ENABLED") {
            if let Some(s) = sb {
                evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
            }
            if let Some(s) = c
                .get("CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME")
                .filter(|s| s.value.as_deref() == Some("y"))
            {
                cfg_scheme = Some((Scheme::Rsa3072, 3072, "sha256"));
                evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
            } else if let Some(s) = c
                .get("CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME")
                .filter(|s| s.value.as_deref() == Some("y"))
            {
                evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
                if let Some(k) = c
                    .get("CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_384_BITS")
                    .filter(|s| s.value.as_deref() == Some("y"))
                {
                    cfg_scheme = Some((Scheme::EcdsaP384, 384, "sha384"));
                    evidence.push(Evidence::line(&cf.path, k.line, &k.raw));
                } else if let Some(k) = c
                    .get("CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_192_BITS")
                    .filter(|s| s.value.as_deref() == Some("y"))
                {
                    cfg_scheme = Some((Scheme::EcdsaP192, 192, "sha256"));
                    evidence.push(Evidence::line(&cf.path, k.line, &k.raw));
                } else {
                    let line = c.get("CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_256_BITS");
                    if let Some(k) = line {
                        evidence.push(Evidence::line(&cf.path, k.line, &k.raw));
                    }
                    cfg_scheme = Some((Scheme::EcdsaP256, 256, "sha256"));
                }
            } else {
                warnings.push("Secure Boot V2 is enabled but no CONFIG_SECURE_SIGNED_APPS_* scheme line was found.".into());
            }
        } else if c.is_y("CONFIG_SECURE_BOOT_V1_ENABLED") {
            warnings.push("Secure Boot V1 is enabled; V1 is out of scope for pq-embed v1.".into());
        } else {
            cfg_scheme = Some((Scheme::None, 0, ""));
            if let Some(s) = c.get("CONFIG_SECURE_BOOT").or(sb) {
                evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
            }
        }
        if let Some((s, k, h)) = cfg_scheme {
            scheme = s;
            key_bits = (k > 0).then_some(k);
            hash = (!h.is_empty()).then(|| h.to_string());
            confidence = Confidence::Medium;
        }
        if c.is_y("CONFIG_PQC_SECURE_BOOT_ENABLED") {
            if let Some(s) = c.get("CONFIG_PQC_SECURE_BOOT_ENABLED") {
                pq_signatures.push(PqSignature {
                    scheme: Scheme::MlDsa65,
                    evidence: Evidence::line(&cf.path, s.line, &s.raw),
                });
            }
        }
    }

    if let Some((path, data)) = image {
        let img = parse_image(data)?;
        evidence.push(Evidence::at(
            path,
            12,
            format!(
                "chip_id 0x{:04x} ({})",
                img.chip_id,
                img.chip.unwrap_or("unknown")
            ),
        ));
        if let (Some(cfg_chip), Some(img_chip)) = (chip.as_deref(), img.chip) {
            if cfg_chip != img_chip {
                warnings.push(format!(
                    "sdkconfig targets {cfg_chip} but the image chip id says {img_chip}; using the image."
                ));
            }
        }
        if let Some(c) = img.chip {
            chip = Some(c.to_string());
        }
        warnings.extend(img.warnings.iter().cloned());
        let img_scheme = match img.sbv2_blocks.first() {
            Some(blk) => {
                evidence.push(Evidence::at(
                    path,
                    blk.offset,
                    format!(
                        "SBV2 block magic 0xe7, version 0x{:02x} => {} ({} valid block(s), CRC ok)",
                        blk.version,
                        blk.scheme.as_str(),
                        img.sbv2_blocks.len()
                    ),
                ));
                if img.sbv2_blocks.iter().any(|b| b.scheme != blk.scheme) {
                    warnings.push("SBV2 blocks use different schemes; reporting the first.".into());
                }
                (blk.scheme, Some(blk.key_bits), Some(blk.hash.to_string()))
            }
            None => {
                evidence.push(Evidence::at(
                    path,
                    img.image_len,
                    format!(
                        "image ends at {} with no Secure Boot V2 sector",
                        img.image_len
                    ),
                ));
                (Scheme::None, None, None)
            }
        };
        if let Some((cs, _, _)) = cfg_scheme {
            if cs != img_scheme.0 {
                warnings.push(format!(
                    "sdkconfig says {} but the image is signed with {}; image evidence wins.",
                    cs.as_str(),
                    img_scheme.0.as_str()
                ));
            }
        }
        scheme = img_scheme.0;
        key_bits = img_scheme.1;
        hash = img_scheme.2;
        confidence = Confidence::High;
        // The image is authoritative: a PQ setting in sdkconfig is not a PQ signature.
        let had_cfg_pq = !pq_signatures.is_empty();
        pq_signatures.retain(|s| s.evidence.byte_offset.is_some());
        if had_cfg_pq && img.pqc.is_none() {
            warnings.push(
                "sdkconfig enables CONFIG_PQC_SECURE_BOOT_ENABLED but the image has no esp-pqc block; reporting no PQ signature.".into(),
            );
        }
        if let Some(p) = &img.pqc {
            pq_signatures.push(PqSignature {
                scheme: p.scheme,
                evidence: Evidence::at(
                    path,
                    p.offset,
                    format!(
                        "esp-pqc block magic 0xe8 => {} (pk {} bytes, sig {} bytes, CRC ok)",
                        p.scheme.as_str(),
                        p.public_key_len,
                        p.signature_len
                    ),
                ),
            });
        }
    }

    let classical = if scheme == Scheme::None {
        Scheme::None
    } else {
        scheme
    };
    let secure_boot_off = scheme == Scheme::None;
    let mut chain = vec![ChainLink {
        stage: Stage::Bootloader,
        verified_by: if secure_boot_off {
            Verifier::Unknown
        } else {
            Verifier::Rom
        },
        scheme: classical,
        key_location: "eFuse SECURE_BOOT_DIGEST0..2 (32-byte SHA-256 digests)".into(),
        mutable: if secure_boot_off {
            Mutability::Unknown
        } else {
            Mutability::No
        },
        note: if secure_boot_off {
            "Secure boot is not enabled in the analysed artifacts, so nothing verifies the bootloader.".to_string()
        } else {
            format!(
                "ROM code cannot be changed and only verifies RSA-3072/ECDSA SBV2 blocks ({SBV2_DOC}#L70); the second stage bootloader is non-OTA upgradeable ({SBV2_DOC}#L704). Assumes the bootloader is signed like the app."
            )
        },
    }];
    let app_note = if pq_signatures.is_empty() {
        format!(
            "Bootloader verifies the app with SBV2 against the eFuse digest ({SBV2_DOC}#L86-L88)."
        )
    } else {
        "Bootloader verifies an esp-pqc ML-DSA block and the SBV2 signature; the ML-DSA public key is compiled into the bootloader (https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/examples/pqc_boot_verify/README.md?plain=1#L157-L167).".to_string()
    };
    chain.push(ChainLink {
        stage: Stage::App,
        verified_by: Verifier::Bootloader,
        scheme: pq_signatures.first().map(|p| p.scheme).unwrap_or(classical),
        key_location: if pq_signatures.is_empty() {
            "eFuse SECURE_BOOT_DIGEST0..2".into()
        } else {
            "ML-DSA public key compiled into the bootloader; classical digest in eFuse".into()
        },
        mutable: Mutability::No,
        note: app_note,
    });

    if scheme == Scheme::Unknown && pq_signatures.is_empty() && config.is_none() && image.is_none()
    {
        return Ok(DetectOutput::unknown("No ESP-IDF artifacts found."));
    }

    Ok(DetectOutput {
        schema_version: OUTPUT_SCHEMA_VERSION.into(),
        platform: super::Platform::EspIdf,
        chip,
        scheme,
        key_size_bits: key_bits,
        hash,
        pq_signatures,
        key_digest_location: KeyDigestLocation {
            kind: KeyLocationKind::Efuse,
            detail: format!(
                "SHA-256 digest of the SBV2 public key in an eFuse key block with KEY_PURPOSE SECURE_BOOT_DIGEST0..2 (up to 3 slots; 1 on ESP32 and ESP32-C2), {SBV2_DOC}#L459-L471."
            ),
        },
        field_changeable: if scheme == Scheme::None {
            Mutability::Unknown
        } else {
            Mutability::Limited
        },
        field_changeable_reason: if scheme == Scheme::None {
            "Secure boot is not enabled in the analysed artifacts; nothing is burned yet.".into()
        } else {
            format!(
                "Digests are write-once eFuse. Unused slots can be programmed later and used ones revoked ({SBV2_DOC}#L465-L469), but every slot holds only a 32-byte classical key digest, so no PQ key can be anchored in eFuse (https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/README.md?plain=1#L12-L14)."
            )
        },
        chain,
        evidence,
        confidence,
        warnings,
    })
}
