//! mcuboot detection: image header + protected/unprotected TLV areas, and Zephyr Kconfig.
//! Layout: docs/research/mcuboot.md ("Implications for a parser/detector").

use super::bytes::Bytes;
use super::{
    ChainLink, Confidence, ConfigFile, DetectError, DetectOutput, ErrorKind, Evidence,
    KeyDigestLocation, KeyLocationKind, Mutability, Scheme, Stage, Verifier,
};
use crate::OUTPUT_SCHEMA_VERSION;
use std::path::Path;

const IMAGE_MAGIC: u32 = 0x96f3_b83d;
const IMAGE_MAGIC_V1: u32 = 0x96f3_b83c;
const HEADER_MIN: usize = 32;
const TLV_INFO_MAGIC: u16 = 0x6907;
const TLV_PROT_INFO_MAGIC: u16 = 0x6908;

/// TLV types (https://github.com/mcu-tools/mcuboot/blob/68bde4361558a8fb24b99b976efc80ae62499768/boot/bootutil/include/bootutil/image.h).
pub mod tlv {
    pub const KEYHASH: u16 = 0x01;
    pub const PUBKEY: u16 = 0x02;
    pub const SHA256: u16 = 0x10;
    pub const SHA384: u16 = 0x11;
    pub const SHA512: u16 = 0x12;
    pub const RSA2048_PSS: u16 = 0x20;
    pub const ECDSA224: u16 = 0x21;
    pub const ECDSA_SIG: u16 = 0x22;
    pub const RSA3072_PSS: u16 = 0x23;
    pub const ED25519: u16 = 0x24;
    pub const SIG_PURE: u16 = 0x25;
}

/// One TLV entry.
#[derive(Debug, Clone, PartialEq)]
pub struct Tlv {
    pub kind: u16,
    pub len: u16,
    pub offset: u64,
    pub protected: bool,
}

/// Parsed mcuboot image.
#[derive(Debug, Clone, PartialEq)]
pub struct McubootImage {
    pub legacy_magic: bool,
    pub hdr_size: u16,
    pub protect_tlv_size: u16,
    pub img_size: u32,
    pub flags: u32,
    pub version: (u8, u8, u16, u32),
    pub tlvs: Vec<Tlv>,
}

impl McubootImage {
    fn find(&self, kind: u16) -> Option<&Tlv> {
        self.tlvs.iter().find(|t| t.kind == kind)
    }
}

fn walk_area(
    b: &Bytes,
    start: usize,
    tot: usize,
    protected: bool,
    out: &mut Vec<Tlv>,
) -> Result<(), DetectError> {
    let end = start.checked_add(tot).ok_or_else(|| {
        DetectError::new(
            ErrorKind::OutOfBounds,
            Some(b.abs(start)),
            "TLV area overflow",
        )
    })?;
    let mut pos = start.checked_add(4).ok_or_else(|| {
        DetectError::new(
            ErrorKind::OutOfBounds,
            Some(b.abs(start)),
            "TLV area overflow",
        )
    })?;
    if tot < 4 {
        return Err(DetectError::new(
            ErrorKind::OutOfBounds,
            Some(b.abs(start)),
            format!("TLV area size {tot} is smaller than its own 4-byte header"),
        ));
    }
    // Make sure the declared area is inside the file before walking it.
    b.slice(start, tot, "TLV area")?;
    while pos < end {
        if end - pos < 4 {
            return Err(DetectError::new(
                ErrorKind::OutOfBounds,
                Some(b.abs(pos)),
                format!(
                    "{} bytes left in TLV area, too few for an entry header",
                    end - pos
                ),
            ));
        }
        let kind = b.u16le(pos, "TLV type")?;
        let len = b.u16le(pos + 2, "TLV length")?;
        let data_end = pos + 4 + len as usize;
        if data_end > end {
            return Err(DetectError::new(
                ErrorKind::OutOfBounds,
                Some(b.abs(pos)),
                format!(
                    "TLV type 0x{kind:02x} length {len} overruns the TLV area ending at {}",
                    b.abs(end)
                ),
            ));
        }
        out.push(Tlv {
            kind,
            len,
            offset: b.abs(pos),
            protected,
        });
        pos = data_end;
    }
    Ok(())
}

/// Parses an mcuboot image. Never panics.
pub fn parse_image(data: &[u8]) -> Result<McubootImage, DetectError> {
    let b = Bytes::new(data);
    if b.len() < HEADER_MIN {
        return Err(DetectError::new(
            ErrorKind::Truncated,
            Some(b.len() as u64),
            format!(
                "mcuboot header needs {HEADER_MIN} bytes, input has {}",
                b.len()
            ),
        ));
    }
    let magic = b.u32le(0, "magic")?;
    if magic != IMAGE_MAGIC && magic != IMAGE_MAGIC_V1 {
        return Err(DetectError::new(
            ErrorKind::BadMagic,
            Some(0),
            format!("mcuboot magic is 0x{magic:08x}, expected 0x96f3b83d"),
        ));
    }
    let hdr_size = b.u16le(8, "hdr_size")?;
    let protect_tlv_size = b.u16le(10, "protect_tlv_size")?;
    let img_size = b.u32le(12, "img_size")?;
    let flags = b.u32le(16, "flags")?;
    let version = (
        b.u8(20, "version major")?,
        b.u8(21, "version minor")?,
        b.u16le(22, "version revision")?,
        b.u32le(24, "version build")?,
    );
    if (hdr_size as usize) < HEADER_MIN {
        return Err(DetectError::new(
            ErrorKind::OutOfBounds,
            Some(8),
            format!("hdr_size {hdr_size} is smaller than the 32-byte header"),
        ));
    }
    let tlv_off = (hdr_size as usize)
        .checked_add(img_size as usize)
        .ok_or_else(|| {
            DetectError::new(
                ErrorKind::OutOfBounds,
                Some(12),
                "hdr_size + img_size overflows",
            )
        })?;
    if tlv_off > b.len() {
        return Err(DetectError::new(
            ErrorKind::Truncated,
            Some(12),
            format!(
                "header says the payload ends at {tlv_off} but the file is {} bytes",
                b.len()
            ),
        ));
    }
    let mut tlvs = Vec::new();
    let mut info = tlv_off;
    if protect_tlv_size > 0 {
        let m = b.u16le(tlv_off, "protected TLV magic")?;
        if m != TLV_PROT_INFO_MAGIC {
            return Err(DetectError::new(
                ErrorKind::BadMagic,
                Some(b.abs(tlv_off)),
                format!("protected TLV magic 0x{m:04x}, expected 0x6908"),
            ));
        }
        let tot = b.u16le(tlv_off + 2, "protected TLV total")?;
        if tot != protect_tlv_size {
            return Err(DetectError::new(
                ErrorKind::OutOfBounds,
                Some(b.abs(tlv_off + 2)),
                format!(
                    "protected TLV total {tot} differs from header protect_tlv_size {protect_tlv_size}"
                ),
            ));
        }
        walk_area(&b, tlv_off, tot as usize, true, &mut tlvs)?;
        info = tlv_off + protect_tlv_size as usize;
    }
    let m = b.u16le(info, "TLV info magic")?;
    if m != TLV_INFO_MAGIC {
        return Err(DetectError::new(
            ErrorKind::BadMagic,
            Some(b.abs(info)),
            format!("TLV info magic 0x{m:04x}, expected 0x6907"),
        ));
    }
    let tot = b.u16le(info + 2, "TLV info total")?;
    if (tot as usize) < 4 {
        return Err(DetectError::new(
            ErrorKind::OutOfBounds,
            Some(b.abs(info + 2)),
            format!("TLV info total {tot} is smaller than its own 4-byte header"),
        ));
    }
    walk_area(&b, info, tot as usize, false, &mut tlvs)?;
    Ok(McubootImage {
        legacy_magic: magic == IMAGE_MAGIC_V1,
        hdr_size,
        protect_tlv_size,
        img_size,
        flags,
        version,
        tlvs,
    })
}

const IMAGE_H: &str = "https://github.com/mcu-tools/mcuboot/blob/68bde4361558a8fb24b99b976efc80ae62499768/boot/bootutil/include/bootutil/image.h";

/// Classifies the signature TLV.
fn classify(img: &McubootImage) -> (Scheme, Option<u32>, Option<&Tlv>, Vec<String>) {
    let mut warnings = Vec::new();
    let sig_types = [
        tlv::RSA2048_PSS,
        tlv::RSA3072_PSS,
        tlv::ECDSA_SIG,
        tlv::ECDSA224,
        tlv::ED25519,
    ];
    let sigs: Vec<&Tlv> = img
        .tlvs
        .iter()
        .filter(|t| sig_types.contains(&t.kind))
        .collect();
    if sigs.len() > 1 {
        warnings.push("More than one signature TLV; mcuboot compiles in one signature type, reporting the first.".into());
    }
    for t in &img.tlvs {
        if (0x26..=0x2F).contains(&t.kind) {
            warnings.push(format!(
                "TLV type 0x{:02x} at offset {} is in the signature range but not defined upstream; possibly a PQ signature from an unmerged branch.",
                t.kind, t.offset
            ));
        }
    }
    let Some(sig) = sigs.first().copied() else {
        return (Scheme::None, None, None, warnings);
    };
    let (scheme, bits) = match sig.kind {
        tlv::RSA2048_PSS => (Scheme::Rsa2048, Some(2048)),
        tlv::RSA3072_PSS => (Scheme::Rsa3072, Some(3072)),
        tlv::ED25519 => (Scheme::Ed25519, Some(256)),
        tlv::ECDSA224 => {
            warnings.push("Legacy ECDSA-224 TLV (0x21), no longer supported upstream.".into());
            (Scheme::Unknown, Some(224))
        }
        _ => {
            if img.find(tlv::SHA384).is_some() {
                (Scheme::EcdsaP384, Some(384))
            } else if img.find(tlv::SHA256).is_some() {
                (Scheme::EcdsaP256, Some(256))
            } else {
                warnings.push(
                    "ECDSA signature without a SHA-256/384 hash TLV; curve cannot be determined."
                        .into(),
                );
                (Scheme::Unknown, None)
            }
        }
    };
    (scheme, bits, Some(sig), warnings)
}

/// Builds the detection output for mcuboot.
pub fn analyse(
    image: Option<(&Path, &[u8])>,
    config: Option<&ConfigFile>,
) -> Result<DetectOutput, DetectError> {
    let mut evidence = Vec::new();
    let mut warnings = Vec::new();
    let mut scheme = Scheme::Unknown;
    let mut key_bits = None;
    let mut hash = None;
    let mut confidence = Confidence::Low;
    let mut key_loc = KeyDigestLocation {
        kind: KeyLocationKind::BootloaderImage,
        detail: "Public keys are compiled into the mcuboot bootloader as bootutil_keys[] (https://github.com/mcu-tools/mcuboot/blob/68bde4361558a8fb24b99b976efc80ae62499768/boot/zephyr/keys.c#L72); the image carries a KEYHASH TLV naming which key signed it.".into(),
    };
    let mut hw_key = false;

    let mut cfg_scheme = None;
    if let Some(cf) = config {
        let c = &cf.config;
        let pick = |k: &str| c.get(k).filter(|s| s.value.as_deref() == Some("y"));
        if let Some(s) = pick("CONFIG_BOOT_SIGNATURE_TYPE_ECDSA_P256") {
            cfg_scheme = Some((Scheme::EcdsaP256, 256));
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
        } else if let Some(s) = pick("CONFIG_BOOT_SIGNATURE_TYPE_ED25519") {
            cfg_scheme = Some((Scheme::Ed25519, 256));
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
        } else if let Some(s) = pick("CONFIG_BOOT_SIGNATURE_TYPE_RSA") {
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
            let len = c.get("CONFIG_BOOT_SIGNATURE_TYPE_RSA_LEN");
            if let Some(l) = len {
                evidence.push(Evidence::line(&cf.path, l.line, &l.raw));
            }
            cfg_scheme = Some(match len.and_then(|l| l.value.as_deref()) {
                Some("3072") => (Scheme::Rsa3072, 3072),
                _ => (Scheme::Rsa2048, 2048),
            });
        } else if let Some(s) = pick("CONFIG_BOOT_SIGNATURE_TYPE_NONE") {
            cfg_scheme = Some((Scheme::None, 0));
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
        } else if let Some(s) = pick("CONFIG_BOOT_SIGNATURE_TYPE_PURE") {
            warnings.push("CONFIG_BOOT_SIGNATURE_TYPE_PURE selects pure signing; the curve/algorithm comes from another option.".into());
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
        }
        if let Some(s) = pick("CONFIG_BOOT_HW_KEY") {
            hw_key = true;
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
        }
        if let Some((s, k)) = cfg_scheme {
            scheme = s;
            key_bits = (k > 0).then_some(k);
            confidence = Confidence::Medium;
        }
    }

    if let Some((path, data)) = image {
        let img = parse_image(data)?;
        if img.legacy_magic {
            warnings.push("Image uses the legacy V1 magic 0x96f3b83c.".into());
        }
        evidence.push(Evidence::at(
            path,
            0,
            format!(
                "mcuboot header: hdr_size {}, img_size {}, version {}.{}.{}+{}",
                img.hdr_size,
                img.img_size,
                img.version.0,
                img.version.1,
                img.version.2,
                img.version.3
            ),
        ));
        let (s, bits, sig, mut w) = classify(&img);
        warnings.append(&mut w);
        if let Some(t) = sig {
            evidence.push(Evidence::at(
                path,
                t.offset,
                format!(
                    "signature TLV type 0x{:02x} ({} bytes) => {} ({IMAGE_H})",
                    t.kind,
                    t.len,
                    s.as_str()
                ),
            ));
        } else {
            evidence.push(Evidence::at(
                path,
                (img.hdr_size as u64).saturating_add(img.img_size as u64),
                "TLV area has no signature TLV",
            ));
        }
        hash = if img.find(tlv::SHA384).is_some() {
            Some("sha384".to_string())
        } else if img.find(tlv::SHA512).is_some() {
            Some("sha512".to_string())
        } else if img.find(tlv::SHA256).is_some() {
            Some("sha256".to_string())
        } else if img.find(tlv::SIG_PURE).is_some() {
            Some("none (pure signature over the image)".to_string())
        } else {
            None
        };
        if let Some((cs, _)) = cfg_scheme {
            if cs != s {
                warnings.push(format!(
                    "Configuration says {} but the image is signed with {}; image evidence wins.",
                    cs.as_str(),
                    s.as_str()
                ));
            }
        }
        if let Some(k) = img.find(tlv::PUBKEY) {
            hw_key = true;
            evidence.push(Evidence::at(
                path,
                k.offset,
                format!("PUBKEY TLV (full public key, {} bytes)", k.len),
            ));
        } else if let Some(k) = img.find(tlv::KEYHASH) {
            evidence.push(Evidence::at(
                path,
                k.offset,
                format!("KEYHASH TLV ({} bytes)", k.len),
            ));
        } else if sig.is_some() {
            warnings.push("Signature without KEYHASH or PUBKEY TLV: suggests MCUBOOT_BUILTIN_KEY (key held by the platform).".into());
            key_loc = KeyDigestLocation {
                kind: KeyLocationKind::Unknown,
                detail: "No key TLV; MCUBOOT_BUILTIN_KEY keeps the key in platform storage (https://github.com/mcu-tools/mcuboot/blob/68bde4361558a8fb24b99b976efc80ae62499768/boot/zephyr/Kconfig#L569-L572).".into(),
            };
        }
        scheme = s;
        key_bits = bits;
        confidence = Confidence::High;
    }

    if hw_key {
        key_loc = KeyDigestLocation {
            kind: KeyLocationKind::Otp,
            detail: "MCUBOOT_HW_KEY: the image carries the full public key and its hash is checked against a hash provisioned in hardware (https://github.com/mcu-tools/mcuboot/blob/68bde4361558a8fb24b99b976efc80ae62499768/boot/zephyr/Kconfig#L561-L567).".into(),
        };
    }
    let (field_changeable, reason) = if hw_key {
        (
            Mutability::Unknown,
            "The key hash is provisioned in device hardware; whether it can be rewritten depends on the SoC's OTP/eFuse policy, which pq-embed cannot see.".to_string(),
        )
    } else {
        (
            Mutability::Limited,
            "Keys are compiled into the bootloader, so changing or adding a key (including a PQ key) means replacing the bootloader. Whether the bootloader can be updated in the field depends on the product.".to_string(),
        )
    };
    let chain = vec![
        ChainLink {
            stage: Stage::Bootloader,
            verified_by: Verifier::Unknown,
            scheme: Scheme::Unknown,
            key_location: "SoC-specific (outside mcuboot)".into(),
            mutable: Mutability::Unknown,
            note: "mcuboot does not define how the SoC verifies mcuboot itself; check the chip's ROM secure boot.".into(),
        },
        ChainLink {
            stage: Stage::App,
            verified_by: Verifier::Bootloader,
            scheme,
            key_location: if hw_key { "hash in hardware, key in image".into() } else { "bootutil_keys[] in the bootloader".into() },
            mutable: field_changeable,
            note: "mcuboot supports one signature type per build and has no merged PQ signature support in refs (docs/research/mcuboot.md section 3).".into(),
        },
    ];
    Ok(DetectOutput {
        schema_version: OUTPUT_SCHEMA_VERSION.into(),
        platform: super::Platform::Mcuboot,
        chip: None,
        scheme,
        key_size_bits: key_bits,
        hash,
        pq_signatures: Vec::new(),
        key_digest_location: key_loc,
        field_changeable,
        field_changeable_reason: reason,
        chain,
        evidence,
        confidence,
        warnings,
    })
}
