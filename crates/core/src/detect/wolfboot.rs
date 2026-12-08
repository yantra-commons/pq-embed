//! wolfBoot detection: "WOLF" manifest header TLVs and wolfBoot .config.
//! Layout: docs/research/wolfboot.md ("Implications for a parser/detector").

use super::bytes::Bytes;
use super::{
    ChainLink, Confidence, ConfigFile, DetectError, DetectOutput, ErrorKind, Evidence,
    KeyDigestLocation, KeyLocationKind, Mutability, PqSignature, Scheme, Stage, Verifier,
};
use crate::OUTPUT_SCHEMA_VERSION;
use std::path::Path;

/// Header tags (https://github.com/wolfSSL/wolfBoot/blob/957ebf44182c5ab9e11df15e6dd4754f5237a880/include/wolfboot/wolfboot.h).
pub mod tag {
    pub const END: u16 = 0x0000;
    pub const VERSION: u16 = 0x0001;
    pub const SHA256: u16 = 0x0003;
    pub const IMG_TYPE: u16 = 0x0004;
    pub const PUBKEY: u16 = 0x0010;
    pub const SECONDARY_CIPHER: u16 = 0x0011;
    pub const SECONDARY_PUBKEY: u16 = 0x0012;
    pub const SHA3_384: u16 = 0x0013;
    pub const SHA384: u16 = 0x0014;
    pub const SIGNATURE: u16 = 0x0020;
    pub const SECONDARY_SIGNATURE: u16 = 0x0022;
}

const MIN_HEADER: usize = 256;
const MAX_HEADER: usize = 64 * 1024;

/// One header TLV.
#[derive(Debug, Clone, PartialEq)]
pub struct Tag {
    pub kind: u16,
    pub len: u16,
    pub offset: u64,
    pub value_u16: Option<u16>,
}

/// Parsed wolfBoot image.
#[derive(Debug, Clone, PartialEq)]
pub struct WolfbootImage {
    pub payload_size: u32,
    pub header_size: usize,
    pub tags: Vec<Tag>,
}

impl WolfbootImage {
    fn find(&self, kind: u16) -> Option<&Tag> {
        self.tags.iter().find(|t| t.kind == kind)
    }
}

/// Parses a bare signed wolfBoot image (manifest header + payload). Never panics.
pub fn parse_image(data: &[u8]) -> Result<WolfbootImage, DetectError> {
    let b = Bytes::new(data);
    if b.len() < 8 {
        return Err(DetectError::new(
            ErrorKind::Truncated,
            Some(b.len() as u64),
            "wolfBoot header needs at least 8 bytes",
        ));
    }
    let magic = b.raw(0, 4, "magic")?;
    if magic != b"WOLF" {
        return Err(DetectError::new(
            ErrorKind::BadMagic,
            Some(0),
            "wolfBoot magic must be \"WOLF\" (57 4f 4c 46)",
        ));
    }
    let payload_size = b.u32le(4, "payload size")?;
    let header_size = b.len().checked_sub(payload_size as usize).ok_or_else(|| {
        DetectError::new(
            ErrorKind::Truncated,
            Some(4),
            format!(
                "header declares a {payload_size}-byte payload but the file has only {} bytes",
                b.len()
            ),
        )
    })?;
    if !(MIN_HEADER..=MAX_HEADER).contains(&header_size) || header_size % 256 != 0 {
        return Err(DetectError::new(
            ErrorKind::Unsupported,
            Some(4),
            format!(
                "cannot determine IMAGE_HEADER_SIZE: file length {} minus payload size {payload_size} = {header_size}, expected a multiple of 256 between {MIN_HEADER} and {MAX_HEADER}. pq-embed expects a bare signed image (*_signed.bin).",
                b.len()
            ),
        ));
    }
    let hdr = b.slice(0, header_size, "manifest header")?;
    let mut tags = Vec::new();
    let mut pos = 8usize;
    while pos + 4 <= header_size {
        let first = hdr.u8(pos, "tag")?;
        if first == 0xFF || pos % 2 == 1 {
            pos += 1;
            continue;
        }
        let kind = hdr.u16le(pos, "tag type")?;
        if kind == tag::END {
            break;
        }
        let len = hdr.u16le(pos + 2, "tag length")?;
        let end = pos + 4 + len as usize;
        if end > header_size {
            return Err(DetectError::new(
                ErrorKind::OutOfBounds,
                Some(hdr.abs(pos)),
                format!(
                    "header tag 0x{kind:04x} length {len} runs past the {header_size}-byte header"
                ),
            ));
        }
        let value_u16 = if len == 2 {
            Some(hdr.u16le(pos + 4, "tag value")?)
        } else {
            None
        };
        tags.push(Tag {
            kind,
            len,
            offset: hdr.abs(pos),
            value_u16,
        });
        pos = end;
    }
    if !tags.iter().any(|t| t.kind == tag::IMG_TYPE) {
        return Err(DetectError::new(
            ErrorKind::OutOfBounds,
            Some(8),
            "no HDR_IMG_TYPE (0x0004) tag found in the manifest header",
        ));
    }
    Ok(WolfbootImage {
        payload_size,
        header_size,
        tags,
    })
}

/// True when the first bytes after the inferred header are all 0xFF: that is header padding,
/// so the file is most likely truncated and the inferred header size is too small.
pub fn payload_looks_like_padding(data: &[u8], header_size: usize) -> bool {
    data.get(header_size..header_size.saturating_add(32))
        .is_some_and(|b| b.len() == 32 && b.iter().all(|&x| x == 0xFF))
}

/// Maps a HDR_IMG_TYPE auth byte to a scheme (wolfboot.h AUTH_KEY_*). Returns key bits too.
pub fn auth_scheme(auth: u8) -> Option<(Scheme, Option<u32>)> {
    Some(match auth {
        0x01 => (Scheme::Ed25519, Some(256)),
        0x02 => (Scheme::EcdsaP256, Some(256)),
        0x03 => (Scheme::Rsa2048, Some(2048)),
        0x04 => (Scheme::Rsa4096, Some(4096)),
        0x05 => (Scheme::Ed448, Some(448)),
        0x06 => (Scheme::EcdsaP384, Some(384)),
        0x07 => (Scheme::EcdsaP521, Some(521)),
        0x08 => (Scheme::Rsa3072, Some(3072)),
        0x09 => (Scheme::Lms, None),
        0x0A => (Scheme::Xmss, None),
        0x0B => (Scheme::MlDsa65, None), // level refined from signature length
        0x0C => (Scheme::Rsa2048, Some(2048)),
        0x0D => (Scheme::Rsa3072, Some(3072)),
        0x0E => (Scheme::Rsa4096, Some(4096)),
        0xFF => (Scheme::None, None),
        _ => return None,
    })
}

/// ML-DSA level from signature length (docs/PQ.md:52-58).
fn ml_dsa_from_len(len: u16) -> Option<Scheme> {
    match len {
        2420 => Some(Scheme::MlDsa44),
        3309 => Some(Scheme::MlDsa65),
        4627 => Some(Scheme::MlDsa87),
        _ => None,
    }
}

const WOLFBOOT_H: &str = "https://github.com/wolfSSL/wolfBoot/blob/957ebf44182c5ab9e11df15e6dd4754f5237a880/include/wolfboot/wolfboot.h";

fn resolve(
    auth: u8,
    sig: Option<&Tag>,
    what: &str,
    warnings: &mut Vec<String>,
) -> Result<(Scheme, Option<u32>, Option<String>), DetectError> {
    let (mut scheme, bits) = auth_scheme(auth).ok_or_else(|| {
        DetectError::new(
            ErrorKind::Unsupported,
            None,
            format!("{what} auth type 0x{auth:02x} is not a known AUTH_KEY_* value"),
        )
    })?;
    let mut note = None;
    if auth == 0x0B {
        match sig.and_then(|s| ml_dsa_from_len(s.len)) {
            Some(s) => {
                scheme = s;
                note = Some(format!(
                    "ML-DSA level inferred from signature length {} (the header does not store the level)",
                    sig.map(|s| s.len).unwrap_or(0)
                ));
            }
            None => {
                warnings.push(format!(
                    "{what} is ML-DSA but the signature length {:?} matches no ML-DSA level.",
                    sig.map(|s| s.len)
                ));
                scheme = Scheme::Unknown;
            }
        }
    }
    if auth == 0x09 {
        if let Some(s) = sig {
            note = Some(format!(
                "LMS parameters are not stored in the header; signature length {} (1456 = L1-H10-W8 per wolfBoot config/examples/sim-lms.config)",
                s.len
            ));
        }
    }
    Ok((scheme, bits, note))
}

/// Builds the detection output for wolfBoot.
pub fn analyse(
    image: Option<(&Path, &[u8])>,
    config: Option<&ConfigFile>,
) -> Result<DetectOutput, DetectError> {
    let mut evidence = Vec::new();
    let mut warnings = Vec::new();
    let mut scheme = Scheme::Unknown;
    let mut key_bits = None;
    let mut hash = None;
    let mut pq_signatures = Vec::new();
    let mut confidence = Confidence::Low;

    if let Some(cf) = config {
        let c = &cf.config;
        if let Some(s) = c.get("SIGN") {
            evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
            let level = c.value("ML_DSA_LEVEL");
            if let Some(l) = c.get("ML_DSA_LEVEL") {
                evidence.push(Evidence::line(&cf.path, l.line, &l.raw));
            }
            let (s2, bits) = match s.value.as_deref().unwrap_or("") {
                "ED25519" => (Scheme::Ed25519, Some(256)),
                "ED448" => (Scheme::Ed448, Some(448)),
                "ECC256" => (Scheme::EcdsaP256, Some(256)),
                "ECC384" => (Scheme::EcdsaP384, Some(384)),
                "ECC521" => (Scheme::EcdsaP521, Some(521)),
                "RSA2048" | "RSAPSS2048" => (Scheme::Rsa2048, Some(2048)),
                "RSA3072" | "RSAPSS3072" => (Scheme::Rsa3072, Some(3072)),
                "RSA4096" | "RSAPSS4096" => (Scheme::Rsa4096, Some(4096)),
                "LMS" => (Scheme::Lms, None),
                "XMSS" => (Scheme::Xmss, None),
                "ML_DSA" => (
                    match level {
                        Some("2") => Scheme::MlDsa44,
                        Some("5") => Scheme::MlDsa87,
                        _ => Scheme::MlDsa65,
                    },
                    None,
                ),
                "NONE" => (Scheme::None, None),
                other => {
                    warnings.push(format!("Unrecognised SIGN={other} in .config."));
                    (Scheme::Unknown, None)
                }
            };
            scheme = s2;
            key_bits = bits;
            confidence = Confidence::Medium;
            if s2.is_pq() {
                pq_signatures.push(PqSignature {
                    scheme: s2,
                    evidence: Evidence::line(&cf.path, s.line, &s.raw),
                });
            }
        }
        if let Some(h) = c.get("IMAGE_HEADER_SIZE") {
            evidence.push(Evidence::line(&cf.path, h.line, &h.raw));
        }
        for key in ["SIGN_SECONDARY", "SECONDARY_SIGN"] {
            if let Some(s) = c.get(key) {
                evidence.push(Evidence::line(&cf.path, s.line, &s.raw));
                warnings.push(format!(
                    "Hybrid signing configured: {key}={}",
                    s.value.clone().unwrap_or_default()
                ));
            }
        }
    }

    if let Some((path, data)) = image {
        let img = parse_image(data)?;
        let suspicious = payload_looks_like_padding(data, img.header_size);
        if suspicious {
            warnings.push(format!(
                "The bytes after the inferred {}-byte header are 0xFF padding: the file is probably truncated or the payload size field is wrong.",
                img.header_size
            ));
        }
        evidence.push(Evidence::at(
            path,
            0,
            format!(
                "wolfBoot manifest: payload {} bytes, IMAGE_HEADER_SIZE {} (file length minus payload)",
                img.payload_size, img.header_size
            ),
        ));
        let ty = img
            .find(tag::IMG_TYPE)
            .and_then(|t| t.value_u16.map(|v| (t, v)));
        let Some((ty_tag, ty)) = ty else {
            return Err(DetectError::new(
                ErrorKind::OutOfBounds,
                Some(8),
                "HDR_IMG_TYPE has the wrong length",
            ));
        };
        let auth = (ty >> 8) as u8;
        let sig = img.find(tag::SIGNATURE);
        let (s, bits, note) = resolve(auth, sig, "primary", &mut warnings)?;
        evidence.push(Evidence::at(
            path,
            ty_tag.offset,
            format!(
                "HDR_IMG_TYPE 0x{ty:04x}: auth 0x{auth:02x} => {} ({WOLFBOOT_H})",
                s.as_str()
            ),
        ));
        if let Some(sg) = sig {
            evidence.push(Evidence::at(
                path,
                sg.offset,
                format!(
                    "HDR_SIGNATURE {} bytes{}",
                    sg.len,
                    note.as_ref().map(|n| format!("; {n}")).unwrap_or_default()
                ),
            ));
        } else if s != Scheme::None {
            warnings.push(
                "Image type declares a signature algorithm but no HDR_SIGNATURE tag is present."
                    .into(),
            );
        }
        hash = if img.find(tag::SHA384).is_some() {
            Some("sha384".into())
        } else if img.find(tag::SHA3_384).is_some() {
            Some("sha3-384".into())
        } else if img.find(tag::SHA256).is_some() {
            Some("sha256".into())
        } else {
            None
        };
        if config.is_some() && scheme != s {
            warnings.push(format!(
                ".config says {} but the image is signed with {}; image evidence wins.",
                scheme.as_str(),
                s.as_str()
            ));
        }
        pq_signatures.clear();
        if s.is_pq() {
            if let Some(sg) = sig {
                pq_signatures.push(PqSignature {
                    scheme: s,
                    evidence: Evidence::at(
                        path,
                        sg.offset,
                        format!("primary {} signature, {} bytes", s.as_str(), sg.len),
                    ),
                });
            }
        }
        if let Some(sc) = img
            .find(tag::SECONDARY_CIPHER)
            .and_then(|t| t.value_u16.map(|v| (t, v)))
        {
            let sauth = (sc.1 >> 8) as u8;
            let ssig = img.find(tag::SECONDARY_SIGNATURE);
            let (ss, _, snote) = resolve(sauth, ssig, "secondary", &mut warnings)?;
            evidence.push(Evidence::at(
                path,
                sc.0.offset,
                format!(
                    "HDR_SECONDARY_CIPHER 0x{:04x} => hybrid with {}{}",
                    sc.1,
                    ss.as_str(),
                    snote.map(|n| format!("; {n}")).unwrap_or_default()
                ),
            ));
            if ss.is_pq() {
                if let Some(sg) = ssig {
                    pq_signatures.push(PqSignature {
                        scheme: ss,
                        evidence: Evidence::at(
                            path,
                            sg.offset,
                            format!("secondary {} signature, {} bytes", ss.as_str(), sg.len),
                        ),
                    });
                }
            }
            if img.find(tag::SECONDARY_PUBKEY).is_none() || ssig.is_none() {
                warnings.push(
                    "Hybrid image is missing the secondary key hash or signature tag.".into(),
                );
            }
        }
        if let Some(pk) = img.find(tag::PUBKEY) {
            evidence.push(Evidence::at(
                path,
                pk.offset,
                format!(
                    "HDR_PUBKEY: {}-byte hash of the public key (not the key)",
                    pk.len
                ),
            ));
        }
        scheme = s;
        key_bits = bits;
        confidence = if suspicious {
            Confidence::Low
        } else {
            Confidence::High
        };
    }

    let field_changeable = Mutability::Limited;
    let reason = "Public keys live in the keystore compiled into the wolfBoot bootloader (src/keystore.c generated by keygen); the image only carries a hash of the key. Adding or replacing a key, including a PQ key, means updating the bootloader. No key revocation mechanism was found in refs (docs/research/wolfboot.md section 4).".to_string();
    let chain = vec![
        ChainLink {
            stage: Stage::Bootloader,
            verified_by: Verifier::Unknown,
            scheme: Scheme::Unknown,
            key_location: "SoC-specific (outside wolfBoot)".into(),
            mutable: Mutability::Unknown,
            note: "How the SoC verifies wolfBoot itself is chip specific; check the chip's ROM secure boot.".into(),
        },
        ChainLink {
            stage: Stage::App,
            verified_by: Verifier::Bootloader,
            scheme: pq_signatures.first().map(|p| p.scheme).unwrap_or(scheme),
            key_location: "wolfBoot keystore (compiled into the bootloader)".into(),
            mutable: field_changeable,
            note: "wolfBoot supports ML-DSA-44/65/87, LMS, XMSS and hybrid signatures (docs/research/wolfboot.md section 3).".into(),
        },
    ];
    Ok(DetectOutput {
        schema_version: OUTPUT_SCHEMA_VERSION.into(),
        platform: super::Platform::Wolfboot,
        chip: None,
        scheme,
        key_size_bits: key_bits,
        hash,
        pq_signatures,
        key_digest_location: KeyDigestLocation {
            kind: KeyLocationKind::BootloaderImage,
            detail: "wolfBoot keystore compiled into the bootloader; HDR_PUBKEY in the image is a hash identifying the key.".into(),
        },
        field_changeable,
        field_changeable_reason: reason,
        chain,
        evidence,
        confidence,
        warnings,
    })
}
