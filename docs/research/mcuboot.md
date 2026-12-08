# MCUboot image format, signatures and PQ status

Source: `refs/mcuboot`, shallow clone at commit `68bde4361558a8fb24b99b976efc80ae62499768`
("boot: zephyr: download USB DFU images to slot 0 on a single slot", committed 2026-12-07).
All paths below are relative to `refs/mcuboot/` unless stated otherwise.

## 1. Image header (`struct image_header`)

Defined in `boot/bootutil/include/bootutil/image.h:166-176`. The comment on line 166 says
"All fields are in little endian byte order". The struct is packed (`STRUCT_PACKED`,
lines 39-47) and a static assert enforces `sizeof(struct image_header) == IMAGE_HEADER_SIZE`
(lines 202-203).

Constants (`image.h:49-56`):

| Name | Value | Line |
|---|---|---|
| `IMAGE_MAGIC` | `0x96f3b83d` | 49 |
| `IMAGE_MAGIC_V1` | `0x96f3b83c` | 50 |
| `IMAGE_MAGIC_NONE` | `0xffffffff` | 51 |
| `IMAGE_TLV_INFO_MAGIC` | `0x6907` | 52 |
| `IMAGE_TLV_PROT_INFO_MAGIC` | `0x6908` | 53 |
| `IMAGE_HEADER_SIZE` | `32` | 55 |
| `IMAGE_HASH_LEN` | `32` (SHA256 TLV hash size) | 56 |

The loader accepts only `IMAGE_MAGIC` (`boot/bootutil/src/bootutil_loader.c:79`,
`boot/bootutil/src/bootutil_public.c:781`). `IMAGE_MAGIC_V1` is defined but has no other
reference in the tree (grep over the clone, excluding `ext/`, returns only `image.h:50`).

Field layout (offsets derived from the packed struct, `image.h:149-154` and `168-175`; the
same layout is packed by imgtool with format `'I' 'I' 'H' 'H' 'I' 'I' 'BBHI' 'I'`,
`scripts/imgtool/image.py:838-849`):

| Offset | Size | Field | Notes |
|---|---|---|---|
| 0x00 | 4 | `ih_magic` | `0x96f3b83d`, LE bytes `3d b8 f3 96` |
| 0x04 | 4 | `ih_load_addr` | used with `IMAGE_F_RAM_LOAD` / `IMAGE_F_ROM_FIXED` |
| 0x08 | 2 | `ih_hdr_size` | "Size of image header (bytes)" |
| 0x0A | 2 | `ih_protect_tlv_size` | "Size of protected TLV area (bytes)" |
| 0x0C | 4 | `ih_img_size` | "Does not include header" |
| 0x10 | 4 | `ih_flags` | `IMAGE_F_*` |
| 0x14 | 1 | `ih_ver.iv_major` | |
| 0x15 | 1 | `ih_ver.iv_minor` | |
| 0x16 | 2 | `ih_ver.iv_revision` | |
| 0x18 | 4 | `ih_ver.iv_build_num` | |
| 0x1C | 4 | `_pad1` | imgtool writes 0 (`image.py:862`) |

imgtool's verifier reads exactly these offsets: `struct.unpack('IIHHI', b[:16])` and
`struct.unpack('BBHI', b[20:28])` (`scripts/imgtool/image.py:919-920`).

Flags (`image.h:61-83`):

| Flag | Value |
|---|---|
| `IMAGE_F_PIC` | `0x00000001` ("Not supported") |
| `IMAGE_F_ENCRYPTED_AES128` | `0x00000004` |
| `IMAGE_F_ENCRYPTED_AES256` | `0x00000008` |
| `IMAGE_F_NON_BOOTABLE` | `0x00000010` |
| `IMAGE_F_RAM_LOAD` | `0x00000020` |
| `IMAGE_F_ROM_FIXED` | `0x00000100` |
| `IMAGE_F_COMPRESSED_LZMA1` | `0x00000200` |
| `IMAGE_F_COMPRESSED_LZMA2` | `0x00000400` |
| `IMAGE_F_COMPRESSED_ARM_THUMB_FLT` | `0x00000800` |

Header size rules (`boot/bootutil/src/bootutil_priv.h:461-499`, `bootutil_image_hdr_sizes_valid`):
`ih_hdr_size >= IMAGE_HEADER_SIZE` (32); `ih_hdr_size + ih_img_size (+ ih_protect_tlv_size)`
must not overflow u32 and must be `<` the flash area size. The header is therefore 32 bytes of
struct followed by padding up to `ih_hdr_size`. `docs/imgtool.md:190-193` says the header size
"depends on the operating system and the particular flash device" and for Zephyr "will be a
small power of two"; imgtool `-H/--header-size` is required (`docs/imgtool.md:132`), and
`--pad-header` prepends that many zero bytes (`docs/imgtool.md:133`, `195-200`).

## 2. TLV area

Structures (`image.h:178-188`), both little endian:

- `struct image_tlv_info { uint16_t it_magic; uint16_t it_tlv_tot; }`; `it_tlv_tot` is the
  "size of TLV area (including tlv_info header)" (line 181).
- `struct image_tlv { uint16_t it_type; uint16_t it_len; }`; `it_len` is "Data length (not
  including TLV header)" (line 187). Payload of `it_len` bytes follows directly; no alignment
  padding between entries (`scripts/imgtool/image.py:149-153`, `946-951`).

imgtool constants: `TLV_SIZE = 4`, `TLV_INFO_SIZE = 4`, `TLV_INFO_MAGIC = 0x6907`,
`TLV_PROT_INFO_MAGIC = 0x6908` (`scripts/imgtool/image.py:99-102`).

Placement (`boot/bootutil/src/tlv.c:55-110`, `scripts/imgtool/image.py:925-942`):

1. `off = ih_hdr_size + ih_img_size`.
2. If the `image_tlv_info` at `off` has magic `0x6908`, it is the protected area. Bootutil
   requires `it_tlv_tot == ih_protect_tlv_size` (`tlv.c:74`). The unprotected info is at
   `off + ih_protect_tlv_size`.
3. If the magic at `off` is not `0x6908`, bootutil requires `ih_protect_tlv_size == 0`
   (`tlv.c:87`).
4. The unprotected info must have magic `0x6907` (`tlv.c:91`).
5. So the unprotected TLV info starts at `ih_hdr_size + ih_img_size + ih_protect_tlv_size`,
   and the whole TLV region ends at that offset plus the unprotected `it_tlv_tot` (`tlv.c:100-103`).

`ih_protect_tlv_size` counts the protected TLV entries plus the 4-byte protected info header
(`scripts/imgtool/image.py:604`, and the comment "TLV Info header + Protected TLVs" at 855-856).
The image hash and signature cover `hdr + body + protected TLVs`, i.e. bytes
`[0, ih_hdr_size + ih_img_size + ih_protect_tlv_size)` (`boot/bootutil/src/image_validate.c:461-466`;
imgtool `hash_region = b[:prot_tlv_size]`, `image.py:939-940`).

TLV types (`image.h:99-147`) cross-checked against `TLV_VALUES` (`scripts/imgtool/image.py:72-97`):

| Value | C name (`IMAGE_TLV_*`) | imgtool name | Meaning |
|---|---|---|---|
| 0x01 | `KEYHASH` | `KEYHASH` | hash of the public key |
| 0x02 | `PUBKEY` | `PUBKEY` | full public key |
| 0x10 | `SHA256` | `SHA256` | hash of hdr + body (+ prot TLVs) |
| 0x11 | `SHA384` | `SHA384` | |
| 0x12 | `SHA512` | `SHA512` | |
| 0x20 | `RSA2048_PSS` | `RSA2048` | RSA-2048 PSS signature |
| 0x21 | `ECDSA224` | (absent) | "Not supported anymore" |
| 0x22 | `ECDSA_SIG` | `ECDSASIG` | ECDSA (P-256 or P-384), ASN.1 DER |
| 0x23 | `RSA3072_PSS` | `RSA3072` | RSA-3072 PSS signature |
| 0x24 | `ED25519` | `ED25519` | Ed25519 signature |
| 0x25 | `SIG_PURE` | `SIG_PURE` | signature is over the image, not its digest |
| 0x30 | `ENC_RSA2048` | `ENCRSA2048` | key encrypted with RSA-OAEP-2048 |
| 0x31 | `ENC_KW` | `ENCKW` | AES-KW 128 or 256 |
| 0x32 | `ENC_EC256` | `ENCEC256` | ECIES-EC256 |
| 0x33 | `ENC_X25519` | `ENCX25519` | ECIES-X25519 |
| 0x34 | `ENC_X25519_SHA512` | `ENCX25519_SHA512` | ECIES-X25519 with SHA512 |
| 0x40 | `DEPENDENCY` | `DEPENDENCY` | |
| 0x50 | `SEC_CNT` | `SEC_CNT` | security counter |
| 0x60 | `BOOT_RECORD` | `BOOT_RECORD` | measured boot record |
| 0x70 | `DECOMP_SIZE` | `DECOMP_SIZE` | |
| 0x71 | `DECOMP_SHA` | `DECOMP_SHA` | |
| 0x72 | `DECOMP_SIGNATURE` | `DECOMP_SIGNATURE` | |
| 0x73 | `COMP_DEC_SIZE` | `COMP_DEC_SIZE` | |
| 0x74 | `UUID_VID` | `UUID_VID` | |
| 0x75 | `UUID_CID` | `UUID_CID` | |
| 0xffff | `ANY` | (absent) | iterator wildcard only |

Vendor reserved ranges are `xxA0-xxFF` for every upper byte, up to `0xffa0-0xfffe`
(`image.h:137-146`); imgtool allows custom types `0x00a0..0xfffe` (`image.py:104-105`, `142`).
The only type difference is `ECDSA224` (0x21), present in C but not in imgtool.

Signature scheme by TLV (`boot/bootutil/src/image_validate.c:72-98`; imgtool `sig_tlv()` in
`scripts/imgtool/keys/rsa.py:71-72`, `ecdsa.py:160-161`, `ecdsa.py:234-235`, `ed25519.py:60-61`):

| Sig TLV | Scheme | Length rule in bootutil |
|---|---|---|
| 0x20 | RSA-2048 PSS (`MCUBOOT_SIGN_RSA_LEN == 2048`) | exactly 256 bytes (`MCUBOOT_SIGN_RSA_LEN / 8`) |
| 0x23 | RSA-3072 PSS | exactly 384 bytes |
| 0x22 | ECDSA P-256 or P-384 | any length up to `SIG_BUF_SIZE` 128; "ASN.1 will validate" |
| 0x24 | Ed25519 | exactly 64 bytes |

Only one signature type can be compiled in (`image_validate.c:72-77`). A signature TLV is
paired with a key TLV: `KEYHASH` (0x01) normally, `PUBKEY` (0x02) under `MCUBOOT_HW_KEY`, none
under `MCUBOOT_BUILTIN_KEY` (`image_validate.c:106-122`). With `--pure` imgtool omits the hash
TLV and adds `SIG_PURE` with a 1-byte `True` payload (`scripts/imgtool/image.py:696-703`).
In the ordinary flow imgtool writes into the unprotected area the hash TLV, then the key TLV,
then the signature TLV (`image.py:690-733`).

imgtool quirk: named TLVs are packed as `struct.pack(e + 'BBH', TLV_VALUES[kind], 0, len)`
(`image.py:151`), i.e. type byte then zero byte; this equals a LE u16 for little-endian images.

## 3. LMS / post-quantum status in this clone

Searches run over the clone (excluding `.git/` and `ext/`), case-insensitive, for
`\blms\b`, `_lms`, `lms_`, `ml-?dsa`, `mldsa`, `post.quantum`, `slh-?dsa`, `dilithium`,
`quantum`: **no matches** in source, docs, scripts or sim. (Only binary `__pycache__/*.pyc`
files under `scripts/imgtool/` matched loosely, as byte noise, not text.)

What does exist:

- A Mbed TLS 4.1 submodule: `.gitmodules:22-24` (`ext/mbedtls-4.1.0`,
  `https://github.com/Mbed-TLS/mbedtls.git`). In this shallow clone `ext/mbedtls-4.1.0/` and
  `ext/mbedtls-3.6.0/` are empty directories (submodules not initialized).
- The simulator feature `mbedtls-v4 = ["sig-ecdsa-psa", "psa-crypto-api"]`
  (`sim/mcuboot-sys/Cargo.toml:130-136`), described as routing the build to Mbed TLS 4.1.0,
  "currently just sig-ecdsa-psa". `sim/mcuboot-sys/build.rs:665-690` builds TF-PSA-Crypto from
  `ext/mbedtls-4.1.0/tf-psa-crypto`; config header `sim/mcuboot-sys/csupport/config-ec-psa-v4.h`.
- No LMS TLV type, no `MCUBOOT_SIGN_LMS`, no LMS keygen in imgtool (`keygens` lists only
  `rsa-2048`, `rsa-3072`, `ecdsa-p256`, `ecdsa-p384`, `ed25519`, `x25519`,
  `scripts/imgtool/main.py:88-95`).

Conclusion: the reported LMS pull request (LMS via Mbed TLS 4.1, sha256 w8 h10, simulator
only) is **not merged in this clone**. The Mbed TLS 4.1 plumbing it would build on is present,
but only for ECDSA via PSA. PR not referenced in refs; see https://github.com/mcu-tools/mcuboot/pulls

## 4. How keys are embedded

- Zephyr: `boot/zephyr/keys.c:32-90`. Without `MCUBOOT_HW_KEY`, `bootutil_keys[]` is a
  `const` array built from `rsa_pub_key`, `ecdsa_pub_key` or `ed25519_pub_key` plus
  `MCUBOOT_SIGN_KEY_COUNT - 1` extra keys (lines 43-79). The comment at lines 66-70 says these
  arrays are "autogenerated based on the provided key file". `CONFIG_BOOT_SIGNATURE_KEY_FILE`
  accepts a PEM or comma-separated list of PEMs and "Only the public-key bytes are ever embedded
  in the bootloader image" (`boot/zephyr/Kconfig:482-500`).
- Simulator: `sim/mcuboot-sys/csupport/keys.c:172-184` (`root_pub_der`, optional
  `root_pub_der_2` under `MCUBOOT_SIGN_KEY_2`); Cargo feature `sig-second-key`
  (`sim/mcuboot-sys/Cargo.toml:36-40`).
- KEYHASH matching: `bootutil_find_key(keyhash, len)` hashes each `bootutil_keys[i].key` and
  `memcmp`s it with the TLV (`boot/bootutil/src/bootutil_find_key.c:56-80`). imgtool computes the
  KEYHASH with the same hash algorithm as the image hash over `key.get_public_bytes()`
  (`scripts/imgtool/image.py:528-540`). Choose with `--public-key-format hash|full`, default
  `hash` (`scripts/imgtool/main.py:488-490`).
- `MCUBOOT_HW_KEY` (`CONFIG_BOOT_HW_KEY`, `boot/zephyr/Kconfig:561-567`;
  `boot/zephyr/include/mcuboot_config/mcuboot_config.h:66-67`): the image carries the full key in
  `PUBKEY` (0x02); bootutil hashes it and compares against `boot_retrieve_public_key_hash()`
  (provisioned hash, e.g. OTP) with fault-injection hardening
  (`bootutil_find_key.c:83-118`; `keys.c:82-89` leaves `bootutil_keys[0].key` NULL until then).
- `MCUBOOT_BUILTIN_KEY` (`CONFIG_BOOT_BUILTIN_KEY`, `Kconfig:569-572`) is mutually exclusive with
  HW_KEY (`image_validate.c:101-104`); no key TLV is expected.
- Key revocation: no generic key revocation exists in `boot/bootutil`. The only revocation code
  is Espressif-specific eFuse digest revocation (`boot/espressif/hal/src/secure_boot.c:217-262`,
  `boot/espressif/main.c:219-220`).
- Field changeability: in the default (non HW_KEY) mode the keys are `const` arrays compiled into
  the bootloader (`keys.c:72`), so changing them requires replacing the bootloader. With
  `MCUBOOT_HW_KEY` only the key hash is provisioned in hardware; changeability then depends on
  the platform's `boot_retrieve_public_key_hash()` storage (not specified in refs beyond the
  Kconfig help "requires the hash of the public key to be provisioned to the device beforehand").

## 5. Signature-type configuration

Zephyr Kconfig, `boot/zephyr/Kconfig`:

- `choice BOOT_SIGNATURE_TYPE` (line 246), default `BOOT_SIGNATURE_TYPE_ED25519` on
  `SOC_NRF54L15_CPUAPP`, else `BOOT_SIGNATURE_TYPE_RSA` (248-249).
- `BOOT_SIGNATURE_TYPE_NONE` (251), `BOOT_SIGNATURE_TYPE_RSA` (256) with
  `BOOT_SIGNATURE_TYPE_RSA_LEN` (265), `BOOT_SIGNATURE_TYPE_ECDSA_P256` (320) with backends
  `BOOT_ECDSA_TINYCRYPT` (331), `BOOT_ECDSA_MBEDTLS` (335), `BOOT_ECDSA_CC310` (349),
  `BOOT_ECDSA_PSA` (357); `BOOT_SIGNATURE_TYPE_ED25519` (370); `BOOT_SIGNATURE_TYPE_PURE` (384).
- Hash: `choice BOOT_IMG_HASH_ALG` (205) with `BOOT_IMG_HASH_ALG_SHA256/384/512` (215, 222, 229).
- Keys: `BOOT_SIGNATURE_KEY_FILE` (482, defaults `root-ec-p256.pem`, `root-ed25519.pem`,
  `root-rsa-3072.pem`, `root-rsa-2048.pem`), `BOOT_BYPASS_KEY_MATCH` (469), `BOOT_HW_KEY` (561).

Mapping to C macros, `boot/zephyr/include/mcuboot_config/mcuboot_config.h:16-28`:
`CONFIG_BOOT_SIGNATURE_TYPE_RSA` to `MCUBOOT_SIGN_RSA` + `MCUBOOT_SIGN_RSA_LEN` (must be 2048 or
3072), `..._ECDSA_P256` to `MCUBOOT_SIGN_EC256`, `..._ED25519` to `MCUBOOT_SIGN_ED25519`;
`MCUBOOT_SIGN_PURE` at line 214. Bootutil also recognises `MCUBOOT_SIGN_EC384` and
`MCUBOOT_SIGN_EC` (`image_validate.c:72-91`).

Simulator: Cargo features `sig-rsa`, `sig-rsa3072`, `sig-ecdsa`, `sig-ecdsa-mbedtls`,
`sig-ecdsa-psa`, `sig-p384`, `sig-ed25519` (`sim/mcuboot-sys/Cargo.toml:16-34`), translated to
`MCUBOOT_SIGN_*` defines in `sim/mcuboot-sys/build.rs:224-328`.

## 6. imgtool usage

From `docs/imgtool.md` and `scripts/imgtool/main.py`:

```
# keygen: -t one of rsa-2048, rsa-3072, ecdsa-p256, ecdsa-p384, ed25519, x25519 (main.py:88-95,138-142)
./scripts/imgtool.py keygen -k ecdsa-p256.pem -t ecdsa-p256
./scripts/imgtool.py keygen -k rsa-2048.pem  -t rsa-2048       # docs/imgtool.md:18
./scripts/imgtool.py keygen -k ed25519.pem   -t ed25519
# optional -p prompts for a password (docs/imgtool.md:26-28)

# public key as C source for the bootloader (docs/imgtool.md:42)
./scripts/imgtool.py getpub -k ecdsa-p256.pem

# sign a raw binary with no header space: -H header size, --pad-header prepends zeros,
# -S slot size, -v version, --align flash write alignment (docs/imgtool.md:116-138)
./scripts/imgtool.py sign -k ecdsa-p256.pem --align 4 -v 1.2.3 -H 32 --pad-header -S 0x100000 in.bin out-ec.bin
./scripts/imgtool.py sign -k rsa-2048.pem   --align 4 -v 1.2.3 -H 32 --pad-header -S 0x100000 in.bin out-rsa.bin
./scripts/imgtool.py sign -k ed25519.pem    --align 4 -v 1.2.3 -H 32 --pad-header -S 0x100000 in.bin out-ed.bin

# variants: --public-key-format full (PUBKEY TLV), --pure (ed25519 only, SIG_PURE),
#           --sha 256|384|512 (main.py:488-506); verify with: imgtool verify -k key.pem out.bin
```

The `sign` flag pattern `--align 4 -v ... -H 32 --pad-header -S <SLOT_SIZE>` is taken from
`docs/readme-espressif.md:339`; the three key types are interchangeable via `-k`.

## Implications for a parser/detector

All multi-byte fields are little endian (`image.h:166,178,184`). For a Rust detector:

1. Header magic at offset 0: bytes `3D B8 F3 96` (`0x96f3b83d`). Treat `0x96f3b83c` (V1) as a
   recognised but legacy value; `FF FF FF FF` means erased/no image.
2. Read `hdr_size = u16le@0x08`, `prot_tlv_size = u16le@0x0A`, `img_size = u32le@0x0C`,
   `flags = u32le@0x10`, version `u8@0x14, u8@0x15, u16le@0x16, u32le@0x18`.
3. Reject `hdr_size < 32`; use checked u32 adds for `hdr_size + img_size + prot_tlv_size` and
   bound against file length.
4. `tlv_off = hdr_size + img_size`. If `u16le@tlv_off == 0x6908`: require
   `u16le@tlv_off+2 == prot_tlv_size`; protected entries span `[tlv_off+4, tlv_off+prot_tlv_size)`.
   Else require `prot_tlv_size == 0`.
5. Unprotected info at `tlv_off + prot_tlv_size`: magic must be `0x6907`; `tot = u16le@+2`
   includes the 4-byte info header; entries span `[info+4, info+tot)`.
6. Entry = `u16le type, u16le len, len bytes`, packed with no padding; stop at area end and reject
   entries that overrun it.
7. Signature classification: 0x20 RSA-2048-PSS (256 B), 0x23 RSA-3072-PSS (384 B),
   0x22 ECDSA DER (P-256 or P-384; distinguish by hash TLV 0x10 vs 0x11 or DER integer sizes),
   0x24 Ed25519 (64 B), 0x21 legacy ECDSA-224. 0x25 present means "pure" signing (no hash TLV).
8. Key binding: 0x01 KEYHASH (hash of public key bytes, same algorithm as image hash) or
   0x02 PUBKEY (full key, HW_KEY mode). Absence of both with a signature suggests BUILTIN_KEY.
9. Encryption: flags `0x04`/`0x08` plus TLV 0x30..0x34. Compression: flags `0x200|0x400|0x800`.
10. No TLV type for LMS, ML-DSA or any PQ scheme exists in this checkout; any unknown type in
    0x26..0x2F would be non-upstream. Report such images as "unknown/PQ-candidate", not as a
    known scheme. Vendor types live in `xxA0..xxFF`.
11. Signed region for any future verifier: bytes `[0, hdr_size + img_size + prot_tlv_size)`.
