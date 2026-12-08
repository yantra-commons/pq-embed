# wolfBoot image format and PQ signing: research notes

Source: shallow clone of https://github.com/wolfSSL/wolfBoot at `957ebf44` (2026-12-04) in `refs/wolfBoot/`; all paths and line numbers are relative to it.

## 1. Image header format

### 1.1 Fixed prefix (8 bytes)
- Offset 0, 4 bytes: magic. The sign tool writes `WOLFBOOT_MAGIC 0x464C4F57` as a little-endian u32
  (`tools/keytools/sign.c:161`, written at `sign.c:1863`), so the on-disk bytes are ASCII `57 4F 4C 46`
  = "WOLF". The bootloader defines the same constant `0x464C4F57` on little-endian builds and
  `0x574F4C46` under `BIG_ENDIAN_ORDER` (`include/wolfboot/wolfboot.h:290-296`); in both cases the byte
  sequence in flash is "WOLF".
- Offset 4, 4 bytes: firmware image size, little-endian u32, excluding the header
  (`sign.c:1864-1865`; read by `wolfBoot_image_size()` at `src/image.c:1556-1559`;
  `docs/firmware_image.md:34-35`).
- `IMAGE_HEADER_OFFSET` = `2 * WOLFBOOT_HDR_U32_SZ` = 8 (`include/wolfboot/wolfboot.h:224,242`). TLV
  parsing starts at header + 8 (`src/image.c:1051`, `src/libwolfboot.c:2429`).
- `WOLFBOOT_MAGIC_TRAIL` "BOOT" (`wolfboot.h:292,295`) is a partition trailer, not part of the header.
- Open-time check: `wolfBoot_open_image_address()` rejects the image if the first u32 is not
  `WOLFBOOT_MAGIC` and, with fixed partitions, if `fw_size > part_size - IMAGE_HEADER_SIZE`
  (`src/image.c:1574-1597`).

### 1.2 TLV records
- Each record: 2-byte Type, 2-byte Length (both little-endian), then Length bytes of value
  (`docs/firmware_image.md:37-41`; writer `header_append_tag()` at `sign.c:274-292`, LE stores at
  `sign.c:240-249`; reader `wolfBoot_find_header()` at `src/libwolfboot.c:2275-2350`, which decodes
  `htype = p[0] | (p[1] << 8)` and `len = p[2] | (p[3] << 8)`).
- Padding: a single byte `0xFF` (`HDR_PADDING`, `wolfboot.h:333`) has no length field; the parser
  advances one byte (`docs/firmware_image.md:44`). The reader also skips any position at an odd address
  (`src/libwolfboot.c:2316-2320`), so TLVs always start on an even offset.
- End: a Type of `0x0000` (`HDR_END`, `wolfboot.h:298`) stops the scan (`libwolfboot.c:2312-2315`).
  The sign tool does not emit an explicit end tag: it fills the whole buffer with `0xFF` first
  (`sign.c:1848`) and pads the tail with `0xFF` (`sign.c:2531-2534`), so in practice the scan ends by
  running into the header boundary.
- Bounds: the scan stops if fewer than 4 bytes remain, if `4 + len > IMAGE_HEADER_SIZE - 8`, or if the
  record overflows the header (`libwolfboot.c:2308-2340`). Max value length is limited by the u16 Length
  field (`sign.c:2497-2508` rejects signatures over `UINT16_MAX`).

### 1.3 Tag table (`include/wolfboot/wolfboot.h:298-333`)
| Tag | Name | Value length (sign tool) |
|-----|------|--------------------------|
| 0x00 | HDR_END | n/a |
| 0x01 | HDR_VERSION | 4 (`sign.c:184`) |
| 0x02 | HDR_TIMESTAMP | 8, unix seconds (`sign.c:185`, `sign.c:1886-1891`) |
| 0x03 | HDR_SHA256 | 32 (`sign.c:180`) |
| 0x04 | HDR_IMG_TYPE | 2 (`sign.c:186`) |
| 0x05-0x07 | DELTA_BASE / DELTA_SIZE / DELTA_BASE_HASH | 4 / 4 / digest |
| 0x08-0x0A | COMPRESSION / UNCOMPRESSED_SIZE / COMP_WINDOW | 2 / 4 / 2 (`docs/firmware_image.md:56-58`) |
| 0x10 | HDR_PUBKEY | digest size: hash of the public key, not the key (`sign.c:2101-2110`) |
| 0x11 | HDR_SECONDARY_CIPHER | 2 (u16 auth value, `sign.c:2121-2123`) |
| 0x12 | HDR_SECONDARY_PUBKEY | digest size (`sign.c:2125`) |
| 0x13 | HDR_SHA3_384 | 48 (`sign.c:183`) |
| 0x14 | HDR_SHA384 | 48 (`sign.c:181`) |
| 0x15 / 0x16 | HDR_IMG_DELTA_INVERSE / _SIZE | 4 / 4 |
| 0x20 | HDR_SIGNATURE | signature size |
| 0x21 | HDR_POLICY_SIGNATURE | policy sig + 4 (`sign.c:2521-2526`) |
| 0x22 | HDR_SECONDARY_SIGNATURE | secondary signature size (`sign.c:2513-2518`) |
| 0x23 | HDR_CERT_CHAIN | file size (`sign.c:2081-2083`) |
| 0x34 / 0x35 | HDR_CMDLINE / HDR_DEVICE_TREE_DIGEST | string / digest |
| 0xFF | HDR_PADDING | single byte, no length |

Doc drift: `docs/firmware_image.md:51-52` says the signature is 64 bytes and the firmware type tag is
`0x0030`; the code uses `HDR_IMG_TYPE 0x04` (`wolfboot.h:302`, `sign.c:166`) and a variable signature
length. Trust the code.

### 1.4 Emission order and alignment (`sign.c` `make_header_ex`)
1. Magic, size (offsets 0 and 4) (`sign.c:1863-1865`).
2. HDR_VERSION at offset 8; "No pad bytes, version is aligned" (`sign.c:1867-1881`).
3. `ALIGN_8`, then HDR_TIMESTAMP unless `--no-ts` (`sign.c:1883-1891`).
4. HDR_IMG_TYPE (`sign.c:1894-1898`).
5. Optional delta, compression, custom TLVs, device tree digest, cert chain (`sign.c:1900-2084`).
6. `ALIGN_8`, HDR_PUBKEY, then in hybrid mode HDR_SECONDARY_CIPHER and HDR_SECONDARY_PUBKEY
   (`sign.c:2089-2127`).
7. `ALIGN_8`, then the digest is computed over `header[0 .. header_idx)` followed by the image file
   (`sign.c:2141-2167`); then the hash TLV (0x03, 0x13 or 0x14) is appended (`sign.c:2337`).
8. `ALIGN_8`, HDR_SIGNATURE; `ALIGN_8`, HDR_SECONDARY_SIGNATURE if hybrid; `ALIGN_8`,
   HDR_POLICY_SIGNATURE if policy signing (`sign.c:2509-2527`).
9. Fill to `CMD.header_sz` with `0xFF` (`sign.c:2531-2534`).

`ALIGN_8(x)` pads until `x % 8 == 4` (`sign.c:1377`), so the 4-byte tag+length lands at 4 mod 8 and the
value starts 8-byte aligned (comment at `sign.c:1980-1982`, `sign.c:2086-2088`). `ALIGN_4` pads to
`x % 4 == 0` (`sign.c:1378`). Pad bytes are `0xFF` because the buffer is pre-filled.

Integrity coverage: on target, `header_sha256()` hashes from the header start up to
`stored_sha - 4` (the SHA TLV's tag/length) and then the firmware (`src/image.c:1156-1190`). So the hash
covers magic, size, version, timestamp, type, pubkey hint and any custom TLVs, but not the hash TLV or
signatures. The signature is computed over the digest only (ML-DSA: `wc_MlDsaKey_SignCtx(..., NULL, 0,
signature, ..., digest, digest_sz, ...)`, `sign.c:1358-1363`).

### 1.5 IMAGE_HEADER_SIZE
The header size is not stored in the image. It is a compile-time constant that the bootloader and the
sign tool must agree on (`docs/firmware_image.md:17-26`; sign tool warning at `sign.c:1831-1837`).
The payload starts at offset `IMAGE_HEADER_SIZE` (`docs/firmware_image.md:30`).

C defaults when not set (`include/wolfboot/wolfboot.h:157-200`):

1024 for RSA4096/RSAPSS4096 and for RSA3072/RSAPSS3072 with SHA384 or SHA3-384; 512 for RSA2048 with
SHA256 and ECC384 with SHA256; 256 for ED25519 or ECC256 with a 384-bit hash; 512 fallback for RSA3072,
ECC521, ED448 or any SHA384/SHA3-384; otherwise 256 (so ED25519 or ECC256 with SHA256 is 256). There is no
PQ branch in this default chain.

The Makefile defaults to 256 if empty (`options.mk:503-505`) and raises it per algorithm (e.g.
`options.mk:587-588`, `options.mk:734-735`). For LMS and XMSS the build errors out unless
`IMAGE_HEADER_SIZE` is set (`options.mk:899-900`, `options.mk:925-926`). The ML-DSA block
(`options.mk:944-959`) does not set it, so it comes from the config file (section 3).

Sign tool sizing: starts at 256 (`sign.c:3587`); ED25519 and ECC256 keep 256 (`sign.c:3352-3366`);
for LMS, XMSS and ML-DSA it raises `header_sz` to at least the signature length
(`sign.c:3459-3460`, `3497-3498`, `3534-3535`); the `IMAGE_HEADER_SIZE` env var can only raise it
(`sign.c:3539-3547`); finally, if the computed fields do not fit, it rounds up to the next power of two
starting at 256 and warns that wolfBoot must be rebuilt to match (`sign.c:1816-1838`). The docs require
the header to be a multiple of 256 bytes (`docs/firmware_image.md:21-24`), and
`WOLFBOOT_SECTOR_SIZE >= IMAGE_HEADER_SIZE` is enforced at compile time (`include/image.h:135-139`).

## 2. HDR_IMG_TYPE encoding

Layout comment (`wolfboot.h:356-361`): 8 bits auth type, 4 bits extra features, 4 bits partition id.
The value is a little-endian u16 (`src/image.c:2017-2021`, `src/image.c:3023-3027`).

- `HDR_IMG_TYPE_AUTH_MASK` = `0xFF00`; auth value = `AUTH_KEY_x << 8` (`wolfboot.h:362-377`).
- `HDR_IMG_TYPE_AUTH_NONE` = `0xFF00` (unsigned image, `wolfboot.h:363`).
- `HDR_IMG_TYPE_PART_MASK` = `0x000F`; `HDR_IMG_TYPE_WOLFBOOT` = `0x0000`, `HDR_IMG_TYPE_APP` = `0x0001`
  (`wolfboot.h:381-385`).
- Feature nibble: `HDR_IMG_TYPE_DIFF` = `0x00D0` (delta update, `wolfboot.h:379`). The sign tool also
  defines `HDR_IMG_TYPE_HYBRID 0x0080` (`sign.c:204`), but grep finds no use of it in `tools/`, `src/` or
  `include/`; hybrid images are recognised by the HDR_SECONDARY_* tags instead.
- Sign tool composes `(CMD.sign & 0xFF00) | partition_id | (diff ? 0x00D0 : 0)` (`sign.c:1894-1898`).
- The bootloader rejects images whose auth byte differs from its compiled `HDR_IMG_TYPE_AUTH`
  (`src/image.c:3027`, `src/update_flash.c:1708`).

Auth key values (`include/wolfboot/wolfboot.h:339-354`):

| Value | AUTH_KEY | Value | AUTH_KEY | Value | AUTH_KEY |
|-------|----------|-------|----------|-------|----------|
| 0x00 | NONE (image uses 0xFF00) | 0x05 | ED448 | 0x0A | XMSS |
| 0x01 | ED25519 | 0x06 | ECC384 | 0x0B | ML_DSA |
| 0x02 | ECC256 | 0x07 | ECC521 | 0x0C | RSAPSS2048 |
| 0x03 | RSA2048 | 0x08 | RSA3072 | 0x0D | RSAPSS3072 |
| 0x04 | RSA4096 | 0x09 | LMS | 0x0E | RSAPSS4096 |

`AUTH_KEY_NUM` = 0x0F is a count sentinel. HDR_IMG_TYPE high byte = value (e.g. ML-DSA `0x0B00`).

Example: an ML-DSA app image has HDR_IMG_TYPE `0x0B01` (bytes `01 0B`); ECC256 app `0x0201` (bytes `01 02`). The ML-DSA level (44/65/87) and
LMS/XMSS parameters are not encoded in HDR_IMG_TYPE.

## 3. Post-quantum schemes

Supported: ML-DSA (FIPS 204), LMS/HSS and XMSS/XMSS^MT (SP 800-208) (`docs/PQ.md:3-13`). All three use
wolfCrypt implementations (`docs/PQ.md:109-110`).

### 3.1 ML-DSA
- Build flags: `SIGN=ML_DSA` adds `--ml_dsa` to keygen/sign options and `-DWOLFBOOT_SIGN_ML_DSA`, plus
  `-DML_DSA_IMAGE_SIGNATURE_SIZE=$(IMAGE_SIGNATURE_SIZE)` and `-DML_DSA_LEVEL=$(ML_DSA_LEVEL)`
  (`options.mk:561-566`, `options.mk:944-949`). Small-stack mode is rejected (`options.mk:954-955`).
- `ML_DSA_LEVEL` in {2, 3, 5}, default 2 (`docs/PQ.md:72-73`; `wolfboot.h:407-410`).
- Sizes (`docs/PQ.md:52-58`): ML-DSA-44 priv 2560, pub 1312, sig 2420 (Cat 2); ML-DSA-65 priv 4032,
  pub 1952, sig 3309 (Cat 3); ML-DSA-87 priv 4896, pub 2592, sig 4627 (Cat 5). Public key sizes are also
  in `wolfboot.h:403-405`.
- PQ.md example: `ML_DSA_LEVEL=2`, `IMAGE_SIGNATURE_SIZE=2420`, `IMAGE_HEADER_SIZE?=4840`
  (`docs/PQ.md:76-82`).
- Example configs (`config/examples/`): `sim-ml-dsa.config:28-41` (level 2, sig 2420, header 8192),
  `sim-ml-dsa3.config:39-41` (3309/8192), `sim-ml-dsa5.config:39-41` (4627/12288), plus
  `imx-rt700-mldsa.config`, `sim-wolfHSM-client-mldsa.config`.
- Verification calls `wc_MlDsaKey_VerifyCtx` with `ML_DSA_IMAGE_SIGNATURE_SIZE` (`src/image.c:840-985`).
- FIPS 204 final by default; `WOLFSSL_MLDSA_FIPS204_DRAFT` selects the draft (`docs/PQ.md:84-87`).

### 3.2 LMS/HSS
- `SIGN=LMS` requires `LMS_LEVELS`, `LMS_HEIGHT`, `LMS_WINTERNITZ`, `IMAGE_SIGNATURE_SIZE`,
  `IMAGE_HEADER_SIZE` (`options.mk:876-900`); sets `-DWOLFBOOT_SIGN_LMS` (`options.mk:908`).
- `docs/PQ.md:119-130` example: L2 H5 W8, sig 2644, header 5288. `tools/lms/lms_siglen.sh` computes the
  length (`docs/PQ.md:134-142`).
- `config/examples/sim-lms.config:28-34`: L1 H10 W8, `IMAGE_SIGNATURE_SIZE=1456`, `IMAGE_HEADER_SIZE=4096`.
  Others: `kinetis-kl26-lms*.config`, `stm32c0-lms-8-10-1.config`, `stm32h5-tz-dualbank-otp-lms.config`.
- Public key 60 bytes (`KEYSTORE_PUBKEY_SIZE_LMS`, `wolfboot.h:399`).

### 3.3 XMSS/XMSS^MT
- `SIGN=XMSS` requires `XMSS_PARAMS`, `IMAGE_SIGNATURE_SIZE`, `IMAGE_HEADER_SIZE` (`options.mk:917-926`);
  sets `-DWOLFBOOT_SIGN_XMSS` (`options.mk:935`).
- `XMSS-SHA2_10_256` gives sig 2500 (`docs/PQ.md:151-170`); `XMSSMT-SHA2_20/2_256` gives 4963
  (`docs/PQ.md:173-176`). `config/examples/sim-xmss.config:12-20` uses header 8192.
- Public key 68 bytes (`KEYSTORE_PUBKEY_SIZE_XMSS`, `wolfboot.h:400`).
- LMS and XMSS keys are stateful; `sign` rewrites the private key file after every signature and the
  file-based flow is "demo/development pattern only" (`docs/Signing.md:141-169`).

### 3.4 Hybrid (secondary signature)
- Enabled by `SIGN_SECONDARY=<ALG>` (config) which adds `-DSIGN_HYBRID` and
  `-DWOLFBOOT_SIGN_SECONDARY_<ALG>` (`options.mk:961-966`); requires `WOLFBOOT_UNIVERSAL_KEYSTORE=1`
  (`docs/PQ.md:185-188`). Note: `docs/PQ.md:185` calls it `SECONDARY_SIGN`, but the example config and
  `options.mk` use `SIGN_SECONDARY`.
- Example `config/examples/sim-ml-dsa-ecc-hybrid.config:3-12`: primary ML-DSA level 3, sig 3309, header
  8192, SHA256, secondary ECC384.
- Secondary verifier dispatch for any algorithm including LMS, XMSS, ML-DSA: `include/image.h:89-123`.
- Header adds HDR_SECONDARY_CIPHER (u16 auth value), HDR_SECONDARY_PUBKEY (pubkey hash) and
  HDR_SECONDARY_SIGNATURE (`sign.c:2113-2127`, `2513-2518`); both signatures cover the same digest
  (`sign.c:2395-2407`). Verification of the secondary happens only after the primary passes
  (`src/image.c:3170-3195`).
- CLI: giving two algorithm flags switches to hybrid; the second flag becomes the secondary
  (`sign.c:3594-3600`, `3756-3762`). Example: `./tools/sign/sign --ml_dsa --ecc384 --sha256
  test-app/image.elf wolfboot_signing_private_key.der wolfboot_signing_second_private_key.der 1`
  (`docs/PQ.md:244`; the path `tools/sign/sign` there looks like a doc typo, the binary is built in
  `tools/keytools/`).

## 4. Public key embedding

- `keygen` writes `src/keystore.c` and `keystore.der` by default (`tools/keytools/keygen.c:140-141`).
  `src/keystore.c` is generated and is not present in the clone (only `src/flash_otp_keystore.c`).
- Slot struct (`include/keystore.h:45-54`): `slot_id`, `key_type` (AUTH_KEY_*), `part_id_mask`,
  `pubkey_size` (all u32), then `pubkey[KEYSTORE_PUBKEY_SIZE]`; `KEYSTORE_HDR_SIZE 16`. PQ.md notes the
  first 16 bytes of `keystore.der` are this header (`docs/PQ.md:224-227`).
- Public key sizes: ED25519 32, ED448 57, ECC256 64, ECC384 96, ECC521 132, RSA2048 320, RSA3072 448,
  RSA4096 576, LMS 60, XMSS 68, ML-DSA 1312/1952/2592 (`wolfboot.h:387-405`).
- Key lookup: the image carries only the hash of the public key (HDR_PUBKEY); wolfBoot hashes each
  keystore slot and picks the first match (`src/image.c:2981-3010`, `keyslot_id_by_sha` at
  `src/image.c:3296-3310`).
- Multiple keys: `keygen` accepts multiple `-g` (generate) and `-i` (import), mixed algorithms
  (`docs/keystore.md:55-72`, `146-154`). Permissions: `part_id_mask` bitmap, `KEY_VERIFY_ALL`
  `0xFFFFFFFF`, `KEY_VERIFY_ONLY_ID(X)` `(1U << X)` (`wolfboot.h:421-424`), set via `--id`
  (`docs/keystore.md:114-131`).
- Field changeability: by default the keystore is compiled into the bootloader. Alternatives: external
  key vault API (`docs/keystore.md:180-217`), HSM with `--nolocalkeys` which lets the key be "updated in
  the field without needing to rebuild wolfBoot" (`docs/keystore.md:219-223`), TPM keystore
  (`src/image.c:3012-3016`), OTP keystore (`tools/keytools/otp/`).
- Key revocation: no generic revocation mechanism found in refs (grep for "revoc" in `docs/`, `src/`,
  `include/` only hits ZynqMP eFuse notes at `docs/Targets.md:3930,3942`).

## 5. Building and running the key tools

- C only: `tools/keytools/sign.c`, `keygen.c`, built with `make` in `tools/keytools` or `make keytools`
  from the root (`docs/Signing.md:7-11`; `Makefile:755-757`). No Python sign/keygen in this clone
  (`ls tools/keytools/*.py` returns nothing).
- Dependency: by default compiles wolfCrypt sources from `WOLFBOOT_LIB_WOLFSSL?=../../lib/wolfssl` with
  `tools/keytools/user_settings.h` (`tools/keytools/Makefile:8-12`, `55-57`; `docs/Signing.md:13-17`).
  In this shallow clone `lib/wolfssl` is empty (0 entries); it is a git submodule (`.gitmodules`). Run
  `git submodule update --init lib/wolfssl` first, or build with `WOLFSSL_LIB=1` against an installed
  wolfSSL configured with `--enable-lms --enable-xmss --enable-mldsa` etc. (`docs/Signing.md:13-41`).
  So a bare C compiler is not enough: wolfCrypt source or library is required.
- Toolchain: `CC = gcc`, `-Wall -Wextra -Werror`, zlib optional (`tools/keytools/Makefile:20-37`).
  The Makefile passes `ML_DSA_LEVEL?=2`, `LMS_LEVELS?=1`, `LMS_HEIGHT?=10`,
  `LMS_WINTERNITZ?=8`, `XMSS_PARAMS?='XMSS-SHA2_10_256'` (`Makefile:59-74`).
- Windows: Visual Studio projects `wolfBootSignTool.vcxproj` / `wolfBootKeygenTool.vcxproj` build
  `sign.exe` and `keygen.exe` (`docs/Signing.md:43-49`; files in `tools/keytools/`); `docs/Windows.md`
  covers a clang-based setup.
- Usage: `sign [OPTIONS] IMAGE.BIN KEY.DER VERSION` (`docs/Signing.md:81-91`); header size override via
  env `IMAGE_HEADER_SIZE=2048 sign ...` (`docs/Signing.md:93-103`); `ML_DSA_LEVEL`, `XMSS_PARAMS` also read
  from env by sign (`sign.c:3466-3468`, `3506-3508`). Hash: `--sha256` default, `--sha384`, `--sha3`
  (`docs/Signing.md:172-180`).

Commands (assembled from documented flags; keygen `-g` usage from `docs/keystore.md:61`,
`tools/keytools/README.md:39`, `docs/PQ.md:221`):

```sh
git -C refs/wolfBoot submodule update --init lib/wolfssl
make -C refs/wolfBoot/tools/keytools            # add ML_DSA_LEVEL=3 or 5 if needed
cd refs/wolfBoot
# ECC256
./tools/keytools/keygen --ecc256 -g ecc256.der
./tools/keytools/sign --ecc256 --sha256 test.bin ecc256.der 1         # -> test_v1_signed.bin
# ED25519
./tools/keytools/keygen --ed25519 -g ed25519.der
./tools/keytools/sign --ed25519 --sha256 test.bin ed25519.der 1
# ML-DSA-44 (level 2); keygen writes src/keystore.c each run
ML_DSA_LEVEL=2 ./tools/keytools/keygen --ml_dsa -g mldsa.der
ML_DSA_LEVEL=2 IMAGE_HEADER_SIZE=8192 ./tools/keytools/sign --ml_dsa --sha256 test.bin mldsa.der 1
```

Output naming `image_v1_signed.bin` is shown at `docs/PQ.md:279`. Both keygen and sign read
`ML_DSA_LEVEL` from the environment (`keygen.c:479`, `sign.c:3506`); the build-time default comes from
`tools/keytools/Makefile:59-60`. Private key file
formats: ECC256 raw Qx|Qy|d, ED25519 raw priv|pub (`keygen.c:705-711`, `811-812`).

## Implications for a parser/detector

1. Bytes 0..3 must equal `57 4F 4C 46` ("WOLF"); bytes 4..7 are LE u32 payload size (`sign.c:1863-1865`).
2. TLV scan starts at offset 8. Loop: if fewer than 4 bytes remain stop; read LE u16 type; type
   `0x0000` stops; if byte is `0xFF` or the offset is odd, advance 1; else read LE u16 len, value at
   +4, next record at +4+len (`src/libwolfboot.c:2306-2348`).
3. Header length is not in the image. Infer it: candidates are multiples of 256 (256, 512, 1024, 2048,
   4096, 8192, 12288 seen in configs); a valid size must be at least the end of the last TLV and satisfy
   `8 + 4 + len <= IMAGE_HEADER_SIZE` for every record, and the bytes between last TLV and header end
   are `0xFF`. Cross-check with `file_len == IMAGE_HEADER_SIZE + size_field` for a bare signed file.
4. HDR_IMG_TYPE (tag `0x0004`, len 2): auth = `(v >> 8) & 0xFF` per the table in section 2
   (0x0B = ML-DSA, 0x09 = LMS, 0x0A = XMSS, 0x01 = ED25519, 0x02 = ECC256, 0xFF = unsigned); partition =
   `v & 0x000F`; `v & 0x00F0 == 0x00D0` means delta.
5. ML-DSA level is only recoverable from the HDR_SIGNATURE (tag `0x0020`) length: 2420 = ML-DSA-44,
   3309 = ML-DSA-65, 4627 = ML-DSA-87 (`docs/PQ.md:52-58`). LMS and XMSS parameters are likewise only
   implied by signature length (e.g. 1456 for LMS L1H10W8, 2500 for XMSS-SHA2_10_256). ED25519 and
   ECC256 signatures are 64 bytes (`sign.c:3352-3366`), so they must be told apart by auth byte.
6. Hash algorithm is identified by which tag is present: `0x0003` SHA-256 (32), `0x0014` SHA-384 (48),
   `0x0013` SHA3-384 (48). HDR_PUBKEY (`0x0010`) length equals the digest size and is a key hash, never
   the raw key, so a detector cannot read the public key from the image.
7. Hybrid: presence of `0x0011` (u16 secondary auth value, same `AUTH_KEY << 8` encoding), `0x0012`
   (secondary key hash) and `0x0022` (secondary signature). PQ+classic combos are reported by combining
   the primary auth byte and `HDR_SECONDARY_CIPHER >> 8`.
8. Signed-image layout from the sign tool places value fields of timestamp, pubkey hash, digest and
   signatures at 8-byte aligned offsets (TLV start at 4 mod 8), with `0xFF` fill between records.
9. Digest scope: header bytes `[0, offset_of_hash_TLV)` concatenated with payload; signature is over the
   digest (`src/image.c:1156-1190`, `sign.c:2141-2167`). A detector can recompute the digest to confirm
   it parsed the header correctly without any key.
10. Payload begins at `IMAGE_HEADER_SIZE` (`docs/firmware_image.md:30`); a plausible vector table there
    is a secondary hint for the header size (inference, not stated in refs).
