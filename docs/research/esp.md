# ESP32 family: Secure Boot V2, image format, and esp-pqc

Scope: byte-level facts a Rust detector/parser needs to recognise ESP-IDF images, their Secure Boot V2 (SBV2)
signature sectors, and the esp-pqc experimental PQC signature block. All paths are relative to the repo root.
Abbreviations: `IDF` = `refs/esp-idf`, `ROM` = `refs/esp-idf/components/esp_rom`, `PQC` = `refs/esp-pqc`,
`PBV` = `refs/esp-pqc/examples/pqc_boot_verify`.

Note on sparse checkout: `IDF/components/bootloader_support/src/esp_image_format.c`, the `soc` component
(SOC_* caps) and the security Kconfig (`Kconfig.projbuild` for Secure Boot) are not in `refs/esp-idf`. Where
image-format code is needed, the esp-pqc copy `PBV/bootloader_components/esp_image_verify/src/esp_image_format.c`
(an Espressif-authored fork of the IDF file, gated on IDF >= 6.2 at line 12) is cited instead.

## 1. Secure Boot V2 signature block and sector

### 1.1 Constants (identical in every ROM header checked)

| Constant | Value | Source |
|---|---|---|
| `ETS_SECURE_BOOT_V2_SIGNATURE_MAGIC` | `0xE7` | `ROM/esp32c3/include/esp32c3/rom/secure_boot.h:66`, `ROM/esp32/include/esp32/rom/secure_boot.h:44` |
| `CRC_SIGN_BLOCK_LEN` | 1196 | `ROM/esp32c3/include/esp32c3/rom/secure_boot.h:64` |
| `SIG_BLOCK_PADDING` | 4096 | `ROM/esp32c3/include/esp32c3/rom/secure_boot.h:65` |
| `sizeof(ets_secure_boot_sig_block_t)` | 1216 (static assert) | `ROM/esp32c3/include/esp32c3/rom/secure_boot.h:84` |
| `SECURE_BOOT_NUM_BLOCKS` | 3 (C3, S2, S3, C5, C6, H2, P4); 1 (ESP32, C2) | `ROM/esp32c3/.../secure_boot.h:86`, `ROM/esp32c2/.../secure_boot.h:88`, `ROM/esp32/.../secure_boot.h:40` |
| `sizeof(ets_secure_boot_signature_t)` | 4096 (static assert) | `ROM/esp32c3/include/esp32c3/rom/secure_boot.h:89-94` |

ESP32 (ECO3) note: "ROM supports up to 3, but IDF only checks the first one" (`ROM/esp32/include/esp32/rom/secure_boot.h:68-70`).
Docs: one block only on ESP32 v3.0 and ESP32-C2, up to three on chips with `SOC_EFUSE_REVOKE_BOOT_KEY_DIGESTS`
(`IDF/docs/en/security/secure-boot-v2.rst:121-131`).

### 1.2 Version byte

`esp_secure_boot_sig_scheme_t` (`IDF/components/bootloader_support/include/esp_secure_boot.h:54-59`):
`ESP_SECURE_BOOT_V1_ECDSA = 0`, `ESP_SECURE_BOOT_V2_RSA = 2`, `ESP_SECURE_BOOT_V2_ECDSA = 3`.
Docs: RSA block "Version number byte, currently 0x02, and 0x01 is for Secure Boot V1" (`secure-boot-v2.rst:230`);
ECDSA blocks "currently 0x03" (`secure-boot-v2.rst:278`, `:319`). (The 0x00 vs 0x01 disagreement for V1 is
between the header enum and the doc; V1 is out of scope.)

### 1.3 RSA-3072 block (version 0x02), 1216 bytes, little-endian

Struct: `ROM/esp32c3/include/esp32c3/rom/secure_boot.h:72-82`; key struct `ets_rsa_pubkey_t`
(`ROM/esp32c3/include/esp32c3/rom/rsa_pss.h:21-26`); offsets from `IDF/docs/en/security/secure-boot-v2.rst:218-257`.

| Off | Size | Field |
|---|---|---|
| 0 | 1 | `magic_byte` = 0xE7 |
| 1 | 1 | `version` = 0x02 |
| 2 | 2 | `_reserved1`, `_reserved2` (zero) |
| 4 | 32 | `image_digest` SHA-256 of image content (not incl. sig block) |
| 36 | 384 | `key.n` RSA modulus |
| 420 | 4 | `key.e` exponent (u32) |
| 424 | 384 | `key.rinv` precomputed R |
| 808 | 4 | `key.mdash` precomputed M' |
| 812 | 384 | `signature` RSA-PSS (SHA-256, MGF1, salt 32, trailer 0xBC) |
| 1196 | 4 | `block_crc` CRC32 of bytes [0,1196) |
| 1200 | 16 | `_padding` zero |

### 1.4 ECDSA P-256 / P-192 block (version 0x03)

Struct (packed): `ROM/esp32c5/include/esp32c5/rom/secure_boot.h:110-126` (same layout in C2, C6, H2, P4 headers).
Doc table: `secure-boot-v2.rst:266-302`.

| Off | Size | Field |
|---|---|---|
| 0 | 1 | magic 0xE7 |
| 1 | 1 | version 0x03 |
| 2 | 2 | reserved |
| 4 | 32 | image_digest (SHA-256) |
| 36 | 1 | `curve_id` (2 = P-256; ROM enum `ECDSA_CURVE_P192 = 1, ECDSA_CURVE_P256 = 2`, `ROM/esp32c2/include/esp32c2/rom/ecdsa.h:16-17`) |
| 37 | 64 | `point` X then Y ("both little-endian, plus zero bytes if P192" per ROM header comment line 119) |
| 101 | 64 | `signature` r then s (little-endian per ROM header line 121) |
| 165 | 1031 | reserved |
| 1196 | 4 | `block_crc` ("covers all bytes in the structure before it, regardless of version field", line 124) |
| 1200 | 16 | zero padding |

### 1.5 ECDSA P-384 block (version 0x03, SHA-384)

Struct: `ROM/esp32c5/include/esp32c5/rom/secure_boot.h:91-108` (under `CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_384_BITS`).
Doc: `secure-boot-v2.rst:307-346`.

| Off | Size | Field |
|---|---|---|
| 0 | 1 | magic 0xE7 |
| 1 | 1 | version 0x03 |
| 2 | 1 | `sha_version` (1 = SHA-384) |
| 3 | 1 | reserved |
| 4 | 48 | image_digest (SHA-384) |
| 52 | 1 | curve_id = 3 (`ECDSA_CURVE_P384 = 3`, `ROM/esp32c5/include/esp32c5/rom/ecdsa.h:19-21`) |
| 53 | 96 | point X then Y |
| 149 | 96 | signature r then s |
| 245 | 951 | reserved |
| 1196 | 4 | block_crc |
| 1200 | 16 | zero padding |

### 1.6 Placement, padding, CRC

- "The signature block starts on a 4 KB aligned boundary and has a flash sector of its own. The signature is
  calculated over all bytes in the image including the padding bytes" (`secure-boot-v2.rst:212`).
- Sector = up to 3 blocks of 1216 bytes back to back at sector offsets 0, 1216, 2432; "The remainder of the
  signature sector is erased flash (0xFF)" (`secure-boot-v2.rst:348`).
- Secure padding: app padded to the flash MMU page boundary (default 64 KB) before signing, via esptool
  `elf2image --secure-pad-v2` (`secure-boot-v2.rst:356-381`; `IDF/components/esptool_py/project_include.cmake:435-437`).
  Example: 580 KB app, 60 KB pad, sig sector at 640 KB (`secure-boot-v2.rst:366-381`).
- Bootloader-side: image digest covers image + appended simple hash, then hashing continues over padding up to
  `ALIGN_UP(end, 4096)`; the sig sector is read at that 4 KB-aligned address
  (`PBV/bootloader_components/esp_image_verify/src/esp_image_format.c:1425-1466`, `:1150-1190`).
- Block validity: "valid if the first byte is 0xe7 and a valid CRC32 is stored at offset 1196" (`secure-boot-v2.rst:393`).
- CRC algorithm: Espressif's own host tool computes it as `zlib.crc32(block[0:1196])`, i.e. standard
  CRC-32 (IEEE, reflected) (`PBV/scripts/pqc_sign.py:195-197`).

## 2. ESP image header

Source: `IDF/components/bootloader_support/include/esp_app_format.h`.

`esp_image_header_t` (packed, 24 bytes, static assert line 111; struct lines 82-108):

| Off | Size | Field |
|---|---|---|
| 0 | 1 | `magic` = `ESP_IMAGE_HEADER_MAGIC` 0xE9 (line 77) |
| 1 | 1 | `segment_count` (max `ESP_IMAGE_MAX_SEGMENTS` = 16, line 123) |
| 2 | 1 | `spi_mode` (0 QIO, 1 QOUT, 2 DIO, 3 DOUT, 4 FAST_READ, 5 SLOW_READ; lines 43-50) |
| 3 | 1 | low nibble `spi_speed`, high nibble `spi_size` (bitfields, lines 86-87) |
| 4 | 4 | `entry_addr` |
| 8 | 1 | `wp_pin` (0xEE = disabled per comment) |
| 9 | 3 | `spi_pin_drv` |
| 12 | 2 | `chip_id` (u16 LE) |
| 14 | 1 | `min_chip_rev` (legacy) |
| 15 | 2 | `min_chip_rev_full` (major*100+minor) |
| 17 | 2 | `max_chip_rev_full` |
| 19 | 4 | `reserved` |
| 23 | 1 | `hash_appended` (1 = 32-byte SHA-256 appended after checksum) |

Bitfield nibble order (speed in bits 0-3) follows GCC little-endian bitfield allocation; this is an inference
from the declaration order, not stated explicitly in refs.

`esp_chip_id_t` values (lines 19-34): ESP32 0x0000, S2 0x0002, C3 0x0005, S3 0x0009, C2 0x000C, C6 0x000D,
H2 0x0010, P4 0x0012, C61 0x0014, C5 0x0017, H21 0x0019, H4 0x001C, S31 0x0020, invalid 0xFFFF.

Segment header `esp_image_segment_header_t` (lines 118-121): `load_addr` u32 at +0, `data_len` u32 at +4,
followed by `data_len` bytes. Segments follow the 24-byte header back to back
(`PBV/.../esp_image_format.c:703-732`).

End of image (`PBV/.../esp_image_format.c`):
1. `image_len = 24 + sum(8 + data_len)` (lines 703, 732).
2. Checksum: `unpadded + 1` rounded up to 16; the checksum byte is the last byte of that pad (lines 1209-1220).
   Checksum = XOR of all segment data words seeded with `ESP_ROM_CHECKSUM_INITIAL` 0xEF (line 82, 237), folded
   to one byte (lines 1221-1222).
3. If `hash_appended`, +32 bytes SHA-256 (lines 1155-1161; `ESP_IMAGE_HASH_LEN` 32 in
   `IDF/components/bootloader_support/include/esp_image_format.h:26`).
4. With SBV2 (RSA or ECDSA V2): pad to next 4096 boundary, then the 4096-byte sig sector (lines 1172-1185, 1340-1344).

App descriptor magic `ESP_APP_DESC_MAGIC_WORD` is referenced at `IDF/components/bootloader_support/src/bootloader_utility.c:133`
but its value is not found in refs.

## 3. Public key digests in eFuse

- Digest = SHA-256 of the public key material in the sig block. For RSA: the 776 bytes at block offset 36..812
  (n, e, R, M') (`secure-boot-v2.rst:449`, `:463`). The exact preimage for ECDSA keys is not found in refs.
- Chips with key purposes: `KEY_PURPOSE_X` (X = 0..5) is set to `SECURE_BOOT_DIGEST0/1/2`, `BLOCK_KEYX` holds the
  32-byte digest, must be write-protected and not read-protected (`secure-boot-v2.rst:459-471`).
  ROM values: `ETS_EFUSE_KEY_PURPOSE_SECURE_BOOT_DIGEST0 = 9`, `DIGEST1 = 10`, `DIGEST2 = 11`
  (`ROM/esp32c3/include/esp32c3/rom/efuse.h:36-38`; identical in S2 :38-40, S3 :37-39, C5 :36-38, P4 :38-40,
  C6 :36, H2 :37). Key blocks `ETS_EFUSE_BLOCK_KEY0..KEY6` = 4..10 (`ROM/esp32c3/.../efuse.h:47-53`).
- Slot count: `MAX_KEY_DIGESTS 3` (`ROM/esp32c3/.../secure_boot.h:96`); 1 on C2 (`ROM/esp32c2/.../secure_boot.h:98`,
  only `ETS_EFUSE_BLOCK_KEY0 = 3`, `ROM/esp32c2/include/esp32c2/rom/efuse.h:37`, purpose
  `ESP_EFUSE_KEY_PURPOSE_SECURE_BOOT_V2` used when one slot, `IDF/components/bootloader_support/src/secure_boot.c:358-362`).
  ESP32 v3.0: single digest in BLK2, enable bit ABS_DONE_1 (`secure-boot-v2.rst:443-449`).
- Revocation: `KEY_REVOKEX` bits per slot; `SECURE_BOOT_AGGRESSIVE_REVOKE` lets ROM revoke a key on signature
  failure; unused slots should be revoked (`secure-boot-v2.rst:465-469`, `:767-777`). ROM API
  `ets_secure_boot_revoke_public_key_digest(int index)` index 0..2 (`ROM/esp32c3/.../secure_boot.h:59-62`).
  "Once a key is revoked, it can never be used for verifying the signature of an image" (`secure-boot-v2.rst:777`).
- Field changeability: digests are burned into eFuse and write-protected; "Any updated bootloader or app will need
  to be signed with a key matching the digest already stored in eFuse" (`secure-boot-v2.rst:536`). Unused slots can
  be added later unless revoked (`:469`). The digest size is fixed at 32 bytes (`:463`), so there is no eFuse slot
  sized for a PQC key, and esp-pqc states "post-quantum keys have no eFuse-backed storage, and there is no hardware
  key revocation for them" (`PQC/README.md:12-14`).

## 4. Algorithm support per chip and sdkconfig names

From `secure-boot-v2.rst:8,10` (doc substitutions) and the ROM headers present:

| Chip | Doc scheme / key | ROM header evidence |
|---|---|---|
| ESP32 (v3.0+) | RSA-PSS / RSA-3072 | RSA struct only, 1 block (`ROM/esp32/.../secure_boot.h:55-66`) |
| ESP32-S2 | RSA-3072 (default) | RSA struct, 3 blocks (`ROM/esp32s2/.../secure_boot.h:90,98`) |
| ESP32-S3 | RSA-3072 (default) | RSA struct, 3 blocks (`ROM/esp32s3/.../secure_boot.h:67,75`) |
| ESP32-C2 | ECDSA / ECDSA-256 | ECDSA struct only, curves P192/P256, 1 block |
| ESP32-C3 (v0.3+) | RSA-3072 (default) | RSA struct only |
| ESP32-C5 | RSA or ECDSA / RSA-3072, ECDSA-384, ECDSA-256 | RSA, P-256 and P-384 structs |
| ESP32-C6 | RSA or ECDSA / RSA-3072, ECDSA-256 | RSA and P-256 structs |
| ESP32-H2 | RSA or ECDSA / RSA-3072, ECDSA-256 | RSA and P-256 structs |
| ESP32-P4 | RSA or ECDSA / RSA-3072, ECDSA-256 | RSA, P-256 and a P-384 struct (`ROM/esp32p4/.../secure_boot.h:91-127`, `ecdsa.h:19-21`) |

Discrepancy: the P4 ROM header contains a P-384 layout while the doc substitution lists only ECDSA-256 for P4.
ECDSA caveat: on some chips ECDSA SBV2 "is not functional for certain input vectors" and requires
`CONFIG_SECURE_BOOT_INSECURE` + `CONFIG_SECURE_BOOT_V2_FORCE_ENABLE_ECDSA` (`secure-boot-v2.rst:55-65`);
esp-pqc names C5, C61, H2 and P4 as affected (`PBV/README.md:63-67`).
Docs verification times (ROM, bootloader image): C5 RSA ~12.1 ms, P-256 ~5.6 ms, P-384 ~20.6 ms at 48 MHz;
C6 RSA ~10.2 ms, P-256 ~83.9 ms at 40 MHz; H2 RSA ~18.3 ms, P-256 ~76.2 ms at 32 MHz; P4 RSA ~14.8 ms,
P-256 ~61.1 ms at 40 MHz (`secure-boot-v2.rst:18-24`, `:204`).

Config names found in refs (the Secure Boot Kconfig file itself is not in the sparse checkout):
`CONFIG_SECURE_BOOT`, `CONFIG_SECURE_BOOT_V2_ENABLED`, `CONFIG_SECURE_BOOT_V1_ENABLED`,
`CONFIG_SECURE_SIGNED_APPS_RSA_SCHEME`, `CONFIG_SECURE_SIGNED_APPS_ECDSA_V2_SCHEME`,
`CONFIG_SECURE_SIGNED_APPS_ECDSA_SCHEME` (V1), `CONFIG_SECURE_SIGNED_APPS_NO_SECURE_BOOT`,
`CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_256_BITS`, `CONFIG_SECURE_BOOT_ECDSA_KEY_LEN_384_BITS`
(`esp_secure_boot.h:61-75`), `CONFIG_SECURE_BOOT_SIGNING_KEY`, `CONFIG_SECURE_BOOT_VERIFICATION_KEY`
(`IDF/components/bootloader_support/CMakeLists.txt:193-203`), `CONFIG_SECURE_BOOT_BUILD_SIGNED_BINARIES`,
`CONFIG_SECURE_BOOT_ALLOW_UNUSED_DIGEST_SLOTS`, `CONFIG_SECURE_BOOT_ENABLE_AGGRESSIVE_KEY_REVOKE`,
`CONFIG_SECURE_BOOT_V2_ALLOW_EFUSE_RD_DIS` (`secure-boot-v2.rst`). Example usage:
`PBV/sdkconfig.defaults:6-10`, `PBV/sdkconfig.defaults.esp32c5:46-49`.
`CONFIG_SECURE_BOOT_V2_RSA_ENABLED` / `..._ECDSA_ENABLED`: not found in refs (the selector is the
`CONFIG_SECURE_SIGNED_APPS_*_SCHEME` choice).

## 5. esp-pqc

- What: one ESP-IDF component wrapping an Espressif fork of liboqs plus an mbedTLS override for hybrid TLS 1.3;
  "No files under `$IDF_PATH` are modified" (`PQC/README.md:6-8`, `:20-24`). Submodule pins: liboqs
  `d9459ff25b8fd6181189ef3ace0e86f206d64dd8`, mbedtls `3deef6a6ef81952c9468419fccd543f9caaebdb6` (git tree of
  `refs/esp-pqc`; submodule dirs are empty in the clone). A build comment references "liboqs 0.16.0"
  (`PQC/components/liboqs/cmake/oqs_kconfig_options.cmake:181`).
- Algorithms: ML-KEM and ML-DSA on by default; SLH-DSA, FALCON, MAYO, CROSS, SNOVA, UOV, BIKE, FrodoKEM, NTRU Prime,
  Classic McEliece, HQC, Kyber R3 optional. Only ML-DSA-65 and ML-KEM-768 are tuned
  (`PQC/components/liboqs/README.md:10-11`). Bootloader-relevant options `CONFIG_LIBOQS_MLD_VERIFY_ONLY`,
  `CONFIG_LIBOQS_MLD_EXTERNAL_ALLOC` (same file :56-57).
- Targets / IDF: component lists ESP32, C2, C3, C5, C6, C61, H2, P4, S2, S3 (`PQC/README.md:1`); IDF >= 6.0
  (`PQC/README.md:39`, `PQC/idf_component.yml:10-11`). `pqc_boot_verify` supports C3, C5, C6 (`PBV/README.md:1`);
  linker scripts also exist for esp32s31 (`PBV/bootloader_components/main/ld/esp32s31/`) but it is not listed.
- Caveats: "for experimentation and evaluation only. It is not a production solution"; no PQC hardware support;
  no eFuse storage or revocation for PQ keys; APIs and Kconfig names may change; `pqc_boot_verify` is experimental
  (`PQC/README.md:10-16`, `PBV/README.md:14-15`).

### 5.1 How pqc_boot_verify works

- Lives in the 2nd stage bootloader via `bootloader_components/` overrides; runs ML-DSA-65 before the classical
  SBV2 check, both must pass (`PBV/README.md:8`, `:157-167`). Only for apps, not the bootloader
  (`!is_bootloader(...)`, `PBV/.../esp_image_format.c:1262-1271`).
- No new SBV2 version byte. A separate 8 KB block with its own magic 0xE8 is appended after the 4 KB SBV2 sector:
  `[app][0xFF pad][4 KB SBV2 sector][8 KB PQC block]` (`PBV/README.md:149-155`). Address =
  `end + sizeof(ets_secure_boot_signature_t)` (`esp_image_format.c:1264`).
- Digest = SHA-256 over flash from image start up to the PQC block, i.e. image + pad + classical sector
  (`PBV/.../pqc_bootloader_verify.c:352-362`), so the classical signature is bound by the PQ one (`PBV/README.md:167`).
  ML-DSA verifies the 32-byte digest as the message (`pqc_bootloader_verify.c:308-310`).
- Key handling: no eFuse digest. The full public key is compiled into the bootloader (`pqc_public_key.h`,
  `PQC_PUBLIC_KEY_LEN 1952`) and compared with `memcmp` to the key in the block
  (`pqc_bootloader_verify.c:302-306`; `PBV/bootloader_components/esp_image_verify/include/pqc_public_key.h:13-15`).
  Trust in that key therefore rests on the bootloader being SBV2-verified by ROM.
- Kconfig: `PQC_SECURE_BOOT_ENABLED` depends on `SECURE_BOOT_V2_ENABLED && !SECURE_SIGNED_APPS_ECDSA_SCHEME`;
  `PQC_MEM_STACK` / `PQC_MEM_TLSF`, `PQC_TLSF_POOL_SIZE_KB` (48, range 32-128), `PQC_CALL_STACK_SIZE_KB` (8),
  `PQC_MLD_REDUCE_RAM`, `PQC_DEBUG_VERBOSE` (`PBV/bootloader_components/esp_image_verify/Kconfig:5-80`).

PQC block `pqc_sig_block_t` (packed, 8192 bytes, `PBV/bootloader_components/esp_image_verify/include/pqc_sig_block.h:16-62`;
offsets also in `PBV/scripts/pqc_sign.py:88-98`):

| Off | Size | Field |
|---|---|---|
| 0 | 1 | magic 0xE8 |
| 1 | 1 | version 0x01 |
| 2 | 1 | algorithm_id (1 ML-DSA-44, 2 ML-DSA-65, 3 ML-DSA-87) |
| 3 | 1 | flags (not checked by verifier) |
| 4 | 32 | image_digest SHA-256 |
| 36 | 4 | public_key_len u32 LE (must equal alg pk len) |
| 40 | 4 | signature_len u32 LE (must be <= alg sig len) |
| 44 | 2592 | public_key, zero padded |
| 2636 | 4627 | signature, zero padded |
| 7263 | 4 | block_crc = CRC-32 of [0,7263) (`esp_rom_crc32_le(0, ...)` in C, `zlib.crc32` in Python) |
| 7267 | 925 | zero padding |

Sizes: ML-DSA-44 pk 1312 / sig 2420, ML-DSA-65 pk 1952 / sig 3309 / sk 4032, ML-DSA-87 pk 2592 / sig 4627
(`pqc_sig_block.h:22-33`). Validation order: magic, version, alg id, pk_len, sig_len, CRC
(`pqc_bootloader_verify.c:248-288`).

### 5.2 Published numbers (all labelled example output, chip not always stated)

- Boot (`PBV/README.md:134-143`, CPU 80 MHz, RSA-3072 classical): SHA-256 30 ms (2465694 cycles), ML-DSA-65 verify
  44 ms (3533980 cycles), RSA verify 13 ms (1095604 cycles), total PQC+RSA 91 ms (7328597 cycles).
- RAM: TLSF strategy lowers app static link budget by about 22 KB, stack strategy by about 110 KB
  (`PBV/README.md:173-174`); Kconfig help says the stack strategy uses an "80KB PQC stack" and ML-DSA-65 verify
  "needs ~35KB peak"; REDUCE_RAM cuts peak "from ~30KB to ~5KB" (`Kconfig:30-35`, `:56`, `:74-75`). These figures
  are not mutually consistent in the sources.
- App ML-DSA-65 (`PQC/examples/signature_basic/README.md:92-111`): sign avg 128.60 ms (min 32, max 519),
  verify avg 22.00 ms (5335539 cycles), task stack used 3296 B. Chip not named.
- App ML-KEM-768 (`PQC/examples/kem_basic/README.md:82-92`): encaps avg 4832 us (1159164 cycles), decaps avg
  5849 us (1403622 cycles), stack used 4336 B. Chip not named.
- liboqs without heap temporaries: a task needs 80 to 100 KB stack (`PQC/components/liboqs/README.md:54`).

## 6. ROM vs 2nd stage bootloader

- ROM (1st stage) verifies the 2nd stage bootloader's SBV2 signature; the 2nd stage bootloader verifies the app
  (`secure-boot-v2.rst:86-88`, `:139-151`). "the first stage (ROM) bootloader does not require signing as it is
  ROM code and thus cannot be changed" (`:70`).
- ROM verification entry points are fixed functions: `ets_secure_boot_verify_bootloader_with_keys`,
  `ets_secure_boot_verify_signature` ("Doesn't reconfigure cache or any other hardware access except for RSA
  peripheral") (`ROM/esp32c3/.../secure_boot.h:31-57`); ECDSA via ROM `ets_ecdsa_verify` at fixed addresses
  (`IDF/components/bootloader_support/src/esp32c6/bootloader_ecdsa.c:14-33`). The ROM block structs only know
  RSA-3072 and ECDSA P-192/256/384 layouts (section 1).
- Consequence, as stated by esp-pqc: no PQC hardware support, PQC runs in software (`PQC/README.md:12-13`, `:26`);
  its verifier is placed in the 2nd stage bootloader in front of SBV2 (`PBV/README.md:8`). That the ROM cannot be
  extended to ML-DSA follows from it being immutable ROM code with only these entry points; no source explicitly
  says "ROM cannot verify PQC".
- Therefore the 2nd stage bootloader itself stays classically (RSA/ECDSA) protected; PQC only covers the
  bootloader-to-app step in esp-pqc.

## Implications for a parser/detector

1. Image header: byte 0 == 0xE9; byte 1 = segment count (<= 16); u16 LE at offset 12 = chip id (table in section 2);
   byte 23 = hash_appended. Header is 24 bytes.
2. Walk segments: at each, u32 LE load_addr, u32 LE data_len, skip data. `len = 24 + sum(8 + data_len)`.
3. Checksum: `len = round_up(len + 1, 16)`; checksum byte at `len - 1`. If hash_appended, `len += 32`.
4. SBV2 sector at `round_up(len, 4096)` (apps are normally further secure-padded to 64 KB, so the sector is at the
   last 4 KB before the 64 KB boundary; locating via round_up(len, 4096) still matches bootloader logic).
5. In the 4096-byte sector, check blocks at offsets 0, 1216, 2432: block[0] == 0xE7 and
   `crc32_ieee(block[0..1196]) == u32_le(block[1196..1200])`. Stop at first invalid block; rest of sector is 0xFF.
6. block[1]: 0x02 = RSA-3072 (n at +36, e at +420, sig at +812); 0x03 = ECDSA. For 0x03 read block[2]:
   if 1 (sha_version SHA-384) then curve at +52 (expect 3), key 96 B at +53, sig 96 B at +149, digest 48 B at +4;
   else curve at +36 (1 = P-192, 2 = P-256), key 64 B at +37, sig 64 B at +101, digest 32 B at +4. The
   `sha_version` discriminator is inferred from the doc table (`secure-boot-v2.rst:320-331`) and the reserved
   byte being zero in the P-256 layout.
7. RSA eFuse key digest = SHA-256(block[36..812]). ECDSA digest preimage: not found in refs.
8. Classification hint: all SBV2 algorithms are classical (quantum-vulnerable). Max 3 key slots (1 on ESP32 and C2),
   32-byte digests, write-once eFuse: no PQC trust anchor in eFuse.
9. esp-pqc PQC block: immediately after the SBV2 sector (`sbv2_off + 4096`), 8192 bytes, byte 0 == 0xE8, byte 1 == 0x01,
   byte 2 alg id 1/2/3, u32 LE pk_len at +36, sig_len at +40, CRC-32 of [0,7263) at +7263. Its digest is SHA-256 of
   everything from image start to the PQC block start. Presence of this block means hybrid (ML-DSA + classical)
   for the app only; the bootloader remains classical-only.
10. Unknown: whether a future IDF adds a PQC SBV2 version byte; nothing in refs defines one.
