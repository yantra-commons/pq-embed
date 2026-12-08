# The 10 facts that most constrain pq-embed's design

Each fact cites its source. Details and further citations are in esp.md, mcuboot.md, wolfboot.md and pqm4.md in this folder.

1. **ESP ROM code verifies the 2nd stage bootloader with classical SBV2 only, and ROM cannot be changed.**
   PQC verification on ESP32 parts can only live in the 2nd stage bootloader (or the app). The bootloader itself stays RSA/ECDSA protected, so a fully PQ chain of trust is not reachable on current silicon.
   Sources: refs/esp-idf/docs/en/security/secure-boot-v2.rst; refs/esp-idf/components/esp_rom/*/include/*/rom/secure_boot.h (classical-only structures, magic 0xE7).
   Design consequence: migration_report must always list "ROM verifies bootloader classically" as a residual risk on ESP targets, never claim end-to-end PQ.

2. **ESP eFuse holds up to 3 write-once 32-byte key digests (KEY_PURPOSE SECURE_BOOT_DIGEST0..2), with no PQ slot.**
   Revocation of a classical slot is one-way. esp-pqc compiles the ML-DSA public key into the bootloader and compares it with memcmp, so the PQ key is only as trustworthy as the classically verified bootloader.
   Sources: refs/esp-idf/docs/en/security/secure-boot-v2.rst; refs/esp-pqc/examples/pqc_boot_verify/README.md.
   Design consequence: "field-changeable" is a first-class output field; for eFuse digests it is false, for bootloader-embedded PQ keys it is "only by bootloader update".

3. **esp-pqc's boot verification is an evaluation-grade example, not an IDF feature.**
   It appends a separate 8192-byte block (magic 0xE8, version 0x01, alg id 1/2/3 = ML-DSA-44/65/87) after the 4 KB SBV2 sector, supports ESP32-C3, C5 and C6 in the example, and requires IDF >= 6.0.
   Sources: refs/esp-pqc/examples/pqc_boot_verify/bootloader_components/esp_image_verify/include/pqc_sig_block.h; refs/esp-pqc/README.md.
   Design consequence: the ESP detector must recognise both SBV2 (0xE7) and the esp-pqc block (0xE8); "recommended backend = esp-pqc" must carry an "evaluation grade" caveat.

4. **The ESP bootloader cannot be updated on most products in the field**, so moving the ESP chain to PQC often means new production units, not an OTA.
   Sources: refs/esp-idf/docs/en/security/secure-boot-v2.rst (bootloader verified by ROM against eFuse digest); esp.md section 6.
   Design consequence: the "device_lifetime_years" input drives the risk level; installed-base devices get a "cannot migrate in place" blocker.

5. **mcuboot has no PQ signature support in this checkout.** Only the Mbed TLS 4.1 plumbing exists, and the sim feature `mbedtls-v4` supports only sig-ecdsa-psa. Only one signature type can be compiled in.
   Sources: refs/mcuboot/sim/mcuboot-sys/Cargo.toml lines 130-136; refs/mcuboot/boot/bootutil/src/image_validate.c lines 72-98.
   Design consequence: mcuboot recommendations for LMS are "pending upstream" and the report must say so; mcuboot images today are detected as classical with certainty from TLV types.

6. **wolfBoot supports ML-DSA-44/65/87, LMS, XMSS and hybrid (secondary) signatures today**, but the ML-DSA level is not stored in the header. It can only be inferred from the signature length (2420/3309/4627), and IMAGE_HEADER_SIZE (a build constant, 4096 to 12288 for PQ configs) is not stored either.
   Sources: refs/wolfBoot/include/wolfboot/wolfboot.h lines 322-362; refs/wolfBoot/config/examples/*ml-dsa*; wolfboot.md.
   Design consequence: wolfBoot detection reports the level with an "inferred from signature length" evidence note and lower confidence.

7. **pqm4 is the only cycle/stack/code-size source in refs, and it measured on one board (NUCLEO-L4R5ZI, Cortex-M4, 20 MHz HSI16, 0 wait states).** The README says 24 MHz, but hal-opencm3.c sets 20 MHz. Cycles are clock-independent at zero wait states.
   Sources: refs/pqm4/common/hal-opencm3.c lines 244-263; refs/pqm4/README.md line 245.
   Design consequence: every number on another target (Xtensa, RISC-V, Cortex-M0+) is a `scaled_estimate` with an explicit formula, or `unknown`.

8. **pqm4 stack figures exclude key and signature buffers, and code size excludes shared code such as SHA-3/SHA-2.**
   Sources: refs/pqm4/README.md lines 199 and 252-254.
   Design consequence: fit_check adds pk_bytes + sig_bytes to peak RAM and marks the hash code size as `unknown` unless a source gives it; the formula is shown.

9. **LMS and XMSS are not in pqm4 at all, and SLH-DSA source is not in the clone** (only benchmark rows from the mupq submodule).
   Sources: refs/pqm4/benchmarks.csv (no LMS rows); docs/research/pqm4.md section 1.
   Design consequence: LMS fit_check numbers default to `unknown` except signature and key sizes from wolfBoot's example configs; SLH-DSA-128s uses pqm4 benchmark rows only.

10. **Published ESP PQ timing is a single example log: ML-DSA-65 verify 3533980 cycles / 44 ms at 80 MHz in the bootloader, with the chip unnamed** (the example supports C3, C5, C6).
    Source: refs/esp-pqc/examples/pqc_boot_verify/README.md lines 133-142.
    Design consequence: this is stored as `kind = published` with platform "ESP32 (C3/C5/C6, unspecified)", and fit_check treats it as indicative. The M11 hardware harness exists to replace it with `measured` numbers per chip.
