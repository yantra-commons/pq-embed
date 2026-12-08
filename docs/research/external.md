# External facts (web sources, fetched 2026-12-08)

Facts here come from documents outside refs/. Each was read from the fetched PDF text; quotes are verbatim except that trademark symbols (®) are removed.

## Chip datasheets

| Chip | Fact | Quote | Source |
|---|---|---|---|
| ESP32-S3 | core | "Xtensa 32-bit LX7 dual-core microprocessor" | https://documentation.espressif.com/esp32-s3_datasheet_en.pdf (v2.2, cover) |
| ESP32-S3 | clock | "Clock speed: up to 240 MHz" | same |
| ESP32-S3 | memory | "384 KB ROM", "512 KB on-chip SRAM" | same |
| ESP32-C6 | core | "RISC-V single-core microprocessor" | https://documentation.espressif.com/esp32-c6_datasheet_en.pdf (v1.6, cover) |
| ESP32-C6 | clock | "Clock speed: up to 160 MHz" | same |
| ESP32-C6 | memory | "ROM: 320 KB", "HP SRAM: 512 KB", "LP SRAM: 16 KB" | same |
| ESP32-H2 | core | "RISC-V 32-bit single-core microprocessor" | https://documentation.espressif.com/esp32-h2_datasheet_en.pdf (v1.3, cover) |
| ESP32-H2 | clock | "Clock speed: up to 96 MHz" | same |
| ESP32-H2 | memory | "128 KB ROM", "320 KB SRAM" | same |
| STM32L4R5ZI | core, clock | "Arm Cortex-M4 32-bit RISC core. They operate at a frequency of up to 120 MHz." | https://www.st.com/resource/en/datasheet/stm32l4r5zi.pdf (DS12023 Rev 5) |
| STM32L4R5ZI | memory | "2 Mbytes of Flash memory" and "640 Kbytes of SRAM" | same |
| RP2040 | core, clock | "Dual ARM Cortex-M0+ @ 133 MHz" | https://pip-assets.raspberrypi.com/categories/814-rp2040/documents/RP-008371-DS-2-rp2040-datasheet.pdf |
| RP2040 | SRAM | "It is addressed as a single 264 kB region" | same |
| RP2040 | flash | "Support for up to 16 MB of off-chip Flash memory via dedicated QSPI bus" | same |

## Standards

| Fact | Quote / value | Source |
|---|---|---|
| ML-DSA sizes (bytes: sk, pk, sig) | "ML-DSA-44 2560 1312 2420", "ML-DSA-65 4032 1952 3309", "ML-DSA-87 4896 2592 4627" | FIPS 204 Table 2, https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.204.pdf (published 2024-08-13, https://csrc.nist.gov/pubs/fips/204/final) |
| SLH-DSA-128s sizes | Table 2 row "SLH-DSA-SHAKE-128s 16 63 7 9 12 14 4 30 1 32 7 856": pk 32 bytes, sig 7856 bytes (SHA2 and SHAKE 128s share the row) | FIPS 205 Table 2, https://nvlpubs.nist.gov/nistpubs/FIPS/NIST.FIPS.205.pdf (published 2024-08-13) |
| Classical signature transition | ECDSA and RSA at 112 bits: "Deprecated after 2030", "Disallowed after 2035"; at >= 128 bits: "Disallowed after 2035" | NIST IR 8547 initial public draft, https://nvlpubs.nist.gov/nistpubs/ir/2024/NIST.IR.8547.ipd.pdf. This draft is marked withdrawn on 2026-10-27 and superseded by IR 8547 (Final), https://csrc.nist.gov/pubs/ir/8547/final, which was not fetched. |

## Not obtained
- NSA CNSA 2.0 advisory (https://media.defense.gov/2022/Sep/07/2003071834/-1/-1/0/CSA_CNSA_2.0_ALGORITHMS_.PDF) returned HTTP 403. No CNSA 2.0 dates are used anywhere in pq-embed.
