# Roadmap

pq-embed is at 0.1: the analysis engine, CLI and MCP server work end to end on ESP-IDF, mcuboot and wolfBoot, but the dataset still has large gaps that only hardware measurements can close.

## Before 1.0

- [ ] **Measured data for ESP32.** Run `harness/esp-idf-mldsa` on ESP32-S3 (Xtensa) and ESP32-C6 (RISC-V) and ingest the results. Today verify time on these chips is `unknown` or an estimate from a single published log.
- [ ] **Measured data for Cortex-M4.** Re-run pqm4 on a NUCLEO-L4R5ZI through `harness/pqm4` to confirm the published numbers on the reference board.
- [ ] **ECDSA-P256 and LMS verify costs** for the supported chips, so the hybrid and LMS candidates can resolve to pass or fail.
- [ ] **Release binaries** for Linux, macOS and Windows via cargo-dist, and crates.io publication.
- [ ] **wolfBoot header size cross-check** against `.config`.
- [ ] **First external review** of the risk model and report wording by embedded security practitioners.

## Next

- Profiles for common wearable and IoT parts (nRF52840, nRF5340, Ambiq Apollo) and Cortex-M33 measurements.
- Readers for more boot chains: TF-M, NXP and STM32 secure boot, U-Boot verified boot.
- mcuboot LMS support once it is merged upstream.
- Energy per verification, not only time, for battery-powered devices.

## Later

- TLS and KEM analysis (ML-KEM, hybrid TLS 1.3 in esp-pqc and wolfSSL).
- Zephyr-native image formats.
- Hardware wallet firmware signing.

Suggestions and measurements are welcome; see [CONTRIBUTING.md](CONTRIBUTING.md).
