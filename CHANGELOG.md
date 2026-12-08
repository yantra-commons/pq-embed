# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Added
- `detect_boot_scheme`: ESP-IDF (Secure Boot V2 RSA-3072 and ECDSA, esp-pqc ML-DSA block, sdkconfig), mcuboot (header, TLVs, Zephyr config) and wolfBoot (manifest header incl. ML-DSA, LMS, XMSS and hybrid, .config), with byte-offset and line evidence.
- `fit_check`: LMS h10 w8, ML-DSA-44/65/87, hybrid ECDSA-P256 + ML-DSA-65 and SLH-DSA-128s against five chip profiles, with per-number provenance and explicit scaling formulas.
- `migration_report`: risk level, recommended scheme and backend, blockers, steps, hardware tests, Markdown and JSON.
- `pq-embed` CLI with CI-friendly exit codes and `ingest` for hardware measurements.
- `pq-embed-mcp` MCP server (stdio and streamable HTTP), read-only and confined to a root directory.
- Cited dataset: pqm4 Cortex-M4 results, esp-pqc published timings, FIPS 204/205 and wolfBoot size constants; datasheet-cited profiles for ESP32-S3, ESP32-C6, ESP32-H2, STM32L4R5 and RP2040.
- ESP-IDF measurement harness and pqm4 result converter.
- Fuzz targets for every parser.
