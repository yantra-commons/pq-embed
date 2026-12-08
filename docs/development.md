# Development

## Toolchain

- Rust stable (edition 2024, MSRV 1.85) with `rustfmt` and `clippy`.
- [cargo-nextest](https://nexte.st/) (optional; `scripts/check.sh` falls back to `cargo test`).
- Python 3.10+ for the data and fixture scripts.
- Nightly Rust and [cargo-fuzz](https://github.com/rust-fuzz/cargo-fuzz) for fuzzing (Linux or macOS).

## Everyday commands

```sh
cargo build --workspace
scripts/check.sh          # fmt, clippy -D warnings, tests, generated-doc checks (same as CI)
scripts/demo.sh           # end-to-end demo on the committed fixtures
```

Snapshot tests use [insta](https://insta.rs). After an intended output change, review and accept with `cargo insta review`, or `INSTA_UPDATE=always cargo nextest run` followed by a careful `git diff`.

## Repository layout

```
crates/core      pq_embed_core: data, detection, fit engine, report, ingest (no CLI/MCP deps)
crates/cli       pq-embed binary
crates/mcp       pq-embed-mcp binary (rmcp, stdio and streamable HTTP)
schemas/         JSON Schemas for tool inputs/outputs and data files (source of truth)
data/            embedded benchmark and profile data
harness/         on-device measurement: ESP-IDF app and pqm4 converter
fuzz/            cargo-fuzz targets, one per parser
tests/fixtures/  signed images produced by vendor tools
docs/            motivation, decisions, research, hardware guide, security review
```

`crates/core` must not depend on clap, rmcp or tokio; a test enforces this.

## Generated files

| File | Generator | Check |
|---|---|---|
| Schema blocks in `SPEC.md` | `python3 scripts/sync_spec.py` | `--check`, and the `spec_schemas_match_files` test |
| Benchmark table in `README.md` | `python3 scripts/readme_table.py` | `--check` |
| `data/benchmarks/pqm4.json` | `python3 scripts/seed_pqm4.py` (needs `refs/`) | `--check`, and the `seed_values_match_refs` test |
| `tests/fixtures/**` | `python3 scripts/gen_fixtures.py` (needs `refs/` and tools) | fixture tests |

## Reference sources (`refs/`)

The dataset and fixtures are derived from upstream projects at pinned commits. `scripts/fetch-refs.sh` clones them into `refs/` (gitignored):

| Project | Commit |
|---|---|
| espressif/esp-pqc | `37953195672cbc7502b06fc845fc9219627f31fd` |
| mcu-tools/mcuboot | `68bde4361558a8fb24b99b976efc80ae62499768` |
| wolfSSL/wolfBoot | `957ebf44182c5ab9e11df15e6dd4754f5237a880` |
| mupq/pqm4 | `1e8dc49a41a51682a944db28d47ff71e6cc48696` |
| espressif/esp-idf | `69535ea1d4c87a04e97fe6a3976f86b3cad2eade` |

## Regenerating fixtures

Every fixture is produced by the vendor's own tool; private keys are generated fresh into `tests/fixtures/*/keys/` and never committed.

```sh
scripts/fetch-refs.sh
python3 -m venv .venv-tools
.venv-tools/bin/pip install -r refs/mcuboot/scripts/requirements.txt esptool pqcrypto
make -C refs/wolfBoot/tools/keytools          # wolfBoot sign and keygen (needs a C compiler)
.venv-tools/bin/python scripts/gen_fixtures.py   # or: ... gen_fixtures.py esp mcuboot wolfboot
```

| Fixture family | Tool |
|---|---|
| ESP-IDF Secure Boot V2 (RSA-3072, ECDSA-P256) | `espsecure sign-data --version 2` (esptool) |
| ESP-IDF + esp-pqc ML-DSA-65 block | esp-pqc `examples/pqc_boot_verify/scripts/pqc_sign.py` |
| mcuboot (ECDSA P-256/P-384, RSA-2048/3072, Ed25519) | mcuboot `scripts/imgtool.py` |
| wolfBoot (ECC256, Ed25519, ML-DSA-44/65, LMS, hybrid) | wolfBoot `tools/keytools/sign` and `keygen` |

## Fuzzing

```sh
cd fuzz
cargo +nightly fuzz run esp_image -- -max_total_time=60
```

Targets: `esp_image`, `mcuboot_image`, `wolfboot_image`, `config_text`, `harness_lines`. CI runs each for 60 seconds seeded with the fixtures. Property tests in `crates/core/tests/detect_*.rs` give the same no-panic guarantee on every platform.

## Adding data

- **A chip profile:** add `data/profiles/<id>.json` (schema `schemas/data/profile.json`). Clock, SRAM, flash and core must each have a verbatim datasheet quote and URL; record the quote in `docs/research/external.md`. A non-empty `cycle_compatible_core_families` needs a written justification in `notes`.
- **Published benchmarks:** add entries to a file in `data/benchmarks/` with a source URL pinned to a commit and the exact line. `kind` must be `published`.
- **Measured benchmarks:** run the harness ([hardware-measurements.md](hardware-measurements.md)) and `pq-embed ingest`; contribute the resulting `measured.json` entries with a link to the raw log.

Run `scripts/check.sh` before opening a pull request.
