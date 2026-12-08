# pq-embed

[![CI](https://github.com/yantra-commons/pq-embed/actions/workflows/ci.yml/badge.svg)](https://github.com/yantra-commons/pq-embed/actions/workflows/ci.yml)
[![License: Apache-2.0](https://img.shields.io/badge/license-Apache--2.0-blue.svg)](LICENSE)

**Can this device move its secure boot to post-quantum signatures, which scheme fits its chip, and what has to change before it ships?**

pq-embed answers that question for embedded firmware. It reads an ESP-IDF, mcuboot or wolfBoot project or signed image, finds the link in the device's chain of trust that will stay classical forever, checks whether ML-DSA, LMS, a hybrid or SLH-DSA verification fits the target chip using cited benchmark data, and writes a migration plan. It ships as a Rust library, a CI-friendly CLI and an MCP server for AI agents.

## Why this exists

Devices check a signature before running new firmware. Today that signature is RSA or ECDSA, which a large quantum computer can forge, and NIST's transition draft proposes deprecating these schemes after 2030 and disallowing them after 2035. Embedded products routinely stay in the field for 10 to 20 years, and the first link of their chain of trust is often fixed at manufacture: mask ROM verifiers, write-once eFuse key digests, bootloaders that cannot be updated over the air.

The relevant facts are scattered across chip ROM headers, bootloader source code, benchmark tables and standards. pq-embed joins them to *your* project and image, shows the evidence for every finding, and is explicit about what it does not know. Read the full rationale in [docs/motivation.md](docs/motivation.md).

**Design principles**

- **Evidence over assertion.** Every detection result points to a byte offset or config line; every number names its source, platform and whether it was measured, published or estimated.
- **`unknown` is an answer.** Cycle counts are never extrapolated across CPU families, and missing data is never filled with a default.
- **Analysis only.** pq-embed never signs, verifies or implements cryptography.

> **Status: 0.1, early.** The engine works end to end and is tested against images produced by each vendor's own signing tools. Most results on ESP32 and RP2040 are still `unknown` until hardware measurements are contributed; see [ROADMAP.md](ROADMAP.md).

## Install

```sh
git clone https://github.com/yantra-commons/pq-embed.git
cd pq-embed
cargo install --path crates/cli   # pq-embed
cargo install --path crates/mcp   # pq-embed-mcp
```

## 30 second demo

```console
$ pq-embed detect --image tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin
platform:          EspIdf
chip:              esp32c6
scheme:            rsa-3072 (3072-bit)
key anchor:        Efuse: SHA-256 digest of the SBV2 public key in an eFuse key block ...
field changeable:  Limited: Digests are write-once eFuse ...
evidence:
  tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin byte 8192: SBV2 block magic 0xe7, version 0x02 => rsa-3072 (1 valid block(s), CRC ok)

$ pq-embed fit --profile stm32l4r5
scheme                         result   implementation               time            ram      sig       pk
lms-sha256-h10-w8              unknown  none                      unknown        unknown     1456       60
ml-dsa-44                      pass     pqm4/m4f                 11.84 ms          12644     2420     1312
ml-dsa-65                      pass     pqm4/m4f                 20.13 ms          15149     3309     1952
ml-dsa-87                      pass     pqm4/m4f                 34.95 ms          19275     4627     2592
hybrid-ecdsa-p256-ml-dsa-65    unknown  ecdsa-p256: no dat        unknown        unknown     3373     2016
slh-dsa-sha2-128s (ref)        pass     pqm4/ref                 62.25 ms          10208     7856       32

$ pq-embed report --project tests/fixtures/esp/project_rsa \
    --image tests/fixtures/esp/esp32c6_sbv2_rsa3072.bin --profile esp32-c6 --lifetime 15
# PQ secure boot migration report
- Risk level: **critical**
  - Devices stay in the field past 2035 and the link that verifies the application cannot receive a PQ verifier in the field.
...
```

`scripts/demo.sh` runs the full demo on the committed fixtures. Every number in `--json` output carries `value`, `source`, `platform` and `kind` (`measured`, `published`, `scaled_estimate` with its formula, or `unknown`).

In CI:

```sh
pq-embed report --project . --image build/app-signed.bin --profile esp32-c6 --lifetime 15 --fail-on critical
# exit 0 ok, 1 usage error, 2 input error, 3 risk at or above --fail-on
```

### MCP server

`pq-embed-mcp` exposes five read-only tools: `detect_boot_scheme`, `fit_check`, `migration_report`, `list_profiles`, `list_benchmarks`. Their input and output schemas are the files in `schemas/tools/` and are reproduced in [SPEC.md](SPEC.md). File access is confined to `--root`.

Claude Code:

```sh
claude mcp add pq-embed -- pq-embed-mcp --root /path/to/your/firmware
```

Claude Desktop (`claude_desktop_config.json`):

```json
{
  "mcpServers": {
    "pq-embed": {
      "command": "pq-embed-mcp",
      "args": ["--root", "/path/to/your/firmware"]
    }
  }
}
```

Streamable HTTP instead of stdio: `pq-embed-mcp --root . --http 127.0.0.1:8765` (endpoint `/mcp`, loopback only by default, no authentication).

## What it supports

| Area | Supported |
|---|---|
| ESP-IDF | `sdkconfig`; app images (0xE9); Secure Boot V2 sector with RSA-3072 and ECDSA P-192/256/384 blocks; esp-pqc ML-DSA block (0xE8) |
| mcuboot | Zephyr `prj.conf` / `.config`; images with protected and unprotected TLVs; RSA-2048/3072, ECDSA P-256/P-384, Ed25519; KEYHASH vs full PUBKEY |
| wolfBoot | `.config`; signed images with ECC, Ed25519, RSA, ML-DSA-44/65/87 (level from signature length), LMS, XMSS, hybrid secondary signatures |
| Targets | ESP32-S3, ESP32-C6, ESP32-H2, STM32L4R5 (pqm4 board), RP2040 |
| Candidates | LMS (SHA-256 h10 w8), ML-DSA-44/65/87, hybrid ECDSA-P256 + ML-DSA-65, SLH-DSA-SHA2-128s (reference) |

All test fixtures are produced by the vendors' own tools (espsecure, esp-pqc `pqc_sign.py`, mcuboot imgtool, wolfBoot `sign`) via `scripts/gen_fixtures.py`.

## Benchmark data

Verify-side numbers shipped in the binary. Regenerated from `data/benchmarks/*.json` by `scripts/readme_table.py`. pqm4 numbers are Cortex-M4 at 20 MHz; the esp-pqc number comes from an example log whose chip is not named. Code size from pqm4 excludes shared hash code.

<!-- bench:start -->
| Scheme | Implementation | Platform | Verify cycles | Verify stack (B) | Code (B, scheme only) | Sig (B) | PK (B) | Kind | Source |
|---|---|---|---|---|---|---|---|---|---|
| ml-dsa-44 | pqm4/clean | STM32L4R5ZI, 20 MHz | 1,951,884 | 36,304 | 8,288 | 2420 | 1312 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L17) |
| ml-dsa-44 | pqm4/m4f | STM32L4R5ZI, 20 MHz | 1,420,317 | 8,912 | 19,456 | 2420 | 1312 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L18) |
| ml-dsa-44 | pqm4/m4fstack | STM32L4R5ZI, 20 MHz | 2,914,021 | 2,576 | 23,644 | 2420 | 1312 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L19) |
| ml-dsa-65 | esp-pqc/liboqs | chip not stated, 80 MHz | 3,533,980 | unknown | unknown | 3309 | 1952 | published | [link](https://github.com/espressif/esp-pqc/blob/37953195672cbc7502b06fc845fc9219627f31fd/examples/pqc_boot_verify/README.md?plain=1#L137) |
| ml-dsa-65 | pqm4/clean | STM32L4R5ZI, 20 MHz | 3,211,332 | 57,736 | 7,900 | 3309 | 1952 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L20) |
| ml-dsa-65 | pqm4/m4f | STM32L4R5ZI, 20 MHz | 2,415,782 | 9,888 | 19,060 | 3309 | 1952 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L21) |
| ml-dsa-65 | pqm4/m4fstack | STM32L4R5ZI, 20 MHz | 5,114,438 | 2,576 | 23,004 | 3309 | 1952 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L22) |
| ml-dsa-87 | pqm4/clean | STM32L4R5ZI, 20 MHz | 5,364,286 | 92,840 | 8,240 | 4627 | 2592 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L23) |
| ml-dsa-87 | pqm4/m4f | STM32L4R5ZI, 20 MHz | 4,193,890 | 12,056 | 19,460 | 4627 | 2592 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L24) |
| ml-dsa-87 | pqm4/m4fstack | STM32L4R5ZI, 20 MHz | 8,744,077 | 2,680 | 23,420 | 4627 | 2592 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/ml-dsa.md?plain=1#L25) |
| slh-dsa-sha2-128s | pqm4/ref | STM32L4R5ZI, 20 MHz | 7,469,531 | 2,320 | 6,444 | 7856 | 32 | published | [link](https://github.com/mupq/pqm4/blob/1e8dc49a41a51682a944db28d47ff71e6cc48696/results/speed/slh-dsa.md?plain=1#L16) |
| lms-sha256-h10-w8 | none | n/a | unknown | unknown | unknown | 1456 | 60 | published (sizes only) | [sizes](https://github.com/wolfSSL/wolfBoot/blob/957ebf44182c5ab9e11df15e6dd4754f5237a880/config/examples/sim-lms.config#L33) |
<!-- bench:end -->

Run `pq-embed benchmarks` for every entry with its source line.

## Measure your own board

The numbers that matter most are missing: no Xtensa (ESP32-S3) data exists anywhere we could cite, and no ECDSA-P256 or LMS verify costs for these chips. `harness/esp-idf-mldsa` measures ML-DSA verify cycles and stack on an ESP32, `harness/pqm4` converts pqm4 results from an STM32 board, and `pq-embed ingest` adds them as `measured` data. See [docs/hardware-measurements.md](docs/hardware-measurements.md).

## Limitations

- **It parses, it does not verify.** pq-embed never checks that a signature is valid and performs no cryptography.
- **`pass` is a resource statement only.** It means the cited numbers fit the stated budgets. The default RAM budget is the chip's physical SRAM, an upper bound; pass your bootloader's real budget with `--ram-budget`.
- **Cross-CPU numbers are not invented.** Cycle counts are only clock-scaled within a core family (e.g. Cortex-M4 to the STM32L4R5). Xtensa, RP2040 (Cortex-M0+) and ESP32-H2 verify times are `unknown` until measured.
- **esp-pqc is evaluation grade** by its own description, and its boot example covers ESP32-C3/C5/C6.
- **mcuboot has no merged PQ support**; the report says so and points to wolfBoot as the alternative.
- **The ROM is out of reach.** On ESP chips the ROM verifies the bootloader classically; PQ can only protect the bootloader-to-app step on current silicon.
- **Risk dates are defaults.** Deprecation 2030 and disallowance 2035 come from the NIST IR 8547 initial public draft (superseded by a final version not reviewed here); both are configurable.
- **Not checked:** side channels, fault injection, implementation correctness, key management and LMS state handling, anti-rollback and other hardening.
- The ESP-IDF measurement harness has not yet been run on hardware by the maintainers; first results are tracked in [ROADMAP.md](ROADMAP.md).

## Security notes

- Image parsers are bounds-checked with no `unsafe`, deny `unwrap`/`panic`/indexing by lint, are property-tested on arbitrary and mutated inputs, and have cargo-fuzz targets (`fuzz/`) run in CI.
- The MCP server is read-only. Every file it reads, including config files inside a project, must resolve inside `--root`; UNC paths and `..` escapes are rejected before touching the filesystem.
- The HTTP transport has no authentication. It binds where you tell it, accepts only loopback Host headers by default, and warns on non-loopback addresses.
- Review record: [docs/security/review-2026-12.md](docs/security/review-2026-12.md).

## Documentation

| Document | Contents |
|---|---|
| [docs/motivation.md](docs/motivation.md) | Why the project exists and what it deliberately does not do |
| [SPEC.md](SPEC.md) | Tool behaviour, exact JSON schemas, honesty rules, data model |
| [docs/decisions.md](docs/decisions.md) | Architecture decision records |
| [docs/research/](docs/research/) | Cited research on ESP-IDF, mcuboot, wolfBoot and pqm4 |
| [docs/hardware-measurements.md](docs/hardware-measurements.md) | Measuring your own board and ingesting the results |
| [docs/development.md](docs/development.md) | Building, testing, fixtures, fuzzing, adding data |
| [docs/security/review-2026-12.md](docs/security/review-2026-12.md) | Security review and known limitations |
| [ROADMAP.md](ROADMAP.md) | What comes next |

## Contributing

Measurements from real boards, chip profiles and readers for more boot chains are the most useful contributions. See [CONTRIBUTING.md](CONTRIBUTING.md). Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md).

## License

Licensed under the [Apache License, Version 2.0](LICENSE).
