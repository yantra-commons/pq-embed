# pq-embed v1 specification

Version 0.1. Decisions referenced as ADR-nnn are in docs/decisions.md. Facts referenced as CONSTRAINTS n are in docs/research/CONSTRAINTS.md.

## 1. Problem

Embedded devices verify firmware with classical signatures (RSA, ECDSA, Ed25519) anchored in ROM, eFuse/OTP or the bootloader. Devices shipped today will still be in the field when classical signatures are deprecated (after 2030) and disallowed (after 2035) per NIST IR 8547 ipd (docs/research/external.md). Teams need to know, for a specific project and chip: which link of the chain of trust stays classical, whether a PQ verifier fits, which scheme and backend to use, and in what order to migrate.

pq-embed answers that from artifacts the team already has (project config, signed images) plus a cited benchmark dataset. It performs no cryptography.

## 2. Users and jobs to be done

| User | Job |
|---|---|
| Firmware engineer | "Tell me what my bootloader verifies today and whether ML-DSA or LMS verification fits in my bootloader's RAM and time budget." |
| Product security engineer | "Give me a migration plan with blockers and a risk level I can put in a product security review." |
| CI pipeline | "Fail the release when a new product ships a chain of trust with no PQ path" (`pq-embed report --fail-on critical`). |
| AI agent (MCP) | "While reviewing a firmware PR, check whether the signing change keeps a PQ migration path." |

## 3. Non-goals (v1)

- TLS and KEM scanning (ML-KEM, hybrid TLS 1.3).
- Generic source-code crypto scanning.
- Bitcoin or wallet key analysis.
- GUI.
- Network access at runtime. pq-embed never opens a socket except the optional MCP HTTP listener on a local address.
- Performing or validating signatures. pq-embed parses structure only; it does not check that a signature is valid.
- Writing cryptographic primitives (ever).

## 4. Concepts

- **Chain link**: one verification step. `stage` (bootloader or app) is verified by `verified_by` (rom or bootloader) with `scheme`, using a key anchored at `key_location` whose `mutable` value is `yes`, `no`, `limited` (changeable only by replacing the bootloader) or `unknown` (ADR-001).
- **Number with provenance**: every numeric output is `{value, unit, kind, source, platform, formula, note}`. `kind` is `published` (copied from a third-party source), `measured` (pq-embed harness), `scaled_estimate` (computed, with `formula`) or `unknown` (`value` null). ADR-006.
- **Profile**: a target chip (id, core, core family, clocks, memory) with cited facts.

## 5. Honesty rules (normative)

1. `unknown` is a valid answer everywhere. Missing data never becomes a default number.
2. Every number has a `source` (URL or file:line) unless `kind` is `unknown`.
3. A `scaled_estimate` always has a `formula` string showing inputs and arithmetic, e.g. `2415944 cycles / 120000000 Hz * 1000 = 20.13 ms`.
4. Clock scaling is allowed only from a benchmark whose `core_family` is in the profile's `cycle_compatible_core_families` (ADR-003). Across core families, verify cycles, time and code size are `unknown`; verify stack may be carried from a `portable` implementation as `scaled_estimate` with factor 1.0 and a caveat.
5. `pass` means only "fits the stated resource budgets with these numbers". Outputs never say secure, safe or compliant (ADR-004).
6. Every migration report contains a "What this does not check" section.
7. No number, URL or format detail is invented; every dataset entry cites its origin and the build fails otherwise.

## 6. Tools

All five tools exist in the library (`pq_embed_core`), the CLI and the MCP server with identical semantics. MCP tools return the output object as structured content and also as JSON text. Schemas below are copied from `schemas/tools/` by `scripts/sync_spec.py`; the test `spec_schemas_match_files` fails if they differ.

### 6.1 detect_boot_scheme(project_dir?, image_path?, platform?)

Identifies the current signing scheme and chain of trust.

Behaviour:
- `project_dir`: reads, if present, `sdkconfig` (ESP-IDF), `.config` (wolfBoot), `prj.conf` / `build/zephyr/.config` (mcuboot via Zephyr), `mcuboot_config.h`. Evidence is file + line.
- `image_path`: parses ESP app images (0xE9 header, SBV2 0xE7 sector, esp-pqc 0xE8 block), mcuboot images (magic 0x96f3b83d, TLVs 0x6907/0x6908), wolfBoot images ("WOLF" magic, HDR_IMG_TYPE auth byte). Evidence is byte offset.
- When both are given, image evidence wins on conflict and a warning is emitted.
- No recognisable artifact: `platform = unknown`, `scheme = unknown`, `confidence = low`, plus a warning. This is a normal result, not an error.
- An ESP image with a valid header but no SBV2 sector reports `scheme = none`.
- Config files are parsed with CRLF tolerance, `KEY="value"` quoting and `# KEY is not set` lines. Config files over 1 MiB are rejected.
- Corrupt or truncated input yields a tool error with kind (`truncated`, `bad_magic`, `bad_checksum`, `out_of_bounds`, `unsupported`, `io`, `too_large`) and byte offset; never a panic. Images larger than 64 MiB are rejected.
- `confidence`: `high` when the scheme comes from an image structure that encodes it explicitly (SBV2 version byte, mcuboot TLV type, wolfBoot auth byte with an unambiguous signature length); `medium` when inferred from signature length or config only; `low` when partial.

Input schema:
<!-- schema:tools/detect_boot_scheme.input.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "detect_boot_scheme input",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "project_dir": { "type": "string", "description": "Firmware project directory (ESP-IDF, mcuboot/Zephyr or wolfBoot). Configuration files such as sdkconfig, .config, prj.conf are read." },
    "image_path": { "type": "string", "description": "Signed firmware image file (ESP app .bin, mcuboot signed .bin, wolfBoot *_signed.bin)." },
    "platform": { "type": "string", "enum": ["auto", "esp-idf", "mcuboot", "wolfboot"], "default": "auto", "description": "Force a parser instead of auto-detecting." }
  },
  "anyOf": [ { "required": ["project_dir"] }, { "required": ["image_path"] } ]
}
```

Output schema:
<!-- schema:tools/detect_boot_scheme.output.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "detect_boot_scheme output",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "platform", "chip", "scheme", "key_size_bits", "hash", "pq_signatures", "key_digest_location", "field_changeable", "field_changeable_reason", "chain", "evidence", "confidence", "warnings"],
  "properties": {
    "schema_version": { "const": "1" },
    "platform": { "type": "string", "enum": ["esp-idf", "mcuboot", "wolfboot", "unknown"] },
    "chip": { "type": ["string", "null"], "description": "Chip name if known, e.g. esp32s3." },
    "scheme": { "$ref": "#/$defs/scheme", "description": "Primary (classical or PQ) signature scheme protecting the application image." },
    "key_size_bits": { "type": ["integer", "null"] },
    "hash": { "type": ["string", "null"], "description": "Image digest algorithm, e.g. sha256." },
    "pq_signatures": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["scheme", "evidence"], "properties": { "scheme": { "$ref": "#/$defs/scheme" }, "evidence": { "$ref": "#/$defs/evidence" } } }, "description": "Post-quantum signatures already present (esp-pqc block, wolfBoot primary or secondary PQ signature)." },
    "key_digest_location": { "type": "object", "additionalProperties": false, "required": ["kind", "detail"], "properties": { "kind": { "type": "string", "enum": ["efuse", "bootloader_image", "otp", "image_tlv", "unknown"] }, "detail": { "type": "string" } } },
    "field_changeable": { "$ref": "#/$defs/mutability" },
    "field_changeable_reason": { "type": "string" },
    "chain": { "type": "array", "items": { "$ref": "#/$defs/chain_link" } },
    "evidence": { "type": "array", "items": { "$ref": "#/$defs/evidence" } },
    "confidence": { "type": "string", "enum": ["high", "medium", "low"] },
    "warnings": { "type": "array", "items": { "type": "string" } }
  },
  "$defs": {
    "scheme": { "type": "string", "enum": ["rsa-2048", "rsa-3072", "rsa-4096", "ecdsa-p192", "ecdsa-p256", "ecdsa-p384", "ecdsa-p521", "ed25519", "ed448", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "lms", "xmss", "none", "unknown"] },
    "mutability": { "type": "string", "enum": ["yes", "no", "limited", "unknown"] },
    "evidence": { "type": "object", "additionalProperties": false, "required": ["path", "line", "byte_offset", "excerpt"], "properties": { "path": { "type": "string" }, "line": { "type": ["integer", "null"], "minimum": 1 }, "byte_offset": { "type": ["integer", "null"], "minimum": 0 }, "excerpt": { "type": "string" } } },
    "chain_link": { "type": "object", "additionalProperties": false, "required": ["stage", "verified_by", "scheme", "key_location", "mutable", "note"], "properties": { "stage": { "type": "string", "enum": ["bootloader", "app"] }, "verified_by": { "type": "string", "enum": ["rom", "bootloader", "unknown"] }, "scheme": { "$ref": "#/$defs/scheme" }, "key_location": { "type": "string" }, "mutable": { "$ref": "#/$defs/mutability" }, "note": { "type": "string" } } }
  }
}
```

### 6.2 fit_check(target_profile, candidate_schemes[], verify_clock_hz?, budgets?)

Candidates: `lms-sha256-h10-w8`, `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`, `hybrid-ecdsa-p256-ml-dsa-65`, `slh-dsa-sha2-128s` (reference point).

Per scheme the engine reports `verify_code_bytes`, `verify_stack_bytes`, `verify_ram_bytes` (= stack + public key + signature buffers), `signature_bytes`, `public_key_bytes`, `verify_cycles`, `verify_time_ms`, each as a number with provenance.

Gating (ADR-005):
- `verify_ram_bytes` vs `budgets.ram_bytes` (default: profile SRAM, origin `profile`). This default is a physical upper bound; the real bootloader RAM budget is smaller, so the budget note says so and the migration report adds "confirm bootloader RAM budget" to the hardware tests whenever the default was used.
- `verify_time_ms` vs time budget (default 1000 ms, origin `policy_default`).
- `verify_code_bytes` vs code budget only if the caller provides one. A `scheme_only` code size can prove `fail` but never `pass`.
- `result` = `pass` if all gating checks pass; `fail` if any fails; else `unknown`.

Implementation selection and hybrid modelling follow ADR-006 and ADR-008.

Input schema:
<!-- schema:tools/fit_check.input.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "fit_check input",
  "type": "object",
  "additionalProperties": false,
  "required": ["target_profile"],
  "properties": {
    "target_profile": { "type": "string", "description": "Profile id from list_profiles, e.g. esp32-c6." },
    "candidate_schemes": { "type": "array", "items": { "$ref": "#/$defs/candidate" }, "description": "Defaults to all six candidates." },
    "verify_clock_hz": { "type": "integer", "minimum": 1, "description": "CPU clock during verification. Defaults to the profile's default_verify_clock_hz." },
    "budgets": { "type": "object", "additionalProperties": false, "properties": { "ram_bytes": { "type": "integer", "minimum": 1, "description": "Gates verify_ram_bytes (stack + key + signature buffers). Defaults to physical SRAM, an upper bound only." }, "verify_time_ms": { "type": "number", "exclusiveMinimum": 0 }, "code_bytes": { "type": "integer", "minimum": 1 } } }
  },
  "$defs": {
    "candidate": { "type": "string", "enum": ["lms-sha256-h10-w8", "ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "hybrid-ecdsa-p256-ml-dsa-65", "slh-dsa-sha2-128s"] }
  }
}
```

Output schema:
<!-- schema:tools/fit_check.output.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "fit_check output",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "profile", "verify_clock_hz", "budgets", "results"],
  "properties": {
    "schema_version": { "const": "1" },
    "profile": { "type": "object", "additionalProperties": false, "required": ["id", "name", "core_family"], "properties": { "id": { "type": "string" }, "name": { "type": "string" }, "core_family": { "type": "string" } } },
    "verify_clock_hz": { "type": "object", "additionalProperties": false, "required": ["value", "origin", "note"], "properties": { "value": { "type": "integer" }, "origin": { "$ref": "#/$defs/origin" }, "note": { "type": "string" } } },
    "budgets": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["metric", "value", "origin", "note"], "properties": { "metric": { "$ref": "#/$defs/metric" }, "value": { "type": "number" }, "origin": { "$ref": "#/$defs/origin" }, "note": { "type": "string" } } } },
    "results": { "type": "array", "items": { "$ref": "#/$defs/scheme_result" } }
  },
  "$defs": {
    "origin": { "type": "string", "enum": ["profile", "policy_default", "caller"] },
    "metric": { "type": "string", "enum": ["verify_code_bytes", "verify_stack_bytes", "verify_ram_bytes", "signature_bytes", "public_key_bytes", "verify_cycles", "verify_time_ms"] },
    "status": { "type": "string", "enum": ["pass", "fail", "unknown"] },
    "number": {
      "type": "object", "additionalProperties": false,
      "required": ["value", "unit", "kind", "source", "platform", "formula", "note"],
      "properties": {
        "value": { "type": ["number", "null"] },
        "unit": { "type": "string" },
        "kind": { "type": "string", "enum": ["measured", "published", "scaled_estimate", "unknown"] },
        "source": { "type": ["string", "null"], "description": "URL or file:line of the underlying data. Null only when kind is unknown." },
        "platform": { "type": ["string", "null"], "description": "Platform the underlying number was measured on." },
        "formula": { "type": ["string", "null"], "description": "Required when kind is scaled_estimate." },
        "note": { "type": ["string", "null"] }
      }
    },
    "scheme_result": {
      "type": "object", "additionalProperties": false,
      "required": ["scheme", "implementation", "result", "reference_point", "metrics", "checks", "reasons", "alternatives"],
      "properties": {
        "scheme": { "type": "string" },
        "implementation": { "type": ["string", "null"] },
        "result": { "$ref": "#/$defs/status" },
        "reference_point": { "type": "boolean", "description": "True for SLH-DSA-128s, included for comparison only." },
        "metrics": {
          "type": "object", "additionalProperties": false,
          "required": ["verify_code_bytes", "verify_stack_bytes", "verify_ram_bytes", "signature_bytes", "public_key_bytes", "verify_cycles", "verify_time_ms"],
          "properties": {
            "verify_code_bytes": { "$ref": "#/$defs/number" },
            "verify_stack_bytes": { "$ref": "#/$defs/number" },
            "verify_ram_bytes": { "$ref": "#/$defs/number" },
            "signature_bytes": { "$ref": "#/$defs/number" },
            "public_key_bytes": { "$ref": "#/$defs/number" },
            "verify_cycles": { "$ref": "#/$defs/number" },
            "verify_time_ms": { "$ref": "#/$defs/number" }
          }
        },
        "checks": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["metric", "budget", "status"], "properties": { "metric": { "$ref": "#/$defs/metric" }, "budget": { "type": "number" }, "status": { "$ref": "#/$defs/status" } } } },
        "reasons": { "type": "array", "items": { "type": "string" } },
        "alternatives": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["implementation", "result"], "properties": { "implementation": { "type": "string" }, "result": { "$ref": "#/$defs/status" } } } }
      }
    }
  }
}
```

### 6.3 migration_report(project_dir, target_profile, device_lifetime_years, ...)

Runs detection and fit_check, then derives:
- `risk_level` per ADR-007.
- `recommended_scheme`: among candidates supported by the backend, the first by preference order `hybrid-ecdsa-p256-ml-dsa-65`, `ml-dsa-65`, `ml-dsa-44`, `ml-dsa-87`, `lms-sha256-h10-w8` whose result is `pass`; if none passes, the first whose result is `unknown`, with `recommendation_confirmed = false`. SLH-DSA is never recommended (reference point). On ESP the hybrid is realised as esp-pqc's ML-DSA-65 block plus the existing SBV2 check.
- Backend support matrix (a scheme is only recommended for a backend that supports it):

  | Candidate | esp-pqc | wolfBoot | mcuboot |
  |---|---|---|---|
  | ml-dsa-44/65/87 | yes (pqc_sig_block.h alg ids 1/2/3) | yes (AUTH_KEY_ML_DSA 0x0B) | no |
  | lms-sha256-h10-w8 | no | yes (AUTH_KEY_LMS 0x09) | pending upstream PR, not merged |
  | hybrid-ecdsa-p256-ml-dsa-65 | yes, as ML-DSA-65 block plus existing SBV2 check (SBV2 may be RSA-3072 or ECDSA) | yes (SIGN_SECONDARY, WOLFBOOT_SIGN_SECONDARY_ECC256 in include/loader.h) | no (one signature type compiled in) |
  | slh-dsa-sha2-128s | no | no | no |

- Risk `low` via "PQ signature present" relies on the block being present in the image; the report warns that presence does not prove enforcement and adds the hardware test "confirm the bootloader rejects an image with a corrupted PQ block".
- `recommended_backend`: `esp-pqc` for ESP-IDF projects, `wolfboot` for wolfBoot projects, `mcuboot` for mcuboot projects (with the blocker "PQ signature support not merged upstream" and wolfBoot named as the alternative), `wolfboot` for generic MCUs with no detected bootloader.
- `blockers`: from the chain (e.g. ROM verifies bootloader classically, digest burned in eFuse, keys compiled into a non-updatable bootloader, wolfBoot IMAGE_HEADER_SIZE too small for ML-DSA, evaluation-grade backend).
- `steps`: ordered and concrete for the backend.
- `hardware_tests`: what to measure on the board (verify time, stack high-water mark, boot-time regression, OTA with the larger image, rollback, power loss during update).
- `markdown`: the same content as a readable report with sections Summary, Chain of trust, Fit, Blockers, Steps, Hardware tests, What this does not check, Sources.

Input schema:
<!-- schema:tools/migration_report.input.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "migration_report input",
  "type": "object",
  "additionalProperties": false,
  "required": ["project_dir", "target_profile", "device_lifetime_years"],
  "properties": {
    "project_dir": { "type": "string" },
    "image_path": { "type": "string", "description": "Optional signed image to strengthen detection evidence." },
    "target_profile": { "type": "string" },
    "device_lifetime_years": { "type": "integer", "minimum": 0, "maximum": 50 },
    "deployment_year": { "type": "integer", "minimum": 2000, "maximum": 2100, "description": "Defaults to the current year." },
    "deprecate_year": { "type": "integer", "default": 2030, "description": "Year after which classical 112-bit signatures are deprecated (NIST IR 8547 ipd)." },
    "disallow_year": { "type": "integer", "default": 2035, "description": "Year after which classical signatures are disallowed (NIST IR 8547 ipd)." }
  }
}
```

Output schema:
<!-- schema:tools/migration_report.output.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "migration_report output",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "risk_level", "risk_reasons", "end_of_life_year", "recommended_scheme", "recommendation_confirmed", "recommended_backend", "backend_maturity", "steps", "blockers", "hardware_tests", "not_checked", "detection", "fit", "markdown"],
  "properties": {
    "schema_version": { "const": "1" },
    "risk_level": { "type": "string", "enum": ["low", "medium", "high", "critical"] },
    "risk_reasons": { "type": "array", "items": { "type": "string" } },
    "end_of_life_year": { "type": "integer" },
    "recommended_scheme": { "type": ["string", "null"] },
    "recommendation_confirmed": { "type": "boolean", "description": "False when the recommended scheme's fit_check result is unknown; hardware measurement is then required." },
    "recommended_backend": { "type": ["string", "null"], "enum": ["esp-pqc", "wolfboot", "mcuboot", null] },
    "backend_maturity": { "type": "string" },
    "steps": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["order", "title", "detail"], "properties": { "order": { "type": "integer", "minimum": 1 }, "title": { "type": "string" }, "detail": { "type": "string" } } } },
    "blockers": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["id", "severity", "title", "detail"], "properties": { "id": { "type": "string" }, "severity": { "type": "string", "enum": ["blocking", "major", "minor"] }, "title": { "type": "string" }, "detail": { "type": "string" } } } },
    "hardware_tests": { "type": "array", "items": { "type": "string" } },
    "not_checked": { "type": "array", "items": { "type": "string" } },
    "detection": { "type": "object", "description": "Full detect_boot_scheme output." },
    "fit": { "type": "object", "description": "Full fit_check output." },
    "markdown": { "type": "string", "description": "Human-readable report." }
  }
}
```

### 6.4 list_profiles() and list_benchmarks(scheme?, core_family?, kind?)

Read-only helpers over the embedded dataset plus any overlay directory.

<!-- schema:tools/list_profiles.input.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "list_profiles input",
  "type": "object",
  "additionalProperties": false,
  "properties": {}
}
```

<!-- schema:tools/list_profiles.output.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "list_profiles output",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "profiles"],
  "properties": {
    "schema_version": { "const": "1" },
    "profiles": { "type": "array", "items": { "type": "object", "additionalProperties": false, "required": ["id", "name", "core", "core_family", "max_clock_hz", "sram_bytes", "flash_bytes", "boot_family"], "properties": { "id": { "type": "string" }, "name": { "type": "string" }, "core": { "type": "string" }, "core_family": { "type": "string" }, "max_clock_hz": { "type": "integer" }, "sram_bytes": { "type": "integer" }, "flash_bytes": { "type": ["integer", "null"] }, "boot_family": { "type": "string", "enum": ["esp-idf", "generic-mcu"] } } } }
  }
}
```

<!-- schema:tools/list_benchmarks.input.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "list_benchmarks input",
  "type": "object",
  "additionalProperties": false,
  "properties": {
    "scheme": { "type": "string", "description": "Filter by scheme id, e.g. ml-dsa-65." },
    "core_family": { "type": "string", "description": "Filter by core family, e.g. cortex-m4." },
    "kind": { "type": "string", "enum": ["measured", "published"] }
  }
}
```

<!-- schema:tools/list_benchmarks.output.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "list_benchmarks output",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "entries"],
  "properties": {
    "schema_version": { "const": "1" },
    "entries": { "type": "array", "items": { "type": "object", "description": "A benchmark entry as defined in schemas/data/benchmark_file.json $defs/entry." } }
  }
}
```

## 7. Data model

Data lives in `data/benchmarks/*.json` and `data/profiles/*.json`, is embedded in the binary, and can be extended with an overlay directory (`--data-dir`, `PQ_EMBED_DATA_DIR`) (ADR-009).

Versioning: every file has `"schema_version": 1`. A loader seeing a higher major version refuses the file with a clear error. Additive optional fields do not bump the version; any change to required fields or semantics does.

Validation (`pq-embed ingest --check`, and the test suite on every build):
- JSON parses and matches the schema below (strict: unknown fields rejected).
- Every entry has a non-empty `source.url` and a `kind` (required test).
- Entry ids are unique across all files.
- `scaled_estimate` is never stored.
- `measured` entries must carry `platform.chip` and `platform.clock_hz`.

Benchmark file schema:
<!-- schema:data/benchmark_file.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "pq-embed benchmark data file",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "source_id", "description", "entries"],
  "properties": {
    "schema_version": { "const": 1 },
    "source_id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]*$" },
    "description": { "type": "string" },
    "entries": { "type": "array", "items": { "$ref": "#/$defs/entry" } }
  },
  "$defs": {
    "entry": {
      "type": "object", "additionalProperties": false,
      "required": ["id", "scheme", "implementation", "portable", "metric", "value", "unit", "stat", "scope", "kind", "platform", "source"],
      "properties": {
        "id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9._-]*$" },
        "scheme": { "type": "string", "enum": ["ml-dsa-44", "ml-dsa-65", "ml-dsa-87", "slh-dsa-sha2-128s", "lms-sha256-h10-w8", "ecdsa-p256", "rsa-3072"] },
        "implementation": { "type": "string", "description": "e.g. pqm4/m4f, pqm4/clean, esp-pqc/liboqs, standard (for sizes)." },
        "portable": { "type": "boolean", "description": "True if the implementation is portable C usable on any core." },
        "metric": { "type": "string", "enum": ["verify_cycles", "verify_stack_bytes", "verify_code_bytes", "signature_bytes", "public_key_bytes"] },
        "value": { "type": "number", "minimum": 0 },
        "unit": { "type": "string", "enum": ["cycles", "bytes"] },
        "stat": { "type": "string", "enum": ["mean", "min", "max", "single", "constant"] },
        "scope": { "type": "string", "enum": ["full", "scheme_only"], "description": "scheme_only: excludes shared code such as hash functions (pqm4 code size)." },
        "kind": { "type": "string", "enum": ["measured", "published"] },
        "platform": {
          "type": "object", "additionalProperties": false,
          "required": ["core_family", "chip", "board", "clock_hz", "toolchain"],
          "properties": {
            "core_family": { "type": "string", "description": "any (for size constants), cortex-m4, espressif-riscv-unspecified, esp32c6, xtensa-lx7, cortex-m0plus, ..." },
            "chip": { "type": ["string", "null"] },
            "board": { "type": ["string", "null"] },
            "clock_hz": { "type": ["integer", "null"] },
            "toolchain": { "type": ["string", "null"] }
          }
        },
        "source": {
          "type": "object", "additionalProperties": false,
          "required": ["url"],
          "properties": {
            "url": { "type": "string", "minLength": 8 },
            "file": { "type": "string" },
            "line": { "type": "integer", "minimum": 1 },
            "retrieved": { "type": "string" }
          }
        },
        "notes": { "type": "string" }
      }
    }
  }
}
```

Profile schema:
<!-- schema:data/profile.json -->
```json
{
  "$schema": "https://json-schema.org/draft/2020-12/schema",
  "title": "pq-embed target profile",
  "type": "object",
  "additionalProperties": false,
  "required": ["schema_version", "id", "name", "chip", "core", "core_family", "cycle_compatible_core_families", "max_clock_hz", "sram_bytes", "flash_bytes", "boot_family", "default_verify_clock_hz", "default_verify_clock_note", "facts"],
  "properties": {
    "schema_version": { "const": 1 },
    "id": { "type": "string", "pattern": "^[a-z0-9][a-z0-9-]*$" },
    "name": { "type": "string" },
    "chip": { "type": "string" },
    "core": { "type": "string" },
    "core_family": { "type": "string" },
    "cycle_compatible_core_families": { "type": "array", "items": { "type": "string" }, "description": "Benchmark core families whose cycle counts may be clock-scaled to this profile. Each entry needs a justification in notes." },
    "max_clock_hz": { "type": "integer", "minimum": 1 },
    "sram_bytes": { "type": "integer", "minimum": 1 },
    "flash_bytes": { "type": ["integer", "null"] },
    "boot_family": { "type": "string", "enum": ["esp-idf", "generic-mcu"] },
    "default_verify_clock_hz": { "type": "integer", "minimum": 1 },
    "default_verify_clock_note": { "type": "string" },
    "facts": { "type": "array", "minItems": 1, "items": { "type": "object", "additionalProperties": false, "required": ["field", "quote", "url"], "properties": { "field": { "type": "string" }, "quote": { "type": "string" }, "url": { "type": "string" } } } },
    "notes": { "type": "string" }
  }
}
```

## 8. Interfaces

CLI (clap):
```
pq-embed detect  [--project DIR] [--image FILE] [--platform auto|esp-idf|mcuboot|wolfboot] [--json]
pq-embed fit     --profile ID [--schemes a,b,..] [--clock-hz N] [--stack-budget N] [--time-budget-ms N] [--code-budget N] [--json]
pq-embed report  --project DIR --profile ID --lifetime YEARS [--image FILE] [--deployment-year Y] [--format md|json] [--fail-on high|critical]
pq-embed profiles [--json]
pq-embed benchmarks [--scheme S] [--core-family F] [--kind K] [--json]
pq-embed ingest  FILE.jsonl [--data-dir DIR] [--check]
pq-embed-mcp     [--root DIR] [--http 127.0.0.1:PORT]
```
Exit codes: 0 success; 1 usage error; 2 input error (unreadable or corrupt artifact, bad data); 3 policy failure (`--fail-on` threshold reached).

MCP server (rmcp 3.x): stdio by default, streamable HTTP with `--http` bound to a loopback address unless the operator passes a non-loopback address explicitly. All path arguments are resolved against `--root` (default: current directory); both root and candidate are canonicalised and compared component-wise (Windows verbatim prefixes included), and paths outside the root are rejected before any read. Size caps: images 64 MiB, config files 1 MiB, ingest lines 64 KiB. No tool writes files. Tool descriptions are written for agents: when to call, what the result means, and that `unknown` is expected.

## 9. Architecture

```
crates/core  (pq_embed_core: no clap, rmcp, tokio)
  data/      load + validate dataset, overlay
  detect/    esp.rs, mcuboot.rs, wolfboot.rs, config.rs (sdkconfig/.config parsing)
  fit.rs     engine, scaling, gating
  report.rs  risk, recommendation, steps, markdown
crates/cli   (bin pq-embed)
crates/mcp   (bin pq-embed-mcp)
schemas/     JSON Schemas (source of truth)
data/        benchmarks + profiles
harness/     ESP-IDF measurement app
fuzz/        cargo-fuzz targets, one per parser
tests/fixtures/  signed images generated by real sign tools + scripts/gen_fixtures.py
```
