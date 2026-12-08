# Design decisions

Architecture decision records for pq-embed. Each records the decision, the alternatives considered and why.

## ADR-001 Model devices as a chain of trust
- **Decision:** the core model is an ordered chain of verification links (ROM verifies bootloader, bootloader verifies application), each with a verifier, scheme, key location and mutability (`yes`, `no`, `limited`, `unknown`). Detection fills the links; the migration report walks them.
- **Alternatives:** a single device-level verdict.
- **Why:** research showed PQ verification usually fits; what blocks migration is an immutable, classical link (mask ROM, write-once eFuse, non-updatable bootloader). See [motivation.md](motivation.md).

## ADR-002 Reports carry project-specific evidence
- **Decision:** every report includes facts read from the user's artifacts (scheme, key size, signature blocks, PQ blocks, header sizes, OTA overhead) with file line or byte offset. Generic platform facts appear only in clearly separated, cited sections.
- **Alternatives:** generic per-platform advice.
- **Why:** generic advice adds nothing over a blog post.

## ADR-003 Scaling rules for benchmark numbers
- **Decision:** cycle counts may be clock-scaled only to a profile that lists the benchmark's core family in `cycle_compatible_core_families` (with a written justification). Across core families, verify time and code size are `unknown`. Verify stack from a portable C implementation may be carried across ISAs as a `scaled_estimate` with factor 1.0 and the formula shown. Any unknown gating metric makes the result `unknown`.
- **Alternatives:** cross-ISA scaling factors; refusing all estimates.
- **Why:** no citable cross-ISA factor exists; stack is dominated by algorithm buffers while cycles and code size are not.

## ADR-004 Output vocabulary and MCP trust boundary
- **Decision:** `pass` means only "the cited numbers fit the stated resource budgets". Output never claims a device is secure, safe or compliant, and every report has a fixed "What this does not check" section. The MCP server is read-only and confined to `--root`.
- **Alternatives:** a single risk score; unrestricted file access.
- **Why:** misleading output is the main harm a security analysis tool can do.

## ADR-005 Fit budgets
- **Decision:** RAM (verify stack + public key + signature) always gates, against the chip's physical SRAM by default (labelled as an upper bound). Verify time always gates, against a 1000 ms policy default. Code size gates only when the caller supplies a budget; scheme-only code sizes can prove `fail` but never `pass`. Every budget reports its origin (`profile`, `policy_default` or `caller`).
- **Alternatives:** invented per-chip budgets; percentage-of-SRAM heuristics.
- **Why:** physical SRAM is a cited fact; a time budget is a product policy and is labelled as one.

## ADR-006 Provenance kinds and implementation selection
- **Decision:** `published` numbers are copied verbatim from a third-party source; `measured` numbers come from the pq-embed hardware harness via `ingest`; `scaled_estimate` is computed at query time with its formula and never stored. Implementations are tagged portable or ISA-specific and are never mixed: the engine evaluates each one, picks the fastest that passes, otherwise the one with the most known gating metrics, and lists the rest as alternatives.
- **Alternatives:** treating third-party benchmarks as measured; averaging sources.
- **Why:** users must be able to tell their own hardware numbers from someone else's.

## ADR-007 Risk model
- **Decision:** end of life = deployment year + lifetime. Defaults: classical signatures deprecated after 2030 and disallowed after 2035 (NIST IR 8547 initial public draft), both configurable. `low` if a PQ signature is already present or the device retires by 2030; `medium` if it retires by 2035; `high` if later and the verifying link can be updated; `critical` if later and it cannot.
- **Alternatives:** CVSS-style numeric scores; CNSA 2.0 dates (source could not be retrieved).
- **Why:** simple, explainable, every input visible in the report.

## ADR-008 Hybrid candidate
- **Decision:** for the ECDSA-P256 + ML-DSA-65 hybrid, sizes and time add and stack is the maximum. Unknown components keep the total unknown, but the known ML-DSA part can still prove `fail` as a lower bound. On ESP, the deployed hybrid is esp-pqc's ML-DSA block plus the device's existing Secure Boot V2 scheme.
- **Alternatives:** assume ECDSA cost is negligible; drop the hybrid.
- **Why:** "negligible" would be a guess.

## ADR-009 Offline, embedded dataset with overlays
- **Decision:** benchmark and profile data are embedded in the binary; `--data-dir` / `PQ_EMBED_DATA_DIR` adds overlay files, which is where `ingest` writes measurements. No network access at runtime.
- **Alternatives:** downloading data; a separate data package.
- **Why:** one binary that works offline and in CI; user measurements never modify shipped data.

## ADR-010 Hand-written JSON Schemas
- **Decision:** tool and data schemas are hand-written files in `schemas/`, embedded verbatim in SPEC.md and served verbatim by the MCP server; tests keep all three identical and check that Rust types serialise to them.
- **Alternatives:** schemas derived from Rust types with schemars.
- **Why:** the specification, the MCP advertisement and the validator stay identical by construction.

## ADR-011 axum for the HTTP listener
- **Decision:** the MCP server uses `axum` (default features off) only to bind rmcp's streamable HTTP tower service.
- **Alternatives:** hyper-util directly; stdio only.
- **Why:** rmcp provides the transport but not a listener; axum is the smallest well-maintained option.

## ADR-012 MCP tools implemented without macros
- **Decision:** `ServerHandler::list_tools` and `call_tool` are implemented directly, loading schemas from `schemas/tools`. Tool errors are returned as `isError` results; file parsing runs on a blocking thread pool, with at most four concurrent calls.
- **Alternatives:** rmcp `#[tool]` macros.
- **Why:** guarantees the advertised schemas equal the specification.

## ADR-013 Root-relative paths in MCP output
- **Decision:** evidence paths returned over MCP are rewritten relative to the server root.
- **Why:** avoids exposing host directory layout to remote clients.

## ADR-014 Fuzzing strategy
- **Decision:** every parser has a cargo-fuzz target run in Linux CI, seeded with the signed fixtures; property tests (proptest) check the same parsers never panic in the normal test run on all platforms.
- **Alternatives:** fuzzing only on developer machines.
- **Why:** cargo-fuzz needs nightly and sanitizer support that is unreliable on Windows; property tests keep the no-panic guarantee everywhere.
