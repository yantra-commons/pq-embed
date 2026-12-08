# Contributing to pq-embed

Thanks for helping. The most valuable contributions right now are **hardware measurements**, **chip profiles** and **readers for more boot chains**.

## Ground rules

1. **No invented numbers.** Every value in `data/` needs a source URL pinned to a commit or document version, and the exact line or table. Measurements need a link to the raw log.
2. **`unknown` is a valid answer.** Do not add scaling factors or defaults to make a result look better. See [docs/decisions.md](docs/decisions.md) ADR-003 and ADR-005.
3. **No cryptography in this repository.** pq-embed analyses; it never signs or verifies. The harness only calls existing libraries.
4. **Parsers must not panic.** Use the bounds-checked reader in `crates/core/src/detect/bytes.rs`, add corruption tests and a property test, and add a fuzz target for any new parser.

## Workflow

1. Open an issue for anything larger than a small fix, so we can agree on the approach.
2. Fork, branch, and make focused commits with clear messages.
3. Run `scripts/check.sh` (format, clippy with warnings as errors, tests, generated-doc checks).
4. Open a pull request describing what changed and how you verified it.

## Contributing a measurement

Follow [docs/hardware-measurements.md](docs/hardware-measurements.md), run `pq-embed ingest --check`, publish the raw serial log somewhere stable (a gist or CI artifact), then open a pull request adding the entries to `data/benchmarks/measured.json` with that URL as `source.url`. Use the "New measurement" issue template if you would rather send the log for us to ingest.

## Adding a chip profile

Add `data/profiles/<id>.json`. Each of `core`, `max_clock_hz`, `sram_bytes` and `flash_bytes` (if not null) needs a verbatim datasheet quote and URL; add the quote to `docs/research/external.md`. Tests check that the numbers appear in the quotes.

## Development setup

See [docs/development.md](docs/development.md).

By contributing you agree that your contributions are licensed under the Apache License 2.0.
