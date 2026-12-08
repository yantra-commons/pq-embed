//! Harness line format and ingest conversion.
//! The numbers below are SYNTHETIC and exist only to exercise parsing; nothing here is written
//! to data/.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pq_embed_core::data::{BenchmarkKind, Dataset, Metric};
use pq_embed_core::ingest::{IngestError, parse_lines, to_entries};

/// Exactly the printf format of harness/esp-idf-mldsa/main/harness.c, inside an IDF log.
const ESP_LOG: &str = "I (312) pq-embed-harness: start: 100 verifications per parameter set at 160 MHz\n\
{\"pq_embed_harness\":1,\"scheme\":\"ml-dsa-65\",\"implementation\":\"esp-pqc/liboqs\",\"chip\":\"ESP32-C6\",\"board\":null,\"clock_hz\":160000000,\"iterations\":100,\"verify_cycles_mean\":111,\"verify_cycles_min\":100,\"verify_cycles_max\":120,\"verify_stack_bytes\":222,\"verify_code_bytes\":null,\"toolchain\":\"ESP-IDF v6.0\",\"portable\":true}\n\
I (9999) pq-embed-harness: done\n";

#[test]
fn esp_harness_line_round_trips() {
    let recs = parse_lines(ESP_LOG).unwrap();
    assert_eq!(recs.len(), 1);
    let ds = Dataset::embedded().unwrap();
    let entries = to_entries(&ds, &recs, "https://example.invalid/log", None, "2026").unwrap();
    assert_eq!(entries.len(), 2);
    for e in &entries {
        assert_eq!(e.kind, BenchmarkKind::Measured);
        assert_eq!(e.platform.chip.as_deref(), Some("ESP32-C6"));
        assert_eq!(e.platform.core_family, "esp32c6-riscv");
        assert_eq!(e.platform.clock_hz, Some(160_000_000));
        assert!(
            e.id.starts_with("measured.esp32-c6.ml-dsa-65.esp-pqc-liboqs.160000000hz."),
            "{}",
            e.id
        );
    }
    assert!(
        entries
            .iter()
            .any(|e| e.metric == Metric::VerifyCycles && e.value == 111.0)
    );
    assert!(
        entries
            .iter()
            .any(|e| e.metric == Metric::VerifyStackBytes && e.value == 222.0)
    );
}

#[test]
fn ingest_rejects_bad_input() {
    assert!(matches!(
        parse_lines("no json here"),
        Err(IngestError::Invalid(_))
    ));
    let wrong_version = ESP_LOG.replace("\"pq_embed_harness\":1", "\"pq_embed_harness\":2");
    assert!(parse_lines(&wrong_version).is_err());
    let unknown_field = ESP_LOG.replace("\"portable\":true", "\"portable\":true,\"x\":1");
    assert!(parse_lines(&unknown_field).is_err());
    let zero_clock = ESP_LOG.replace("160000000", "0");
    assert!(parse_lines(&zero_clock).is_err());
    let ds = Dataset::embedded().unwrap();
    let unknown_chip = ESP_LOG.replace("ESP32-C6", "ESP32-Z9");
    let recs = parse_lines(&unknown_chip).unwrap();
    assert!(to_entries(&ds, &recs, "https://example.invalid/x", None, "2026").is_err());
    let recs = parse_lines(ESP_LOG).unwrap();
    assert!(to_entries(&ds, &recs, "not a url", None, "2026").is_err());
}
