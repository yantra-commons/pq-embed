//! Profile invariants.
#![allow(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

use pq_embed_core::data::{Dataset, parse_profile};
use std::path::Path;

#[test]
fn all_five_profiles_load() {
    let ds = Dataset::embedded().unwrap();
    let mut ids: Vec<&str> = ds.profiles.iter().map(|p| p.id.as_str()).collect();
    ids.sort();
    assert_eq!(
        ids,
        ["esp32-c6", "esp32-h2", "esp32-s3", "rp2040", "stm32l4r5"]
    );
}

#[test]
fn numeric_fields_are_cited_and_quotes_contain_the_number() {
    let ds = Dataset::embedded().unwrap();
    for p in &ds.profiles {
        let mhz = (p.max_clock_hz / 1_000_000).to_string();
        let clock_fact = p.facts.iter().find(|f| f.field == "max_clock_hz").unwrap();
        assert!(
            clock_fact.quote.contains(&mhz),
            "{}: clock quote lacks {mhz}",
            p.id
        );
        let kb = (p.sram_bytes / 1024).to_string();
        let sram_fact = p.facts.iter().find(|f| f.field == "sram_bytes").unwrap();
        assert!(
            sram_fact.quote.contains(&kb),
            "{}: sram quote lacks {kb}",
            p.id
        );
        if let Some(flash) = p.flash_bytes {
            let mb = (flash / (1024 * 1024)).to_string();
            let f = p.facts.iter().find(|f| f.field == "flash_bytes").unwrap();
            assert!(f.quote.contains(&mb), "{}: flash quote lacks {mb}", p.id);
        }
    }
}

#[test]
fn quotes_are_present_in_research_notes() {
    // Every quote must appear verbatim in docs/research/external.md, where its fetch is logged.
    let notes = std::fs::read_to_string(
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../docs/research/external.md"),
    )
    .unwrap();
    let ds = Dataset::embedded().unwrap();
    for p in &ds.profiles {
        for f in &p.facts {
            assert!(
                notes.contains(&f.quote),
                "{}: quote {:?} not logged in external.md",
                p.id,
                f.quote
            );
        }
    }
}

#[test]
fn rejects_uncited_field() {
    let mut v: serde_json::Value =
        serde_json::from_str(include_str!("../../../data/profiles/rp2040.json")).unwrap();
    v["facts"]
        .as_array_mut()
        .unwrap()
        .retain(|f| f["field"] != "sram_bytes");
    assert!(parse_profile("t.json", &v.to_string()).is_err());
}

#[test]
fn rejects_unjustified_scaling_family() {
    let mut v: serde_json::Value =
        serde_json::from_str(include_str!("../../../data/profiles/rp2040.json")).unwrap();
    v["cycle_compatible_core_families"] = serde_json::json!(["cortex-m4"]);
    v.as_object_mut().unwrap().remove("notes");
    assert!(parse_profile("t.json", &v.to_string()).is_err());
}
