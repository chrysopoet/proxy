//! The section's schema is part of poet-proxy's interface, so a change to it shows in review: it must
//! match the stored document.

#[test]
fn the_schema_matches_its_snapshot() {
    let stored = include_str!("snapshots/schema.json");
    let now = serde_json::to_string_pretty(&poet_proxy_toml::schema()).unwrap();
    assert_eq!(
        now.trim_end(),
        stored.trim_end(),
        "the schema changed: review it, then store it in tests/snapshots/schema.json"
    );
}
