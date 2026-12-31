//! Property and fuzz tests of the network section's parser. The seed and the number of cases are
//! fixed, so every run checks the same inputs.
//!
//! The schema states every rule of the section but one, which a schema cannot: a secret's hosts are
//! names that `hosts` holds. So a section the schema accepts is accepted by `parse` exactly when its
//! secrets are bound to such names, and a section the schema refuses is refused by `parse`.

use poet_proxy::{HostRule, NetworkSection};
use poet_proxy_toml::{parse, schema, take, Error};
use proptest::prelude::*;
use proptest::test_runner::{Config, RngSeed};
use serde_json::{json, Map, Value};

fn config(cases: u32) -> Config {
    Config {
        cases,
        rng_seed: RngSeed::Fixed(0x7370_696c_6521),
        failure_persistence: None,
        ..Config::default()
    }
}

/// A name of 253 characters, the longest a host may have, and one of 254.
fn longest() -> (String, String) {
    let label = "a".repeat(63);
    let name = format!("{label}.{label}.{label}.{}", "b".repeat(61));
    assert_eq!(name.len(), 253);
    let over = format!("{name}c");
    (name, over)
}

/// Host names, valid and not.
fn names() -> Vec<Value> {
    let (name, over) = longest();
    vec![
        json!("crates.io"),
        json!("Crates.IO"),
        json!("a-b.example"),
        json!("x"),
        json!(format!("{}.example", "a".repeat(63))),
        json!(name),
        json!(over),
        json!(format!("{}.example", "a".repeat(64))),
        json!("-bad.example"),
        json!("bad-.example"),
        json!("bad..example"),
        json!(""),
        json!("bad host"),
        json!("bad_host.example"),
        json!("é.example"),
        json!(7),
    ]
}

/// Host entries, valid and not: the names, patterns made from them, `*`, and near misses.
fn entries() -> Vec<Value> {
    let mut entries = names();
    let (name, over) = longest();
    for value in [
        "*",
        "*.crates.io",
        "*.Example.COM",
        "**",
        "*x.com",
        "*.*.example",
        "foo.*",
        "api.*.com",
        "*.",
        "*.-a",
    ] {
        entries.push(json!(value));
    }
    entries.push(json!(format!("*.{name}")));
    entries.push(json!(format!("*.{over}")));
    entries
}

/// A section near the schema: each key with valid and invalid values, or left out, and sometimes a
/// key the section does not have.
fn section() -> impl Strategy<Value = Value> {
    let hosts = prop_oneof![
        1 => Just(None),
        1 => Just(Some(json!("crates.io"))),
        8 => prop::collection::vec(
            prop_oneof![
                3 => proptest::sample::select(vec![json!("crates.io"), json!("a-b.example"), json!("*.github.com"), json!("*")]),
                2 => proptest::sample::select(entries()),
            ],
            0..4,
        )
        .prop_map(|entries| Some(Value::Array(entries))),
    ];
    let name = prop_oneof![
        6 => proptest::sample::select(vec![json!("TOKEN"), json!("T_2"), json!("x")]),
        1 => proptest::sample::select(vec![json!("bad-name"), json!(""), json!("a b"), json!(4)]),
    ];
    let secret = (
        prop::option::weighted(0.95, name),
        prop::option::weighted(
            0.95,
            prop::collection::vec(
                prop_oneof![
                    4 => proptest::sample::select(vec![json!("crates.io"), json!("CRATES.io"), json!("a-b.example")]),
                    1 => proptest::sample::select(names()),
                ],
                0..3,
            ),
        ),
        prop::bool::weighted(0.05),
    )
        .prop_map(|(name, hosts, extra)| {
            let mut secret = Map::new();
            if let Some(name) = name {
                secret.insert("name".into(), name);
            }
            if let Some(hosts) = hosts {
                secret.insert("hosts".into(), Value::Array(hosts));
            }
            if extra {
                secret.insert("value".into(), json!("x"));
            }
            Value::Object(secret)
        });
    let secrets = prop_oneof![
        2 => Just(None),
        1 => Just(Some(json!("TOKEN"))),
        4 => prop::collection::vec(secret, 0..3).prop_map(|s| Some(Value::Array(s))),
    ];
    (hosts, secrets, prop::bool::weighted(0.05)).prop_map(|(hosts, secrets, extra)| {
        let mut section = Map::new();
        for (key, value) in [("hosts", hosts), ("secrets", secrets)] {
            if let Some(value) = value {
                section.insert(key.into(), value);
            }
        }
        if extra {
            section.insert("extra".into(), json!(1));
        }
        Value::Object(section)
    })
}

/// The section as TOML text.
fn toml_text(section: &Value) -> String {
    let table: toml::Table = serde_json::from_value(section.clone()).expect("a TOML table");
    toml::to_string(&table).expect("TOML text")
}

/// Whether every secret of a section the schema accepts is bound to names that `hosts` holds,
/// compared without case.
fn bound_inside(section: &Value) -> bool {
    let lower = |v: &Value| v.as_str().unwrap().to_ascii_lowercase();
    let hosts: Vec<String> = section["hosts"]
        .as_array()
        .map(|a| a.iter().map(lower).collect())
        .unwrap_or_default();
    section["secrets"]
        .as_array()
        .map(|secrets| {
            secrets.iter().all(|secret| {
                secret["hosts"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .all(|host| hosts.contains(&lower(host)))
            })
        })
        .unwrap_or(true)
}

proptest! {
    #![proptest_config(config(4096))]

    #[test]
    fn the_schema_and_the_parser_accept_and_refuse_the_same_sections(section in section()) {
        let validator = jsonschema::validator_for(&schema()).unwrap();
        let text = toml_text(&section);
        let by_schema = validator.is_valid(&section);
        match parse(&text) {
            Ok(read) => {
                prop_assert!(by_schema && bound_inside(&section), "{text}");
                // Each entry reads back as itself.
                for rule in read.hosts() {
                    prop_assert_eq!(HostRule::new(&rule.text()), Ok(rule.clone()));
                }
            }
            Err(Error::Rule(poet_proxy::Error::BindingOutsideHosts { .. })) if by_schema => {
                prop_assert!(!bound_inside(&section), "{text}");
            }
            Err(error) => prop_assert!(!by_schema, "{text}: {error:?}"),
        }
    }

    #[test]
    fn take_answers_as_parse_does_for_the_sections_keys(section in section()) {
        let mut policy: toml::Table = serde_json::from_value(section.clone()).unwrap();
        policy.insert("memory_mib".into(), toml::Value::Integer(512));
        let mut own = section.clone();
        own.as_object_mut().unwrap().remove("extra");
        let text = toml_text(&own);
        let valid = jsonschema::validator_for(&schema()).unwrap().is_valid(&own) && bound_inside(&own);
        let mut candidate = policy.clone();
        let atomic = take(&mut candidate);
        prop_assert_eq!(valid, atomic.is_ok());
        prop_assert_eq!(valid, poet_proxy_toml::parse_detailed(&text).is_ok());
        if !valid {
            prop_assert_eq!(&candidate,&policy);
        }
        let (policy, network) = poet_proxy_toml::split(policy);
        match (network.validate(), parse(&text)) {
            (Ok(a), Ok(b)) => {
                prop_assert_eq!(&a, &b);
                prop_assert_eq!(atomic, Ok(a));
                prop_assert_eq!(candidate, policy.clone());
            }
            (Err(Error::Rule(a)), Err(Error::Rule(b))) => prop_assert_eq!(a, b),
            (Err(Error::Syntax(_)), Err(Error::Syntax(_))) => {}
            other => prop_assert!(false, "{text}: {other:?}"),
        }
        prop_assert!(!policy.contains_key("hosts") && !policy.contains_key("secrets"));
        prop_assert!(policy.contains_key("memory_mib"));
    }
}

#[test]
fn published_defaults_generate_a_valid_empty_policy() {
    let document = schema();
    let mut policy = toml::Table::new();
    for (key, field) in document["properties"].as_object().unwrap() {
        let value = serde_json::from_value(field["default"].clone()).unwrap();
        policy.insert(key.clone(), value);
    }
    let text = toml::to_string(&policy).unwrap();
    assert_eq!(parse(&text).unwrap(), poet_proxy::NetworkSection::default());
    assert_eq!(
        take(&mut policy).unwrap(),
        poet_proxy::NetworkSection::default()
    );
    assert!(policy.is_empty());
}

/// A valid section whose text the fuzz tests cut and change.
const SEED: &str = "hosts = [\"crates.io\", \"*.github.com\", \"*\"]\n\n[[secrets]]\nname = \"TOKEN\"\nhosts = [\"crates.io\"]\n";

/// Pieces a change may put into the text.
const PIECES: &[&str] = &[
    "\"", "[", "]", "[[", "]]", "=", ",", "\n", "*", "*.", ".", "-", "#", "hosts", "secrets",
    "name", "{", "}", "'''", "\\u0000", "é", "1e9", "true", " ",
];

/// One change to a text: a byte replaced, a range removed, a piece put in, or a range repeated.
#[derive(Debug, Clone)]
enum Change {
    Byte(usize, u8),
    Remove(usize, usize),
    Insert(usize, usize),
    Repeat(usize, usize),
}

fn apply(text: &[u8], changes: &[Change]) -> Vec<u8> {
    let mut out = text.to_vec();
    for change in changes {
        let len = out.len().max(1);
        match *change {
            Change::Byte(at, byte) => {
                if !out.is_empty() {
                    out[at % len] = byte;
                }
            }
            Change::Remove(at, n) => {
                let start = (at % len).min(out.len());
                let end = (start + n % 16).min(out.len());
                out.drain(start..end);
            }
            Change::Insert(at, piece) => {
                let at = (at % len).min(out.len());
                let piece = PIECES[piece % PIECES.len()].as_bytes();
                out.splice(at..at, piece.iter().copied());
            }
            Change::Repeat(at, n) => {
                let start = (at % len).min(out.len());
                let end = (start + n % 32).min(out.len());
                let copy = out[start..end].to_vec();
                out.splice(end..end, copy);
            }
        }
    }
    out
}

fn change() -> impl Strategy<Value = Change> {
    prop_oneof![
        (any::<usize>(), any::<u8>()).prop_map(|(a, b)| Change::Byte(a, b)),
        (any::<usize>(), any::<usize>()).prop_map(|(a, n)| Change::Remove(a, n)),
        (any::<usize>(), any::<usize>()).prop_map(|(a, p)| Change::Insert(a, p)),
        (any::<usize>(), any::<usize>()).prop_map(|(a, n)| Change::Repeat(a, n)),
    ]
}

/// What a section that was read must hold: it is a section the core would make again.
fn holds(section: &NetworkSection) -> Result<(), TestCaseError> {
    let again = NetworkSection::new(section.hosts().to_vec(), section.bindings().to_vec());
    prop_assert_eq!(again.as_ref(), Ok(section));
    Ok(())
}

proptest! {
    #![proptest_config(config(20_000))]

    /// A changed section never panics the parser, and what it accepts is a section the core makes.
    #[test]
    fn a_changed_section_never_panics_the_parser(changes in prop::collection::vec(change(), 1..6)) {
        let bytes = apply(SEED.as_bytes(), &changes);
        let text = String::from_utf8_lossy(&bytes);
        if let Ok(section) = parse(&text) {
            holds(&section)?;
        }
        if let Ok(mut table) = toml::from_str::<toml::Table>(&text) {
            if let Ok(section) = take(&mut table) {
                holds(&section)?;
            }
        }
    }

    /// Any bytes never panic the parser.
    #[test]
    fn any_bytes_never_panic_the_parser(bytes in prop::collection::vec(any::<u8>(), 0..256)) {
        let text = String::from_utf8_lossy(&bytes);
        if let Ok(section) = parse(&text) {
            holds(&section)?;
        }
    }
}
