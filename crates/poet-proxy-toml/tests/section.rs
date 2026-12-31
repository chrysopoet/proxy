//! The network section read from TOML: what it accepts, what it refuses and with which error, and
//! how `take` leaves the caller's keys.

use poet_proxy::{Host, HostRule, NetworkSection, Secret};
use poet_proxy_toml::{parse, take, Error};

const FULL: &str = r#"
hosts = ["crates.io", "static.crates.io", "*.github.com", "*"]

[[secrets]]
name = "CRATES_TOKEN"
hosts = ["crates.io"]

[[secrets]]
name = "UNUSED"
hosts = []
"#;

fn texts(section: &NetworkSection) -> Vec<String> {
    section.hosts().iter().map(HostRule::text).collect()
}

/// The text with its first `hosts` line, the section's own, in place of the one in [`FULL`].
fn with_hosts(line: &str) -> String {
    FULL.replacen(
        "hosts = [\"crates.io\", \"static.crates.io\", \"*.github.com\", \"*\"]",
        line,
        1,
    )
}

/// The text with the first secret bound to `line`'s hosts.
fn with_binding(line: &str) -> String {
    FULL.replacen("hosts = [\"crates.io\"]", line, 1)
}

fn rule(text: &str) -> Option<poet_proxy::Error> {
    match parse(text) {
        Err(Error::Rule(error)) => Some(error),
        _ => None,
    }
}

#[test]
fn a_full_section_is_read_in_order_and_means_what_it_says() {
    let section = parse(FULL).unwrap();
    assert_eq!(
        texts(&section),
        ["crates.io", "static.crates.io", "*.github.com", "*"]
    );
    let names: Vec<&str> = section.bindings().iter().map(|b| b.name.as_str()).collect();
    assert_eq!(names, ["CRATES_TOKEN", "UNUSED"]);
    assert_eq!(
        section.bindings()[0].hosts,
        [Host::new("crates.io").unwrap()]
    );
    let rules = section
        .into_rules(vec![
            Secret::new("CRATES_TOKEN", "v").unwrap(),
            Secret::new("UNUSED", "w").unwrap(),
        ])
        .unwrap();
    assert_eq!(
        rules
            .allowing(&Host::new("api.github.com").unwrap())
            .as_deref(),
        Some("*.github.com")
    );
}

#[test]
fn an_empty_section_allows_nothing() {
    assert_eq!(parse("").unwrap(), NetworkSection::default());
    assert_eq!(
        take(&mut toml::Table::new()).unwrap(),
        NetworkSection::default()
    );
}

#[test]
fn hosts_are_compared_without_case() {
    let section = parse(
        "hosts = [\"Crates.IO\", \"*.GitHub.com\"]\n[[secrets]]\nname = \"T\"\nhosts = [\"CRATES.io\"]\n",
    )
    .unwrap();
    assert_eq!(texts(&section), ["crates.io", "*.github.com"]);
}

#[test]
fn a_host_entry_is_a_name_a_suffix_pattern_or_any_host_and_nothing_else() {
    for bad in [
        "api.*.com",
        "*x.com",
        "*.*.example",
        "foo.*",
        "**",
        "",
        "a b",
        "-a.example",
        "a..b",
        "é.example",
    ] {
        assert_eq!(
            rule(&with_hosts(&format!("hosts = [\"crates.io\", \"{bad}\"]"))),
            Some(poet_proxy::Error::BadHost(bad.into())),
            "{bad:?}"
        );
    }
}

#[test]
fn a_secret_is_bound_to_names_only() {
    for bad in ["*.crates.io", "*", "a b"] {
        assert_eq!(
            rule(&with_binding(&format!("hosts = [\"{bad}\"]"))),
            Some(poet_proxy::Error::BadHost(bad.into())),
            "{bad:?}"
        );
    }
}

#[test]
fn a_secret_bound_to_a_host_that_is_not_allowed_is_refused() {
    // A pattern in `hosts` allows the host, but a secret goes only to a name entry.
    for hosts in [
        "hosts = [\"crates.io\"]",
        "hosts = [\"*.example\"]",
        "hosts = [\"*\"]",
    ] {
        let text = format!(
            "{hosts}\n[[secrets]]\nname = \"CRATES_TOKEN\"\nhosts = [\"elsewhere.example\"]\n"
        );
        assert_eq!(
            rule(&text),
            Some(poet_proxy::Error::BindingOutsideHosts {
                secret: "CRATES_TOKEN".into(),
                host: "elsewhere.example".into()
            }),
            "{hosts}"
        );
    }
}

#[test]
fn a_bad_secret_name_is_refused() {
    for bad in ["bad-name", "", "a b"] {
        let text = FULL.replacen("CRATES_TOKEN", bad, 1);
        assert_eq!(
            rule(&text),
            Some(poet_proxy::Error::BadSecretName(bad.into())),
            "{bad:?}"
        );
    }
}

#[test]
fn a_value_of_the_wrong_shape_is_a_syntax_error_that_says_where() {
    for (text, place) in [
        ("hosts = \"crates.io\"", "hosts"),
        ("hosts = [7]", "hosts"),
        ("secrets = [\"TOKEN\"]", "secrets"),
        ("[[secrets]]\nname = \"T\"", "hosts"),
        ("[[secrets]]\nhosts = []", "name"),
        (
            "[[secrets]]\nname = \"T\"\nhosts = []\nvalue = \"x\"",
            "value",
        ),
        ("[[secrets]]\nname = 4\nhosts = []", "name"),
        ("surprise = true", "surprise"),
        ("hosts = [", "line 1"),
    ] {
        match parse(text) {
            Err(Error::Syntax(detail)) => assert!(detail.contains(place), "{text}: {detail}"),
            other => panic!("{text}: {other:?}"),
        }
    }
}

#[test]
fn a_rule_is_checked_only_once_the_shape_is_right() {
    // A bad host entry and a secret without hosts: the shape is reported.
    assert!(matches!(
        parse("hosts = [\"a b\"]\n[[secrets]]\nname = \"T\"\n"),
        Err(Error::Syntax(_))
    ));
}

#[test]
fn take_reads_the_sections_keys_and_leaves_the_callers() {
    let mut policy: toml::Table = toml::from_str(&format!(
        "memory_mib = 512\nports = [\"127.0.0.1:5432\"]\n{FULL}\n[[grants]]\nhost = \"~/v\"\n"
    ))
    .unwrap();
    let section = take(&mut policy).unwrap();
    assert_eq!(section, parse(FULL).unwrap());
    let mut left: Vec<&str> = policy.keys().map(String::as_str).collect();
    left.sort();
    assert_eq!(left, ["grants", "memory_mib", "ports"]);
}

#[test]
fn take_preserves_the_policy_on_refusal_and_split_partitions_it() {
    let mut policy: toml::Table =
        toml::from_str("cpus = 2\nhosts = [\"a b\"]\nsecrets = 3\n").unwrap();
    let original = policy.clone();
    assert!(take(&mut policy).is_err());
    assert_eq!(policy, original);
    let (policy, network) = poet_proxy_toml::split(policy);
    assert!(network.validate().is_err());
    assert_eq!(policy.keys().collect::<Vec<_>>(), ["cpus"]);
}

#[test]
fn take_gives_the_same_answer_as_parse() {
    for text in [
        FULL,
        "hosts = [\"a b\"]",
        "hosts = 1",
        "[[secrets]]\nname = \"bad-name\"\nhosts = []",
        "[[secrets]]\nname = \"T\"\nhosts = [\"x.example\"]",
    ] {
        let table: toml::Table = toml::from_str(text).unwrap();
        assert_eq!(take(&mut table.clone()).is_ok(), parse(text).is_ok());
        let (_, network) = poet_proxy_toml::split(table);
        match (network.validate(), parse(text)) {
            (Ok(a), Ok(b)) => assert_eq!(a, b),
            (Err(Error::Rule(a)), Err(Error::Rule(b))) => assert_eq!(a, b),
            (Err(Error::Syntax(_)), Err(Error::Syntax(_))) => {}
            other => panic!("{text}: {other:?}"),
        }
    }
}

#[test]
fn a_rule_error_keeps_the_cores_error_as_its_source() {
    let error = parse("hosts = [\"a b\"]").unwrap_err();
    let source = std::error::Error::source(&error).unwrap();
    assert_eq!(
        source.to_string(),
        poet_proxy::Error::BadHost("a b".into()).to_string()
    );
}
