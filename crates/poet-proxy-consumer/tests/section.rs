//! poet-proxy used as another product would read its policy: the product parses its own TOML file once,
//! hands poet-proxy the network section unchanged, reads what is left as its own, and gives the secrets'
//! values from wherever it keeps them.

use poet_proxy::{Error, Host, Secret};
use poet_proxy_toml::Error as SectionError;

#[test]
fn an_editor_can_repair_a_policy_in_place() {
    let text = "hosts=['a']\n[[secrets]]\nname='PRIVATE'\nhosts=['a',42]";
    let mut policy: toml::Table = toml::from_str(text).unwrap();
    policy.insert("memory".into(), 512.into());
    let before = policy.clone();
    let error = poet_proxy_toml::take(&mut policy).unwrap_err();
    assert_eq!(before, policy);
    assert_eq!(error.path, "secrets[0].hosts[1]");
    assert_eq!(error.reason, poet_proxy_toml::Reason::Type);
    assert_eq!(error.span, None);
    assert!(!format!("{error} {error:?}").contains("PRIVATE"));
    let standalone = poet_proxy_toml::parse_detailed(text).unwrap_err();
    assert_eq!(error.path, standalone.path);
    assert_eq!(&text[standalone.span.unwrap()], "42");
    policy["secrets"][0]["hosts"][1] = "b".into();
    let before = policy.clone();
    let outside = poet_proxy_toml::take(&mut policy).unwrap_err();
    assert_eq!(before, policy);
    assert_eq!(outside.reason, poet_proxy_toml::Reason::OutsideHosts);
    assert_eq!(outside.path, error.path);
    policy["secrets"][0]["hosts"][1] = "a".into();
    poet_proxy_toml::take(&mut policy).unwrap();
    assert_eq!(policy.len(), 1);
    assert_eq!(policy["memory"].as_integer(), Some(512));
    assert_eq!(
        poet_proxy_toml::take(&mut policy),
        poet_proxy_toml::parse_detailed("")
    );
}

const POLICY: &str = r#"
memory_mib = 512
hosts = ["api.example.com", "*.github.com"]

[[secrets]]
name = "TOKEN"
hosts = ["api.example.com"]
"#;

/// The product's own secret store: a value for `TOKEN` only.
fn value(name: &str) -> Option<Vec<u8>> {
    (name == "TOKEN").then(|| b"real-value".to_vec())
}

#[test]
fn a_product_passes_the_section_on_and_keeps_its_own_keys() {
    let mut policy: toml::Table = toml::from_str(POLICY).unwrap();
    let section = poet_proxy_toml::take(&mut policy).unwrap();
    assert_eq!(
        policy.keys().collect::<Vec<_>>(),
        ["memory_mib"],
        "the product's own keys are left"
    );
    let secrets = section
        .bindings()
        .iter()
        .map(|binding| Secret::new(&binding.name, value(&binding.name).unwrap()).unwrap())
        .collect();
    let rules = section.into_rules(secrets).unwrap();
    let decision = rules.decide(&Host::new("raw.github.com").unwrap(), 80, "/a");
    assert_eq!(decision.allowed_by.as_deref(), Some("*.github.com"));
    assert!(
        !rules
            .decide(&Host::new("crates.io").unwrap(), 80, "/")
            .allowed
    );
}

#[test]
fn a_product_decides_on_the_errors_identity() {
    let refuse = |text: &str| {
        let policy = toml::from_str(text).unwrap();
        let (_, network) = poet_proxy_toml::split(policy);
        network.validate().unwrap_err()
    };
    assert_eq!(
        refuse("hosts = [\"not a host\"]"),
        SectionError::Rule(Error::BadHost("not a host".into()))
    );
    assert!(matches!(refuse("hosts = 3"), SectionError::Syntax(_)));
    let missing = poet_proxy_toml::parse("[[secrets]]\nname = \"OTHER\"\nhosts = []\n")
        .unwrap()
        .into_rules(vec![]);
    assert_eq!(
        missing,
        Err(Error::SecretMissing {
            name: "OTHER".into()
        })
    );
}
