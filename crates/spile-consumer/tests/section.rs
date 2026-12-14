//! spile used as another product would read its policy: the product parses its own TOML file once,
//! hands spile the network section unchanged, reads what is left as its own, and gives the secrets'
//! values from wherever it keeps them.

use spile::{Error, Host, Secret};
use spile_toml::Error as SectionError;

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
    let section = spile_toml::take(&mut policy).unwrap();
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
        let mut policy: toml::Table = toml::from_str(text).unwrap();
        spile_toml::take(&mut policy).unwrap_err()
    };
    assert_eq!(
        refuse("hosts = [\"not a host\"]"),
        SectionError::Rule(Error::BadHost("not a host".into()))
    );
    assert!(matches!(refuse("hosts = 3"), SectionError::Syntax(_)));
    let missing = spile_toml::parse("[[secrets]]\nname = \"OTHER\"\nhosts = []\n")
        .unwrap()
        .into_rules(vec![]);
    assert_eq!(
        missing,
        Err(Error::SecretMissing {
            name: "OTHER".into()
        })
    );
}
