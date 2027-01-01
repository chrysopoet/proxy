//! `poet-proxy`'s network section in TOML. The section is two keys of a policy:
//!
//! ```toml
//! hosts = ["crates.io", "*.github.com"]   # a name, `*.name` for every host under name, or `*`
//!
//! [[secrets]]
//! name = "CRATES_TOKEN"                   # letters, digits and _
//! hosts = ["crates.io"]                   # names that `hosts` allows; its value is not here
//! ```
//!
//! Both keys may be left out, and the section then allows nothing. A policy that holds other keys of
//! its caller's is parsed once, by the caller, and [`take`] removes the section's keys from it and
//! reads them, so the caller passes the section on unchanged and reads only what is left. A file
//! that is the section alone is read by [`parse`]. Either gives the core's
//! [`poet_proxy::NetworkSection`], whose [`into_rules`](poet_proxy::NetworkSection::into_rules) take the secrets'
//! values:
//!
//! ```
//! let mut policy: toml::Table = toml::from_str(
//!     "memory = 512\nhosts = [\"crates.io\"]\n[[secrets]]\nname = \"TOKEN\"\nhosts = [\"crates.io\"]\n",
//! )?;
//! let section = poet_proxy_toml::take(&mut policy)?;
//! assert_eq!(policy.keys().collect::<Vec<_>>(), ["memory"]);
//! let rules = section.into_rules(vec![poet_proxy::Secret::new("TOKEN", "value")?])?;
//! assert!(rules.allowing(&poet_proxy::Host::new("crates.io")?).is_some());
//! # Ok::<(), Box<dyn std::error::Error>>(())
//! ```
//!
//! [`schema`] describes the section as JSON Schema.

// Every public item is documented: a product that depends on poet-proxy reads this API in rustdoc.
#![warn(missing_docs)]

use std::fmt;

mod diagnostic;
mod lines;
mod preview;
pub use diagnostic::{parse_detailed, take, Diagnostic, Reason};
pub use lines::{binding_lines, hosts_line};
pub use preview::{preview, Effect, Match};

use poet_proxy::{Host, HostRule, NetworkSection, SecretBinding};
use serde::Deserialize;

/// The keys of a policy that are the network section.
const KEYS: [&str; 2] = ["hosts", "secrets"];

/// Why a network section could not be read. A caller decides on the variant, never on the text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// Not TOML of the section's shape: a syntax error, a value of the wrong kind, a secret without
    /// `name` or `hosts`, or a key the section does not have. The text says where.
    Syntax(String),
    /// TOML of the section's shape that breaks one of its rules: a host entry, a secret's name, or a
    /// secret bound to a host that `hosts` does not name, as the core's error.
    Rule(poet_proxy::Error),
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::Syntax(detail) => write!(f, "the network section is not valid: {detail}"),
            Error::Rule(error) => write!(f, "the network section is not valid: {error}"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Error::Syntax(_) => None,
            Error::Rule(error) => Some(error),
        }
    }
}

impl From<poet_proxy::Error> for Error {
    fn from(error: poet_proxy::Error) -> Error {
        Error::Rule(error)
    }
}

/// The section as it is written. Every key is optional, and an unknown key is refused.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Section {
    #[serde(default)]
    hosts: Vec<String>,
    #[serde(default)]
    secrets: Vec<SecretEntry>,
}

/// A secret, and the hosts it may be sent to, as it is written. Its value is not in the policy.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SecretEntry {
    name: String,
    hosts: Vec<String>,
}

impl Section {
    /// The checked section. The host entries are checked first, in order, then each secret's hosts,
    /// then what [`NetworkSection::new`] checks: the secrets' names, and that each is bound to names
    /// of `hosts`.
    fn check(self) -> Result<NetworkSection, Error> {
        let hosts = self
            .hosts
            .iter()
            .map(|text| HostRule::new(text))
            .collect::<Result<Vec<_>, _>>()?;
        let mut bindings = Vec::with_capacity(self.secrets.len());
        for entry in self.secrets {
            let hosts = entry
                .hosts
                .iter()
                .map(|name| Host::new(name))
                .collect::<Result<Vec<_>, _>>()?;
            bindings.push(SecretBinding {
                name: entry.name,
                hosts,
            });
        }
        Ok(NetworkSection::new(hosts, bindings)?)
    }
}

/// The network keys from an owned policy, awaiting validation.
pub struct SectionInput(toml::Table);

impl SectionInput {
    /// Decode the section and apply the core rules.
    pub fn validate(self) -> Result<NetworkSection, Error> {
        let section: Section = toml::Value::Table(self.0)
            .try_into()
            .map_err(|error: toml::de::Error| Error::Syntax(error.to_string()))?;
        section.check()
    }
}

/// Partition an owned policy without validating either part. A caller may check its
/// own settings before calling [`SectionInput::validate`]. For in-place editing use [`take`].
pub fn split(mut policy: toml::Table) -> (toml::Table, SectionInput) {
    let mut section = toml::Table::new();
    for key in KEYS {
        if let Some(value) = policy.remove(key) {
            section.insert(key.to_string(), value);
        }
    }
    (policy, SectionInput(section))
}

/// Reads a file that is the network section alone: any key but `hosts` and `secrets` is
/// [`Error::Syntax`], with the line and column it was found at.
pub fn parse(text: &str) -> Result<NetworkSection, Error> {
    let section: Section =
        toml::from_str(text).map_err(|error| Error::Syntax(error.to_string()))?;
    section.check()
}

/// A command result with no request paths, headers or secret values.
pub fn report(exit: u8, decisions: &[poet_proxy::Decision]) -> serde_json::Value {
    let rows: Vec<_> = decisions
        .iter()
        .map(|d| {
            serde_json::json!({
                "host": d.host, "port": d.port, "allowed": d.allowed,
                "allowed_by": d.allowed_by, "address": d.address, "substitutions": d.substitutions
            })
        })
        .collect();
    serde_json::json!({"exit":exit, "decisions":rows})
}

/// A command failure result with no secret values.
pub fn report_error(exit: u8, error: &str) -> serde_json::Value {
    serde_json::json!({"exit": exit, "error": error, "decisions": []})
}

/// The JSON Schema (draft 2020-12) of the network section, as a file of its own. A caller whose
/// policy holds the section among its own keys puts the two `properties`, `hosts` and `secrets`,
/// into its own schema. It states every rule [`parse`] checks but one, which a schema cannot: a
/// secret's hosts must be names that `hosts` holds.
pub fn schema() -> serde_json::Value {
    // A label: letters, digits and `-`, not starting or ending with `-`, 63 characters at most.
    const LABEL: &str = "[A-Za-z0-9]([A-Za-z0-9-]{0,61}[A-Za-z0-9])?";
    let name = format!("{LABEL}(\\.{LABEL})*");
    // A host name, as `poet_proxy::Host::new` takes it: labels joined by dots, 253 characters at most.
    let host = serde_json::json!({
        "type": "string",
        "maxLength": 253,
        "pattern": format!("^{name}$")
    });
    serde_json::json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "poet-proxy network section (TOML)",
        "type": "object",
        "additionalProperties": false,
        "properties": {
            "hosts": {
                "type": "array",
                "default": [],
                "description": "The hosts a program may reach, and nothing else: a host name, compared without case; a pattern *.name, which allows every host under name at any depth but not name itself; or *, which allows every host and is the user's risk to take. Private and special addresses are refused whatever the list says.",
                "items": {
                    "anyOf": [
                        host,
                        {"type": "string", "maxLength": 255, "pattern": format!("^\\*\\.{name}$")},
                        {"const": "*"}
                    ]
                }
            },
            "secrets": {
                "type": "array",
                "default": [],
                "description": "Secrets, each with the hosts its value may be sent to. The value is not in the policy: the caller gives it.",
                "items": {
                    "type": "object",
                    "required": ["name", "hosts"],
                    "additionalProperties": false,
                    "properties": {
                        "name": {"type": "string", "pattern": "^[A-Za-z0-9_]+$", "description": "The secret's name: letters, digits and _. A program holds a placeholder made from it."},
                        "hosts": {"type": "array", "items": host, "description": "Host names, each one that hosts names exactly; not a pattern and not *."}
                    }
                }
            }
        }
    })
}
