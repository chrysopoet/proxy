//! Editor diagnostics. Only known field names and numeric indexes leave this module.
use super::KEYS;
use poet_proxy::{Host, HostRule, NetworkSection, SecretBinding};
use serde::de::{Deserialize, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};
use std::{fmt, ops::Range};
use toml::{Table, Value};

/// A machine-readable refusal without any policy values.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Reason {
    /// Invalid TOML.
    Syntax,
    /// Unexpected value type.
    Type,
    /// Required field absent.
    Missing,
    /// Unrecognized field in this object.
    Unknown,
    /// Invalid host or host rule.
    Host,
    /// Invalid secret name.
    Name,
    /// No exact host rule for this binding.
    OutsideHosts,
}

/// A safe location for a policy editor.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Diagnostic {
    /// Which check failed.
    pub reason: Reason,
    /// Zero-based field path, or `$` for the whole section.
    pub path: String,
    /// Byte range in the original text if available. Parsed tables have no spans.
    pub span: Option<Range<usize>>,
}

impl fmt::Display for Diagnostic {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.path, self.reason)
    }
}
impl std::error::Error for Diagnostic {}

fn at(reason: Reason, path: impl Into<String>, span: Option<Range<usize>>) -> Diagnostic {
    Diagnostic {
        reason,
        path: path.into(),
        span,
    }
}

struct Entry {
    key: String,
    key_span: Option<Range<usize>>,
    value: Node,
}

struct Node {
    kind: NodeKind,
    span: Option<Range<usize>>,
}

enum NodeKind {
    String(String),
    Array(Vec<Node>),
    Table(Vec<Entry>),
    Other,
}

impl Node {
    fn spanned(spanned: toml::Spanned<Node>) -> Self {
        let span = Some(spanned.span());
        Node {
            kind: spanned.into_inner().kind,
            span,
        }
    }

    fn from_toml(value: &Value) -> Self {
        let kind = match value {
            Value::String(s) => NodeKind::String(s.clone()),
            Value::Array(items) => NodeKind::Array(items.iter().map(Node::from_toml).collect()),
            Value::Table(table) => NodeKind::Table(
                table
                    .iter()
                    .map(|(key, value)| Entry {
                        key: key.clone(),
                        key_span: None,
                        value: Node::from_toml(value),
                    })
                    .collect(),
            ),
            _ => NodeKind::Other,
        };
        Node { kind, span: None }
    }
}

struct RawTable(Vec<Entry>);

impl<'de> Deserialize<'de> for RawTable {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct TableVisitor;
        impl<'de> Visitor<'de> for TableVisitor {
            type Value = RawTable;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TOML table")
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(key) = map.next_key::<toml::Spanned<String>>()? {
                    let value = Node::spanned(map.next_value::<toml::Spanned<Node>>()?);
                    let key_span = Some(key.span());
                    entries.push(Entry {
                        key: key.into_inner(),
                        key_span,
                        value,
                    });
                }
                Ok(RawTable(entries))
            }
        }
        deserializer.deserialize_map(TableVisitor)
    }
}

impl<'de> Deserialize<'de> for Node {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct ValueVisitor;
        impl<'de> Visitor<'de> for ValueVisitor {
            type Value = Node;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a TOML value")
            }
            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Node {
                    kind: NodeKind::String(v.to_owned()),
                    span: None,
                })
            }
            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(Node {
                    kind: NodeKind::String(v),
                    span: None,
                })
            }
            fn visit_bool<E>(self, _: bool) -> Result<Self::Value, E> {
                Ok(Node {
                    kind: NodeKind::Other,
                    span: None,
                })
            }
            fn visit_i64<E>(self, _: i64) -> Result<Self::Value, E> {
                Ok(Node {
                    kind: NodeKind::Other,
                    span: None,
                })
            }
            fn visit_u64<E>(self, _: u64) -> Result<Self::Value, E> {
                Ok(Node {
                    kind: NodeKind::Other,
                    span: None,
                })
            }
            fn visit_f64<E>(self, _: f64) -> Result<Self::Value, E> {
                Ok(Node {
                    kind: NodeKind::Other,
                    span: None,
                })
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Self::Value, A::Error> {
                let mut items = Vec::new();
                while let Some(item) = seq.next_element::<toml::Spanned<Node>>()? {
                    items.push(Node::spanned(item));
                }
                Ok(Node {
                    kind: NodeKind::Array(items),
                    span: None,
                })
            }
            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Self::Value, A::Error> {
                let mut entries = Vec::new();
                while let Some(key) = map.next_key::<String>()? {
                    // `toml` 0.8 emits TOML datetimes as a single-entry map with this magic key.
                    if entries.is_empty() && key == "$__toml_private_datetime" {
                        let _: IgnoredAny = map.next_value()?;
                        while map.next_entry::<IgnoredAny, IgnoredAny>()?.is_some() {}
                        return Ok(Node {
                            kind: NodeKind::Other,
                            span: None,
                        });
                    }
                    let value = Node::spanned(map.next_value::<toml::Spanned<Node>>()?);
                    entries.push(Entry {
                        key,
                        key_span: None,
                        value,
                    });
                }
                Ok(Node {
                    kind: NodeKind::Table(entries),
                    span: None,
                })
            }
        }
        deserializer.deserialize_any(ValueVisitor)
    }
}

/// Read a standalone section with field diagnostics in a single TOML parse. See [`super::parse`]
/// for the format.
pub fn parse_detailed(text: &str) -> Result<NetworkSection, Diagnostic> {
    let raw: RawTable =
        toml::from_str(text).map_err(|error| at(Reason::Syntax, "$", error.span()))?;
    validate_entries(&raw.0, false)
}

/// Extract only a valid section. On any failure the entire caller table stays unchanged.
/// Use [`super::split`] when the caller must inspect remaining keys even on failure.
pub fn take(policy: &mut Table) -> Result<NetworkSection, Diagnostic> {
    let entries: Vec<Entry> = KEYS
        .iter()
        .filter_map(|&key| {
            policy.get(key).map(|value| Entry {
                key: key.to_owned(),
                key_span: None,
                value: Node::from_toml(value),
            })
        })
        .collect();
    let section = validate_entries(&entries, true)?;
    for key in KEYS {
        policy.remove(key);
    }
    Ok(section)
}

fn find<'a>(entries: &'a [Entry], key: &str) -> Option<&'a Entry> {
    entries.iter().find(|entry| entry.key == key)
}

type SpannedStr<'a> = (&'a str, Option<Range<usize>>);

fn extract_strings<'a>(node: &'a Node, path: &str) -> Result<Vec<SpannedStr<'a>>, Diagnostic> {
    let NodeKind::Array(items) = &node.kind else {
        return Err(at(Reason::Type, path, node.span.clone()));
    };
    let mut out = Vec::with_capacity(items.len());
    for (i, item) in items.iter().enumerate() {
        let NodeKind::String(text) = &item.kind else {
            return Err(at(Reason::Type, format!("{path}[{i}]"), item.span.clone()));
        };
        out.push((text.as_str(), item.span.clone()));
    }
    Ok(out)
}

fn validate_entries(
    entries: &[Entry],
    allow_unknown_top_level: bool,
) -> Result<NetworkSection, Diagnostic> {
    let host_nodes = match find(entries, "hosts") {
        None => Vec::new(),
        Some(entry) => extract_strings(&entry.value, "hosts")?,
    };

    struct ParsedSecret<'a> {
        name: &'a str,
        name_span: Option<Range<usize>>,
        hosts: Vec<SpannedStr<'a>>,
    }

    let mut secret_nodes = Vec::new();
    if let Some(entry) = find(entries, "secrets") {
        let NodeKind::Array(items) = &entry.value.kind else {
            return Err(at(Reason::Type, "secrets", entry.value.span.clone()));
        };
        for (i, item) in items.iter().enumerate() {
            let path = format!("secrets[{i}]");
            let NodeKind::Table(fields) = &item.kind else {
                return Err(at(Reason::Type, path, item.span.clone()));
            };
            let name_field = format!("{path}.name");
            let Some(name_entry) = find(fields, "name") else {
                return Err(at(Reason::Missing, name_field, item.span.clone()));
            };
            let NodeKind::String(name) = &name_entry.value.kind else {
                return Err(at(Reason::Type, name_field, name_entry.value.span.clone()));
            };
            let hosts_field = format!("{path}.hosts");
            let Some(hosts_entry) = find(fields, "hosts") else {
                return Err(at(Reason::Missing, hosts_field, item.span.clone()));
            };
            let hosts = extract_strings(&hosts_entry.value, &hosts_field)?;
            if fields.len() > 2 {
                return Err(at(Reason::Unknown, path, item.span.clone()));
            }
            secret_nodes.push(ParsedSecret {
                name,
                name_span: name_entry.value.span.clone(),
                hosts,
            });
        }
    }

    if !allow_unknown_top_level {
        if let Some(unknown) = entries.iter().find(|e| !KEYS.contains(&e.key.as_str())) {
            return Err(at(Reason::Unknown, "$", unknown.key_span.clone()));
        }
    }

    let mut hosts = Vec::with_capacity(host_nodes.len());
    for (i, (text, span)) in host_nodes.into_iter().enumerate() {
        let rule =
            HostRule::new(text).map_err(|_| at(Reason::Host, format!("hosts[{i}]"), span))?;
        hosts.push(rule);
    }

    let mut bindings = Vec::with_capacity(secret_nodes.len());
    for (i, secret) in secret_nodes.iter().enumerate() {
        let mut bound = Vec::with_capacity(secret.hosts.len());
        for (j, (text, span)) in secret.hosts.iter().enumerate() {
            let host = Host::new(text).map_err(|_| {
                at(
                    Reason::Host,
                    format!("secrets[{i}].hosts[{j}]"),
                    span.clone(),
                )
            })?;
            bound.push(host);
        }
        bindings.push(SecretBinding {
            name: secret.name.to_owned(),
            hosts: bound,
        });
    }

    NetworkSection::new(hosts, bindings).map_err(|err| match err {
        poet_proxy::Error::BadSecretName(bad) => {
            for (i, secret) in secret_nodes.iter().enumerate() {
                if secret.name == bad {
                    return at(
                        Reason::Name,
                        format!("secrets[{i}].name"),
                        secret.name_span.clone(),
                    );
                }
            }
            at(Reason::Name, "$", None)
        }
        poet_proxy::Error::BindingOutsideHosts { secret, host } => {
            for (i, s) in secret_nodes.iter().enumerate() {
                if s.name != secret {
                    continue;
                }
                for (j, (h, span)) in s.hosts.iter().enumerate() {
                    if Host::new(h).is_ok_and(|parsed| parsed.as_str() == host) {
                        return at(
                            Reason::OutsideHosts,
                            format!("secrets[{i}].hosts[{j}]"),
                            span.clone(),
                        );
                    }
                }
            }
            at(Reason::OutsideHosts, "$", None)
        }
        _ => at(Reason::Syntax, "$", None),
    })
}
