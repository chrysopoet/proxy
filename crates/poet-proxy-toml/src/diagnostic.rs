//! Editor diagnostics. Only known field names and numeric indexes leave this module.
use super::{parse, Error, SectionInput, KEYS};
use poet_proxy::{Host, HostRule, NetworkSection};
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

fn at(reason: Reason, path: impl Into<String>) -> Diagnostic {
    Diagnostic {
        reason,
        path: path.into(),
        span: None,
    }
}

/// Read a standalone section with field diagnostics. See [`parse`] for the format.
pub fn parse_detailed(text: &str) -> Result<NetworkSection, Diagnostic> {
    parse(text).map_err(|error| {
        let fallback = toml::from_str::<super::Section>(text)
            .err()
            .and_then(|e| e.span());
        let mut fault = match text.parse::<Table>() {
            Ok(table) => locate(&table, &error),
            Err(_) => at(Reason::Syntax, "$"),
        };
        fault.span = source_span(text, &fault.path).or(fallback);
        fault
    })
}

fn source_span(text: &str, path: &str) -> Option<Range<usize>> {
    let doc = toml_edit::ImDocument::parse(text).ok()?;
    let mut item = doc.as_item();
    for step in path.split(['.', '[']) {
        item = match step.strip_suffix(']') {
            Some(index) => item.get(index.parse::<usize>().ok()?)?,
            None => item.get(step)?,
        };
    }
    item.span()
}

/// Extract only a valid section. On any failure the entire caller table stays unchanged.
/// Use [`super::split`] when the caller must inspect remaining keys even on failure.
pub fn take(policy: &mut Table) -> Result<NetworkSection, Diagnostic> {
    let candidate = KEYS
        .iter()
        .filter_map(|&key| policy.get(key).map(|v| (key.to_owned(), v.clone())))
        .collect();
    let section = SectionInput(candidate)
        .validate()
        .map_err(|error| locate(policy, &error))?;
    for key in KEYS {
        policy.remove(key);
    }
    Ok(section)
}

// The parser owns acceptance and refusal order. Locate its refusal only on the error path.
fn locate(table: &Table, error: &Error) -> Diagnostic {
    let secrets = table.get("secrets").and_then(Value::as_array);
    if matches!(error, Error::Syntax(_)) {
        if let Some(value) = table.get("hosts") {
            if let Some(fault) = strings(value, "hosts") {
                return fault;
            }
        }
        if table.contains_key("secrets") && secrets.is_none() {
            return at(Reason::Type, "secrets");
        }
        for (i, entry) in secrets.into_iter().flatten().enumerate() {
            let path = format!("secrets[{i}]");
            let Some(fields) = entry.as_table() else {
                return at(Reason::Type, path);
            };
            for key in ["name", "hosts"] {
                let field = format!("{path}.{key}");
                let Some(value) = fields.get(key) else {
                    return at(Reason::Missing, field);
                };
                if key == "name" {
                    if !value.is_str() {
                        return at(Reason::Type, field);
                    }
                } else if let Some(fault) = strings(value, &field) {
                    return fault;
                }
            }
            if fields.len() > 2 {
                return at(Reason::Unknown, path);
            }
        }
        return at(Reason::Unknown, "$");
    }
    for (i, value) in table
        .get("hosts")
        .and_then(Value::as_array)
        .into_iter()
        .flatten()
        .enumerate()
    {
        if value.as_str().is_some_and(|s| HostRule::new(s).is_err()) {
            return at(Reason::Host, format!("hosts[{i}]"));
        }
    }
    for (i, entry) in secrets.into_iter().flatten().enumerate() {
        let name = entry["name"].as_str().unwrap_or_default();
        if matches!(error,Error::Rule(poet_proxy::Error::BadSecretName(bad)) if bad==name) {
            return at(Reason::Name, format!("secrets[{i}].name"));
        }
        for (j, value) in entry["hosts"].as_array().into_iter().flatten().enumerate() {
            let path = format!("secrets[{i}].hosts[{j}]");
            let Ok(bound) = Host::new(value.as_str().unwrap_or_default()) else {
                return at(Reason::Host, path);
            };
            if matches!(error,Error::Rule(poet_proxy::Error::BindingOutsideHosts{secret,host}) if secret==name && host==bound.as_str())
            {
                return at(Reason::OutsideHosts, path);
            }
        }
    }
    at(Reason::Syntax, "$")
}

fn strings(value: &Value, path: &str) -> Option<Diagnostic> {
    let Some(items) = value.as_array() else {
        return Some(at(Reason::Type, path));
    };
    items
        .iter()
        .position(|v| !v.is_str())
        .map(|i| at(Reason::Type, format!("{path}[{i}]")))
}
