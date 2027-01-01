//! Host names and host matching rules (`Host`, `HostRule`).

use std::fmt;

use crate::Error;

/// The longest host name the rules accept.
const MAX_HOST: usize = 253;

/// A host a confined program may reach: lowercase, without a port.
#[derive(Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Host(String);

/// Byte class table for host validation:
/// 0 = invalid, 1 = lower/digit, 2 = upper, 3 = hyphen, 4 = dot.
const HOST_BYTE_CLASS: [u8; 256] = {
    let mut t = [0u8; 256];
    let mut i = b'a' as usize;
    while i <= b'z' as usize {
        t[i] = 1;
        i += 1;
    }
    let mut i = b'0' as usize;
    while i <= b'9' as usize {
        t[i] = 1;
        i += 1;
    }
    let mut i = b'A' as usize;
    while i <= b'Z' as usize {
        t[i] = 2;
        i += 1;
    }
    t[b'-' as usize] = 3;
    t[b'.' as usize] = 4;
    t
};

/// Validate a host name in one table-driven pass, returning `Some(has_uppercase)` if valid.
fn validate_host_bytes(bytes: &[u8]) -> Option<bool> {
    if bytes.is_empty() || bytes.len() > MAX_HOST {
        return None;
    }
    let mut label_len = 0usize;
    let mut has_upper = false;
    let mut prev_class = 0u8;
    for &b in bytes {
        let cls = HOST_BYTE_CLASS[b as usize];
        match cls {
            1 => {
                label_len += 1;
                if label_len > 63 {
                    return None;
                }
            }
            2 => {
                has_upper = true;
                label_len += 1;
                if label_len > 63 {
                    return None;
                }
            }
            3 => {
                if label_len == 0 {
                    return None;
                }
                label_len += 1;
                if label_len > 63 {
                    return None;
                }
            }
            4 => {
                if label_len == 0 || prev_class == 3 {
                    return None;
                }
                label_len = 0;
            }
            _ => return None,
        }
        prev_class = cls;
    }
    if label_len == 0 || prev_class == 3 {
        return None;
    }
    Some(has_upper)
}

impl Host {
    /// Checks and makes a host name: letters, digits, `-` and `.`, and labels that are not empty and
    /// do not start or end with `-`. A name is compared without case.
    pub fn new(name: &str) -> Result<Host, Error> {
        match validate_host_bytes(name.as_bytes()) {
            Some(false) => Ok(Host(name.to_owned())),
            Some(true) => Ok(Host(name.to_ascii_lowercase())),
            None => Err(Error::BadHost(name.to_string())),
        }
    }

    /// The host of a `Host` header value, which may carry a port. `None` when it is not a host the
    /// rules know, such as an IPv6 literal.
    pub fn from_header(value: &str) -> Option<Host> {
        let value = value.trim();
        let name = match value.rsplit_once(':') {
            Some((name, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                name
            }
            _ => value,
        };
        match validate_host_bytes(name.as_bytes())? {
            false => Some(Host(name.to_owned())),
            true => Some(Host(name.to_ascii_lowercase())),
        }
    }

    /// The host name.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for Host {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Host({})", self.0)
    }
}

/// A host entry of the policy: a name, which allows that host only, or a suffix pattern
/// `*.name`, which allows every host under `name` at any depth, but not `name` itself.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HostRule {
    /// A host name, allowed exactly.
    Name(Host),
    /// A suffix: the host name after `*.`. Matches whole labels only.
    Suffix(Host),
    /// Every host, written as `*`. The user takes the risk of granting it.
    Any,
}

impl HostRule {
    /// Checks and makes an entry: a name as [`Host::new`] takes it, or `*.` followed by one.
    pub fn new(text: &str) -> Result<HostRule, Error> {
        let bad = || Error::BadHost(text.to_string());
        if text == "*" {
            return Ok(HostRule::Any);
        }
        match text.strip_prefix("*.") {
            Some(rest) => Host::new(rest).map(HostRule::Suffix).map_err(|_| bad()),
            None => Host::new(text).map(HostRule::Name).map_err(|_| bad()),
        }
    }

    /// Whether `host` is allowed by this entry.
    pub fn matches(&self, host: &Host) -> bool {
        match self {
            HostRule::Name(name) => name == host,
            HostRule::Any => true,
            HostRule::Suffix(suffix) => {
                let (host, suffix) = (host.as_str(), suffix.as_str());
                host.len() > suffix.len()
                    && host.ends_with(suffix)
                    && host.as_bytes()[host.len() - suffix.len() - 1] == b'.'
            }
        }
    }

    /// The entry as the policy writes it: `api.example.com`, or `*.example.com`.
    pub fn text(&self) -> String {
        match self {
            HostRule::Name(name) => name.as_str().to_string(),
            HostRule::Suffix(suffix) => format!("*.{}", suffix.as_str()),
            HostRule::Any => "*".to_string(),
        }
    }

    /// Whether the entry is a name rather than a pattern.
    pub fn is_name(&self) -> bool {
        matches!(self, HostRule::Name(_))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn host(name: &str) -> Host {
        Host::new(name).unwrap()
    }

    #[test]
    fn host_names_are_checked_and_compared_without_case() {
        assert_eq!(host("API.Example.com").as_str(), "api.example.com");
        for bad in [
            "",
            "a..b",
            "-a.b",
            "a-.b",
            "a b",
            "a/b",
            "é.com",
            &"a".repeat(254),
        ] {
            assert!(Host::new(bad).is_err(), "{bad:?} is a host");
        }
    }

    #[test]
    fn a_header_host_may_carry_a_port() {
        assert_eq!(
            Host::from_header("API.example:8443").unwrap().as_str(),
            "api.example"
        );
        assert_eq!(
            Host::from_header(" api.example ").unwrap().as_str(),
            "api.example"
        );
        assert!(Host::from_header("[::1]:80").is_none());
        assert!(Host::from_header("").is_none());
    }

    #[test]
    fn a_pattern_allows_every_host_under_it_at_any_depth_and_not_the_bare_suffix() {
        let rule = HostRule::new("*.github.com").unwrap();
        assert!(rule.matches(&host("api.github.com")));
        assert!(rule.matches(&host("a.b.github.com")));
        assert!(!rule.matches(&host("github.com")));
        assert!(!rule.matches(&host("evilgithub.com")));
        assert!(!rule.matches(&host("github.com.evil.example")));
        assert_eq!(rule.text(), "*.github.com");
        assert!(!rule.is_name());
    }

    #[test]
    fn a_name_allows_only_itself() {
        let rule = HostRule::new("api.github.com").unwrap();
        assert!(rule.matches(&host("API.github.com")));
        assert!(!rule.matches(&host("a.api.github.com")));
        assert!(rule.is_name());
    }

    #[test]
    fn an_entry_is_a_name_or_a_pattern_and_nothing_else() {
        for good in ["api.example", "*.example", "a-b.example.com", "*"] {
            assert!(HostRule::new(good).is_ok(), "{good} is an entry");
        }
        for bad in [
            "*.",
            "*.*.example",
            "api.*.com",
            "*x.com",
            "foo.*",
            "**",
            "*.*",
            "* ",
            "*.example.",
            "**.example",
            "",
            "192.168.1.1/24",
        ] {
            assert!(
                matches!(
                    HostRule::new(bad),
                    Err(Error::BadHost(name)) if name == bad
                ),
                "{bad:?} is refused as a bad host"
            );
        }
    }

    #[test]
    fn host_validation_enforces_exact_label_and_length_boundaries() {
        let label63 = "a".repeat(63);
        let label64 = "a".repeat(64);
        assert!(Host::new(&label63).is_ok());
        assert!(Host::new(&label64).is_err());
        let host253 = format!(
            "{}.{}.{}.{}",
            "a".repeat(63),
            "b".repeat(63),
            "c".repeat(63),
            "d".repeat(61)
        );
        assert_eq!(host253.len(), 253);
        assert!(Host::new(&host253).is_ok());
        assert!(Host::new(&format!("{host253}e")).is_err());
        assert!(Host::from_header("a.b.example:443").is_some());
        assert!(Host::from_header("a.b.example:").is_none());
    }
}
