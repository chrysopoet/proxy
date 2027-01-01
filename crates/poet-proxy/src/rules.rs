//! The network rules: the hosts a confined program may reach, the secrets bound to hosts, and what
//! each request decided. The rules are pure. An adapter that carries requests asks them, and carries
//! out their answer.

use std::fmt;
use std::net::{IpAddr, Ipv4Addr};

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

/// Whether an address is one a confined program may reach: not loopback, private, link-local,
/// unique local, shared (100.64/10), documentation, benchmark, multicast, unspecified or broadcast.
/// An IPv4-mapped IPv6 address is judged as its IPv4 address.
pub fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(v4) => is_public_v4(v4),
        IpAddr::V6(v6) => {
            if let Some(v4) = v6.to_ipv4_mapped() {
                return is_public_v4(v4);
            }
            let [a, b, c, d, e, f, g, h] = v6.segments();
            // An IPv4 address carried inside an IPv6 one is judged as that address: the NAT64 prefix
            // 64:ff9b::/96 carries it in the last 32 bits, and 6to4 (2002::/16) in the next 32.
            if [a, b, c, d, e, f] == [0x64, 0xff9b, 0, 0, 0, 0] {
                return is_public_v4(embedded(g, h));
            }
            if a == 0x2002 {
                return is_public_v4(embedded(b, c));
            }
            !(v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                // IPv4-compatible (::/96), deprecated, and not judged by the rules.
                || [a, b, c, d, e, f] == [0; 6]
                // Local-use NAT64 (64:ff9b:1::/48), Teredo and its prefixes (2001::/23), documentation
                // (2001:db8::/32, 3fff::/20), the discard prefix (100::/64).
                || [a, b, c] == [0x64, 0xff9b, 1]
                || (a == 0x2001 && b < 0x200)
                || (a == 0x2001 && b == 0x0db8)
                || (a == 0x3fff && b < 0x1000)
                || [a, b, c, d] == [0x100, 0, 0, 0]
                // Unique local (fc00::/7), link-local (fe80::/10), site-local (fec0::/10).
                || a & 0xfe00 == 0xfc00
                || a & 0xffc0 == 0xfe80
                || a & 0xffc0 == 0xfec0)
        }
    }
}

/// The IPv4 address written in two IPv6 segments.
fn embedded(high: u16, low: u16) -> Ipv4Addr {
    Ipv4Addr::new((high >> 8) as u8, high as u8, (low >> 8) as u8, low as u8)
}

/// Whether an IPv4 address is one a confined program may reach.
fn is_public_v4(v4: Ipv4Addr) -> bool {
    let [a, b, c, _] = v4.octets();
    !(v4.is_private()
        || v4.is_loopback()
        || v4.is_link_local()
        || v4.is_unspecified()
        || v4.is_broadcast()
        || v4.is_multicast()
        || v4.is_documentation()
        // This network (0/8), shared address space (100.64/10), benchmarking (198.18/15), IETF
        // protocol assignments (192.0.0/24), and reserved (240/4, which holds the broadcast address).
        || a == 0
        || (a == 100 && (b & 0xc0) == 64)
        || (a == 198 && (b & 0xfe) == 18)
        || (a == 192 && b == 0 && c == 0)
        || a >= 240)
}

/// The placeholder a confined program holds in place of the secret `name`: the caller's `prefix`,
/// then the name. It is the same on every run, and holds nothing of the value.
pub fn placeholder(prefix: &str, name: &str) -> String {
    format!("{prefix}{name}")
}

/// Checks a secret's name: letters, digits and `_`, at least one.
pub(crate) fn check_secret_name(name: &str) -> Result<(), Error> {
    if !name.is_empty() && name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
        Ok(())
    } else {
        Err(Error::BadSecretName(name.to_string()))
    }
}

/// A secret: a name the policy uses, and its real value. Its `Debug` never shows the value.
#[derive(Clone, PartialEq, Eq)]
pub struct Secret {
    name: String,
    value: Vec<u8>,
}

impl Secret {
    /// Makes a secret. The name is letters, digits and `_`; the value is not empty.
    pub fn new(name: &str, value: impl Into<Vec<u8>>) -> Result<Secret, Error> {
        let value = value.into();
        check_secret_name(name)?;
        if value.is_empty() {
            return Err(Error::SecretEmpty(name.to_string()));
        }
        Ok(Secret {
            name: name.to_string(),
            value,
        })
    }

    /// The name of the secret.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// The real value. Only the adapter that writes a request reads it.
    pub fn value(&self) -> &[u8] {
        &self.value
    }
}

impl fmt::Debug for Secret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Secret({}, <redacted>)", self.name)
    }
}

/// A secret, and the hosts it may be sent to.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SecretBinding {
    /// The name of the secret.
    pub name: String,
    /// The hosts it may be sent to. Other hosts never get its value.
    pub hosts: Vec<Host>,
}

/// What one request decided: the host and path (without the query), whether it was allowed, and how
/// many placeholders were replaced with real values. It holds no header and no value.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Decision {
    /// The host the request was for.
    pub host: String,
    /// The port: the `Host` header's, or 80 for plain HTTP; the port of a tunnel.
    pub port: u16,
    /// The entry of the policy that allowed the host, as written (`api.example.com`,
    /// `*.example.com`); `None` when it was refused.
    pub allowed_by: Option<String>,
    /// The address the relay connected to, or the private address it refused; `None`
    /// when the request never reached an address.
    pub address: Option<IpAddr>,
    /// The path of the request, without its query. Empty for a tunnel, which has no path.
    pub path: String,
    /// Whether the host is allowed.
    pub allowed: bool,
    /// How many placeholders were replaced in the request's `Authorization` header.
    pub substitutions: usize,
}

const INDEX_HOST_THRESHOLD: usize = 16;
const INDEX_BINDING_THRESHOLD: usize = 4;

#[derive(Clone)]
struct RulesIndex {
    exact_names: std::collections::HashSet<String>,
    suffix_order: std::collections::HashMap<String, usize>,
    has_any: bool,
    bound_by_host: std::collections::HashMap<String, Vec<usize>>,
}

/// The network rules of a confined program: which hosts it may reach, and which secrets go to which of them.
#[derive(Clone, Default)]
pub struct Rules {
    hosts: Vec<HostRule>,
    bindings: Vec<SecretBinding>,
    secrets: Vec<Secret>,
    index: Option<RulesIndex>,
}

impl PartialEq for Rules {
    fn eq(&self, other: &Self) -> bool {
        self.hosts == other.hosts
            && self.bindings == other.bindings
            && self.secrets == other.secrets
    }
}

impl Eq for Rules {}

impl fmt::Debug for Rules {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Rules")
            .field("hosts", &self.hosts)
            .field("bindings", &self.bindings)
            .field("secrets", &self.secrets)
            .finish()
    }
}

impl Rules {
    /// Resolve one exact binding for a trusted adapter, without placeholder expansion.
    pub fn bound_secret(&self, host: &Host, name: &str) -> Option<&Secret> {
        if let Some(index) = &self.index {
            let indices = index
                .bound_by_host
                .get(host.as_str())
                .map_or(&[][..], Vec::as_slice);
            return indices
                .iter()
                .copied()
                .map(|idx| &self.secrets[idx])
                .find(|s| s.name() == name);
        }
        self.bindings
            .iter()
            .find(|b| b.name == name && b.hosts.contains(host))?;
        self.secrets.iter().find(|s| s.name() == name)
    }

    /// Checks and makes the rules. Every bound secret must be given, and every host a secret is bound
    /// to must be an allowed host, so no secret can go to a host the rules do not allow.
    pub fn new(
        hosts: Vec<HostRule>,
        bindings: Vec<SecretBinding>,
        secrets: Vec<Secret>,
    ) -> Result<Rules, Error> {
        if hosts.len() <= INDEX_HOST_THRESHOLD && bindings.len() <= INDEX_BINDING_THRESHOLD {
            for binding in &bindings {
                if !secrets.iter().any(|secret| secret.name == binding.name) {
                    return Err(Error::SecretMissing {
                        name: binding.name.clone(),
                    });
                }
                for host in &binding.hosts {
                    if !hosts
                        .iter()
                        .any(|rule| matches!(rule, HostRule::Name(name) if name == host))
                    {
                        return Err(Error::BindingOutsideHosts {
                            secret: binding.name.clone(),
                            host: host.as_str().to_string(),
                        });
                    }
                }
            }
            return Ok(Rules {
                hosts,
                bindings,
                secrets,
                index: None,
            });
        }

        let mut exact_names = std::collections::HashSet::with_capacity(hosts.len());
        let mut suffix_order = std::collections::HashMap::new();
        let mut has_any = false;
        for (rule_idx, rule) in hosts.iter().enumerate() {
            match rule {
                HostRule::Name(h) => {
                    exact_names.insert(h.as_str().to_owned());
                }
                HostRule::Suffix(h) => {
                    suffix_order
                        .entry(h.as_str().to_owned())
                        .or_insert(rule_idx);
                }
                HostRule::Any => has_any = true,
            }
        }

        let mut bound_by_host: std::collections::HashMap<String, Vec<usize>> =
            std::collections::HashMap::with_capacity(bindings.len());
        for binding in &bindings {
            let Some(secret_idx) = secrets
                .iter()
                .position(|secret| secret.name == binding.name)
            else {
                return Err(Error::SecretMissing {
                    name: binding.name.clone(),
                });
            };
            for (pos, host) in binding.hosts.iter().enumerate() {
                if !exact_names.contains(host.as_str()) {
                    return Err(Error::BindingOutsideHosts {
                        secret: binding.name.clone(),
                        host: host.as_str().to_string(),
                    });
                }
                if !binding.hosts[..pos].contains(host) {
                    bound_by_host
                        .entry(host.as_str().to_owned())
                        .or_default()
                        .push(secret_idx);
                }
            }
        }

        Ok(Rules {
            hosts,
            bindings,
            secrets,
            index: Some(RulesIndex {
                exact_names,
                suffix_order,
                has_any,
                bound_by_host,
            }),
        })
    }

    /// The host entries the rules allow.
    pub fn hosts(&self) -> &[HostRule] {
        &self.hosts
    }

    /// The secret bindings: names and hosts, never values.
    pub fn bindings(&self) -> &[SecretBinding] {
        &self.bindings
    }

    /// The entry that allows `host`, as written: a name is preferred to a pattern. `None` when no
    /// entry allows it.
    pub fn allowing(&self, host: &Host) -> Option<String> {
        if let Some(index) = &self.index {
            let name = host.as_str();
            if index.exact_names.contains(name) {
                return Some(name.to_owned());
            }
            if !index.suffix_order.is_empty() {
                let bytes = name.as_bytes();
                let mut best: Option<(usize, &str)> = None;
                for (i, &b) in bytes.iter().enumerate() {
                    if b == b'.' {
                        let cand = &name[i + 1..];
                        if let Some(&order) = index.suffix_order.get(cand) {
                            if best.is_none_or(|(best_ord, _)| order < best_ord) {
                                best = Some((order, cand));
                            }
                        }
                    }
                }
                if let Some((_, suffix)) = best {
                    let mut out = String::with_capacity(suffix.len() + 2);
                    out.push_str("*.");
                    out.push_str(suffix);
                    return Some(out);
                }
            }
            if index.has_any {
                return Some("*".to_owned());
            }
            return None;
        }
        // Small policy fast path: zero extra index allocations.
        let mut best_suffix: Option<&Host> = None;
        let mut has_any = false;
        for rule in &self.hosts {
            match rule {
                HostRule::Name(name) if name == host => return Some(host.as_str().to_owned()),
                HostRule::Suffix(suffix) if best_suffix.is_none() && rule.matches(host) => {
                    best_suffix = Some(suffix);
                }
                HostRule::Any => has_any = true,
                _ => {}
            }
        }
        if let Some(suffix) = best_suffix {
            let s = suffix.as_str();
            let mut out = String::with_capacity(s.len() + 2);
            out.push_str("*.");
            out.push_str(s);
            return Some(out);
        }
        if has_any {
            return Some("*".to_owned());
        }
        None
    }

    fn is_allowed(&self, host: &Host) -> bool {
        if let Some(index) = &self.index {
            if index.has_any {
                return true;
            }
            let name = host.as_str();
            if index.exact_names.contains(name) {
                return true;
            }
            if !index.suffix_order.is_empty() {
                let bytes = name.as_bytes();
                for (i, &b) in bytes.iter().enumerate() {
                    if b == b'.' && index.suffix_order.contains_key(&name[i + 1..]) {
                        return true;
                    }
                }
            }
            return false;
        }
        self.hosts.iter().any(|rule| rule.matches(host))
    }

    fn is_bound_host(&self, host: &Host) -> bool {
        if self.bindings.is_empty() {
            return false;
        }
        if let Some(index) = &self.index {
            return index.bound_by_host.contains_key(host.as_str());
        }
        self.bindings
            .iter()
            .any(|binding| binding.hosts.contains(host))
    }

    /// The decision for a request to `host`, port `port`, for `path` (the query is not kept). The
    /// substitutions are counted by [`Rules::substitute`], which the adapter calls on the
    /// request it forwards.
    pub fn decide(&self, host: &Host, port: u16, path: &str) -> Decision {
        let allowed_by = self.allowing(host);
        let clean_path = match path.split_once('?') {
            Some((prefix, _)) => prefix,
            None => path,
        };
        Decision {
            host: host.as_str().to_string(),
            port,
            path: clean_path.to_owned(),
            allowed: allowed_by.is_some(),
            allowed_by,
            address: None,
            substitutions: 0,
        }
    }

    /// The verdict on a tunnel (`CONNECT`) to `host` and `port`. The first refusal that
    /// applies is the answer: a host not allowed, a port other than 443, or a host with a secret bound,
    /// which needs inspection that a tunnel does not have.
    pub fn tunnel(&self, host: &Host, port: u16) -> Tunnel {
        if !self.is_allowed(host) {
            return Tunnel::NotAllowed;
        }
        if port != TUNNEL_PORT {
            return Tunnel::PortRefused;
        }
        if self.is_bound_host(host) {
            return Tunnel::NeedsInspection;
        }
        Tunnel::Open
    }

    /// The decision for a tunnel: allowed exactly when [`Rules::tunnel`] says so. A tunnel has
    /// no path.
    pub fn tunnel_decision(&self, host: &Host, port: u16) -> Decision {
        let allowed_by = if port != TUNNEL_PORT || self.is_bound_host(host) {
            None
        } else {
            self.allowing(host)
        };
        Decision {
            host: host.as_str().to_string(),
            port,
            path: String::new(),
            allowed: allowed_by.is_some(),
            allowed_by,
            address: None,
            substitutions: 0,
        }
    }

    /// The body of the answer to a request to an address that is not public. No policy
    /// line can allow it, so the body has none.
    pub fn private_body(host: &Host) -> String {
        format!(
            "{{\"code\":\"egress_denied\",\"host\":\"{}\",\"policy_line\":null}}",
            host.as_str()
        )
    }

    /// The body of the answer to a tunnel to a port other than 443.
    pub fn port_refused_body(host: &Host, port: u16) -> String {
        format!(
            "{{\"code\":\"egress_denied\",\"host\":\"{}\",\"port\":{port}}}",
            host.as_str()
        )
    }

    /// The body of the answer to a tunnel to a host that has a secret bound to it.
    pub fn inspection_body(host: &Host) -> String {
        format!(
            "{{\"code\":\"inspection_required\",\"host\":\"{}\"}}",
            host.as_str()
        )
    }

    /// The body of the answer to a request that was refused: its code, the host, and the
    /// policy line that would allow it, or `null` when the host is allowed and a line cannot help.
    /// Host names need no escaping; the line's quotes are escaped.
    pub fn denied_body(&self, host: &Host) -> String {
        let line = if self.is_allowed(host) {
            "null".to_string()
        } else {
            format!(
                "\"{}\"",
                self.hosts_line(std::slice::from_ref(host))
                    .replace('"', "\\\"")
            )
        };
        format!(
            "{{\"code\":\"egress_denied\",\"host\":\"{}\",\"policy_line\":{line}}}",
            host.as_str()
        )
    }

    /// The policy's `hosts` line with `adding` added after the hosts it has, each once, as TOML
    ///: the line a user puts in place of theirs to allow those hosts.
    pub fn hosts_line(&self, adding: &[Host]) -> String {
        let mut hosts: Vec<String> = self.hosts.iter().map(HostRule::text).collect();
        for host in adding {
            if !hosts.iter().any(|text| text == host.as_str()) {
                hosts.push(host.as_str().to_string());
            }
        }
        let names: Vec<String> = hosts.iter().map(|text| format!("\"{text}\"")).collect();
        format!("hosts = [{}]", names.join(", "))
    }

    /// The hosts of refused `decisions` that the rules do not allow, each once, in order: the hosts
    /// a `hosts` line could allow. A refusal of an allowed host (a port, a mismatched header) is
    /// not one, and neither is a refusal of a private address, which no line can allow.
    pub fn refused_hosts(&self, decisions: &[Decision]) -> Vec<Host> {
        let mut hosts: Vec<Host> = Vec::new();
        let mut seen: std::collections::HashSet<Host> = std::collections::HashSet::new();
        for decision in decisions.iter().filter(|decision| {
            !decision.allowed && !decision.address.is_some_and(|address| !is_public(address))
        }) {
            if let Ok(host) = Host::new(&decision.host) {
                if !self.is_allowed(&host) && seen.insert(host.clone()) {
                    hosts.push(host);
                }
            }
        }
        hosts
    }

    /// The request head with each placeholder of a secret bound to `host` replaced by its real value,
    /// in the `Authorization` header only, and how many were replaced. A placeholder anywhere else, or
    /// for a host the secret is not bound to, is forwarded unchanged.
    pub fn substitute(&self, prefix: &str, host: &Host, head: &[u8]) -> (Vec<u8>, usize) {
        if self.bindings.is_empty() {
            return (head.to_vec(), 0);
        }
        let small_indices: Vec<usize>;
        let secret_indices: &[usize] = if let Some(index) = &self.index {
            match index.bound_by_host.get(host.as_str()) {
                Some(indices) => indices.as_slice(),
                None => return (head.to_vec(), 0),
            }
        } else {
            if !self.bindings.iter().any(|b| b.hosts.contains(host)) {
                return (head.to_vec(), 0);
            }
            small_indices = self
                .bindings
                .iter()
                .filter(|b| b.hosts.contains(host))
                .filter_map(|b| self.secrets.iter().position(|s| s.name == b.name))
                .collect();
            &small_indices
        };

        let mut out: Option<Vec<u8>> = None;
        let mut copied_until = 0usize;
        let mut count = 0usize;
        let mut needle = Vec::new();
        let mut offset = 0usize;
        while offset < head.len() {
            let line_end = match head[offset..].iter().position(|&b| b == b'\n') {
                Some(rel) => offset + rel + 1,
                None => head.len(),
            };
            let line = &head[offset..line_end];
            if line.len() >= 14
                && (line[0] | 0x20) == b'a'
                && line[..14].eq_ignore_ascii_case(b"authorization:")
            {
                let mut owned: Option<Vec<u8>> = None;
                for &idx in secret_indices {
                    let secret = &self.secrets[idx];
                    needle.clear();
                    needle.extend_from_slice(prefix.as_bytes());
                    needle.extend_from_slice(secret.name().as_bytes());
                    let cur: &[u8] = owned.as_deref().unwrap_or(line);
                    if let Some((replaced, n)) =
                        replace_all_if_present(cur, &needle, secret.value())
                    {
                        owned = Some(replaced);
                        count += n;
                    }
                }
                if let Some(replaced_line) = owned {
                    let buf = out.get_or_insert_with(|| Vec::with_capacity(head.len()));
                    buf.extend_from_slice(&head[copied_until..offset]);
                    buf.extend_from_slice(&replaced_line);
                    copied_until = line_end;
                }
            }
            offset = line_end;
        }
        match out {
            Some(mut buf) => {
                buf.extend_from_slice(&head[copied_until..]);
                (buf, count)
            }
            None => (head.to_vec(), 0),
        }
    }
}

fn replace_all_if_present(text: &[u8], from: &[u8], to: &[u8]) -> Option<(Vec<u8>, usize)> {
    let first = *from.first()?;
    if text.len() < from.len() {
        return None;
    }
    let first_match = find_subslice(text, from, first)?;
    let mut out = Vec::with_capacity(text.len());
    out.extend_from_slice(&text[..first_match]);
    out.extend_from_slice(to);
    let mut count = 1usize;
    let mut pos = first_match + from.len();
    while let Some(rel) = find_subslice(&text[pos..], from, first) {
        let m = pos + rel;
        out.extend_from_slice(&text[pos..m]);
        out.extend_from_slice(to);
        count += 1;
        pos = m + from.len();
    }
    out.extend_from_slice(&text[pos..]);
    Some((out, count))
}

fn find_subslice(haystack: &[u8], needle: &[u8], first: u8) -> Option<usize> {
    let nlen = needle.len();
    if haystack.len() < nlen {
        return None;
    }
    let limit = haystack.len() - nlen + 1;
    let mut i = 0;
    while i < limit {
        let rel = haystack[i..limit].iter().position(|&b| b == first)?;
        let pos = i + rel;
        if &haystack[pos..pos + nlen] == needle {
            return Some(pos);
        }
        i = pos + 1;
    }
    None
}

/// The port of a tunnel (`CONNECT`) that is allowed: HTTPS.
pub const TUNNEL_PORT: u16 = 443;

/// The port of a plain HTTP request: the one a request names, or this one. Another port is refused
///.
pub const PLAIN_PORT: u16 = 80;

/// The verdict on a tunnel.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tunnel {
    /// The tunnel may be opened.
    Open,
    /// The host is not allowed.
    NotAllowed,
    /// The port is not 443.
    PortRefused,
    /// A secret is bound to the host, and only inspection could send it: a tunnel cannot.
    NeedsInspection,
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The placeholder prefix of these tests.
    const PREFIX: &str = "example-placeholder-";

    fn host(name: &str) -> Host {
        Host::new(name).unwrap()
    }

    fn token(hosts: &[&str]) -> Rules {
        Rules::new(
            hosts.iter().map(|h| HostRule::new(h).unwrap()).collect(),
            vec![SecretBinding {
                name: "TOKEN".into(),
                hosts: vec![host("api.example")],
            }],
            vec![Secret::new("TOKEN", "real-value").unwrap()],
        )
        .unwrap()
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
    fn secrets_have_checked_names_and_values_that_never_print() {
        assert!(Secret::new("TOKEN_2", "v").is_ok());
        assert!(Secret::new("bad-name", "v").is_err());
        assert!(Secret::new("", "v").is_err());
        assert!(Secret::new("TOKEN", "").is_err());
        let secret = Secret::new("TOKEN", "hunter2").unwrap();
        assert_eq!(format!("{secret:?}"), "Secret(TOKEN, <redacted>)");
        assert!(!format!("{:?}", token(&["api.example"])).contains("hunter2"));
    }

    #[test]
    fn a_secret_cannot_go_to_a_host_the_rules_do_not_allow() {
        let bound = |hosts: Vec<Host>| {
            Rules::new(
                vec![HostRule::Name(host("open.example"))],
                vec![SecretBinding {
                    name: "TOKEN".into(),
                    hosts,
                }],
                vec![Secret::new("TOKEN", "v").unwrap()],
            )
        };
        assert!(matches!(
            bound(vec![host("other.example")]),
            Err(Error::BindingOutsideHosts { .. })
        ));
        assert!(bound(vec![host("open.example")]).is_ok());
    }

    #[test]
    fn a_binding_needs_its_secret() {
        let rules = Rules::new(
            vec![HostRule::Name(host("api.example"))],
            vec![SecretBinding {
                name: "TOKEN".into(),
                hosts: vec![host("api.example")],
            }],
            vec![],
        );
        assert!(matches!(
            rules,
            Err(Error::SecretMissing { name }) if name == "TOKEN"
        ));
    }

    #[test]
    fn a_host_is_allowed_only_if_listed_and_the_query_is_not_kept() {
        let rules = token(&["api.example"]);
        let allowed = rules.decide(&host("API.example"), 80, "/v1/items?key=secret");
        assert_eq!(allowed.path, "/v1/items");
        assert!(allowed.allowed);
        assert!(!rules.decide(&host("evil.example"), 80, "/").allowed);
    }

    #[test]
    fn the_placeholder_is_replaced_for_a_bound_host_in_authorization_only() {
        let rules = token(&["api.example", "open.example"]);
        let head = b"GET / HTTP/1.1\r\nHost: api.example\r\nauthorization: Bearer example-placeholder-TOKEN\r\nX-Other: example-placeholder-TOKEN\r\n\r\n";
        let (out, count) = rules.substitute(PREFIX, &host("api.example"), head);
        assert_eq!(count, 1);
        assert_eq!(
            out,
            b"GET / HTTP/1.1\r\nHost: api.example\r\nauthorization: Bearer real-value\r\nX-Other: example-placeholder-TOKEN\r\n\r\n".to_vec()
        );
    }

    #[test]
    fn a_placeholder_for_an_unbound_host_is_forwarded_unchanged() {
        let rules = token(&["api.example", "open.example"]);
        let head = b"GET / HTTP/1.1\r\nHost: open.example\r\nAuthorization: example-placeholder-TOKEN\r\n\r\n";
        let (out, count) = rules.substitute(PREFIX, &host("open.example"), head);
        assert_eq!(count, 0);
        assert_eq!(out, head.to_vec());
    }

    #[test]
    fn every_placeholder_in_a_bound_authorization_header_is_replaced() {
        let rules = token(&["api.example"]);
        let head = b"Authorization: example-placeholder-TOKEN example-placeholder-TOKEN\r\n";
        let (out, count) = rules.substitute(PREFIX, &host("api.example"), head);
        assert_eq!(count, 2);
        assert_eq!(out, b"Authorization: real-value real-value\r\n".to_vec());
    }

    #[test]
    fn the_denied_body_names_the_host_its_code_and_the_line_that_allows_it() {
        let rules = token(&["api.example"]);
        assert_eq!(
            rules.denied_body(&host("evil.example")),
            "{\"code\":\"egress_denied\",\"host\":\"evil.example\",\"policy_line\":\"hosts = [\\\"api.example\\\", \\\"evil.example\\\"]\"}"
        );
        // An allowed host refused for another reason: no line helps.
        assert!(rules
            .denied_body(&host("api.example"))
            .ends_with("\"policy_line\":null}"));
    }

    #[test]
    fn the_hosts_line_adds_each_new_host_once_after_the_policys() {
        let rules = token(&["api.example"]);
        assert_eq!(
            rules.hosts_line(&[host("b.example"), host("api.example"), host("b.example")]),
            "hosts = [\"api.example\", \"b.example\"]"
        );
        let decision = |name: &str, allowed| Decision {
            host: name.into(),
            port: 80,
            path: "/".into(),
            allowed,
            allowed_by: None,
            address: None,
            substitutions: 0,
        };
        let refused = rules.refused_hosts(&[
            decision("x.example", false),
            decision("api.example", false),
            decision("x.example", false),
            decision("api.example", true),
        ]);
        assert_eq!(refused, [host("x.example")]);
    }

    #[test]
    fn a_tunnel_is_open_only_to_an_allowed_host_on_443_without_a_secret() {
        let rules = token(&["api.example", "open.example"]);
        assert_eq!(rules.tunnel(&host("open.example"), 443), Tunnel::Open);
        assert_eq!(rules.tunnel(&host("evil.example"), 443), Tunnel::NotAllowed);
        assert_eq!(
            rules.tunnel(&host("open.example"), 8443),
            Tunnel::PortRefused
        );
        // api.example has the secret bound to it, so it needs inspection, which a tunnel lacks.
        assert_eq!(
            rules.tunnel(&host("api.example"), 443),
            Tunnel::NeedsInspection
        );
    }

    #[test]
    fn the_first_refusal_that_applies_is_the_answer() {
        let rules = token(&["api.example"]);
        assert_eq!(
            rules.tunnel(&host("evil.example"), 8443),
            Tunnel::NotAllowed
        );
        assert_eq!(
            rules.tunnel(&host("api.example"), 8443),
            Tunnel::PortRefused
        );
    }

    #[test]
    fn a_tunnel_decision_has_its_port_and_no_path() {
        let rules = token(&["api.example", "open.example"]);
        let decision = rules.tunnel_decision(&host("open.example"), 443);
        assert_eq!(decision.port, 443);
        assert_eq!(decision.path, "");
        assert!(decision.allowed);
        assert!(!rules.tunnel_decision(&host("open.example"), 80).allowed);
    }

    #[test]
    fn the_refusals_of_a_tunnel_say_what_they_are() {
        assert_eq!(
            Rules::port_refused_body(&host("open.example"), 8443),
            "{\"code\":\"egress_denied\",\"host\":\"open.example\",\"port\":8443}"
        );
        assert_eq!(
            Rules::inspection_body(&host("api.example")),
            "{\"code\":\"inspection_required\",\"host\":\"api.example\"}"
        );
    }

    #[test]
    fn any_host_allows_every_host_and_is_the_least_exact_entry() {
        let rule = HostRule::new("*").unwrap();
        assert!(rule.matches(&host("anything.example")));
        assert!(rule.matches(&host("localhost")));
        assert_eq!(rule.text(), "*");
        let rules = Rules::new(
            vec![
                HostRule::Any,
                HostRule::Suffix(host("example.com")),
                HostRule::Name(host("api.example.com")),
            ],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(
            rules.allowing(&host("api.example.com")).as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            rules.allowing(&host("b.example.com")).as_deref(),
            Some("*.example.com")
        );
        assert_eq!(rules.allowing(&host("other.example")).as_deref(), Some("*"));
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
    fn a_pattern_allows_its_hosts_and_the_decision_names_the_entry() {
        let rules = Rules::new(vec![HostRule::Suffix(host("github.com"))], vec![], vec![]).unwrap();
        let decision = rules.decide(&host("api.github.com"), 443, "/");
        assert!(decision.allowed);
        assert_eq!(decision.allowed_by.as_deref(), Some("*.github.com"));
        assert!(!rules.decide(&host("github.com"), 443, "/").allowed);
        assert_eq!(rules.decide(&host("github.com"), 443, "/").allowed_by, None);
    }

    #[test]
    fn a_name_is_preferred_as_the_entry_that_allows_a_host() {
        let rules = Rules::new(
            vec![
                HostRule::Suffix(host("example.com")),
                HostRule::Name(host("api.example.com")),
            ],
            vec![],
            vec![],
        )
        .unwrap();
        assert_eq!(
            rules.allowing(&host("api.example.com")).as_deref(),
            Some("api.example.com")
        );
        assert_eq!(
            rules.allowing(&host("b.example.com")).as_deref(),
            Some("*.example.com")
        );
    }

    #[test]
    fn a_secret_is_bound_to_names_only() {
        let rules = Rules::new(
            vec![HostRule::Suffix(host("example.com"))],
            vec![SecretBinding {
                name: "TOKEN".into(),
                hosts: vec![host("api.example.com")],
            }],
            vec![Secret::new("TOKEN", "v").unwrap()],
        );
        // A bound host must be a name in the policy, not only matched by a pattern.
        assert!(matches!(rules, Err(Error::BindingOutsideHosts { .. })));
    }

    #[test]
    fn a_tunnel_to_a_host_matched_by_a_pattern_is_open() {
        let rules =
            Rules::new(vec![HostRule::Suffix(host("example.com"))], vec![], vec![]).unwrap();
        assert_eq!(rules.tunnel(&host("api.example.com"), 443), Tunnel::Open);
        assert_eq!(rules.tunnel(&host("evil.com"), 443), Tunnel::NotAllowed);
    }

    #[test]
    fn an_address_carried_inside_an_ipv6_address_is_judged_as_the_ipv4_address() {
        for public in ["64:ff9b::808:808", "2002:808:808::1"] {
            assert!(is_public(public.parse().unwrap()), "{public} is public");
        }
        for private in [
            "64:ff9b::a00:1",
            "64:ff9b::c0a8:101",
            "2002:c0a8:101::1",
            "2002:7f00:1::1",
            "64:ff9b:1::808:808",
            "2001::1",
            "2001:db8::1",
            "3fff::1",
            "::a00:1",
            "100::1",
            "fec0::1",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private} is private");
        }
    }

    #[test]
    fn only_public_addresses_are_reachable() {
        for public in [
            "8.8.8.8",
            "1.1.1.1",
            "100.63.255.255",
            "2606:4700:4700::1111",
        ] {
            assert!(is_public(public.parse().unwrap()), "{public} is public");
        }
        for private in [
            "127.0.0.1",
            "10.0.0.1",
            "172.16.0.1",
            "172.31.255.255",
            "192.168.1.1",
            "169.254.169.254",
            "100.64.0.1",
            "100.127.255.255",
            "0.0.0.0",
            "192.0.2.1",
            "198.18.0.1",
            "192.0.0.8",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::1",
            "::",
            "fc00::1",
            "fd12:3456::1",
            "fe80::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:192.168.0.10",
        ] {
            assert!(!is_public(private.parse().unwrap()), "{private} is private");
        }
    }

    #[test]
    fn a_refusal_of_a_private_address_is_not_a_line_to_add() {
        let rules = token(&["api.example"]);
        let refused = |address: Option<IpAddr>| Decision {
            host: "internal.example".into(),
            port: 80,
            path: "/".into(),
            allowed: false,
            allowed_by: None,
            address,
            substitutions: 0,
        };
        let found =
            rules.refused_hosts(&[refused(Some("10.0.0.5".parse().unwrap())), refused(None)]);
        assert_eq!(found, [host("internal.example")]);
    }

    #[test]
    fn a_private_refusal_has_no_policy_line() {
        assert_eq!(
            Rules::private_body(&host("internal.example")),
            "{\"code\":\"egress_denied\",\"host\":\"internal.example\",\"policy_line\":null}"
        );
    }

    #[test]
    fn indexed_rules_preserve_suffix_tie_breaking_and_debug_redaction() {
        let mut hosts_outer = vec![
            HostRule::Any,
            HostRule::Suffix(host("example.com")),
            HostRule::Suffix(host("sub.example.com")),
            HostRule::Name(host("api.sub.example.com")),
        ];
        let mut hosts_inner = vec![
            HostRule::Any,
            HostRule::Suffix(host("sub.example.com")),
            HostRule::Suffix(host("example.com")),
            HostRule::Name(host("api.sub.example.com")),
        ];
        for i in 0..24 {
            let entry = HostRule::Name(host(&format!("svc-{i}.other.example")));
            hosts_outer.push(entry.clone());
            hosts_inner.push(entry);
        }
        let binding = SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![host("api.sub.example.com"), host("api.sub.example.com")],
        };
        let secret = Secret::new("TOKEN", "top-secret-value").unwrap();
        let outer = Rules::new(hosts_outer, vec![binding.clone()], vec![secret.clone()]).unwrap();
        let inner = Rules::new(hosts_inner, vec![binding], vec![secret]).unwrap();

        assert_eq!(
            outer.allowing(&host("x.sub.example.com")).as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            inner.allowing(&host("x.sub.example.com")).as_deref(),
            Some("*.sub.example.com")
        );
        assert_eq!(
            outer.allowing(&host("api.sub.example.com")).as_deref(),
            Some("api.sub.example.com")
        );
        assert_eq!(outer.allowing(&host("other.org")).as_deref(), Some("*"));
        assert!(!format!("{outer:?}").contains("top-secret-value"));
        assert_eq!(outer, outer.clone());

        // Duplicate host within one binding substitutes only once per placeholder occurrence.
        let head = b"Authorization: Bearer example-placeholder-TOKEN\r\n";
        let (out, count) = outer.substitute(PREFIX, &host("api.sub.example.com"), head);
        assert_eq!(count, 1);
        assert_eq!(out, b"Authorization: Bearer top-secret-value\r\n".to_vec());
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
