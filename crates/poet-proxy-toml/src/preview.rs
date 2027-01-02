use super::{Error, SecretEntry, Section};
use poet_proxy::{is_public, Decision, Host, Rules, PLAIN_PORT, TUNNEL_PORT};
use serde::Deserialize;

/// Source of a matching entry in the proposed host list.
#[derive(Debug, PartialEq, Eq)]
pub struct Match {
    /// One-based file line.
    pub line: usize,
    /// Normalized rule text.
    pub rule: String,
}

/// One offline decision. No request path, header or secret is copied.
#[derive(Debug)]
pub struct Effect {
    /// Observed destination.
    pub host: String,
    /// Observed service port.
    pub port: u16,
    /// Result in the supplied trace.
    pub was_allowed: bool,
    /// Host, port and known address pass the proposed policy.
    pub permitted: bool,
    /// Host entry selected by the relay's precedence rules.
    pub winner: Option<Match>,
    /// Other matching entries in source order.
    pub shadowed: Vec<Match>,
}

impl Effect {
    /// Whether this previously denied destination gains permission.
    pub fn newly_permitted(&self) -> bool {
        !self.was_allowed && self.permitted
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SpannedSection {
    #[serde(default)]
    hosts: Vec<toml::Spanned<String>>,
    #[serde(default)]
    secrets: Vec<SecretEntry>,
}

/// Replay observed destinations without opening sockets or resolving credentials.
pub fn preview(text: &str, trace: &[Decision]) -> Result<Vec<Effect>, Error> {
    let spanned: SpannedSection =
        toml::from_str(text).map_err(|error| Error::Syntax(error.to_string()))?;
    let host_starts: Vec<usize> = spanned.hosts.iter().map(|h| h.span().start).collect();
    let section = Section {
        hosts: spanned
            .hosts
            .into_iter()
            .map(toml::Spanned::into_inner)
            .collect(),
        secrets: spanned.secrets,
    }
    .check()?;
    let hosts = section.hosts();
    let rules = Rules::new(hosts.to_vec(), vec![], vec![]).map_err(Error::Rule)?;
    let mut effects = Vec::new();
    for row in trace {
        let host = Host::new(&row.host).map_err(Error::Rule)?;
        let effective = rules.allowing(&host);
        let mut winner = None;
        let mut shadowed = Vec::new();
        for (i, entry) in hosts.iter().enumerate() {
            if !entry.matches(&host) {
                continue;
            }
            let found = Match {
                line: text[..host_starts[i]]
                    .bytes()
                    .filter(|b| *b == b'\n')
                    .count()
                    + 1,
                rule: entry.text(),
            };
            if winner.is_none() && effective.as_ref() == Some(&found.rule) {
                winner = Some(found);
            } else {
                shadowed.push(found);
            }
        }
        effects.push(Effect {
            host: row.host.clone(),
            port: row.port,
            was_allowed: row.allowed,
            permitted: winner.is_some()
                && matches!(row.port, PLAIN_PORT | TUNNEL_PORT)
                && row.address.is_none_or(is_public),
            winner,
            shadowed,
        });
    }
    Ok(effects)
}
