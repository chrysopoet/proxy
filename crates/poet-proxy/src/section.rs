//! The network section of a policy: what a program may reach, and where each secret may go, without
//! the secrets' values. A format adapter reads it from a policy; the caller adds the values.

use crate::rules::check_secret_name;
use crate::{Error, HostRule, Rules, Secret, SecretBinding};

/// The network section of a policy: the host entries a confined program may reach, and the hosts
/// each secret may be sent to. It holds no secret value, so it can be read and shown before a
/// secret store is asked; [`NetworkSection::into_rules`] takes the values. The default allows nothing.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct NetworkSection {
    hosts: Vec<HostRule>,
    bindings: Vec<SecretBinding>,
}

impl NetworkSection {
    /// Checks and makes a section. Every secret's name is letters, digits and `_`
    /// ([`Error::BadSecretName`]), and every host a secret is bound to is a name entry of `hosts`
    /// ([`Error::BindingOutsideHosts`]), so no secret can go to a host the section does not allow.
    /// The secrets' names are checked first, in order, then their hosts.
    pub fn new(
        hosts: Vec<HostRule>,
        bindings: Vec<SecretBinding>,
    ) -> Result<NetworkSection, Error> {
        for binding in &bindings {
            check_secret_name(&binding.name)?;
        }
        for binding in &bindings {
            for host in &binding.hosts {
                if !hosts.contains(&HostRule::Name(host.clone())) {
                    return Err(Error::BindingOutsideHosts {
                        secret: binding.name.clone(),
                        host: host.as_str().to_string(),
                    });
                }
            }
        }
        Ok(NetworkSection { hosts, bindings })
    }

    /// The host entries, in the order the policy writes them.
    pub fn hosts(&self) -> &[HostRule] {
        &self.hosts
    }

    /// The secrets, each with the hosts it may be sent to, in the order the policy writes them: the
    /// names whose values the caller gives to [`NetworkSection::into_rules`].
    pub fn bindings(&self) -> &[SecretBinding] {
        &self.bindings
    }

    /// The rules of this section, with the secrets' values. A secret the section names and
    /// `secrets` does not give is [`Error::SecretMissing`].
    pub fn into_rules(self, secrets: Vec<Secret>) -> Result<Rules, Error> {
        Rules::new(self.hosts, self.bindings, secrets)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Host;

    fn binding(name: &str, hosts: &[&str]) -> SecretBinding {
        SecretBinding {
            name: name.into(),
            hosts: hosts.iter().map(|h| Host::new(h).unwrap()).collect(),
        }
    }

    fn entries(hosts: &[&str]) -> Vec<HostRule> {
        hosts.iter().map(|h| HostRule::new(h).unwrap()).collect()
    }

    #[test]
    fn the_default_section_allows_nothing() {
        let rules = NetworkSection::default().into_rules(vec![]).unwrap();
        assert!(rules.hosts().is_empty());
        assert_eq!(rules.allowing(&Host::new("crates.io").unwrap()), None);
    }

    #[test]
    fn a_section_gives_the_rules_once_its_secrets_are_given() {
        let section = NetworkSection::new(
            entries(&["crates.io", "*.github.com"]),
            vec![binding("TOKEN", &["crates.io"])],
        )
        .unwrap();
        assert_eq!(section.bindings()[0].name, "TOKEN");
        let made = section
            .clone()
            .into_rules(vec![Secret::new("TOKEN", "v").unwrap()])
            .unwrap();
        let direct = Rules::new(
            entries(&["crates.io", "*.github.com"]),
            vec![binding("TOKEN", &["crates.io"])],
            vec![Secret::new("TOKEN", "v").unwrap()],
        )
        .unwrap();
        assert_eq!(made, direct);
        assert_eq!(
            section.into_rules(vec![]),
            Err(Error::SecretMissing {
                name: "TOKEN".into()
            })
        );
    }

    #[test]
    fn a_secret_name_is_letters_digits_and_underscore() {
        for bad in ["bad-name", "", "a b", "é"] {
            assert_eq!(
                NetworkSection::new(vec![], vec![binding(bad, &[])]),
                Err(Error::BadSecretName(bad.into()))
            );
        }
        assert!(NetworkSection::new(vec![], vec![binding("TOKEN_2", &[])]).is_ok());
    }

    #[test]
    fn a_secret_goes_only_to_a_name_entry() {
        for hosts in [&["*.crates.io"][..], &["*"], &["other.example"], &[]] {
            assert_eq!(
                NetworkSection::new(entries(hosts), vec![binding("TOKEN", &["a.crates.io"])]),
                Err(Error::BindingOutsideHosts {
                    secret: "TOKEN".into(),
                    host: "a.crates.io".into()
                }),
                "{hosts:?}"
            );
        }
        // Names are compared without case.
        assert!(NetworkSection::new(
            entries(&["A.Crates.IO"]),
            vec![binding("TOKEN", &["a.crates.io"])]
        )
        .is_ok());
    }

    #[test]
    fn names_are_checked_before_hosts() {
        assert_eq!(
            NetworkSection::new(
                vec![],
                vec![binding("TOKEN", &["crates.io"]), binding("bad-name", &[])]
            ),
            Err(Error::BadSecretName("bad-name".into()))
        );
    }
}
