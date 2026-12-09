//! What is wrong with the rules, each case with its own identity.

use std::fmt;

/// Why rules, a host or a secret could not be made. A caller decides on the variant, never on the
/// text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Error {
    /// A host name, or a host entry, that is not valid.
    BadHost(String),
    /// A secret's name that is not letters, digits and `_`.
    BadSecretName(String),
    /// A secret with an empty value.
    SecretEmpty(String),
    /// A secret bound to a host that no name entry of the rules allows.
    BindingOutsideHosts {
        /// The secret.
        secret: String,
        /// The host it is bound to.
        host: String,
    },
    /// A bound secret whose value was not given.
    SecretMissing {
        /// The secret.
        name: String,
    },
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Error::BadHost(host) => write!(f, "{host:?} is not a host name or a host entry"),
            Error::BadSecretName(name) => {
                write!(
                    f,
                    "{name:?} is not a secret name: use letters, digits and _"
                )
            }
            Error::SecretEmpty(name) => write!(f, "the secret {name} is empty"),
            Error::BindingOutsideHosts { secret, host } => write!(
                f,
                "the secret {secret} is bound to {host}, which no host entry names"
            ),
            Error::SecretMissing { name } => write!(f, "the secret {name} has no value"),
        }
    }
}

impl std::error::Error for Error {}
