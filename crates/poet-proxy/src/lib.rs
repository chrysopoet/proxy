//! The network crossing of a confined program. `poet-proxy` decides which hosts a program may reach, puts
//! a secret's value in place of its placeholder only for the hosts the secret is bound to, refuses
//! the rest with the policy line that would allow them, and records each decision without a secret
//! in it.
//!
//! This crate holds the rules, pure and with no system. `poet-proxy-relay` carries a program's HTTP and
//! HTTPS requests by them. To start, make the rules and ask them:
//!
//! ```
//! use poet_proxy::{Host, HostRule, Rules};
//!
//! let rules = Rules::new(vec![HostRule::new("*.github.com")?], vec![], vec![])?;
//! let api = Host::new("api.github.com")?;
//! assert_eq!(rules.allowing(&api).as_deref(), Some("*.github.com"));
//!
//! // A refused host is answered with the line that would allow it.
//! let crates = Host::new("crates.io")?;
//! assert!(!rules.decide(&crates, 80, "/api/v1").allowed);
//! assert_eq!(
//!     rules.denied_body(&crates),
//!     r#"{"code":"egress_denied","host":"crates.io","policy_line":"hosts = [\"*.github.com\", \"crates.io\"]"}"#
//! );
//! # Ok::<(), poet_proxy::Error>(())
//! ```

// Every public item is documented: a product that depends on poet-proxy reads this API in rustdoc.
#![warn(missing_docs)]

mod error;
mod rules;
mod section;

pub use error::Error;
pub use rules::{
    is_public, placeholder, Decision, Host, HostRule, Rules, Secret, SecretBinding, Tunnel,
    PLAIN_PORT, TUNNEL_PORT,
};
pub use section::NetworkSection;
