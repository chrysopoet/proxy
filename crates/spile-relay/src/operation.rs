//! Optional one-shot external metadata reads for a trusted host.
use super::{connect_public, inspect, read_head, Host, Relays, Rules, Shared};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::io::{self, Write};
use std::sync::Arc;

/// Opaque caller-assigned scope and operation numbers. Neither grants authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Id(pub u64, pub u64);

/// Only a final HTTP status or a bounded failure is observable.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    /// Refused before dispatch.
    Denied,
    /// The origin returned a final status.
    Completed(u16),
    /// No reliable final answer. Never retry automatically.
    Indeterminate,
}

/// A result with no upstream text or credential material.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Receipt {
    /// Correlation key.
    pub id: Id,
    /// Final state of this attempt.
    pub outcome: Outcome,
}

/// A host-created capability for one metadata read.
pub struct Lookup {
    shared: Arc<Shared>,
    host: Host,
    binding: String,
}

impl Relays {
    /// Limit a caller to a single host and one named binding under the current rules.
    pub fn lookup(&self, rules: &Rules, host: Host, binding: &str) -> io::Result<Lookup> {
        Ok(Lookup {
            shared: self.shared(rules, None)?,
            host,
            binding: binding.into(),
        })
    }
}

impl Lookup {
    /// Issue at most one HEAD request on HTTPS port 443. Redirects are terminal.
    pub fn head(self, id: Id, host: &Host, path: &str) -> Receipt {
        let outcome = self.request(host, path).unwrap_or(Outcome::Indeterminate);
        Receipt { id, outcome }
    }

    fn request(&self, host: &Host, path: &str) -> Option<Outcome> {
        let rules = &self.shared.rules;
        if host != &self.host || rules.allowing(host).is_none() || !valid_path(path) {
            return Some(Outcome::Denied);
        }
        let Some(secret) = rules.bound_secret(host, &self.binding) else {
            return Some(Outcome::Denied);
        };
        if !secret.value().iter().all(u8::is_ascii_graphic) {
            return Some(Outcome::Denied);
        }
        let name = host.as_str();
        let config = ClientConfig::builder_with_provider(inspect::provider())
            .with_safe_default_protocol_versions()
            .ok()?
            .with_root_certificates(self.shared.roots.clone())
            .with_no_client_auth();
        let server = name.to_owned().try_into().ok()?;
        let tls = ClientConnection::new(Arc::new(config), server).ok()?;
        let (socket, _) = connect_public(&self.shared, &format!("{name}:443")).ok()?;
        let mut stream = StreamOwned::new(tls, socket);
        write!(
            stream,
            "HEAD {path} HTTP/1.1\r\nHost: {name}\r\nAuthorization: Bearer "
        )
        .ok()?;
        stream.write_all(secret.value()).ok()?;
        stream.write_all(b"\r\nConnection: close\r\n\r\n").ok()?;
        stream.flush().ok()?;
        let (head, _) = read_head(&mut stream).ok()??;
        let line = std::str::from_utf8(&head).ok()?.lines().next()?;
        let mut fields = line.split(' ');
        if !matches!(fields.next()?, "HTTP/1.0" | "HTTP/1.1") {
            return None;
        }
        let code = fields.next()?;
        let status = code.parse().ok()?;
        (code.len() == 3 && (200..600).contains(&status)).then_some(Outcome::Completed(status))
    }
}

fn valid_path(path: &str) -> bool {
    path.starts_with('/')
        && !path.starts_with("//")
        && path.len() <= 4096
        && path
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'\\' | b'#'))
}
