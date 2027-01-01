//! Optional one-shot external metadata reads for a trusted host.
use crate::http::read_head;
use crate::serve::route;
use crate::{inspect, Host, Relays, Rules, Shared};
use rustls::{ClientConfig, ClientConnection, StreamOwned};
use std::io::{self, Write};
use std::sync::Arc;
use std::sync::RwLock;

#[path = "grant.rs"]
mod grant;
pub use grant::{Grant, Inspection, Request};

/// Opaque caller-assigned scope and operation numbers. Neither grants authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Id(pub u64, pub u64);

/// Redacted events for the host's append-only operation journal.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Event {
    /// Persist before taking any external action.
    Attempted(Id),
    /// Final disposition, including refusal or uncertainty.
    Finished(Receipt),
}

/// A single writer for a run. Rebuild from the complete saved journal on resume.
#[derive(Default)]
pub struct Journal {
    events: Vec<Event>,
}

impl Journal {
    /// Recover without executing any operation. Orphan attempts remain uncertain.
    pub fn resume(events: Vec<Event>) -> Self {
        Self { events }
    }

    /// No attempted external operation can be treated as a pure computation.
    pub fn reusable_as_pure(&self) -> bool {
        self.events.is_empty()
    }

    /// Look up the original result. Incomplete or inconsistent records fail closed.
    pub fn outcome(&self, id: Id) -> Option<Outcome> {
        let mut matching = self.events.iter().filter(|event| match event {
            Event::Attempted(key) => *key == id,
            Event::Finished(receipt) => receipt.id == id,
        });
        match (matching.next()?, matching.next(), matching.next()) {
            (Event::Attempted(_), Some(Event::Finished(r)), None) => Some(r.outcome),
            _ => Some(Outcome::Indeterminate),
        }
    }

    /// Append durably before dispatch. A previously attempted ID is never dispatched again.
    pub fn once(
        &mut self,
        id: Id,
        lookup: Lookup,
        host: &Host,
        path: &str,
        mut persist: impl FnMut(Event) -> io::Result<()>,
    ) -> io::Result<Receipt> {
        if let Some(outcome) = self.outcome(id) {
            return Ok(Receipt { id, outcome });
        }
        let start = Event::Attempted(id);
        self.events.push(start);
        persist(start)?;
        let result = lookup.head(id, host, path);
        let end = Event::Finished(result);
        persist(end)?;
        self.events.push(end);
        Ok(result)
    }
}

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
    active: Arc<RwLock<bool>>,
}

/// One caller policy revision for one exact HTTPS destination and credential.
pub struct Scope {
    template: Lookup,
    revision: u64,
}

impl Scope {
    /// Permanently invalidate this revision and all outstanding hops.
    pub fn revoke(&self) {
        if let Ok(mut active) = self.template.active.write() {
            *active = false;
        }
    }

    /// Authorize an explicit hop, including a proposed redirect or retry.
    pub fn hop(&self, revision: u64, host: &Host, port: u16) -> Option<Lookup> {
        let current = &self.template;
        if self.revision != revision
            || port != 443
            || host != &current.host
            || !*current.active.read().ok()?
        {
            return None;
        }
        Some(Lookup {
            shared: current.shared.clone(),
            host: current.host.clone(),
            binding: current.binding.clone(),
            active: current.active.clone(),
        })
    }
}

impl Relays {
    /// Limit a caller to a single host and one named binding under the current rules.
    pub fn lookup(&self, rules: &Rules, host: Host, binding: &str) -> io::Result<Lookup> {
        Ok(Lookup {
            shared: self.shared(rules, None)?,
            host,
            binding: binding.into(),
            active: Arc::new(RwLock::new(true)),
        })
    }
}

impl Lookup {
    /// Bind all explicit hops to the caller's current policy revision.
    pub fn scope(self, revision: u64) -> Scope {
        Scope {
            template: self,
            revision,
        }
    }

    /// Issue at most one HEAD request on HTTPS port 443. Redirects are terminal.
    pub fn head(self, id: Id, host: &Host, path: &str) -> Receipt {
        let outcome = self
            .request(id, host, path)
            .unwrap_or(Outcome::Indeterminate);
        Receipt { id, outcome }
    }

    fn request(&self, id: Id, host: &Host, path: &str) -> Option<Outcome> {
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
        if !self.active.read().is_ok_and(|active| *active) {
            return Some(Outcome::Denied);
        }
        let (socket, _) = route(&self.shared, &format!("{name}:443"), Some(id)).ok()?;
        let mut stream = StreamOwned::new(tls, socket);
        while stream.conn.is_handshaking() {
            stream.conn.complete_io(&mut stream.sock).ok()?;
        }
        let Ok(active) = self.active.read() else {
            return Some(Outcome::Denied);
        };
        if !*active {
            return Some(Outcome::Denied);
        }
        write!(
            stream,
            "HEAD {path} HTTP/1.1\r\nHost: {name}\r\nAuthorization: Bearer "
        )
        .ok()?;
        stream.write_all(secret.value()).ok()?;
        stream.write_all(b"\r\nConnection: close\r\n\r\n").ok()?;
        stream.flush().ok()?;
        drop(active);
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
