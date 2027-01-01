//! The relay: the machine side of a confined program's network. It carries the program's plain
//! HTTP requests to the hosts its rules allow, puts the real value of a bound secret in place of its
//! placeholder on the way out, and answers every other request with `403` and the typed body
//! `{"code":"egress_denied","host":…,"policy_line":…}`, whose line would allow the host. Each
//! connection carries one request, and is closed after its answer. The decisions are the rules'
//! ([`poet_proxy::Rules`]); this crate reads and writes the bytes and the sockets. HTTPS goes through as
//! a tunnel, or inspected when a secret is bound to the host.
//!
//! Use authenticated loopback TCP or, on Unix, a private Unix socket.

// Every public item is documented: a product that depends on poet-proxy reads this API in rustdoc.
#![warn(missing_docs)]

use std::io;
use std::net::{SocketAddr, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::time::Duration;

use poet_proxy::{Decision, Host, Rules};

mod http;
mod inspect;
mod listener;
pub mod operation;
mod proxy;
mod serve;
mod token;
#[cfg(unix)]
mod unix;

use listener::Client;
pub use listener::Loopback;
pub use proxy::{ProxyEvent, ProxyState};
#[cfg(unix)]
pub use unix::Relay;

/// How a host name becomes an address to connect to, given as `host:port`.
pub type Resolver = Arc<dyn Fn(&str) -> io::Result<SocketAddr> + Send + Sync>;

/// How long a client may take to send, or to read an answer, before its connection ends.
pub(crate) const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a connection to an allowed host may take to open.
pub(crate) const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the listener waits after a failed accept before it accepts again.
pub(crate) const ACCEPT_RETRY: Duration = Duration::from_millis(5);

/// Opens relays on this machine. Each relay's socket is made in a folder of its own under `folder`.
pub struct Relays {
    #[cfg(unix)]
    folder: PathBuf,
    prefix: String,
    resolve: Resolver,
    roots: Option<String>,
    proxy: Option<Arc<proxy::Proxy>>,
    check_addresses: bool,
}

impl Relays {
    /// Relays that connect to a host with the system's own name lookup, and replace placeholders
    /// written as `placeholder_prefix` then the secret's name ([`poet_proxy::placeholder`]).
    pub fn new(folder: impl Into<PathBuf>, placeholder_prefix: impl Into<String>) -> Relays {
        #[cfg(not(unix))]
        let _ = folder;
        Relays {
            #[cfg(unix)]
            folder: folder.into(),
            prefix: placeholder_prefix.into(),
            resolve: Arc::new(system_resolver),
            roots: None,
            proxy: None,
            check_addresses: true,
        }
    }

    /// Checks the certificates of inspected hosts against these roots, PEM certificates, instead of
    /// the Mozilla roots. Tests use it with a stand-in host and an authority of their own.
    pub fn check_upstreams_with(mut self, pem: impl Into<String>) -> Relays {
        self.roots = Some(pem.into());
        self
    }

    /// Connects to a host name with `resolve`, and still refuses any address that is not public.
    pub fn resolve_with(
        mut self,
        resolve: impl Fn(&str) -> io::Result<SocketAddr> + Send + Sync + 'static,
    ) -> Relays {
        self.resolve = Arc::new(resolve);
        self.check_addresses = true;
        self
    }

    /// Connects to a host name with `resolve` and does not check the address, so a test can send an
    /// allowed name to a stand-in server on this machine. A relay refuses a private address, and a
    /// stand-in is on one. It exists only with the `test-stand-ins` feature, which no product
    /// enables.
    #[cfg(feature = "test-stand-ins")]
    pub fn resolve_locally_with(
        mut self,
        resolve: impl Fn(&str) -> io::Result<SocketAddr> + Send + Sync + 'static,
    ) -> Relays {
        self.resolve = Arc::new(resolve);
        self.check_addresses = false;
        self
    }

    pub(crate) fn shared(
        &self,
        rules: &Rules,
        authorization: Option<String>,
    ) -> io::Result<Arc<Shared>> {
        let roots = inspect::roots(self.roots.as_deref())
            .map_err(|reason| io::Error::other(format!("the roots for HTTPS hosts: {reason}")))?;
        // An authority only when a host has a secret bound to it: nothing else is inspected.
        let authority = if rules
            .bindings()
            .iter()
            .any(|binding| !binding.hosts.is_empty())
        {
            Some(inspect::Authority::new().map_err(|error| io::Error::other(error.to_string()))?)
        } else {
            None
        };
        Ok(Arc::new(Shared {
            authorization,
            proxy: self.proxy.clone(),
            rules: rules.clone(),
            prefix: self.prefix.clone(),
            resolve: self.resolve.clone(),
            check_addresses: self.check_addresses,
            decisions: Mutex::new(Record::default()),
            stop: AtomicBool::new(false),
            roots: Arc::new(roots),
            authority,
        }))
    }
}

fn system_resolver(name: &str) -> io::Result<SocketAddr> {
    name.to_socket_addrs()?
        .next()
        .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, format!("no address for {name}")))
}

/// What the listener and its connections share.
pub(crate) struct Shared {
    pub(crate) proxy: Option<Arc<proxy::Proxy>>,
    pub(crate) authorization: Option<String>,
    pub(crate) rules: Rules,
    /// What a placeholder starts with: the caller's.
    pub(crate) prefix: String,
    pub(crate) resolve: Resolver,
    /// Whether a name's address must be public. Off only for a stand-in in a test.
    pub(crate) check_addresses: bool,
    decisions: Mutex<Record>,
    pub(crate) stop: AtomicBool,
    /// The roots an inspected host's certificate is checked against.
    pub(crate) roots: Arc<rustls::RootCertStore>,
    /// The run's certificate authority, when a host is to be inspected.
    pub(crate) authority: Option<inspect::Authority>,
}

#[derive(Default)]
struct Record {
    rows: Vec<Decision>,
    watchers: Vec<Sender<Decision>>,
}

impl Shared {
    pub(crate) fn record(&self, decision: Decision) {
        let mut record = lock(&self.decisions);
        record
            .watchers
            .retain(|tx| tx.send(decision.clone()).is_ok());
        record.rows.push(decision);
    }

    pub(crate) fn subscribe(&self) -> Receiver<Decision> {
        let (tx, rx) = channel();
        lock(&self.decisions).watchers.push(tx);
        rx
    }

    pub(crate) fn decisions(&self) -> Vec<Decision> {
        lock(&self.decisions).rows.clone()
    }
}

pub(crate) fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}
