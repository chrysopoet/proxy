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

#[cfg(unix)]
use std::fs;
use std::io::{self, Read, Write};
use std::net::{IpAddr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::{UnixListener, UnixStream};
#[cfg(unix)]
use std::path::Path;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{channel, Receiver, Sender};
use std::sync::{Arc, Mutex, MutexGuard};
use std::thread::{self, JoinHandle};
use std::time::Duration;

use poet_proxy::{is_public, Decision, Host, Rules, Tunnel, PLAIN_PORT};
#[cfg(unix)]
use tempfile::TempDir;

mod listener;
mod proxy;
use listener::Client;
pub use listener::Loopback;
pub use proxy::{ProxyEvent, ProxyState};

mod inspect;
pub mod operation;
mod token;

/// How a host name becomes an address to connect to, given as `host:port`.
pub type Resolver = Arc<dyn Fn(&str) -> io::Result<SocketAddr> + Send + Sync>;

/// The longest path a Unix socket can have on macOS (104 bytes, with its terminator). Longer is
/// refused, since the socket could not be bound.
#[cfg(unix)]
const SOCKET_PATH_LIMIT: usize = 100;

/// The most head of a request the relay reads before it refuses the request.
const HEAD_LIMIT: usize = 64 * 1024;

/// How long a client may take to send, or to read an answer, before its connection ends.
const IO_TIMEOUT: Duration = Duration::from_secs(30);

/// How long a connection to an allowed host may take to open.
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);

/// How long the listener waits after a failed accept before it accepts again.
const ACCEPT_RETRY: Duration = Duration::from_millis(5);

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

    /// Opens a relay that enforces `rules`, on a Unix socket in a new folder under this one. Fails
    /// with the system's error when it cannot listen.
    #[cfg(unix)]
    pub fn open(&self, rules: &Rules) -> io::Result<Relay> {
        fs::create_dir_all(&self.folder)?;
        let dir = tempfile::Builder::new()
            .prefix("relay")
            .tempdir_in(&self.folder)?;
        let socket = dir.path().join("relay.sock");
        if socket.as_os_str().len() >= SOCKET_PATH_LIMIT {
            return Err(io::Error::other(format!(
                "the socket path is too long: {}",
                socket.display()
            )));
        }
        let listener = UnixListener::bind(&socket)?;
        listener.set_nonblocking(true)?;
        let identity = socket_identity(&socket)?;
        let (wake, stop) = UnixStream::pair()?;
        let shared = self.shared(rules, None)?;
        let worker = {
            let shared = shared.clone();
            thread::spawn(move || {
                accept_until_stopped(move || accept_unix(&listener, &stop), shared)
            })
        };
        Ok(Relay {
            _dir: dir,
            socket,
            identity,
            wake,
            shared,
            worker: Some(worker),
        })
    }

    fn shared(&self, rules: &Rules, authorization: Option<String>) -> io::Result<Arc<Shared>> {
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
struct Shared {
    proxy: Option<Arc<proxy::Proxy>>,
    authorization: Option<String>,
    rules: Rules,
    /// What a placeholder starts with: the caller's.
    prefix: String,
    resolve: Resolver,
    /// Whether a name's address must be public. Off only for a stand-in in a test.
    check_addresses: bool,
    decisions: Mutex<Record>,
    stop: AtomicBool,
    /// The roots an inspected host's certificate is checked against.
    roots: Arc<rustls::RootCertStore>,
    /// The run's certificate authority, when a host is to be inspected.
    authority: Option<inspect::Authority>,
}

#[derive(Default)]
struct Record {
    rows: Vec<Decision>,
    watchers: Vec<Sender<Decision>>,
}

impl Shared {
    fn record(&self, decision: Decision) {
        let mut record = lock(&self.decisions);
        record
            .watchers
            .retain(|tx| tx.send(decision.clone()).is_ok());
        record.rows.push(decision);
    }

    fn subscribe(&self) -> Receiver<Decision> {
        let (tx, rx) = channel();
        lock(&self.decisions).watchers.push(tx);
        rx
    }

    fn decisions(&self) -> Vec<Decision> {
        lock(&self.decisions).rows.clone()
    }
}

fn lock<T>(mutex: &Mutex<T>) -> MutexGuard<'_, T> {
    mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

#[cfg(unix)]
fn socket_identity(path: &Path) -> io::Result<(u64, u64)> {
    use std::os::unix::fs::{FileTypeExt, MetadataExt};
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_socket() {
        return Err(io::Error::other("expected a Unix socket"));
    }
    Ok((meta.dev(), meta.ino()))
}

#[cfg(unix)]
fn accept_unix(listener: &UnixListener, stop: &UnixStream) -> io::Result<UnixStream> {
    use rustix::event::{poll, PollFd, PollFlags};
    let mut fds = [
        PollFd::new(listener, PollFlags::IN),
        PollFd::new(stop, PollFlags::IN),
    ];
    poll(&mut fds, None)?;
    if !fds[1].revents().is_empty() {
        return Err(io::ErrorKind::Interrupted.into());
    }
    let (stream, _) = listener.accept()?;
    stream.set_nonblocking(false)?;
    Ok(stream)
}

/// A relay open on a Unix socket. Dropping it closes it, and removes the socket.
#[cfg(unix)]
pub struct Relay {
    _dir: TempDir,
    socket: PathBuf,
    identity: (u64, u64),
    wake: UnixStream,
    shared: Arc<Shared>,
    worker: Option<JoinHandle<()>>,
}

#[cfg(unix)]
impl Relay {
    /// Whether the listener is still running at its original private socket.
    /// A snapshot for admission, not a guarantee of later delivery.
    pub fn available(&self) -> bool {
        self.worker
            .as_ref()
            .is_some_and(|worker| !worker.is_finished())
            && socket_identity(&self.socket).is_ok_and(|id| id == self.identity)
    }

    /// Receive future decisions in record order until close. Drop to unsubscribe.
    pub fn subscribe(&self) -> Receiver<Decision> {
        self.shared.subscribe()
    }

    /// The Unix socket a program's requests come to.
    pub fn address(&self) -> &Path {
        &self.socket
    }

    /// The decisions taken so far, in the order they were taken.
    pub fn decisions(&self) -> Vec<Decision> {
        self.shared.decisions()
    }

    /// Stops listening, waits for the requests in progress, and returns every decision.
    pub fn close(mut self) -> Vec<Decision> {
        self.stop();
        self.shared.decisions()
    }

    /// The certificate, in PEM, of the authority the relay inspects HTTPS with, which the program
    /// must trust; `None` for a relay that inspects nothing.
    pub fn trust_anchor(&self) -> Option<String> {
        self.shared
            .authority
            .as_ref()
            .map(|authority| authority.pem().to_string())
    }

    fn stop(&mut self) {
        self.shared.stop.store(true, Ordering::SeqCst);
        if let Some(worker) = self.worker.take() {
            // Wake the listener even if its public pathname vanished or was replaced.
            let _ = self.wake.shutdown(Shutdown::Write);
            let _ = worker.join();
        }
    }
}

#[cfg(unix)]
impl Drop for Relay {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Accepts connections until the relay is stopped, serves each on a thread, and waits for them. The
/// adapter wakes the listener after setting the stop flag.
fn accept_until_stopped<C: Client>(accept: impl Fn() -> io::Result<C>, shared: Arc<Shared>) {
    let mut served: Vec<JoinHandle<()>> = Vec::new();
    loop {
        let accepted = accept();
        if shared.stop.load(Ordering::SeqCst) {
            break;
        }
        match accepted {
            Ok(stream) => {
                let shared = shared.clone();
                served.push(thread::spawn(move || serve(stream, &shared)));
            }
            // A failed accept (too many open files, for one) is not the end of the relay: wait a
            // moment for a connection to end, and accept again.
            Err(_) => thread::sleep(ACCEPT_RETRY),
        }
        served.retain(|handle| !handle.is_finished());
    }
    for handle in served {
        let _ = handle.join();
    }
}

/// Serves one connection: one request, one answer. A request the relay cannot read is answered with
/// `400` and no decision is taken for it.
fn serve(mut client: impl crate::Client, shared: &Shared) {
    if client.configure().is_err() {
        return;
    }
    let _ = exchange(&mut client, shared);
}

fn exchange(client: &mut impl crate::Client, shared: &Shared) -> io::Result<()> {
    let Some((head, rest)) = read_head(client)? else {
        return reply(client, "400 Bad Request", BAD_REQUEST);
    };
    let Some(head) = listener::authenticate(head, shared.authorization.as_deref()) else {
        return client.write_all(
            b"HTTP/1.1 407 Proxy Authentication Required\r\n\
              Proxy-Authenticate: Basic realm=\"poet-proxy\"\r\n\
              Connection: close\r\nContent-Length: 0\r\n\r\n",
        );
    };
    if let Some((authority, port)) = parse_connect(&head) {
        return tunnel(client, shared, &authority, port, &rest);
    }
    let Some(parsed) = parse(&head) else {
        return reply(client, "400 Bad Request", BAD_REQUEST);
    };
    let Some(host) = Host::from_header(&parsed.host) else {
        return reply(client, "400 Bad Request", BAD_REQUEST);
    };
    if parsed.https {
        return https_request(client, shared, &host, &head, &parsed, rest);
    }
    let port = port_of(&parsed.host);
    let mut decision = shared.rules.decide(&host, port, &parsed.path);
    // A plain request goes to port 80 only: a host's other ports are not the grant.
    if port != PLAIN_PORT {
        decision.allowed = false;
        decision.allowed_by = None;
        shared.record(decision);
        return reply(
            client,
            "403 Forbidden",
            &Rules::port_refused_body(&host, port),
        );
    }
    if !decision.allowed {
        shared.record(decision);
        return reply(client, "403 Forbidden", &shared.rules.denied_body(&host));
    }
    let head = origin_form(&head, &parsed);
    let (head, substitutions) = shared.substitute(&host, &head);
    decision.substitutions = substitutions;

    let address = format!("{}:{port}", host.as_str());
    let (mut upstream, reached) = match connect_public(shared, &address) {
        Ok(connected) => connected,
        Err(refusal) => {
            refuse(shared, &host, decision, refusal, client)?;
            return Ok(());
        }
    };
    decision.address = Some(reached);
    shared.record(decision);
    upstream.write_all(&forwardable(&head))?;
    carry(client, upstream, &rest)
}

/// A request for an `https://` URL, from a client that leaves TLS to the proxy: the
/// relay makes the TLS connection to the host itself, on port 443 only, with the host's certificate
/// checked, and replaces the placeholder for a host the secret is bound to.
fn https_request(
    client: &mut impl crate::Client,
    shared: &Shared,
    host: &Host,
    head: &[u8],
    parsed: &Parsed,
    rest: Vec<u8>,
) -> io::Result<()> {
    let port = match parsed.host.rsplit_once(':') {
        Some((_, port)) => port.parse().unwrap_or(0),
        None => 443,
    };
    if port != 443 {
        let mut decision = shared.rules.decide(host, port, &parsed.path);
        decision.allowed = false;
        shared.record(decision);
        return reply(
            client,
            "403 Forbidden",
            &Rules::port_refused_body(host, port),
        );
    }
    let decision = shared.rules.decide(host, 443, &parsed.path);
    if !decision.allowed {
        shared.record(decision);
        return reply(client, "403 Forbidden", &shared.rules.denied_body(host));
    }
    let Some(body) = inspect::read_body(client, head, rest)? else {
        let mut decision = decision;
        decision.allowed = false;
        shared.record(decision);
        return reply(client, "411 Length Required", inspect::LENGTH_REQUIRED);
    };
    inspect::forward_https(
        shared,
        host,
        decision,
        &origin_form(head, parsed),
        &body,
        client,
    )?;
    let _ = client.shutdown(Shutdown::Both);
    Ok(())
}

/// Opens a tunnel (`CONNECT`). The relay checks the host and the port, connects, answers
/// `200`, and copies bytes both ways without reading them. A refusal is answered as the rules say
/// and recorded.
fn tunnel(
    client: &mut impl crate::Client,
    shared: &Shared,
    authority: &str,
    port: u16,
    rest: &[u8],
) -> io::Result<()> {
    let Some(host) = Host::from_header(authority) else {
        return reply(client, "400 Bad Request", BAD_REQUEST);
    };
    let verdict = shared.rules.tunnel(&host, port);
    // An inspected tunnel records the decision on its request instead.
    let inspected = verdict == Tunnel::NeedsInspection && shared.authority.is_some();
    if !inspected && verdict != Tunnel::Open {
        shared.record(shared.rules.tunnel_decision(&host, port));
    }
    match verdict {
        Tunnel::Open => {}
        Tunnel::NotAllowed => {
            return reply(client, "403 Forbidden", &shared.rules.denied_body(&host));
        }
        Tunnel::PortRefused => {
            return reply(
                client,
                "403 Forbidden",
                &Rules::port_refused_body(&host, port),
            );
        }
        Tunnel::NeedsInspection => {
            return match &shared.authority {
                Some(authority) => inspect::inspect(client, shared, authority, &host, rest),
                None => reply(client, "403 Forbidden", &Rules::inspection_body(&host)),
            };
        }
    }
    let address = format!("{}:{port}", host.as_str());
    let decision = shared.rules.tunnel_decision(&host, port);
    let (upstream, reached) = match connect_public(shared, &address) {
        Ok(connected) => connected,
        Err(refusal) => {
            refuse(shared, &host, decision, refusal, client)?;
            return Ok(());
        }
    };
    let mut decision = decision;
    decision.address = Some(reached);
    shared.record(decision);
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    carry(client, upstream, rest)
}

/// Why a request could not be carried to its address: the address it names is not public,
/// or no connection to it could be made.
pub(crate) enum Refusal {
    /// The name resolved to a private or special address, which no policy line allows.
    Private(IpAddr),
    /// The name did not resolve, or the address did not accept the connection.
    Unreachable,
}

/// Resolves `address` and connects to the address the resolver gives, with the time limits. The
/// address must be public, so a name that resolves to a private one is refused. Returns
/// the stream and the address it reached.
pub(crate) fn connect_public(
    shared: &Shared,
    address: &str,
) -> Result<(TcpStream, IpAddr), Refusal> {
    route(shared, address, None)
}

fn route(
    shared: &Shared,
    address: &str,
    id: Option<operation::Id>,
) -> Result<(TcpStream, IpAddr), Refusal> {
    let upstream_address = (shared.resolve)(address).map_err(|_| Refusal::Unreachable)?;
    if shared.check_addresses && !is_public(upstream_address.ip()) {
        return Err(Refusal::Private(upstream_address.ip()));
    }
    if let Some(proxy) = &shared.proxy {
        return proxy
            .connect(upstream_address, id)
            .map(|stream| (stream, upstream_address.ip()))
            .map_err(|_| Refusal::Unreachable);
    }
    let stream = TcpStream::connect_timeout(&upstream_address, CONNECT_TIMEOUT)
        .map_err(|_| Refusal::Unreachable)?;
    stream
        .set_read_timeout(Some(IO_TIMEOUT))
        .and_then(|()| stream.set_write_timeout(Some(IO_TIMEOUT)))
        .map_err(|_| Refusal::Unreachable)?;
    Ok((stream, upstream_address.ip()))
}

/// Records a request the relay refused or could not carry, with the address it refused, and answers
/// `to`: `403` for a private address, with no policy line, and `502` when no connection was made.
pub(crate) fn refuse(
    shared: &Shared,
    host: &Host,
    mut decision: Decision,
    refusal: Refusal,
    to: &mut impl Write,
) -> io::Result<()> {
    match refusal {
        Refusal::Private(address) => {
            decision.allowed = false;
            decision.allowed_by = None;
            decision.address = Some(address);
            shared.record(decision);
            reply_on(to, "403 Forbidden", &Rules::private_body(host))
        }
        Refusal::Unreachable => {
            shared.record(decision);
            reply_on(to, "502 Bad Gateway", UNREACHABLE)
        }
    }
}

/// Sends `initial` to the host, then copies bytes both ways until either side ends.
fn carry(
    client: &mut impl crate::Client,
    mut upstream: TcpStream,
    initial: &[u8],
) -> io::Result<()> {
    upstream.write_all(initial)?;
    // Whatever the client sends after its head goes on to the host, until either side ends.
    let mut from_client = client.try_clone()?;
    let mut to_host = upstream.try_clone()?;
    let sending = thread::spawn(move || {
        let _ = io::copy(&mut from_client, &mut to_host);
        let _ = to_host.shutdown(Shutdown::Write);
    });
    let answered = io::copy(&mut upstream, client);
    let _ = client.shutdown(Shutdown::Both);
    let _ = sending.join();
    answered.map(|_| ())
}

/// The port of a `Host` header value: the one it names, or 80.
fn port_of(host_header: &str) -> u16 {
    match host_header.trim().rsplit_once(':') {
        Some((_, port)) => port.parse().unwrap_or(80),
        None => 80,
    }
}

/// The authority and port of a `CONNECT` request, or `None` for any other request, or one whose
/// target is not `host:port`.
fn parse_connect(head: &[u8]) -> Option<(String, u16)> {
    let text = std::str::from_utf8(head).ok()?;
    let mut parts = text.split("\r\n").next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if method != "CONNECT" || parts.next().is_some() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let (host, port) = target.rsplit_once(':')?;
    Some((host.to_string(), port.parse().ok()?))
}

const BAD_REQUEST: &str = "{\"code\":\"bad_request\"}";
const UNREACHABLE: &str = "{\"code\":\"upstream_unreachable\"}";

/// Reads the head of a request, up to its blank line. Returns the head and whatever followed it, or
/// `None` when the head is too long or the client ended before it.
fn read_head(client: &mut impl Read) -> io::Result<Option<(Vec<u8>, Vec<u8>)>> {
    let mut buffer = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(at) = buffer.windows(4).position(|window| window == b"\r\n\r\n") {
            let rest = buffer.split_off(at + 4);
            return Ok(Some((buffer, rest)));
        }
        if buffer.len() > HEAD_LIMIT {
            return Ok(None);
        }
        let read = match client.read(&mut chunk) {
            Ok(0) => return Ok(None),
            Ok(read) => read,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        };
        buffer.extend_from_slice(&chunk[..read]);
    }
}

/// A request line and `Host`, read from a head.
struct Parsed {
    method: String,
    version: String,
    /// The path, in origin form, without the scheme and authority of an absolute-form target.
    path: String,
    /// The host the request is for: the authority of an absolute-form target, else the `Host` header.
    host: String,
    /// Whether the target is an `https://` URL: a proxy client that leaves TLS to the proxy, as
    /// BusyBox `wget` does.
    https: bool,
}

/// Reads a request in origin form (`GET /p`, with a `Host` header), or in absolute form, which a
/// proxy client sends (`GET http://host/p`). `None` for a request that is not HTTP/1.x, has no host,
/// or has two `Host` headers.
fn parse(head: &[u8]) -> Option<Parsed> {
    let text = std::str::from_utf8(head).ok()?;
    let mut lines = text.split("\r\n");
    let mut parts = lines.next()?.split(' ');
    let (method, target, version) = (parts.next()?, parts.next()?, parts.next()?);
    if parts.next().is_some() || method.is_empty() || !version.starts_with("HTTP/1.") {
        return None;
    }
    let mut header_host = None;
    for line in lines.take_while(|line| !line.is_empty()) {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        if name.trim().eq_ignore_ascii_case("host")
            && header_host.replace(value.trim().to_string()).is_some()
        {
            return None;
        }
    }
    let https = target.starts_with("https://");
    let (path, host) = if let Some(absolute) = target
        .strip_prefix("http://")
        .or_else(|| target.strip_prefix("https://"))
    {
        let (authority, path) = match absolute.find('/') {
            Some(at) => (&absolute[..at], &absolute[at..]),
            None => (absolute, "/"),
        };
        (path.to_string(), authority.to_string())
    } else if target.starts_with('/') {
        (target.to_string(), header_host?)
    } else {
        return None;
    };
    Some(Parsed {
        method: method.to_string(),
        version: version.to_string(),
        path,
        host,
        https,
    })
}

/// The head with its request line in origin form, as the host expects it.
fn origin_form(head: &[u8], parsed: &Parsed) -> Vec<u8> {
    let rest = head
        .iter()
        .position(|byte| *byte == b'\n')
        .map_or(&head[head.len()..], |at| &head[at + 1..]);
    let mut out = format!("{} {} {}\r\n", parsed.method, parsed.path, parsed.version).into_bytes();
    out.extend_from_slice(rest);
    out
}

/// The head as it is sent on: any `Connection` header is replaced by `Connection: close`, so the host
/// ends the connection after its answer, and the relay ends with it.
fn forwardable(head: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(head.len() + 24);
    for line in head.split_inclusive(|byte| *byte == b'\n') {
        if line.len() >= 11 && line[..11].eq_ignore_ascii_case(b"connection:") {
            continue;
        }
        if line == &b"\r\n"[..] {
            out.extend_from_slice(b"Connection: close\r\n");
        }
        out.extend_from_slice(line);
    }
    out
}

fn reply(client: &mut impl crate::Client, status: &str, body: &str) -> io::Result<()> {
    reply_on(client, status, body)
}

/// Writes an answer of the relay's own on any stream, plain or inside TLS.
fn reply_on(client: &mut impl Write, status: &str, body: &str) -> io::Result<()> {
    write!(
        client,
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[cfg(unix)]
    #[test]
    fn shutdown_after_missing_or_replaced_socket_never_contacts_the_replacement() {
        let root = tempfile::tempdir().unwrap();
        let rules = Rules::new(vec![], vec![], vec![]).unwrap();
        for replace in [false, true] {
            let relay = Relays::new(root.path(), "placeholder")
                .open(&rules)
                .unwrap();
            assert!(relay.available());
            fs::remove_file(relay.address()).unwrap();
            let other = replace.then(|| UnixListener::bind(relay.address()).unwrap());
            assert!(!relay.available());
            let (done, wait) = channel();
            let worker = thread::spawn(move || done.send(relay.close()).unwrap());
            assert!(wait
                .recv_timeout(Duration::from_secs(3))
                .unwrap()
                .is_empty());
            worker.join().unwrap();
            if let Some(listener) = other {
                listener.set_nonblocking(true).unwrap();
                assert_eq!(
                    listener.accept().unwrap_err().kind(),
                    io::ErrorKind::WouldBlock
                );
            }
        }
    }

    #[test]
    fn origin_and_absolute_forms_are_read_and_the_head_is_made_origin_form() {
        let head = b"GET /a?b=c HTTP/1.1\r\nhost: x.example\r\n\r\n";
        let parsed = parse(head).unwrap();
        assert_eq!(
            (parsed.path.as_str(), parsed.host.as_str()),
            ("/a?b=c", "x.example")
        );
        assert_eq!(origin_form(head, &parsed), head.to_vec());

        let proxied = b"GET http://x.example:8080/a?b=c HTTP/1.1\r\nUser-Agent: t\r\n\r\n";
        let parsed = parse(proxied).unwrap();
        assert_eq!(
            (parsed.path.as_str(), parsed.host.as_str()),
            ("/a?b=c", "x.example:8080")
        );
        assert_eq!(
            origin_form(proxied, &parsed),
            b"GET /a?b=c HTTP/1.1\r\nUser-Agent: t\r\n\r\n".to_vec()
        );
        assert_eq!(
            parse(b"GET http://x.example HTTP/1.1\r\n\r\n")
                .unwrap()
                .path,
            "/"
        );
        assert!(parse(b"GET / HTTP/2\r\nHost: x\r\n\r\n").is_none());
        assert!(parse(b"GET / HTTP/1.1\r\n\r\n").is_none());
        assert!(parse(b"GET / HTTP/1.1\r\nHost: a\r\nHost: b\r\n\r\n").is_none());
        assert!(parse(b"GARBAGE\r\n\r\n").is_none());
    }

    #[test]
    fn a_connect_request_names_its_host_and_port() {
        assert_eq!(
            parse_connect(b"CONNECT x.example:443 HTTP/1.1\r\nHost: x.example:443\r\n\r\n"),
            Some(("x.example".to_string(), 443))
        );
        assert_eq!(parse_connect(b"CONNECT x.example HTTP/1.1\r\n\r\n"), None);
        assert_eq!(parse_connect(b"GET / HTTP/1.1\r\n\r\n"), None);
    }

    #[test]
    fn the_forwarded_head_closes_the_connection_once() {
        let head =
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: keep-alive\r\nCONNECTION: upgrade\r\n\r\n";
        assert_eq!(
            forwardable(head),
            b"GET / HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n".to_vec()
        );
    }
}
