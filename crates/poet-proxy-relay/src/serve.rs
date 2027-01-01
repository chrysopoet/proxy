//! Connection serving, request forwarding, CONNECT tunneling, and upstream routing.

use std::io::{self, Write};
use std::net::{IpAddr, Shutdown, TcpStream};
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::thread::{self, JoinHandle};

use poet_proxy::{is_public, Decision, Host, Rules, Tunnel, PLAIN_PORT};

use crate::http::{
    forwardable, origin_form, parse, parse_connect, port_of, read_head, reply, reply_on, Parsed,
    BAD_REQUEST, UNREACHABLE,
};
use crate::{
    inspect, listener, operation, Client, Shared, ACCEPT_RETRY, CONNECT_TIMEOUT, IO_TIMEOUT,
};

/// Accepts connections until the relay is stopped, serves each on a thread, and waits for them. The
/// adapter wakes the listener after setting the stop flag.
pub(crate) fn accept_until_stopped<C: Client>(
    accept: impl Fn() -> io::Result<C>,
    shared: Arc<Shared>,
) {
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
fn serve(mut client: impl Client, shared: &Shared) {
    if client.configure().is_err() {
        return;
    }
    let _ = exchange(&mut client, shared);
}

fn exchange(client: &mut impl Client, shared: &Shared) -> io::Result<()> {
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
    client: &mut impl Client,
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
    client: &mut impl Client,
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

pub(crate) fn route(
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
fn carry(client: &mut impl Client, mut upstream: TcpStream, initial: &[u8]) -> io::Result<()> {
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
