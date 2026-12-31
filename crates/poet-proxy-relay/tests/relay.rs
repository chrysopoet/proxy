//! The relay against a stand-in server on this machine: what reaches the host, what does not, and
//! what the decisions record. Unix only, as the relay is.
#![cfg(unix)]

use std::io::{self, Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread;

use poet_proxy::{Decision, Host, HostRule, Rules, Secret, SecretBinding};
use poet_proxy_relay::{Relay, Relays};

/// The placeholder prefix of these tests.
const PREFIX: &str = "example-placeholder-";

/// A stand-in host: it answers with the `Authorization` header it received, and it keeps what it
/// received, so a test can see what went on the wire.
struct StandIn {
    address: SocketAddr,
    received: Arc<Mutex<Vec<String>>>,
    connections: Arc<AtomicUsize>,
}

fn stand_in() -> StandIn {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let received = Arc::new(Mutex::new(Vec::new()));
    let connections = Arc::new(AtomicUsize::new(0));
    let (seen, count) = (received.clone(), connections.clone());
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            count.fetch_add(1, Ordering::SeqCst);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                if stream.read(&mut byte).unwrap_or(0) == 0 {
                    break;
                }
                head.push(byte[0]);
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            let auth = text
                .lines()
                .find_map(|line| line.strip_prefix("Authorization: "))
                .unwrap_or("none")
                .to_string();
            seen.lock().unwrap().push(text);
            let body = format!("auth={auth}");
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
        }
    });
    StandIn {
        address,
        received,
        connections,
    }
}

fn host(name: &str) -> Host {
    Host::new(name).unwrap()
}

/// The rules of these tests: `stand-in.test` and `open.test` are allowed; only `stand-in.test` gets
/// the token, which is `real-secret-value`.
fn rules() -> Rules {
    Rules::new(
        vec![
            HostRule::Name(host("stand-in.test")),
            HostRule::Name(host("open.test")),
        ],
        vec![SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![host("stand-in.test")],
        }],
        vec![Secret::new("TOKEN", "real-secret-value").unwrap()],
    )
    .unwrap()
}

/// A relay for `rules`, whose name lookup sends every allowed name to the stand-in.
fn open(stand: &StandIn, rules: &Rules) -> (tempfile::TempDir, Relay) {
    let folder = tempfile::tempdir().unwrap();
    let address = stand.address;
    let egress = Relays::new(folder.path(), PREFIX).resolve_locally_with(move |name: &str| {
        if name.ends_with(":80") || name.contains(".test:") {
            Ok(address)
        } else {
            Err(io::Error::other("no such host"))
        }
    });
    let relay = egress.open(rules).unwrap();
    (folder, relay)
}

/// Sends `raw` to the relay, and returns everything it answered.
fn ask(socket: &Path, raw: &str) -> String {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn an_allowed_request_reaches_the_host_with_the_real_value_and_its_answer_comes_back() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    let answer = ask(
        relay.address(),
        "GET /v1/items?key=k HTTP/1.1\r\nHost: stand-in.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert!(
        answer.ends_with("auth=Bearer real-secret-value"),
        "{answer}"
    );
    let seen = stand.received.lock().unwrap();
    assert!(seen[0].contains("Authorization: Bearer real-secret-value"));
    assert!(seen[0].contains("Connection: close"));
    let decisions = relay.close();
    assert_eq!(
        decisions,
        vec![Decision {
            host: "stand-in.test".into(),
            port: 80,
            path: "/v1/items".into(),
            allowed: true,
            allowed_by: Some("stand-in.test".into()),
            address: Some("127.0.0.1".parse().unwrap()),
            substitutions: 1,
        }]
    );
}

#[test]
fn a_host_that_is_not_allowed_is_refused_and_never_contacted() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    let answer = ask(relay.address(), "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden"), "{answer}");
    assert!(
        answer.contains(
            "{\"code\":\"egress_denied\",\"host\":\"evil.test\",\"policy_line\":\"hosts = ["
        ) && answer.ends_with("\\\"evil.test\\\"]\"}"),
        "{answer}"
    );
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
    let decisions = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(!decisions[0].allowed);
}

#[test]
fn a_placeholder_for_a_host_it_is_not_bound_to_is_forwarded_unchanged() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: open.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\n\r\n",
    );
    assert!(
        answer.ends_with("auth=Bearer example-placeholder-TOKEN"),
        "{answer}"
    );
    assert_eq!(relay.close()[0].substitutions, 0);
}

#[test]
fn a_placeholder_outside_the_authorization_header_is_never_replaced() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: stand-in.test\r\nX-Other: example-placeholder-TOKEN\r\n\r\n",
    );
    let seen = stand.received.lock().unwrap();
    assert!(seen[0].contains("X-Other: example-placeholder-TOKEN"));
    assert!(!seen[0].contains("real-secret-value"));
}

#[test]
fn a_host_header_with_a_port_is_matched_without_it() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: stand-in.test:80\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    assert_eq!(relay.close()[0].host, "stand-in.test");
}

#[test]
fn a_request_the_relay_cannot_read_is_a_bad_request_with_no_decision() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    let answer = ask(relay.address(), "GARBAGE\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 400 Bad Request"), "{answer}");
    assert!(relay.close().is_empty());
}

#[test]
fn an_allowed_host_that_cannot_be_reached_is_a_bad_gateway() {
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX)
        .resolve_locally_with(|_: &str| Err(io::Error::other("none")));
    let relay = egress.open(&rules()).unwrap();
    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: stand-in.test\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 502 Bad Gateway"), "{answer}");
    assert!(
        answer.ends_with("{\"code\":\"upstream_unreachable\"}"),
        "{answer}"
    );
}

#[test]
fn the_decisions_and_the_debug_output_never_hold_the_secret() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    ask(
        relay.address(),
        "GET /x?token=q HTTP/1.1\r\nHost: stand-in.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\n\r\n",
    );
    let decisions = relay.decisions();
    assert!(!format!("{decisions:?}").contains("real-secret-value"));
    assert!(!format!("{:?}", rules()).contains("real-secret-value"));
    assert_eq!(decisions[0].path, "/x", "the query is not recorded");
    relay.close();
}

#[test]
fn closing_the_relay_removes_its_socket_and_returns_every_decision() {
    let stand = stand_in();
    let (folder, relay) = open(&stand, &rules());
    let socket = relay.address().to_path_buf();
    ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: stand-in.test\r\n\r\n",
    );
    ask(relay.address(), "GET / HTTP/1.1\r\nHost: evil.test\r\n\r\n");
    let decisions = relay.close();
    assert_eq!(decisions.len(), 2);
    assert!(!socket.exists());
    drop(folder);
}

#[test]
fn a_socket_path_too_long_for_the_system_is_refused() {
    let folder = tempfile::tempdir().unwrap();
    let long = folder.path().join("x".repeat(120));
    let egress = Relays::new(long, PREFIX);
    match egress.open(&rules()) {
        Err(error) => assert_eq!(error.kind(), std::io::ErrorKind::Other),
        Ok(_) => panic!("a long socket path was accepted"),
    }
}

#[test]
fn a_proxied_request_in_absolute_form_reaches_the_host_in_origin_form() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    let answer = ask(
        relay.address(),
        "GET http://stand-in.test/v1?x=1 HTTP/1.1\r\nUser-Agent: test\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200 OK"), "{answer}");
    let seen = stand.received.lock().unwrap();
    assert!(
        seen[0].starts_with("GET /v1?x=1 HTTP/1.1\r\n"),
        "{}",
        seen[0]
    );
    assert_eq!(relay.close()[0].path, "/v1");
}

/// A stand-in host for tunnels: it answers every connection by echoing what it is sent.
fn echo() -> SocketAddr {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    thread::spawn(move || {
        for mut stream in listener.incoming().flatten() {
            thread::spawn(move || {
                let mut buffer = [0u8; 1024];
                while let Ok(read) = stream.read(&mut buffer) {
                    if read == 0 || stream.write_all(&buffer[..read]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    address
}

/// A relay whose name lookup sends every name to `address`, for tunnels.
fn open_to(address: SocketAddr, rules: &Rules) -> (tempfile::TempDir, Relay) {
    let folder = tempfile::tempdir().unwrap();
    let egress =
        Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(address));
    let relay = egress.open(rules).unwrap();
    (folder, relay)
}

/// The rules of the tunnel tests: `open.test` is allowed; `api.test` is allowed and has a secret.
fn tunnel_rules() -> Rules {
    Rules::new(
        vec![
            HostRule::Name(host("open.test")),
            HostRule::Name(host("api.test")),
        ],
        vec![SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![host("api.test")],
        }],
        vec![Secret::new("TOKEN", "real-secret-value").unwrap()],
    )
    .unwrap()
}

#[test]
fn a_tunnel_to_an_allowed_host_on_443_carries_bytes_both_ways() {
    let (_folder, relay) = open_to(echo(), &tunnel_rules());
    let mut stream = UnixStream::connect(relay.address()).unwrap();
    stream
        .write_all(b"CONNECT open.test:443 HTTP/1.1\r\nHost: open.test:443\r\n\r\nhello")
        .unwrap();
    let mut answer = Vec::new();
    let mut buffer = [0u8; 64];
    while !answer.ends_with(b"hello") {
        let read = stream.read(&mut buffer).unwrap();
        assert!(
            read > 0,
            "the tunnel closed: {:?}",
            String::from_utf8_lossy(&answer)
        );
        answer.extend_from_slice(&buffer[..read]);
    }
    let text = String::from_utf8_lossy(&answer).into_owned();
    assert!(
        text.starts_with("HTTP/1.1 200 Connection Established\r\n\r\n"),
        "{text}"
    );
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let decisions = relay.close();
    assert_eq!(
        decisions,
        vec![Decision {
            host: "open.test".into(),
            port: 443,
            path: String::new(),
            allowed: true,
            allowed_by: Some("open.test".into()),
            address: Some("127.0.0.1".parse().unwrap()),
            substitutions: 0,
        }]
    );
}

#[test]
fn a_tunnel_to_a_host_that_is_not_allowed_is_refused_and_never_connected() {
    let stand = echo();
    let (_folder, relay) = open_to(stand, &tunnel_rules());
    let answer = ask(relay.address(), "CONNECT evil.test:443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden"), "{answer}");
    assert!(
        answer.contains(
            "{\"code\":\"egress_denied\",\"host\":\"evil.test\",\"policy_line\":\"hosts = ["
        ) && answer.ends_with("\\\"evil.test\\\"]\"}"),
        "{answer}"
    );
    let decisions = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(!decisions[0].allowed);
}

#[test]
fn a_tunnel_to_another_port_is_refused_and_the_answer_names_the_port() {
    let (_folder, relay) = open_to(echo(), &tunnel_rules());
    let answer = ask(relay.address(), "CONNECT open.test:8443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 403 Forbidden"), "{answer}");
    assert!(
        answer.ends_with("{\"code\":\"egress_denied\",\"host\":\"open.test\",\"port\":8443}"),
        "{answer}"
    );
    assert_eq!(relay.close()[0].port, 8443);
}

#[test]
fn a_tunnel_to_a_host_with_a_secret_is_inspected_never_carried_blind() {
    // A bound host is inspected, not tunnelled; bytes sent before the relay's answer are
    // never carried to the host, and the refusal is recorded. The inspection itself is in
    // tests/inspect.rs.
    let (_folder, relay) = open_to(echo(), &tunnel_rules());
    let answer = ask(
        relay.address(),
        "CONNECT api.test:443 HTTP/1.1\r\n\r\nTOKEN-IN-THE-TUNNEL",
    );
    assert!(!answer.contains("TOKEN-IN-THE-TUNNEL"), "{answer}");
    let decisions = relay.close();
    assert!(!decisions[0].allowed, "the refusal is recorded");
}

#[test]
fn a_tunnel_whose_host_cannot_be_reached_is_a_bad_gateway() {
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX)
        .resolve_locally_with(|_: &str| Err(io::Error::other("none")));
    let relay = egress.open(&tunnel_rules()).unwrap();
    let answer = ask(relay.address(), "CONNECT open.test:443 HTTP/1.1\r\n\r\n");
    assert!(answer.starts_with("HTTP/1.1 502 Bad Gateway"), "{answer}");
}

#[test]
fn no_decision_holds_a_secret_or_a_header_value() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &rules());
    ask(
        relay.address(),
        "GET /v1?token=query-value HTTP/1.1\r\nHost: stand-in.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\nX-Api-Key: header-value\r\n\r\n",
    );
    ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: refused.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\n\r\n",
    );
    let decisions = relay.close();
    assert_eq!(decisions.len(), 2);
    assert_eq!(decisions[0].substitutions, 1);
    let recorded = format!("{decisions:?}");
    for value in ["real-secret-value", "header-value", "query-value", "Bearer"] {
        assert!(!recorded.contains(value), "{value} in {recorded}");
    }
}
