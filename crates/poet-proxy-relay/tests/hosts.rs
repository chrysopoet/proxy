//! The host entries of the policy through the relay: a suffix pattern reaches the hosts
//! under it, and a name that resolves to a private address is refused, with nothing connected.
//! Unix only, as the relay is.
#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::path::Path;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::thread;

use poet_proxy::{Decision, Host, HostRule, Rules};
use poet_proxy_relay::Relays;

/// The placeholder prefix of these tests.
const PREFIX: &str = "example-placeholder-";

/// A stand-in server on this machine that counts the connections it gets and answers `200`.
fn stand_in() -> (SocketAddr, Arc<AtomicUsize>) {
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let connections = Arc::new(AtomicUsize::new(0));
    let count = connections.clone();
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
            let _ = stream
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok");
        }
    });
    (address, connections)
}

fn host(name: &str) -> Host {
    Host::new(name).unwrap()
}

/// Sends `raw` to the relay socket, and returns everything it answered.
fn ask(socket: &Path, raw: &str) -> String {
    let mut stream = UnixStream::connect(socket).unwrap();
    stream.write_all(raw.as_bytes()).unwrap();
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    let mut answer = String::new();
    stream.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn a_suffix_pattern_lets_a_request_reach_a_host_under_it_and_names_the_entry() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Suffix(host("test"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET /v1 HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 1);

    let decisions: Vec<Decision> = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(decisions[0].allowed);
    assert_eq!(decisions[0].allowed_by.as_deref(), Some("*.test"));
    assert_eq!(decisions[0].address, Some(stand.ip()));
}

#[test]
fn a_name_that_resolves_to_a_private_address_is_refused_and_nothing_connects() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Name(host("api.example"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    // The name resolves to the stand-in on 127.0.0.1, which is not public: the product refuses it.
    let egress = Relays::new(folder.path(), PREFIX).resolve_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"code\":\"egress_denied\""), "{answer}");
    assert!(answer.contains("\"policy_line\":null"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 0, "nothing connected");

    let decisions = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(!decisions[0].allowed, "the refusal is recorded");
    assert_eq!(decisions[0].allowed_by, None);
    assert_eq!(decisions[0].address, Some(stand.ip()));
}

#[test]
fn a_tunnel_to_a_name_that_resolves_to_a_private_address_is_refused() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Suffix(host("example"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 0, "nothing connected");
    let decisions = relay.close();
    assert!(!decisions[0].allowed);
    assert_eq!(decisions[0].address, Some(stand.ip()));
}

#[test]
fn any_host_reaches_a_public_host_and_the_decision_names_star() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Any], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: anything.example\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 1);
    let decisions = relay.close();
    assert!(decisions[0].allowed);
    assert_eq!(decisions[0].allowed_by.as_deref(), Some("*"));
    assert_eq!(decisions[0].address, Some(stand.ip()));
}

#[test]
fn any_host_still_refuses_a_private_address() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Any], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: anything.example\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"policy_line\":null"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 0, "nothing connected");
    assert!(!relay.close()[0].allowed);
}

#[test]
fn any_host_refuses_a_tunnel_to_a_port_other_than_443() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Any], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "CONNECT anything.example:8443 HTTP/1.1\r\nHost: anything.example:8443\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"port\":8443"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 0);
    relay.close();
}

#[test]
fn a_plain_request_to_a_port_other_than_80_is_refused_even_for_an_allowed_host() {
    let (stand, connections) = stand_in();
    let rules = Rules::new(vec![HostRule::Name(host("api.test"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(stand));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: api.test:8080\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"port\":8080"), "{answer}");
    assert_eq!(connections.load(Ordering::SeqCst), 0, "nothing connected");
    let decisions = relay.close();
    assert!(!decisions[0].allowed);
    assert_eq!(decisions[0].port, 8080);
}
