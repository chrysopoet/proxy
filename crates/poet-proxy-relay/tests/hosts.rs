//! The host entries of the policy through the relay: a suffix pattern reaches the hosts
//! under it, and a name that resolves to a private address is refused, with nothing connected.
//! Unix only, as the relay is.
#![cfg(unix)]

use std::sync::atomic::Ordering;

use poet_proxy::{Decision, Host, HostRule, Rules};
use poet_proxy_relay::Relays;
use poet_proxy_testkit::{ask_unix as ask, HttpStandIn};

/// The placeholder prefix of these tests.
const PREFIX: &str = "example-placeholder-";

fn host(name: &str) -> Host {
    Host::new(name).unwrap()
}

#[test]
fn a_suffix_pattern_lets_a_request_reach_a_host_under_it_and_names_the_entry() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Suffix(host("test"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress =
        Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET /v1 HTTP/1.1\r\nHost: api.test\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(stand.connections.load(Ordering::SeqCst), 1);

    let decisions: Vec<Decision> = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(decisions[0].allowed);
    assert_eq!(decisions[0].allowed_by.as_deref(), Some("*.test"));
    assert_eq!(decisions[0].address, Some(address.ip()));
}

#[test]
fn a_name_that_resolves_to_a_private_address_is_refused_and_nothing_connects() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Name(host("api.example"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    // The name resolves to the stand-in on 127.0.0.1, which is not public: the product refuses it.
    let egress = Relays::new(folder.path(), PREFIX).resolve_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: api.example\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"code\":\"egress_denied\""), "{answer}");
    assert!(answer.contains("\"policy_line\":null"), "{answer}");
    assert_eq!(
        stand.connections.load(Ordering::SeqCst),
        0,
        "nothing connected"
    );

    let decisions = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(!decisions[0].allowed, "the refusal is recorded");
    assert_eq!(decisions[0].allowed_by, None);
    assert_eq!(decisions[0].address, Some(address.ip()));
}

#[test]
fn a_tunnel_to_a_name_that_resolves_to_a_private_address_is_refused() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Suffix(host("example"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "CONNECT api.example:443 HTTP/1.1\r\nHost: api.example:443\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert_eq!(
        stand.connections.load(Ordering::SeqCst),
        0,
        "nothing connected"
    );
    let decisions = relay.close();
    assert!(!decisions[0].allowed);
    assert_eq!(decisions[0].address, Some(address.ip()));
}

#[test]
fn any_host_reaches_a_public_host_and_the_decision_names_star() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Any], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress =
        Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: anything.example\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert_eq!(stand.connections.load(Ordering::SeqCst), 1);
    let decisions = relay.close();
    assert!(decisions[0].allowed);
    assert_eq!(decisions[0].allowed_by.as_deref(), Some("*"));
    assert_eq!(decisions[0].address, Some(address.ip()));
}

#[test]
fn any_host_still_refuses_a_private_address() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Any], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress = Relays::new(folder.path(), PREFIX).resolve_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: anything.example\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"policy_line\":null"), "{answer}");
    assert_eq!(
        stand.connections.load(Ordering::SeqCst),
        0,
        "nothing connected"
    );
    assert!(!relay.close()[0].allowed);
}

#[test]
fn any_host_refuses_a_tunnel_to_a_port_other_than_443() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Any], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress =
        Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "CONNECT anything.example:8443 HTTP/1.1\r\nHost: anything.example:8443\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"port\":8443"), "{answer}");
    assert_eq!(stand.connections.load(Ordering::SeqCst), 0);
    relay.close();
}

#[test]
fn a_plain_request_to_a_port_other_than_80_is_refused_even_for_an_allowed_host() {
    let stand = HttpStandIn::ok();
    let address = stand.address;
    let rules = Rules::new(vec![HostRule::Name(host("api.test"))], vec![], vec![]).unwrap();
    let folder = tempfile::tempdir().unwrap();
    let egress =
        Relays::new(folder.path(), PREFIX).resolve_locally_with(move |_: &str| Ok(address));
    let relay = egress.open(&rules).unwrap();

    let answer = ask(
        relay.address(),
        "GET / HTTP/1.1\r\nHost: api.test:8080\r\nConnection: close\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
    assert!(answer.contains("\"port\":8080"), "{answer}");
    assert_eq!(
        stand.connections.load(Ordering::SeqCst),
        0,
        "nothing connected"
    );
    let decisions = relay.close();
    assert!(!decisions[0].allowed);
    assert_eq!(decisions[0].port, 8080);
}
