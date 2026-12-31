//! poet-proxy used as another product would: make the rules from a policy's hosts and secrets, ask them,
//! and open a relay that refuses a host with the line that would allow it.
#![cfg(unix)]

use std::io::{Read, Write};
use std::os::unix::net::UnixStream;

use poet_proxy::{Error, Host, HostRule, Rules, Secret, SecretBinding};
use poet_proxy_relay::Relays;

fn rules() -> Rules {
    Rules::new(
        vec![
            HostRule::new("api.example.com").unwrap(),
            HostRule::new("*.github.com").unwrap(),
        ],
        vec![SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![Host::new("api.example.com").unwrap()],
        }],
        vec![Secret::new("TOKEN", "real-value").unwrap()],
    )
    .unwrap()
}

#[test]
fn the_rules_decide_and_refuse_with_their_own_errors() {
    let rules = rules();
    let decision = rules.decide(&Host::new("raw.github.com").unwrap(), 80, "/a?b=c");
    assert!(decision.allowed);
    assert_eq!(decision.allowed_by.as_deref(), Some("*.github.com"));
    assert_eq!(decision.path, "/a");
    assert_eq!(
        Rules::new(
            vec![],
            vec![SecretBinding {
                name: "TOKEN".into(),
                hosts: vec![]
            }],
            vec![]
        ),
        Err(Error::SecretMissing {
            name: "TOKEN".into()
        })
    );
    assert!(matches!(
        HostRule::new("not a host"),
        Err(Error::BadHost(_))
    ));
}

#[test]
fn a_relay_refuses_a_host_with_the_line_that_allows_it_and_records_it() {
    let folder = tempfile::tempdir().unwrap();
    let relays = Relays::new(folder.path(), "consumer-placeholder-");
    let file = folder.path().join("file");
    std::fs::write(&file, []).unwrap();
    let failed = Relays::new(&file, "consumer-placeholder-").open(&rules());
    assert!(failed.is_err());
    for _ in 0..2 {
        let relay = relays.open(&rules()).unwrap();
        let socket = relay.address().to_owned();
        assert!(relay.decisions().is_empty());
        // A relay with a bound host inspects HTTPS, so it has an authority for the program to trust.
        assert!(relay.trust_anchor().unwrap().contains("BEGIN CERTIFICATE"));
        let mut stream = UnixStream::connect(relay.address()).unwrap();
        stream
            .write_all(b"GET http://crates.io/api HTTP/1.1\r\nHost: crates.io\r\n\r\n")
            .unwrap();
        stream.shutdown(std::net::Shutdown::Write).unwrap();
        let mut answer = String::new();
        stream.read_to_string(&mut answer).unwrap();
        assert!(answer.starts_with("HTTP/1.1 403"), "{answer}");
        assert!(
            answer.contains(
                r#""policy_line":"hosts = [\"api.example.com\", \"*.github.com\", \"crates.io\"]""#
            ),
            "{answer}"
        );
        let live = relay.decisions();
        let decisions = relay.close();
        assert!(!socket.exists());
        assert_eq!(live, decisions);
        assert_eq!(decisions.len(), 1);
        assert_eq!(decisions[0].host, "crates.io");
        assert!(!decisions[0].allowed);
    }
}
