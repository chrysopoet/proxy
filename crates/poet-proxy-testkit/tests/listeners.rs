//! The same proxy contract on both transports.
use base64::prelude::{Engine, BASE64_STANDARD};
use poet_proxy::{HostRule, Rules};
use poet_proxy_relay::Relays;
use std::io::{Read, Write};
use std::net::TcpStream;

fn ask(mut stream: impl Read + Write, auth: &str, host: &str) -> String {
    write!(
        stream,
        "GET http://{host}/ HTTP/1.1\r\nHost: {host}\r\n{auth}\r\n"
    )
    .unwrap();
    let mut reply = String::new();
    stream.read_to_string(&mut reply).unwrap();
    reply
}

#[test]
fn listener_contract() {
    for tcp in [true, false] {
        let (addr, origin) = poet_proxy_testkit::origin();
        let dir = tempfile::tempdir().unwrap();
        let factory = Relays::new(dir.path(), "demo-").resolve_locally_with(move |_| Ok(addr));
        let rules = Rules::new(vec![HostRule::new("ok.test").unwrap()], vec![], vec![]).unwrap();
        let rows = if tcp {
            let relay = factory.loopback(&rules, 0).unwrap();
            let live = relay.subscribe();
            drop(relay.subscribe());
            let url = relay.proxy_url();
            let (user, address) = url
                .strip_prefix("http://")
                .unwrap()
                .split_once('@')
                .unwrap();
            let auth = format!(
                "Proxy-Authorization: Basic {}\r\n",
                BASE64_STANDARD.encode(user)
            );
            let connect = || TcpStream::connect(address).unwrap();
            assert!(ask(connect(), "", "ok.test").contains("407"));
            assert!(ask(connect(), &auth, "deny.test").contains("403"));
            assert_eq!(live.try_recv().unwrap(), relay.decisions()[0]);
            assert!(ask(connect(), &auth, "ok.test").contains("204"));
            assert_eq!(live.try_recv().unwrap(), relay.decisions()[1]);
            relay.close()
        } else {
            #[cfg(unix)]
            {
                let relay = factory.open(&rules).unwrap();
                let live = relay.subscribe();
                let connect = || std::os::unix::net::UnixStream::connect(relay.address()).unwrap();
                assert!(ask(connect(), "", "deny.test").contains("403"));
                assert_eq!(live.try_recv().unwrap(), relay.decisions()[0]);
                assert!(ask(connect(), "", "ok.test").contains("204"));
                assert_eq!(live.try_recv().unwrap(), relay.decisions()[1]);
                let rows = relay.close();
                assert_eq!(
                    live.try_recv(),
                    Err(std::sync::mpsc::TryRecvError::Disconnected)
                );
                rows
            }
            #[cfg(not(unix))]
            unreachable!()
        };
        assert_eq!(rows.len(), 2);
        assert!(!rows[0].allowed);
        assert!(rows[1].allowed);
        let head = origin.join().unwrap();
        assert!(!head.to_ascii_lowercase().contains("proxy-authorization"));
        assert!(head.starts_with("GET / HTTP"));
        if !cfg!(unix) {
            break;
        }
    }
}
