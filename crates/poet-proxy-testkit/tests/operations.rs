//! Public local fixture for direct and composed reads.
use poet_proxy::{Host, HostRule, Rules, Secret, SecretBinding};
use poet_proxy_relay::operation::{Event, Id, Journal, Outcome, Request};
use poet_proxy_relay::Relays;
use std::io::{BufRead, BufReader, Write};
use std::net::TcpListener;
use std::sync::Arc;
use std::thread;

fn host(name: &str) -> Host {
    Host::new(name).unwrap()
}

#[test]
fn proxy_route() {
    use base64::prelude::{Engine, BASE64_STANDARD};
    use poet_proxy_relay::ProxyState;
    use std::net::{Shutdown, TcpStream};
    let (factory, forbidden, origin) = fixture("HTTP/1.1 200 OK\r\n\r\n");
    let proxy = TcpListener::bind("127.0.0.1:0").unwrap();
    let endpoint = proxy.local_addr().unwrap();
    let password = "agent:proxy-dummy";
    let credentials = Secret::new("PROXY", password).unwrap();
    let (factory, audit) = factory.via_proxy(endpoint, Some(credentials));
    let tunnel = thread::spawn(move || {
        let (mut client, _) = proxy.accept().unwrap();
        let mut reader = BufReader::new(&client);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        assert!(head.contains(&BASE64_STANDARD.encode(password)));
        assert!(!head.contains("dummy-value"));
        let target = head.split_whitespace().nth(1).unwrap();
        assert!(target.starts_with("127.0.0.1:"));
        let mut upstream = TcpStream::connect(target).unwrap();
        client.write_all(b"HTTP/1.1 200 OK\r\n\r\n").unwrap();
        let mut request = client.try_clone().unwrap();
        let mut sender = upstream.try_clone().unwrap();
        let task = thread::spawn(move || std::io::copy(&mut request, &mut sender));
        let _ = std::io::copy(&mut upstream, &mut client);
        let _ = client.shutdown(Shutdown::Both);
        let _ = task.join().unwrap();
    });
    let lookup = |name| factory.lookup(&rules(), host(name), "TOKEN").unwrap();
    let id = Id(22, 7);
    let scope = lookup("ok.test").scope(2);
    assert!(scope.hop(2, &host("ok.test"), 22).is_none());
    assert!(audit.try_recv().is_err());
    let read = scope.hop(2, &host("ok.test"), 443).unwrap();
    let result = read.head(id, &host("ok.test"), "/item");
    assert_eq!(result.outcome, Outcome::Completed(200));
    tunnel.join().unwrap();
    let head = origin.join().unwrap();
    assert!(head.contains("Bearer dummy-value"));
    assert!(!head.contains(&BASE64_STANDARD.encode(password)));
    let start = audit.try_recv().unwrap();
    let end = audit.try_recv().unwrap();
    assert_eq!(start.operation, Some(id));
    assert_eq!(start.tunnel, end.tunnel);
    assert_eq!(end.state, ProxyState::Open);
    let bypass = forbidden.local_addr().unwrap();
    let fail = factory
        .resolve_locally_with(move |_| Ok(bypass))
        .lookup(&rules(), host("ok.test"), "TOKEN")
        .unwrap()
        .head(Id(22, 8), &host("ok.test"), "/");
    assert_eq!(fail.outcome, Outcome::Indeterminate);
    let failed: Vec<_> = audit.try_iter().collect();
    assert_eq!(failed[1].state, ProxyState::Failed);
    let trace = format!("{start:?}{end:?}{failed:?}");
    for value in [password, "dummy-value", &BASE64_STANDARD.encode(password)] {
        assert!(!trace.contains(value));
    }
    assert!(forbidden.accept().is_err());
}

#[test]
fn destination_scope() {
    let response = "HTTP/1.1 307 Temporary Redirect\r\nLocation: https://other.test/\r\n\r\n";
    let (factory, forbidden, worker) = fixture(response);
    let target = host("ok.test");
    let scope = factory
        .lookup(&rules(), target.clone(), "TOKEN")
        .unwrap()
        .scope(9);
    let allowed = scope.hop(9, &target, 443).unwrap();
    assert_eq!(
        allowed.head(Id(6, 1), &target, "/").outcome,
        Outcome::Completed(307)
    );
    let request = worker.join().unwrap();
    assert!(request.contains("Authorization: Bearer dummy-value"));
    assert!(scope.hop(9, &host("other.test"), 443).is_none());
    assert!(scope.hop(9, &target, 8443).is_none());
    assert!(scope.hop(10, &target, 443).is_none());
    let retry = scope.hop(9, &target, 443).unwrap();
    scope.revoke();
    assert_eq!(retry.head(Id(6, 2), &target, "/").outcome, Outcome::Denied);
    assert!(scope.hop(9, &target, 443).is_none());
    assert_eq!(
        forbidden.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}

#[test]
fn narrow_only() {
    use poet_proxy_relay::operation::Inspection;
    let response = "HTTP/1.1 302 Found\r\nLocation: https://other.test/\r\n\r\n";
    let (factory, forbidden, worker) = fixture(response);
    let program = tempfile::NamedTempFile::new().unwrap();
    let run = |path: &str, verdict: Option<bool>| {
        let grant = factory
            .lookup(&rules(), host("ok.test"), "TOKEN")
            .unwrap()
            .pin(program.path(), "/read")
            .unwrap();
        let request = Request {
            client: &mut program.reopen().unwrap(),
            host: &host("ok.test"),
            port: 443,
            method: "HEAD",
            path,
        };
        grant.inspect(Id(3, 5), request, |_, resource| {
            assert_eq!(resource, "/read");
            verdict.ok_or_else(|| std::io::Error::other("dummy-value"))
        })
    };
    for (path, verdict, reason) in [
        ("/read", None, Inspection::Unavailable),
        ("/read", Some(false), Inspection::Blocked),
        ("/read\r\n", Some(true), Inspection::OutsideGrant),
        ("/write", None, Inspection::OutsideGrant),
    ] {
        let result = run(path, verdict);
        assert_eq!(result.0.outcome, Outcome::Denied);
        assert_eq!(result.1, reason);
        assert!(!format!("{result:?}").contains("dummy-value"));
    }
    let (receipt, reason) = run("/read", Some(true));
    assert_eq!(reason, Inspection::Passed);
    assert_eq!(receipt.outcome, Outcome::Completed(302));
    assert!(worker.join().unwrap().contains("Bearer dummy-value"));
    assert!(forbidden.accept().is_err());
}

#[test]
fn pinned_request() {
    let response = "HTTP/1.1 302 Found\r\nLocation: https://other.test/\r\n\r\n";
    let (factory, forbidden, worker) = fixture(response);
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("client");
    std::fs::write(&file, "approved").unwrap();
    let mut image = std::fs::File::open(&file).unwrap();
    let pin = || {
        factory
            .lookup(&rules(), host("ok.test"), "TOKEN")
            .unwrap()
            .pin(&file, "/read")
            .unwrap()
    };
    for (name, method, path, expected) in [
        ("other.test", "HEAD", "/read", Outcome::Denied),
        ("ok.test", "POST", "/read", Outcome::Denied),
        ("ok.test", "HEAD", "/write", Outcome::Denied),
        ("ok.test", "HEAD", "/read", Outcome::Completed(302)),
    ] {
        let request = Request {
            client: &mut image,
            host: &host(name),
            port: 443,
            method,
            path,
        };
        assert_eq!(pin().execute(Id(4, 1), request).outcome, expected);
    }
    let head = worker.join().unwrap();
    assert!(head.contains("Bearer dummy-value"));
    assert!(!head.contains("dummy-TOKEN"));
    let grant = pin();
    std::fs::rename(&file, dir.path().join("old")).unwrap();
    std::fs::write(&file, "replacement").unwrap();
    let request = Request {
        client: &mut image,
        host: &host("ok.test"),
        port: 443,
        method: "HEAD",
        path: "/read",
    };
    assert_eq!(grant.execute(Id(4, 2), request).outcome, Outcome::Denied);
    assert!(forbidden.accept().is_err());
}

#[test]
fn disconnect_and_resume() {
    let (factory, forbidden, worker) = fixture("");
    let grant = || factory.lookup(&rules(), host("ok.test"), "TOKEN").unwrap();
    let mut journal = Journal::default();
    let mut saved = Vec::new();
    let id = Id(2, 1);
    let target = host("ok.test");
    let result = journal
        .once(id, grant(), &target, "/once", |event| {
            saved.push(event);
            Ok(())
        })
        .unwrap();
    assert!(worker.join().unwrap().contains("HEAD /once"));
    assert_eq!(result.outcome, Outcome::Indeterminate);
    assert_eq!(saved, [Event::Attempted(id), Event::Finished(result)]);
    for len in [1, 2] {
        let mut resumed = Journal::resume(saved[..len].to_vec());
        assert!(!resumed.reusable_as_pure());
        let replay = resumed
            .once(id, grant(), &target, "/once", |_| panic!("retried"))
            .unwrap();
        assert_eq!(replay, result);
    }
    let denied = journal
        .once(Id(2, 2), grant(), &host("other.test"), "/", |event| {
            saved.push(event);
            Ok(())
        })
        .unwrap();
    assert_eq!(denied.outcome, Outcome::Denied);
    assert!(forbidden.accept().is_err());
    assert!(!format!("{saved:?}").contains("dummy-value"));
}

fn rules() -> Rules {
    Rules::new(
        vec![
            HostRule::new("ok.test").unwrap(),
            HostRule::new("other.test").unwrap(),
        ],
        vec![SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![host("ok.test")],
        }],
        vec![Secret::new("TOKEN", "dummy-value").unwrap()],
    )
    .unwrap()
}

fn fixture(response: &'static str) -> (Relays, TcpListener, thread::JoinHandle<String>) {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let forbidden = TcpListener::bind("127.0.0.1:0").unwrap();
    forbidden.set_nonblocking(true).unwrap();
    let other = forbidden.local_addr().unwrap();
    let addr = origin.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["ok.test".to_owned()]).unwrap();
    let factory = Relays::new(".", "dummy-")
        .check_upstreams_with(cert.cert.pem())
        .resolve_locally_with(move |name| Ok(if name == "ok.test:443" { addr } else { other }));
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    let worker = thread::spawn(move || {
        let (socket, _) = origin.accept().unwrap();
        let server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        let mut stream = rustls::StreamOwned::new(server, socket);
        let mut reader = BufReader::new(&mut stream);
        let mut head = String::new();
        while !head.ends_with("\r\n\r\n") {
            assert_ne!(reader.read_line(&mut head).unwrap(), 0);
        }
        stream.write_all(response.as_bytes()).unwrap();
        stream.flush().unwrap();
        head
    });
    (factory, forbidden, worker)
}

#[test]
fn composed_lookup() {
    let (factory, forbidden, worker) = fixture("HTTP/1.1 200 OK\r\nX-Echo: dummy-value\r\n\r\n");
    let grant = || factory.lookup(&rules(), host("ok.test"), "TOKEN").unwrap();
    let result = grant().head(Id(7, 1), &host("ok.test"), "/item");
    assert_eq!(result.id, Id(7, 1));
    assert_eq!(result.outcome, Outcome::Completed(200));
    assert!(!format!("{result:?}").contains("dummy-value"));
    let head = worker.join().unwrap();
    assert!(head.starts_with("HEAD /item HTTP/1.1"));
    assert!(head.contains("Authorization: Bearer dummy-value\r\n"));
    let denied = grant().head(Id(7, 2), &host("other.test"), "/item");
    assert_eq!(denied.outcome, Outcome::Denied);
    assert_eq!(
        forbidden.accept().unwrap_err().kind(),
        std::io::ErrorKind::WouldBlock
    );
}
