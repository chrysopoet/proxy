//! Upstream failures on a real loopback proxy.
use base64::prelude::{Engine, BASE64_STANDARD};
use poet_proxy::{HostRule, Rules};
use poet_proxy_relay::Relays;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::sync::Arc;
use std::time::Duration;

fn request(addr: std::net::SocketAddr, scheme: &str) -> String {
    let rules = Rules::new(vec![HostRule::new("ok.test").unwrap()], vec![], vec![]).unwrap();
    let relay = Relays::new(".", "dummy-")
        .resolve_locally_with(move |_| Ok(addr))
        .loopback(&rules, 0)
        .unwrap();
    let url = relay.proxy_url();
    let (auth, address) = url
        .strip_prefix("http://")
        .unwrap()
        .split_once('@')
        .unwrap();
    let mut stream = TcpStream::connect(address).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(5)))
        .unwrap();
    let token = BASE64_STANDARD.encode(auth);
    write!(stream, "GET {scheme}://ok.test/ HTTP/1.1\r\nHost: ok.test\r\nProxy-Authorization: Basic {token}\r\n\r\n").unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    assert_eq!(relay.close().len(), 1);
    response
}

#[test]
fn refused() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = origin.local_addr().unwrap();
    drop(origin);
    assert!(request(addr, "http").starts_with("HTTP/1.1 502"));
}

#[test]
fn stalled() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = origin.local_addr().unwrap();
    let client = std::thread::spawn(move || request(addr, "http"));
    let (mut socket, _) = origin.accept().unwrap();
    let mut buf = [0; 512];
    assert!(socket.read(&mut buf).unwrap() > 0);
    assert!(!client.is_finished());
    socket.write_all(b"HTTP/1.1 503 Busy\r\n\r\n").unwrap();
    drop(socket);
    assert!(client.join().unwrap().contains("503 Busy"));
}

#[test]
fn untrusted_certificate() {
    let origin = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = origin.local_addr().unwrap();
    let cert = rcgen::generate_simple_self_signed(vec!["ok.test".to_owned()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    let worker = std::thread::spawn(move || {
        let (mut socket, _) = origin.accept().unwrap();
        let mut server = rustls::ServerConnection::new(Arc::new(config)).unwrap();
        assert!(server.complete_io(&mut socket).is_err());
    });
    let result = request(addr, "https");
    assert!(result.contains("upstream_certificate"));
    worker.join().unwrap();
}
