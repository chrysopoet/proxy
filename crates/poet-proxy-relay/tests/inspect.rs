//! HTTPS inspection, against a stand-in HTTPS host on this machine whose certificate a test
//! authority signed. The program's side is played by a TLS client that trusts the relay's authority.

#![cfg(unix)]

use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener};
use std::os::unix::net::UnixStream;
use std::sync::{Arc, Mutex};
use std::thread;

use poet_proxy::{Host, HostRule, Rules, Secret, SecretBinding};
use poet_proxy_relay::{Relay, Relays};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};

/// The placeholder prefix of these tests.
const PREFIX: &str = "example-placeholder-";

fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// A test authority, and a certificate it signed for `host`.
struct Authority {
    pem: String,
    certificate: CertificateDer<'static>,
    key: PrivatePkcs8KeyDer<'static>,
}

fn authority(host: &str) -> Authority {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca = CertificateParams::new(Vec::<String>::new()).unwrap();
    ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    let ca_certificate = ca.self_signed(&ca_key).unwrap();
    let issuer = Issuer::new(ca, ca_key);
    let key = KeyPair::generate().unwrap();
    let certificate = CertificateParams::new(vec![host.to_string()])
        .unwrap()
        .signed_by(&key, &issuer)
        .unwrap();
    Authority {
        pem: ca_certificate.pem(),
        certificate: certificate.der().clone(),
        key: PrivatePkcs8KeyDer::from(key.serialize_der()),
    }
}

/// A stand-in HTTPS host for `bound.test`: it answers each request with the `Authorization` header
/// it received, and records the heads it saw.
struct StandIn {
    address: SocketAddr,
    seen: Arc<Mutex<Vec<String>>>,
    /// For each connection: the key exchange group, and whether the handshake needed a retry.
    handshakes: Arc<Mutex<Vec<Handshake>>>,
    roots: String,
}

/// What one side of a TLS connection saw of its handshake.
type Handshake = (Option<rustls::NamedGroup>, Option<rustls::HandshakeKind>);

/// The key exchange group of a connection, and the kind of its handshake.
fn handshake(connection: &rustls::CommonState) -> Handshake {
    (
        connection
            .negotiated_key_exchange_group()
            .map(|group| group.name()),
        connection.handshake_kind(),
    )
}

fn stand_in() -> StandIn {
    let made = authority("bound.test");
    let config = Arc::new(
        rustls::ServerConfig::builder_with_provider(provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.certificate], PrivateKeyDer::Pkcs8(made.key))
            .unwrap(),
    );
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let address = listener.local_addr().unwrap();
    let seen = Arc::new(Mutex::new(Vec::new()));
    let recorded = seen.clone();
    let handshakes = Arc::new(Mutex::new(Vec::new()));
    let shaken = handshakes.clone();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(stream) = stream else { continue };
            let connection = rustls::ServerConnection::new(config.clone()).unwrap();
            let mut tls = rustls::StreamOwned::new(connection, stream);
            let mut head = Vec::new();
            let mut byte = [0u8; 1];
            while !head.ends_with(b"\r\n\r\n") {
                match tls.read(&mut byte) {
                    Ok(1) => head.push(byte[0]),
                    _ => break,
                }
            }
            let text = String::from_utf8_lossy(&head).into_owned();
            if text.is_empty() {
                continue;
            }
            recorded.lock().unwrap().push(text.clone());
            shaken.lock().unwrap().push(handshake(&tls.conn));
            let authorization = text
                .lines()
                .find_map(|line| line.strip_prefix("Authorization: "))
                .unwrap_or("none")
                .to_string();
            let _ = write!(
                tls,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{authorization}",
                authorization.len()
            );
            tls.conn.send_close_notify();
            let _ = tls.flush();
        }
    });
    StandIn {
        address,
        seen,
        handshakes,
        roots: made.pem,
    }
}

fn host(name: &str) -> Host {
    Host::new(name).unwrap()
}

/// `bound.test` has the token; `open.test` is allowed with no secret.
fn rules() -> Rules {
    Rules::new(
        vec![
            HostRule::Name(host("bound.test")),
            HostRule::Name(host("open.test")),
        ],
        vec![SecretBinding {
            name: "TOKEN".into(),
            hosts: vec![host("bound.test")],
        }],
        vec![Secret::new("TOKEN", "real-secret-value").unwrap()],
    )
    .unwrap()
}

fn open(stand: &StandIn, roots: &str) -> (tempfile::TempDir, Relay) {
    let folder = tempfile::tempdir().unwrap();
    let address = stand.address;
    let egress = Relays::new(folder.path(), PREFIX)
        .resolve_locally_with(move |name: &str| {
            if name.starts_with("bound.test:") {
                Ok(address)
            } else {
                Err(std::io::Error::other("no such host"))
            }
        })
        .check_upstreams_with(roots);
    let relay = egress.open(&rules()).unwrap();
    (folder, relay)
}

/// A certificate verifier that accepts anything, so a test can send a server name the relay must
/// refuse by itself.
#[derive(Debug)]
struct AcceptAll;

impl rustls::client::danger::ServerCertVerifier for AcceptAll {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        _dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        Ok(rustls::client::danger::HandshakeSignatureValid::assertion())
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

/// Plays the program: `CONNECT host:443`, then TLS with `name` as the server name, trusting the
/// relay's authority (or anything, with `accept_all`), then sends `request`. Returns the answer, or
/// what went wrong.
/// Opens a tunnel to `host` through the relay, as a program does: the relay's answer to the
/// `CONNECT` when it is not a 200, or the socket to speak TLS on.
fn tunnel(relay: &Relay, host: &str) -> Result<UnixStream, String> {
    let mut socket = UnixStream::connect(relay.address()).unwrap();
    write!(
        socket,
        "CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n"
    )
    .unwrap();
    let mut answer = Vec::new();
    let mut byte = [0u8; 1];
    while !answer.ends_with(b"\r\n\r\n") {
        if socket.read(&mut byte).unwrap() == 0 {
            break;
        }
        answer.push(byte[0]);
    }
    let answer = String::from_utf8_lossy(&answer).into_owned();
    if !answer.starts_with("HTTP/1.1 200") {
        return Err(answer);
    }
    Ok(socket)
}

/// The program's side of a tunnel: TLS to `name` inside it, trusting the relay's authority (or any
/// certificate), and `request` sent; the reply, or what went wrong.
fn program(
    relay: &Relay,
    host: &str,
    name: &str,
    accept_all: bool,
    request: &str,
) -> Result<String, String> {
    program_with_handshake(relay, host, name, accept_all, request).map(|(reply, _)| reply)
}

/// As [`program`], with what the program saw of its handshake with the relay.
fn program_with_handshake(
    relay: &Relay,
    host: &str,
    name: &str,
    accept_all: bool,
    request: &str,
) -> Result<(String, Handshake), String> {
    let socket = tunnel(relay, host)?;
    let builder = rustls::ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .unwrap();
    let config = if accept_all {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(AcceptAll))
            .with_no_client_auth()
    } else {
        let mut roots = rustls::RootCertStore::empty();
        use rustls::pki_types::pem::PemObject;
        for certificate in CertificateDer::pem_slice_iter(relay.trust_anchor().unwrap().as_bytes())
        {
            roots.add(certificate.unwrap()).unwrap();
        }
        builder.with_root_certificates(roots).with_no_client_auth()
    };
    let connection = rustls::ClientConnection::new(
        Arc::new(config),
        ServerName::try_from(name.to_string()).unwrap(),
    )
    .unwrap();
    let mut tls = rustls::StreamOwned::new(connection, socket);
    tls.write_all(request.as_bytes())
        .map_err(|error| error.to_string())?;
    let mut reply = String::new();
    match tls.read_to_string(&mut reply) {
        Ok(_) => {}
        Err(error) if error.kind() == std::io::ErrorKind::UnexpectedEof && !reply.is_empty() => {}
        Err(error) => return Err(error.to_string()),
    }
    Ok((reply, handshake(&tls.conn)))
}

const REQUEST: &str = "GET /data?x=1 HTTP/1.1\r\nHost: bound.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\n\r\n";

#[test]
fn a_request_to_a_bound_host_reaches_it_with_the_real_value_and_is_recorded() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let reply = program(&relay, "bound.test", "bound.test", false, REQUEST).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    assert!(reply.ends_with("Bearer real-secret-value"), "{reply}");
    let seen = stand.seen.lock().unwrap().clone();
    assert_eq!(seen.len(), 1);
    assert!(seen[0].contains("Connection: close"), "{}", seen[0]);
    assert!(!seen[0].contains("example-placeholder"), "{}", seen[0]);
    let decisions = relay.close();
    assert_eq!(decisions.len(), 1, "{decisions:?}");
    assert_eq!(decisions[0].host, "bound.test");
    assert_eq!(decisions[0].port, 443);
    assert_eq!(decisions[0].path, "/data");
    assert!(decisions[0].allowed);
    assert_eq!(decisions[0].substitutions, 1);
}

#[test]
fn both_connections_of_an_inspected_tunnel_use_the_post_quantum_hybrid_key_exchange() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let (reply, program_side) =
        program_with_handshake(&relay, "bound.test", "bound.test", false, REQUEST).unwrap();
    assert!(reply.starts_with("HTTP/1.1 200"), "{reply}");
    // A full handshake, without a retry: the first message offered the hybrid group.
    let hybrid = (
        Some(rustls::NamedGroup::X25519MLKEM768),
        Some(rustls::HandshakeKind::Full),
    );
    assert_eq!(program_side, hybrid, "the relay as the program's server");
    let host_side = stand.handshakes.lock().unwrap().clone();
    assert_eq!(host_side, vec![hybrid], "the relay as the host's client");
}

#[test]
fn a_server_name_that_is_not_the_hosts_is_refused_and_the_host_never_contacted() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let reply = program(&relay, "bound.test", "other.test", true, REQUEST);
    assert!(
        !reply.as_deref().unwrap_or("").contains("real-secret-value"),
        "{reply:?}"
    );
    assert!(stand.seen.lock().unwrap().is_empty());
    let decisions = relay.close();
    assert_eq!(decisions.len(), 1);
    assert!(!decisions[0].allowed);
}

#[test]
fn a_host_whose_certificate_does_not_check_gets_nothing_and_the_program_502() {
    let stand = stand_in();
    let other = authority("bound.test");
    let (_folder, relay) = open(&stand, &other.pem);
    let reply = program(&relay, "bound.test", "bound.test", false, REQUEST).unwrap();
    assert!(reply.starts_with("HTTP/1.1 502"), "{reply}");
    assert!(reply.contains("upstream_certificate"), "{reply}");
    assert!(
        stand.seen.lock().unwrap().is_empty(),
        "the host got the request"
    );
}

#[test]
fn a_chunked_request_body_gets_411() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let chunked =
        "POST /up HTTP/1.1\r\nHost: bound.test\r\nTransfer-Encoding: chunked\r\n\r\n0\r\n\r\n";
    let reply = program(&relay, "bound.test", "bound.test", false, chunked).unwrap();
    assert!(reply.starts_with("HTTP/1.1 411"), "{reply}");
    assert!(stand.seen.lock().unwrap().is_empty());
}

#[test]
fn only_a_relay_with_a_bound_host_has_an_authority() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let pem = relay.trust_anchor().unwrap();
    assert!(pem.starts_with("-----BEGIN CERTIFICATE-----"), "{pem}");
    let folder = tempfile::tempdir().unwrap();
    let plain = Relays::new(folder.path(), PREFIX)
        .open(&Rules::new(vec![HostRule::Name(host("open.test"))], vec![], vec![]).unwrap())
        .unwrap();
    assert_eq!(plain.trust_anchor(), None);
}

/// Sends `request` to the relay as plain text, as BusyBox `wget` sends an `https://` URL to its
/// proxy, and returns the answer.
fn plain(relay: &Relay, request: &str) -> String {
    let mut socket = UnixStream::connect(relay.address()).unwrap();
    socket.write_all(request.as_bytes()).unwrap();
    let mut answer = String::new();
    socket.read_to_string(&mut answer).unwrap();
    answer
}

#[test]
fn an_https_url_sent_to_the_proxy_is_fetched_by_the_relay_over_checked_tls() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let answer = plain(
        &relay,
        "GET https://bound.test/data?x=1 HTTP/1.1\r\nHost: bound.test\r\nAuthorization: Bearer example-placeholder-TOKEN\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(answer.ends_with("Bearer real-secret-value"), "{answer}");
    let seen = stand.seen.lock().unwrap().clone();
    assert!(
        seen[0].starts_with("GET /data?x=1 HTTP/1.1\r\n"),
        "origin form: {}",
        seen[0]
    );
    let decisions = relay.close();
    assert_eq!(decisions.len(), 1);
    assert_eq!(
        (
            decisions[0].port,
            decisions[0].allowed,
            decisions[0].substitutions
        ),
        (443, true, 1)
    );
}

#[test]
fn an_https_url_for_a_host_not_allowed_or_another_port_is_refused() {
    let stand = stand_in();
    let (_folder, relay) = open(&stand, &stand.roots);
    let denied = plain(
        &relay,
        "GET https://evil.test/ HTTP/1.1\r\nHost: evil.test\r\n\r\n",
    );
    assert!(denied.starts_with("HTTP/1.1 403"), "{denied}");
    assert!(denied.contains("egress_denied"), "{denied}");
    let port = plain(
        &relay,
        "GET https://bound.test:8443/ HTTP/1.1\r\nHost: bound.test:8443\r\n\r\n",
    );
    assert!(port.starts_with("HTTP/1.1 403"), "{port}");
    assert!(port.contains("8443"), "{port}");
    assert!(stand.seen.lock().unwrap().is_empty());
    let decisions = relay.close();
    assert!(decisions.iter().all(|decision| !decision.allowed));
}

#[test]
fn an_https_url_whose_host_certificate_does_not_check_gets_502() {
    let stand = stand_in();
    let other = authority("bound.test");
    let (_folder, relay) = open(&stand, &other.pem);
    let answer = plain(
        &relay,
        "GET https://bound.test/ HTTP/1.1\r\nHost: bound.test\r\n\r\n",
    );
    assert!(answer.starts_with("HTTP/1.1 502"), "{answer}");
    assert!(stand.seen.lock().unwrap().is_empty());
}
