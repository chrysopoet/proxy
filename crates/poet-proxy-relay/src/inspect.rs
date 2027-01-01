//! HTTPS inspection: a certificate authority made for the relay's life, and the one
//! request of a tunnel to a host with a secret bound to it, read inside TLS so the placeholder can
//! be replaced. The relay checks the server name the program sends, resolves the host itself, and
//! checks the host's certificate.

use std::collections::HashMap;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::sync::{Arc, Mutex};

use poet_proxy::Host;
use rcgen::{BasicConstraints, CertificateParams, DnType, IsCa, Issuer, KeyPair, KeyUsagePurpose};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{
    ClientConfig, ClientConnection, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
};

use crate::http::{forwardable, parse, read_head, reply_on, BAD_REQUEST};
use crate::serve::{connect_public, refuse};
use crate::{lock, Client, Shared};

/// How long the authority's and the hosts' certificates are valid: a day, from an hour ago.
fn validity(params: &mut CertificateParams) {
    let now = time::OffsetDateTime::now_utc();
    params.not_before = now - time::Duration::hours(1);
    params.not_after = now + time::Duration::days(1);
}

/// The run's certificate authority. Its key is in memory only.
pub(crate) struct Authority {
    pem: String,
    issuer: Issuer<'static, KeyPair>,
    /// The certificate and key made for each host, kept for the relay's life.
    hosts: Mutex<HashMap<String, (CertificateDer<'static>, PrivatePkcs8KeyDer<'static>)>>,
}

impl Authority {
    /// A new authority: an ECDSA P-256 key and a certificate valid for a day.
    pub(crate) fn new() -> Result<Authority, rcgen::Error> {
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(Vec::<String>::new())?;
        params.is_ca = IsCa::Ca(BasicConstraints::Constrained(0));
        params.key_usages = vec![
            KeyUsagePurpose::KeyCertSign,
            KeyUsagePurpose::CrlSign,
            KeyUsagePurpose::DigitalSignature,
        ];
        params
            .distinguished_name
            .push(DnType::CommonName, "poet-proxy run authority");
        validity(&mut params);
        let certificate = params.self_signed(&key)?;
        Ok(Authority {
            pem: certificate.pem(),
            issuer: Issuer::new(params, key),
            hosts: Mutex::new(HashMap::new()),
        })
    }

    /// The authority's certificate, in PEM, which the program trusts.
    pub(crate) fn pem(&self) -> &str {
        &self.pem
    }

    /// The certificate and key for `host`, made the first time.
    fn for_host(
        &self,
        host: &str,
    ) -> Result<(CertificateDer<'static>, PrivatePkcs8KeyDer<'static>), rcgen::Error> {
        let mut hosts = lock(&self.hosts);
        if let Some((certificate, key)) = hosts.get(host) {
            return Ok((certificate.clone(), key.clone_key()));
        }
        let key = KeyPair::generate()?;
        let mut params = CertificateParams::new(vec![host.to_string()])?;
        params.distinguished_name.push(DnType::CommonName, host);
        validity(&mut params);
        let certificate = params.signed_by(&key, &self.issuer)?;
        let made = (
            certificate.der().clone(),
            PrivatePkcs8KeyDer::from(key.serialize_der()),
        );
        hosts.insert(host.to_string(), (made.0.clone(), made.1.clone_key()));
        Ok(made)
    }
}

/// The roots the hosts' certificates are checked against: the Mozilla roots, or the PEM
/// certificates a caller gave instead.
pub(crate) fn roots(pem: Option<&str>) -> Result<RootCertStore, String> {
    let mut store = RootCertStore::empty();
    match pem {
        None => store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(pem) => {
            use rustls::pki_types::pem::PemObject;
            for certificate in CertificateDer::pem_slice_iter(pem.as_bytes()) {
                let certificate = certificate.map_err(|error| error.to_string())?;
                store.add(certificate).map_err(|error| error.to_string())?;
            }
        }
    }
    Ok(store)
}

/// The cryptography of both connections: rustls's `aws-lc-rs` provider, whose key exchange offers
/// the post-quantum hybrid X25519MLKEM768 first.
pub(super) fn provider() -> Arc<rustls::crypto::CryptoProvider> {
    Arc::new(rustls::crypto::aws_lc_rs::default_provider())
}

/// The one request of a tunnel to `host`, a host with a secret bound to it. The `CONNECT` has been
/// read and allowed; `rest` is what followed it.
pub(crate) fn inspect(
    client: &mut impl Client,
    shared: &Shared,
    authority: &Authority,
    host: &Host,
    rest: &[u8],
) -> io::Result<()> {
    let refused = |shared: &Shared, path: &str| {
        let mut decision = shared.rules.decide(host, 443, path);
        decision.allowed = false;
        shared.record(decision);
    };
    if !rest.is_empty() {
        // A client that sends bytes before the answer to its CONNECT is not one the relay serves:
        // nothing it sent is carried.
        refused(shared, "");
        return Ok(());
    }
    let (certificate, key) = authority
        .for_host(host.as_str())
        .map_err(|error| io::Error::other(error.to_string()))?;
    let mut config = ServerConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_no_client_auth()
        .with_single_cert(vec![certificate], PrivateKeyDer::Pkcs8(key))
        .map_err(io::Error::other)?;
    config.alpn_protocols = vec![b"http/1.1".to_vec()];
    client.write_all(b"HTTP/1.1 200 Connection Established\r\n\r\n")?;
    let connection = ServerConnection::new(Arc::new(config)).map_err(io::Error::other)?;
    let mut program = StreamOwned::new(connection, client.try_clone()?);
    while program.conn.is_handshaking() {
        program.conn.complete_io(&mut program.sock)?;
    }
    // The name the program asked for must be the host it connected to.
    if program.conn.server_name() != Some(host.as_str()) {
        refused(shared, "");
        return Ok(());
    }
    let Some((head, body_start)) = read_head(&mut program)? else {
        return Ok(());
    };
    let Some(parsed) = parse(&head) else {
        return reply_on(&mut program, "400 Bad Request", BAD_REQUEST);
    };
    if Host::from_header(&parsed.host).as_ref() != Some(host) {
        refused(shared, &parsed.path);
        return reply_on(
            &mut program,
            "403 Forbidden",
            &shared.rules.denied_body(host),
        );
    }
    let Some(body) = read_body(&mut program, &head, body_start)? else {
        refused(shared, &parsed.path);
        return reply_on(&mut program, "411 Length Required", LENGTH_REQUIRED);
    };
    let decision = shared.rules.decide(host, 443, &parsed.path);
    if !decision.allowed {
        shared.record(decision);
        return reply_on(
            &mut program,
            "403 Forbidden",
            &shared.rules.denied_body(host),
        );
    }
    forward_https(shared, host, decision, &head, &body, &mut program)?;
    program.conn.send_close_notify();
    let _ = program.conn.complete_io(&mut program.sock);
    Ok(())
}

/// The answer to a request whose body is not given by its length.
pub(crate) const LENGTH_REQUIRED: &str = "{\"code\":\"length_required\"}";

/// The body of a request: the bytes `Content-Length` gives, starting with `start`, read from
/// `stream`. `None` for a body of another form (`Transfer-Encoding`), which the relay does not read.
pub(crate) fn read_body(
    stream: &mut impl Read,
    head: &[u8],
    start: Vec<u8>,
) -> io::Result<Option<Vec<u8>>> {
    if header(head, "transfer-encoding").is_some() {
        return Ok(None);
    }
    let length: usize = match header(head, "content-length") {
        Some(value) => value.trim().parse().map_err(|_| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                "a Content-Length that is not a number",
            )
        })?,
        None => 0,
    };
    let mut body = start;
    if body.len() < length {
        let mut more = vec![0u8; length - body.len()];
        stream.read_exact(&mut more)?;
        body.extend_from_slice(&more);
    }
    body.truncate(length);
    Ok(Some(body))
}

/// Sends one allowed request to `host` over TLS, and copies the answer to `to`: the relay resolves
/// the host, checks its certificate for its name, replaces the placeholder of a secret bound to it in
/// `Authorization`, sends `head` (in origin form) with `Connection: close` and `body`, and records
/// `decision` with the substitutions. A host it cannot reach, or whose certificate does not check,
/// gets nothing, and `to` gets `502`.
pub(crate) fn forward_https(
    shared: &Shared,
    host: &Host,
    mut decision: poet_proxy::Decision,
    head: &[u8],
    body: &[u8],
    to: &mut impl Write,
) -> io::Result<()> {
    let (upstream, reached) = match connect_public(shared, &format!("{}:443", host.as_str())) {
        Ok(connected) => connected,
        Err(refusal) => return refuse(shared, host, decision, refusal, to),
    };
    decision.address = Some(reached);
    let mut client_config = ClientConfig::builder_with_provider(provider())
        .with_safe_default_protocol_versions()
        .map_err(io::Error::other)?
        .with_root_certificates(shared.roots.clone())
        .with_no_client_auth();
    client_config.alpn_protocols = vec![b"http/1.1".to_vec()];
    let name = ServerName::try_from(host.as_str().to_string()).map_err(io::Error::other)?;
    let connection =
        ClientConnection::new(Arc::new(client_config), name).map_err(io::Error::other)?;
    let mut host_stream: StreamOwned<ClientConnection, TcpStream> =
        StreamOwned::new(connection, upstream);
    while host_stream.conn.is_handshaking() {
        if host_stream.conn.complete_io(&mut host_stream.sock).is_err() {
            shared.record(decision);
            return reply_on(to, "502 Bad Gateway", "{\"code\":\"upstream_certificate\"}");
        }
    }
    let (head, substitutions) = shared.substitute(host, &forwardable(head));
    decision.substitutions = substitutions;
    shared.record(decision);
    host_stream.write_all(&head)?;
    host_stream.write_all(body)?;
    host_stream.flush()?;
    copy_until_end(&mut host_stream, to)
}

/// Copies the host's answer to the program until the host ends it. A host that closes without TLS's
/// own end is common, and ends the answer as well.
fn copy_until_end(from: &mut impl Read, to: &mut impl Write) -> io::Result<()> {
    let mut buffer = [0u8; 16 * 1024];
    loop {
        match from.read(&mut buffer) {
            Ok(0) => break,
            Ok(read) => to.write_all(&buffer[..read])?,
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => break,
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(error),
        }
    }
    to.flush()
}

/// The value of the header `name` (lowercase) in a request head, if it has one.
fn header(head: &[u8], name: &str) -> Option<String> {
    let text = std::str::from_utf8(head).ok()?;
    text.split("\r\n").skip(1).find_map(|line| {
        let (key, value) = line.split_once(':')?;
        key.trim()
            .eq_ignore_ascii_case(name)
            .then(|| value.trim().to_string())
    })
}
