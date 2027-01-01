//! Shared TLS stand-in helpers for testkit integration tests.

use std::sync::Arc;

/// Generates a self-signed certificate for `host` and returns its PEM and a rustls `ServerConfig`.
pub fn self_signed_server(host: &str) -> (String, Arc<rustls::ServerConfig>) {
    let cert = rcgen::generate_simple_self_signed(vec![host.to_owned()]).unwrap();
    let key = rustls::pki_types::PrivatePkcs8KeyDer::from(cert.signing_key.serialize_der());
    let config = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(vec![cert.cert.der().clone()], key.into())
    .unwrap();
    (cert.cert.pem(), Arc::new(config))
}
