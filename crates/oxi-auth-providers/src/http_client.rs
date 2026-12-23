use std::sync::Arc;
use std::time::Duration;

use oxi_auth_core::{AuthError, AuthResult};
use reqwest::Client;

/// TLS policy for outbound HTTP clients in `oxi-auth-providers`.
///
/// Defaults to strict TLS 1.3 with `rustls` + `aws-lc-rs` (preferring hybrid post-quantum
/// `X25519MLKEM768`). Setting `allow_legacy_tls12 = true` opts in to TLS 1.2 fallback strictly
/// for compatibility with older external OIDC/mail servers.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct HttpTlsOptions {
    pub allow_legacy_tls12: bool,
}

impl HttpTlsOptions {
    /// Strict TLS 1.3 only (default).
    #[must_use]
    pub const fn strict_tls13() -> Self {
        Self {
            allow_legacy_tls12: false,
        }
    }

    /// Opt in to TLS 1.2 fallback alongside TLS 1.3 for legacy external endpoints.
    #[must_use]
    pub const fn with_legacy_tls12(mut self, allow: bool) -> Self {
        self.allow_legacy_tls12 = allow;
        self
    }
}

/// Build a shared, pooled async `reqwest 0.13.5` HTTP client pinned explicitly to
/// strict TLS 1.3 (`rustls` + `aws-lc-rs` with `X25519MLKEM768` preferred + `webpki-roots`),
/// with redirects disabled and strict timeouts.
///
/// Strictly async: ZERO `reqwest::blocking` anywhere in the workspace.
pub fn build_pooled_rustls_client(
    connect_timeout: Duration,
    request_timeout: Duration,
    user_agent: &str,
) -> AuthResult<Client> {
    build_pooled_rustls_client_with_tls(
        connect_timeout,
        request_timeout,
        user_agent,
        HttpTlsOptions::strict_tls13(),
    )
}

/// Like [`build_pooled_rustls_client`], with an explicit [`HttpTlsOptions`] policy (allowing
/// opt-in TLS 1.2 fallback for legacy external endpoints when `tls.allow_legacy_tls12` is `true`).
pub fn build_pooled_rustls_client_with_tls(
    connect_timeout: Duration,
    request_timeout: Duration,
    user_agent: &str,
    tls: HttpTlsOptions,
) -> AuthResult<Client> {
    let root_store =
        rustls::RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    build_pooled_rustls_client_with_roots(
        connect_timeout,
        request_timeout,
        user_agent,
        root_store,
        tls,
    )
}

pub(crate) fn build_pooled_rustls_client_with_roots(
    connect_timeout: Duration,
    request_timeout: Duration,
    user_agent: &str,
    root_store: rustls::RootCertStore,
    tls: HttpTlsOptions,
) -> AuthResult<Client> {
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let versions: &[&rustls::SupportedProtocolVersion] = if tls.allow_legacy_tls12 {
        &[&rustls::version::TLS13, &rustls::version::TLS12]
    } else {
        &[&rustls::version::TLS13]
    };
    let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| AuthError::InvalidConfig(format!("failed configuring rustls TLS: {e}")))?
        .with_root_certificates(root_store)
        .with_no_client_auth();

    Client::builder()
        .use_preconfigured_tls(tls_cfg)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(connect_timeout)
        .timeout(request_timeout)
        .pool_max_idle_per_host(16)
        .user_agent(user_agent)
        .build()
        .map_err(|e| AuthError::InvalidConfig(format!("failed building async reqwest client: {e}")))
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use rustls::{
        NamedGroup, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection, StreamOwned,
    };

    use super::*;
    use crate::PooledOAuthIdpClient;

    #[tokio::test]
    async fn http_client_enforces_strict_tls13_with_pqc_kx_and_allows_opt_in_tls12() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
            .unwrap();

        let ca_der = CertificateDer::from_pem_slice(ca_cert.pem().as_bytes()).unwrap();
        let cert_der = CertificateDer::from_pem_slice(leaf_cert.pem().as_bytes()).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();

        let spawn_tls = |versions: &[&'static rustls::SupportedProtocolVersion]| {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let server_cfg = Arc::new(
                ServerConfig::builder_with_provider(provider)
                    .with_protocol_versions(versions)
                    .unwrap()
                    .with_no_client_auth()
                    .with_single_cert(vec![cert_der.clone()], key_der.clone_key())
                    .unwrap(),
            );
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let port = listener.local_addr().unwrap().port();
            let negotiated = Arc::new(Mutex::new(None));
            let negotiated_out = Arc::clone(&negotiated);

            std::thread::spawn(move || {
                if let Ok((tcp, _)) = listener.accept() {
                    let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
                    let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));
                    let conn = ServerConnection::new(server_cfg).unwrap();
                    let mut tls = StreamOwned::new(conn, tcp);
                    let mut req = [0u8; 2048];
                    if tls.read(&mut req).is_ok() {
                        if let Some(proto) = tls.conn.protocol_version() {
                            let kx = tls.conn.negotiated_key_exchange_group().map(|g| g.name());
                            *negotiated.lock().unwrap() = Some((proto, kx));
                        }
                        let _ = tls.write_all(
                            b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok",
                        );
                        let _ = tls.flush();
                    }
                }
            });
            (port, negotiated_out)
        };

        let make_client = |opts: HttpTlsOptions| {
            let mut roots = RootCertStore::empty();
            roots.add(ca_der.clone()).unwrap();
            build_pooled_rustls_client_with_roots(
                Duration::from_secs(3),
                Duration::from_secs(5),
                "oxi-auth-providers-test",
                roots,
                opts,
            )
            .unwrap()
        };

        // Sanity-check default and opt-in public constructors.
        assert!(!HttpTlsOptions::default().allow_legacy_tls12);
        assert!(PooledOAuthIdpClient::new().is_ok());
        assert!(
            PooledOAuthIdpClient::with_tls(HttpTlsOptions::strict_tls13().with_legacy_tls12(true))
                .is_ok()
        );

        let strict = make_client(HttpTlsOptions::default());
        let legacy = make_client(HttpTlsOptions::strict_tls13().with_legacy_tls12(true));

        // 1. Default strict TLS 1.3 client rejects a TLS 1.2-only server.
        let (port_12, neg_12) = spawn_tls(&[&rustls::version::TLS12]);
        let res = strict
            .get(format!("https://localhost:{port_12}/token"))
            .send()
            .await;
        assert!(
            res.is_err(),
            "default external HTTP client must reject TLS 1.2-only server, got: {res:?}"
        );
        assert!(neg_12.lock().unwrap().is_none());

        // 2. Default strict TLS 1.3 client succeeds against TLS 1.3 and negotiates X25519MLKEM768.
        let (port_13, neg_13) = spawn_tls(&[&rustls::version::TLS13]);
        let resp = strict
            .get(format!("https://localhost:{port_13}/token"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            *neg_13.lock().unwrap(),
            Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)))
        );

        // 3. Explicit opt-in `allow_legacy_tls12 = true` succeeds against TLS 1.2-only server.
        let (port_12_opt, neg_12_opt) = spawn_tls(&[&rustls::version::TLS12]);
        let resp = legacy
            .get(format!("https://localhost:{port_12_opt}/token"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            neg_12_opt.lock().unwrap().map(|(proto, _)| proto),
            Some(ProtocolVersion::TLSv1_2)
        );

        // 4. Opt-in client still prefers TLS 1.3 + X25519MLKEM768 when the server supports both.
        let (port_dual, neg_dual) = spawn_tls(&[&rustls::version::TLS13, &rustls::version::TLS12]);
        let resp = legacy
            .get(format!("https://localhost:{port_dual}/token"))
            .send()
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        assert_eq!(
            *neg_dual.lock().unwrap(),
            Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)))
        );
    }
}
