//! The S3 client over our `reqwest`. Its own HTTP client takes the authorities of the operating
//! system, and this module trusts `webpki-roots` or the one authority the project names.

use std::path::Path;
use std::sync::Arc;
use std::time::Duration;

use aws_sdk_s3::config::http::{HttpRequest, HttpResponse};
use aws_sdk_s3::config::{HttpClient, RuntimeComponents, SharedHttpClient};
use aws_sdk_s3::error::{BoxError, ConnectorError};
use aws_sdk_s3::primitives::SdkBody;
use aws_smithy_runtime_api::client::http::{
    HttpConnector, HttpConnectorFuture, HttpConnectorSettings, SharedHttpConnector,
};
use rustls::RootCertStore;
use rustls::pki_types::CertificateDer;
use rustls::pki_types::pem::PemObject;

use crate::start::StartError;

const CONNECT: Duration = Duration::from_secs(3);
/// One attempt. The storage answers in milliseconds, or it does not answer at all.
const ATTEMPT: Duration = Duration::from_secs(10);
/// A page of a thousand names takes less than one megabyte.
const MAX_ANSWER_BYTES: usize = 8 * 1024 * 1024;

#[derive(Debug, Clone)]
struct Reqwest(reqwest::Client);

pub(crate) fn client(trusted_ca_file: Option<&Path>) -> Result<SharedHttpClient, StartError> {
    Ok(SharedHttpClient::new(Reqwest(build_reqwest(
        trusted_ca_file,
    )?)))
}

fn build_reqwest(trusted_ca_file: Option<&Path>) -> Result<reqwest::Client, StartError> {
    let failed = |e: &dyn std::fmt::Display| StartError::Tls(e.to_string());
    let roots = match trusted_ca_file {
        None => RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(path) => {
            let mut roots = RootCertStore::empty();
            for certificate in CertificateDer::pem_file_iter(path).map_err(|e| failed(&e))? {
                let certificate = certificate.map_err(|e| failed(&e))?;
                roots.add(certificate).map_err(|e| failed(&e))?;
            }
            if roots.is_empty() {
                return Err(StartError::Tls(
                    "the file of the authority has no certificate".to_owned(),
                ));
            }
            roots
        }
    };
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = rustls::ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|e| failed(&e))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(CONNECT)
        .timeout(ATTEMPT)
        .build()
        .map_err(|e| failed(&e))
}

impl HttpClient for Reqwest {
    fn http_connector(
        &self,
        _settings: &HttpConnectorSettings,
        _components: &RuntimeComponents,
    ) -> SharedHttpConnector {
        SharedHttpConnector::new(self.clone())
    }
}

impl HttpConnector for Reqwest {
    fn call(&self, request: HttpRequest) -> HttpConnectorFuture {
        let client = self.0.clone();
        HttpConnectorFuture::new(async move { send(&client, request).await })
    }
}

async fn send(
    client: &reqwest::Client,
    request: HttpRequest,
) -> Result<HttpResponse, ConnectorError> {
    let request = request.try_into_http1x().map_err(user)?;
    let (parts, body) = request.into_parts();
    // Everything this crate sends is in memory.
    let body = body
        .bytes()
        .map(<[u8]>::to_vec)
        .ok_or_else(|| user("the body of the request is a stream"))?;
    let request =
        reqwest::Request::try_from(http::Request::from_parts(parts, body)).map_err(user)?;
    let mut answer = client.execute(request).await.map_err(network)?;
    let mut body = Vec::new();
    while let Some(chunk) = answer.chunk().await.map_err(network)? {
        if body.len() + chunk.len() > MAX_ANSWER_BYTES {
            return Err(ConnectorError::other(
                "the answer of the storage is too long".into(),
                None,
            ));
        }
        body.extend_from_slice(&chunk);
    }
    let mut response = http::Response::new(SdkBody::from(body));
    *response.status_mut() = answer.status();
    *response.headers_mut() = std::mem::take(answer.headers_mut());
    response.try_into().map_err(user)
}

fn user(error: impl Into<BoxError>) -> ConnectorError {
    ConnectorError::user(error.into())
}

fn network(error: reqwest::Error) -> ConnectorError {
    if error.is_timeout() {
        ConnectorError::timeout(error.into())
    } else {
        ConnectorError::io(error.into())
    }
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use aws_smithy_runtime_api::client::http::HttpConnector;
    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use rustls::{NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, StreamOwned};

    use super::*;

    struct TestCerts {
        ca_pem: String,
        cert_der: CertificateDer<'static>,
        key_der: PrivateKeyDer<'static>,
    }

    fn make_localhost_certs() -> TestCerts {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();

        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
            .unwrap();

        let cert_der = CertificateDer::from_pem_slice(leaf_cert.pem().as_bytes()).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();
        TestCerts {
            ca_pem: ca_cert.pem(),
            cert_der,
            key_der,
        }
    }

    type NegotiatedTls = Arc<Mutex<Option<(ProtocolVersion, Option<NamedGroup>)>>>;

    fn spawn_https_once(
        certs: &TestCerts,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> (u16, NegotiatedTls) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![certs.cert_der.clone()], certs.key_der.clone_key())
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
    }

    #[tokio::test]
    async fn journal_client_enforces_strict_tls13_with_pqc_kx_and_rejects_tls12() {
        let certs = make_localhost_certs();
        let ca_path = std::env::temp_dir().join(format!(
            "oxi-auth-journal-tls-ca-{}.pem",
            uuid::Uuid::now_v7()
        ));
        std::fs::write(&ca_path, &certs.ca_pem).unwrap();

        let connector = Reqwest(build_reqwest(Some(&ca_path)).unwrap());

        // 1. TLS 1.2-only server MUST be refused by the internal S3 journal client.
        let (port_12, negotiated_12) = spawn_https_once(&certs, &[&rustls::version::TLS12]);
        let req_12 = HttpRequest::get(format!("https://localhost:{port_12}/")).unwrap();
        let res_12 = connector.call(req_12).await;
        assert!(
            res_12.is_err(),
            "internal journal client must reject TLS 1.2-only server, got: {res_12:?}"
        );
        assert!(negotiated_12.lock().unwrap().is_none());

        // 2. TLS 1.3 server MUST succeed and negotiate TLS 1.3 + hybrid PQC X25519MLKEM768.
        let (port_13, negotiated_13) = spawn_https_once(&certs, &[&rustls::version::TLS13]);
        let req_13 = HttpRequest::get(format!("https://localhost:{port_13}/")).unwrap();
        let res_13 = connector.call(req_13).await.unwrap();
        assert_eq!(res_13.status().as_u16(), 200);
        assert_eq!(
            *negotiated_13.lock().unwrap(),
            Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768)))
        );

        let _ = std::fs::remove_file(&ca_path);
    }
}
