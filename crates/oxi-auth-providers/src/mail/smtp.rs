//! One encrypted SMTP connection per letter.
//!
//! The asynchronous part of `lettre` 0.11.26 limits only the TCP connection in time, and its pool
//! takes back a connection that was dropped in the middle of a letter. So there is no pool here,
//! and one limit covers the whole attempt: when it runs out, the connection is dropped and closed.

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use lettre::message::Message;
use lettre::transport::smtp::Error;
use lettre::transport::smtp::authentication::{Credentials, DEFAULT_MECHANISMS};
use lettre::transport::smtp::client::{
    AsyncSmtpConnection, Certificate, CertificateStore, TlsParameters, TlsVersion,
};
use lettre::transport::smtp::commands::{Data, Mail, Rcpt};
use lettre::transport::smtp::extension::{ClientId, Extension, MailParameter};
use lettre::transport::smtp::response::{Response, Severity};
use oxi_auth_core::mail::{MailDelay, MailError, MailRefusal};
use oxi_auth_core::{AuthError, AuthResult, SecretString};
use tokio::sync::Semaphore;
use tokio::time::timeout;

/// Saying goodbye must not delay the answer about a letter the server has already accepted.
const QUIT_TIMEOUT: Duration = Duration::from_secs(1);

/// How the connection is encrypted. There is no way to send in the clear.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SmtpEncryption {
    /// TLS from the first byte, usually port 465.
    Tls,
    /// `STARTTLS` before anything else, usually port 587. A server without it is refused.
    StartTls,
}

/// A mail server and the account on it.
#[derive(Clone)]
pub struct SmtpServer {
    /// Name of the server. Its certificate must be issued for this name.
    pub host: String,
    pub port: u16,
    pub encryption: SmtpEncryption,
    /// Public name of this service, said in `EHLO`.
    pub hello_name: String,
    pub username: String,
    pub password: SecretString,
    /// Authority of an internal server in PEM. When given, no public authority is trusted.
    pub trusted_ca_pem: Option<String>,
    /// Limit for one letter, including the wait for a free slot.
    pub timeout: Duration,
    /// Letters being sent at the same moment.
    pub max_concurrent: usize,
    /// Opt in to TLS 1.2 fallback for legacy external mail servers. Defaults to `false`
    /// (strict TLS 1.3 with `rustls` + `aws-lc-rs`, preferring `X25519MLKEM768`).
    pub allow_legacy_tls12: bool,
}

impl SmtpServer {
    /// Everything that can be checked without a connection, except the authority.
    pub fn validate(&self) -> AuthResult<()> {
        let is_host = |name: &str| {
            !name.is_empty()
                && name
                    .bytes()
                    .all(|b| b.is_ascii_graphic() && !matches!(b, b'/' | b'@' | b'\\'))
        };
        if !is_host(&self.host) {
            return Err(invalid("host must be a host name"));
        }
        if self.port == 0 {
            return Err(invalid("port must not be zero"));
        }
        if !is_host(&self.hello_name) {
            return Err(invalid("hello_name must be a host name"));
        }
        if self.username.is_empty()
            || self.username.chars().any(|c| {
                c.is_control()
                    || matches!(c, '\u{2028}' | '\u{2029}')
                    || super::templates::is_bidi_control(c)
            })
            || self.password.is_empty()
        {
            return Err(invalid(
                "username and password must not be empty or contain control characters",
            ));
        }
        if self.timeout.is_zero() || self.max_concurrent == 0 {
            return Err(invalid("timeout and max_concurrent must not be zero"));
        }
        Ok(())
    }
}

fn invalid(what: &str) -> AuthError {
    AuthError::InvalidConfig(format!("mail server: {what}"))
}

impl fmt::Debug for SmtpServer {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SmtpServer")
            .field("host", &self.host)
            .field("port", &self.port)
            .field("encryption", &self.encryption)
            .field("password", &"[REDACTED]")
            .field("timeout", &self.timeout)
            .field("max_concurrent", &self.max_concurrent)
            .field("allow_legacy_tls12", &self.allow_legacy_tls12)
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
pub(super) struct SmtpTransport {
    host: String,
    port: u16,
    encryption: SmtpEncryption,
    hello: ClientId,
    credentials: Credentials,
    tls: TlsParameters,
    timeout: Duration,
    slots: Arc<Semaphore>,
}

impl SmtpTransport {
    pub(super) fn new(server: SmtpServer) -> AuthResult<Self> {
        server.validate()?;
        let min_tls_version = if server.allow_legacy_tls12 {
            TlsVersion::Tlsv12
        } else {
            TlsVersion::Tlsv13
        };
        let mut tls =
            TlsParameters::builder(server.host.clone()).set_min_tls_version(min_tls_version);
        tls = match server.trusted_ca_pem {
            Some(pem) => tls
                .certificate_store(CertificateStore::None)
                .add_root_certificate(
                    Certificate::from_pem(pem.as_bytes())
                        .map_err(|_| invalid("the authority is not a PEM certificate"))?,
                ),
            None => tls.certificate_store(CertificateStore::WebpkiRoots),
        };
        Ok(Self {
            tls: tls
                .build_rustls()
                .map_err(|_| invalid("TLS settings are not usable"))?,
            host: server.host,
            port: server.port,
            encryption: server.encryption,
            hello: ClientId::Domain(server.hello_name),
            credentials: Credentials::new(
                server.username,
                server.password.expose_secret().to_owned(),
            ),
            timeout: server.timeout,
            slots: Arc::new(Semaphore::new(
                server.max_concurrent.min(Semaphore::MAX_PERMITS),
            )),
        })
    }

    pub(super) async fn send(&self, message: &Message) -> Result<(), MailError> {
        timeout(self.timeout, self.attempt(message))
            .await
            .unwrap_or(Err(MailError::later(MailDelay::Timeout)))
    }

    async fn attempt(&self, message: &Message) -> Result<(), MailError> {
        let _slot = self
            .slots
            .acquire()
            .await
            .map_err(|_| MailError::later(MailDelay::Unreachable))?;
        let mut connection = self.connect().await?;
        transfer(&mut connection, message).await?;
        // The letter is accepted. Whatever happens to the farewell changes nothing.
        let _ = timeout(QUIT_TIMEOUT, connection.quit()).await;
        Ok(())
    }

    async fn connect(&self) -> Result<AsyncSmtpConnection, MailError> {
        let implicit = match self.encryption {
            SmtpEncryption::Tls => Some(self.tls.clone()),
            SmtpEncryption::StartTls => None,
        };
        let address = (self.host.as_str(), self.port);
        let mut connection =
            AsyncSmtpConnection::connect_tokio1(address, None, &self.hello, implicit, None)
                .await
                .map_err(|err| connection_error(&err))?;
        if self.encryption == SmtpEncryption::StartTls {
            if !connection.can_starttls() {
                return Err(MailError::later(MailDelay::Encryption));
            }
            connection
                .starttls(self.tls.clone(), &self.hello)
                .await
                .map_err(|err| connection_error(&err))?;
        }
        // Nothing about the letter or the account leaves before this point.
        if !connection.is_encrypted() {
            return Err(MailError::later(MailDelay::Encryption));
        }
        connection
            .auth(DEFAULT_MECHANISMS, &self.credentials)
            .await
            .map_err(|err| {
                if err.is_permanent() || err.is_client() {
                    later(MailDelay::Credentials, &err)
                } else {
                    not_final(&err)
                }
            })?;
        Ok(connection)
    }
}

/// `AsyncSmtpConnection::send` hides which command was refused, and that decides whether the
/// settings are broken or the letter is hopeless.
async fn transfer(
    connection: &mut AsyncSmtpConnection,
    message: &Message,
) -> Result<(), MailError> {
    let envelope = message.envelope();
    let mut parameters = Vec::new();
    if envelope
        .to()
        .iter()
        .any(|to| !AsRef::<str>::as_ref(to).is_ascii())
    {
        if !connection
            .server_info()
            .supports_feature(Extension::SmtpUtfEight)
        {
            return Err(MailError::never(MailRefusal::Recipient));
        }
        parameters.push(MailParameter::SmtpUtfEight);
    }
    connection
        .command(Mail::new(envelope.from().cloned(), parameters))
        .await
        .map_err(|err| {
            if err.is_permanent() {
                later(MailDelay::Sender, &err)
            } else {
                not_final(&err)
            }
        })?;
    for to in envelope.to() {
        connection
            .command(Rcpt::new(to.clone(), Vec::new()))
            .await
            .map_err(|err| refused(MailRefusal::Recipient, &err))?;
    }
    let ready = connection
        .command(Data)
        .await
        .map_err(|err| refused(MailRefusal::Content, &err))?;
    expect(&ready, Severity::PositiveIntermediate)?;
    let accepted = connection
        .message(&message.formatted())
        .await
        .map_err(|err| refused(MailRefusal::Content, &err))?;
    expect(&accepted, Severity::PositiveCompletion)
}

/// An answer of another class belongs to another command: the two sides are out of step.
fn expect(response: &Response, severity: Severity) -> Result<(), MailError> {
    if response.code().severity == severity {
        Ok(())
    } else {
        Err(MailError::later(MailDelay::Unreachable))
    }
}

fn status(err: &Error) -> Option<u16> {
    err.status().map(u16::from)
}

fn later(reason: MailDelay, err: &Error) -> MailError {
    MailError::Later {
        reason,
        status: status(err),
    }
}

fn refused(reason: MailRefusal, err: &Error) -> MailError {
    if err.is_permanent() {
        MailError::Never {
            reason,
            status: status(err),
        }
    } else {
        not_final(err)
    }
}

/// The server asked to wait, or the connection broke.
fn not_final(err: &Error) -> MailError {
    let reason = if err.is_transient() {
        MailDelay::Deferred
    } else {
        MailDelay::Unreachable
    };
    later(reason, err)
}

fn connection_error(err: &Error) -> MailError {
    if is_tls_failure(err) {
        later(MailDelay::Encryption, err)
    } else {
        not_final(err)
    }
}

/// `lettre` reports a failed handshake as a connection error with the TLS one inside.
fn is_tls_failure(err: &Error) -> bool {
    let mut source = std::error::Error::source(err);
    while let Some(err) = source {
        let inside_io = err
            .downcast_ref::<std::io::Error>()
            .and_then(std::io::Error::get_ref)
            .is_some_and(|inner| inner.is::<rustls::Error>());
        if inside_io || err.is::<rustls::Error>() {
            return true;
        }
        source = err.source();
    }
    false
}

#[cfg(test)]
mod tests {
    use std::io::{BufRead, BufReader, Read, Write};
    use std::net::TcpListener;
    use std::sync::Mutex;

    use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
    use rustls::pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject};
    use rustls::{NamedGroup, ProtocolVersion, ServerConfig, ServerConnection, StreamOwned};

    use super::*;

    fn read_line_trimmed<R: BufRead>(reader: &mut R) -> Option<String> {
        let mut line = String::new();
        let n = reader.read_line(&mut line).ok()?;
        (n > 0).then(|| line.trim_end_matches(['\r', '\n']).to_owned())
    }

    fn drive_smtp_session<S: Read + Write>(stream: &mut S) {
        let mut reader = BufReader::new(stream);
        let mut in_data = false;
        while let Some(line) = read_line_trimmed(&mut reader) {
            if in_data {
                if line == "." {
                    in_data = false;
                    let _ = reader.get_mut().write_all(b"250 OK\r\n");
                    let _ = reader.get_mut().flush();
                }
                continue;
            }
            let upper = line.to_ascii_uppercase();
            let reply: &[u8] = if upper.starts_with("EHLO ") {
                b"250-localhost\r\n250-AUTH PLAIN\r\n250 OK\r\n"
            } else if upper.starts_with("AUTH ") {
                b"235 Authentication succeeded\r\n"
            } else if upper.starts_with("MAIL FROM:") || upper.starts_with("RCPT TO:") {
                b"250 OK\r\n"
            } else if upper == "DATA" {
                in_data = true;
                b"354 End data with <CR><LF>.<CR><LF>\r\n"
            } else if upper == "QUIT" {
                let _ = reader.get_mut().write_all(b"221 Bye\r\n");
                let _ = reader.get_mut().flush();
                break;
            } else {
                b"250 OK\r\n"
            };
            if reader.get_mut().write_all(reply).is_err() || reader.get_mut().flush().is_err() {
                break;
            }
        }
    }

    type NegotiatedTls = Arc<Mutex<Option<(ProtocolVersion, Option<NamedGroup>)>>>;

    fn spawn_smtp_once(
        cert_der: CertificateDer<'static>,
        key_der: PrivateKeyDer<'static>,
        encryption: SmtpEncryption,
        versions: &[&'static rustls::SupportedProtocolVersion],
    ) -> (u16, NegotiatedTls) {
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let server_cfg = Arc::new(
            ServerConfig::builder_with_provider(provider)
                .with_protocol_versions(versions)
                .unwrap()
                .with_no_client_auth()
                .with_single_cert(vec![cert_der], key_der)
                .unwrap(),
        );
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let negotiated = Arc::new(Mutex::new(None));
        let negotiated_out = Arc::clone(&negotiated);

        std::thread::spawn(move || {
            let Ok((mut tcp, _)) = listener.accept() else {
                return;
            };
            let _ = tcp.set_read_timeout(Some(Duration::from_secs(5)));
            let _ = tcp.set_write_timeout(Some(Duration::from_secs(5)));

            if encryption == SmtpEncryption::StartTls {
                if tcp.write_all(b"220 localhost ESMTP\r\n").is_err() || tcp.flush().is_err() {
                    return;
                }
                let mut reader = BufReader::new(tcp);
                let Some(ehlo) = read_line_trimmed(&mut reader) else {
                    return;
                };
                if !ehlo.to_ascii_uppercase().starts_with("EHLO ") {
                    return;
                }
                if reader
                    .get_mut()
                    .write_all(b"250-localhost\r\n250-STARTTLS\r\n250 OK\r\n")
                    .is_err()
                    || reader.get_mut().flush().is_err()
                {
                    return;
                }
                let Some(cmd) = read_line_trimmed(&mut reader) else {
                    return;
                };
                if !cmd.eq_ignore_ascii_case("STARTTLS") {
                    return;
                }
                if reader
                    .get_mut()
                    .write_all(b"220 Ready to start TLS\r\n")
                    .is_err()
                    || reader.get_mut().flush().is_err()
                {
                    return;
                }
                tcp = reader.into_inner();
            }

            let mut conn = ServerConnection::new(server_cfg).unwrap();
            if conn.complete_io(&mut tcp).is_err() {
                return;
            }
            if let Some(proto) = conn.protocol_version() {
                let kx = conn.negotiated_key_exchange_group().map(|g| g.name());
                *negotiated.lock().unwrap() = Some((proto, kx));
            }
            let mut tls = StreamOwned::new(conn, tcp);
            if encryption == SmtpEncryption::Tls
                && (tls.write_all(b"220 localhost ESMTP\r\n").is_err() || tls.flush().is_err())
            {
                return;
            }
            drive_smtp_session(&mut tls);
        });

        (port, negotiated_out)
    }

    #[tokio::test]
    async fn smtp_enforces_strict_tls13_with_pqc_kx_and_allows_opt_in_tls12() {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
        ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_cert = ca_params.self_signed(&ca_key).unwrap();
        let leaf_key = KeyPair::generate().unwrap();
        let leaf_cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
            .unwrap();

        let ca_pem = ca_cert.pem();
        let cert_der = CertificateDer::from_pem_slice(leaf_cert.pem().as_bytes()).unwrap();
        let key_der = PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();

        let message = Message::builder()
            .from("Auth <auth@localhost.example>".parse().unwrap())
            .to("User <user@localhost.example>".parse().unwrap())
            .subject("TLS policy check")
            .body("hello".to_owned())
            .unwrap();

        let make_transport = |port, encryption, allow_legacy_tls12| {
            SmtpTransport::new(SmtpServer {
                host: "localhost".to_owned(),
                port,
                encryption,
                hello_name: "auth.example".to_owned(),
                username: "mailer".to_owned(),
                password: SecretString::new("secret-pass"),
                trusted_ca_pem: Some(ca_pem.clone()),
                timeout: Duration::from_secs(5),
                max_concurrent: 2,
                allow_legacy_tls12,
            })
            .unwrap()
        };

        for encryption in [SmtpEncryption::Tls, SmtpEncryption::StartTls] {
            // 1. Default (`allow_legacy_tls12 = false`) MUST reject TLS 1.2-only SMTP server.
            let (port_12, neg_12) = spawn_smtp_once(
                cert_der.clone(),
                key_der.clone_key(),
                encryption,
                &[&rustls::version::TLS12],
            );
            let err = make_transport(port_12, encryption, false)
                .send(&message)
                .await
                .unwrap_err();
            assert_eq!(
                err,
                MailError::Later {
                    reason: MailDelay::Encryption,
                    status: None
                },
                "{encryption:?}: default SMTP must reject TLS 1.2"
            );
            assert!(neg_12.lock().unwrap().is_none());

            // 2. Default MUST succeed against TLS 1.3 and negotiate X25519MLKEM768.
            let (port_13, neg_13) = spawn_smtp_once(
                cert_der.clone(),
                key_der.clone_key(),
                encryption,
                &[&rustls::version::TLS13],
            );
            make_transport(port_13, encryption, false)
                .send(&message)
                .await
                .unwrap();
            assert_eq!(
                *neg_13.lock().unwrap(),
                Some((ProtocolVersion::TLSv1_3, Some(NamedGroup::X25519MLKEM768))),
                "{encryption:?}: SMTP TLS 1.3 must negotiate X25519MLKEM768"
            );

            // 3. Explicit opt-in `allow_legacy_tls12 = true` succeeds against TLS 1.2-only SMTP.
            let (port_12_opt, neg_12_opt) = spawn_smtp_once(
                cert_der.clone(),
                key_der.clone_key(),
                encryption,
                &[&rustls::version::TLS12],
            );
            make_transport(port_12_opt, encryption, true)
                .send(&message)
                .await
                .unwrap();
            assert_eq!(
                neg_12_opt.lock().unwrap().map(|(proto, _)| proto),
                Some(ProtocolVersion::TLSv1_2),
                "{encryption:?}: opt-in legacy TLS 1.2 SMTP must succeed"
            );
        }
    }
}
