//! Mailpit in a container: a real SMTP server with TLS, sign-in and an inbox to read back.

use std::process::{Child, Command, Stdio};
use std::time::Duration;

use oxi_auth_core::SecretString;
use oxi_auth_providers::build_pooled_rustls_client;
use oxi_auth_providers::mail::{SmtpEncryption, SmtpServer};
use rcgen::{BasicConstraints, CertificateParams, IsCa, Issuer, KeyPair};
use serde_json::{Value, json};
use uuid::Uuid;

/// The version other projects of the organization already test with.
const IMAGE: &str = "axllent/mailpit:v1.34.0@sha256:23a2ef85bc50853ab3093645d1d64679afd8887e89da5e48a88940c172591a4e";
pub const USER: &str = "acme";
pub const PASSWORD: &str = "acme-mail-password";

/// The first process waits for the end of its input. The input closes together with the test
/// process, however it ends, and then the container stops and removes itself.
const ENTRYPOINT: &str = r#"
printf %s "$TLS_CERT" >/tmp/cert.pem
printf %s "$TLS_KEY" >/tmp/key.pem
/mailpit "$@" &
exec cat >/dev/null
"#;

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Encryption {
    Tls,
    StartTls,
    None,
}

pub struct Mailpit {
    name: String,
    pub smtp_port: u16,
    api: String,
    http: reqwest::Client,
    pub ca_pem: String,
    encryption: Encryption,
    _container: Child,
}

impl Mailpit {
    /// The certificate is issued for `localhost` by an authority of this test only.
    pub async fn start(encryption: Encryption) -> Self {
        let ca_key = KeyPair::generate().unwrap();
        let mut ca = CertificateParams::new(Vec::new()).unwrap();
        ca.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
        let ca_pem = ca.self_signed(&ca_key).unwrap().pem();
        let key = KeyPair::generate().unwrap();
        let cert = CertificateParams::new(vec!["localhost".to_owned()])
            .unwrap()
            .signed_by(&key, &Issuer::new(ca, ca_key))
            .unwrap();

        let tls: &[&str] = match encryption {
            Encryption::Tls => &["--smtp-require-tls"],
            Encryption::StartTls => &["--smtp-require-starttls"],
            Encryption::None => &["--smtp-auth-allow-insecure"],
        };
        let tls_files: &[&str] = match encryption {
            Encryption::None => &[],
            _ => &[
                "--smtp-tls-cert",
                "/tmp/cert.pem",
                "--smtp-tls-key",
                "/tmp/key.pem",
            ],
        };
        let name = format!("oxi-auth-test-mail-{}", Uuid::now_v7().simple());
        let container = Command::new("docker")
            .args(["run", "--rm", "-i", "--name", &name, "--log-driver", "none"])
            .args(["--memory", "128m", "--tmpfs", "/tmp:size=64m"])
            .args(["-p", "127.0.0.1::1025", "-p", "127.0.0.1::8025"])
            .args(["-e", "TLS_CERT", "-e", "TLS_KEY", "-e", "MP_SMTP_AUTH"])
            .env("TLS_CERT", cert.pem())
            .env("TLS_KEY", key.serialize_pem())
            .env("MP_SMTP_AUTH", format!("{USER}:{PASSWORD}"))
            .args(["--entrypoint", "sh", IMAGE, "-c", ENTRYPOINT, "mailpit"])
            .args(["--enable-chaos", "--disable-version-check"])
            .args(tls)
            .args(tls_files)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();

        let http = build_pooled_rustls_client(
            Duration::from_secs(2),
            Duration::from_secs(5),
            "oxi-auth-tests",
        )
        .unwrap();
        let mut server = Self {
            smtp_port: 0,
            api: String::new(),
            name,
            http,
            ca_pem,
            encryption,
            _container: container,
        };
        server.wait_until_ready().await;
        server
    }

    async fn wait_until_ready(&mut self) {
        // The first start may have to download the image.
        for _ in 0..600 {
            if let (Some(smtp), Some(api)) = (self.port("1025/tcp"), self.port("8025/tcp")) {
                self.smtp_port = smtp;
                self.api = format!("http://127.0.0.1:{api}");
                let ready = self.http.get(format!("{}/readyz", self.api)).send().await;
                if ready.is_ok_and(|response| response.status().is_success()) {
                    return;
                }
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        panic!("Mailpit did not become ready");
    }

    fn port(&self, container_port: &str) -> Option<u16> {
        let out = Command::new("docker")
            .args(["port", &self.name, container_port])
            .output()
            .unwrap();
        let text = String::from_utf8(out.stdout).unwrap();
        text.lines().next()?.rsplit(':').next()?.parse().ok()
    }

    /// Correct settings for this server.
    pub fn settings(&self) -> SmtpServer {
        SmtpServer {
            host: "localhost".to_owned(),
            port: self.smtp_port,
            encryption: match self.encryption {
                Encryption::Tls => SmtpEncryption::Tls,
                Encryption::StartTls | Encryption::None => SmtpEncryption::StartTls,
            },
            hello_name: "auth.one.example".to_owned(),
            username: USER.to_owned(),
            password: SecretString::new(PASSWORD),
            trusted_ca_pem: Some(self.ca_pem.clone()),
            timeout: Duration::from_secs(10),
            max_concurrent: 4,
            allow_legacy_tls12: false,
        }
    }

    pub async fn count(&self) -> u64 {
        self.get("/api/v1/messages?limit=1").await["total"]
            .as_u64()
            .unwrap()
    }

    /// The last letter as the server has decoded it.
    pub async fn latest(&self) -> Value {
        self.get("/api/v1/message/latest").await
    }

    pub async fn latest_headers(&self) -> Value {
        self.get("/api/v1/message/latest/headers").await
    }

    /// The last letter as it came over the wire.
    pub async fn latest_raw(&self) -> String {
        let url = format!("{}/api/v1/message/latest/raw", self.api);
        self.http
            .get(url)
            .send()
            .await
            .unwrap()
            .text()
            .await
            .unwrap()
    }

    async fn get(&self, path: &str) -> Value {
        let response = self.http.get(format!("{}{path}", self.api)).send().await;
        let response = response.unwrap().error_for_status().unwrap();
        response.json().await.unwrap()
    }

    /// Answer every letter with this code at this stage: `Sender` or `Recipient`.
    pub async fn refuse(&self, stage: &str, code: u16) {
        let triggers = json!({ stage: { "ErrorCode": code, "Probability": 100 } });
        self.http
            .put(format!("{}/api/v1/chaos", self.api))
            .json(&triggers)
            .send()
            .await
            .unwrap()
            .error_for_status()
            .unwrap();
    }

    pub fn pause(&self) {
        self.docker("pause");
    }

    pub fn unpause(&self) {
        self.docker("unpause");
    }

    fn docker(&self, command: &str) {
        let done = Command::new("docker")
            .args([command, &self.name])
            .stdout(Stdio::null())
            .status()
            .unwrap();
        assert!(done.success(), "docker {command}");
    }
}
