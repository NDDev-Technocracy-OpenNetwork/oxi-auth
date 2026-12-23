//! Live end-to-end verification harness against a real `oxi-auth-server` on PostgreSQL 19 and
//! Valkey 9:
//!
//! 1. Check every claim and the exact refusal reasons with the public Rust verifier.
//! 2. Unified 9-language live HTTP service harness (`LiveAuthHarness` + `run_live_service_suite`)
//!    over an in-process strict TLS 1.3 `rustls` HTTPS loopback proxy with an ephemeral `rcgen` CA
//!    (`AUTH_CA_CERT`), exercising login, bad-token refusal, live logout revocation via
//!    `AUTH_ME_URL`, and hot `SIGHUP` signing key rotation (`access-1` -> `access-2`) without
//!    restarting any verifier service.
//!
//! See `docs/live-harness.md` for the 6-env service contract and `OXI_AUTH_FFI_DIR` /
//! `OXI_AUTH_FFI_RELEASE_ARCHIVE` integration. `just verifiers-live` runs this test binary.

#[path = "../../../crates/oxi-auth-axum/tests/support/infra.rs"]
mod infra;

use std::collections::{BTreeMap, BTreeSet};
use std::ffi::OsStr;
use std::fs::File;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, ExitStatus, Stdio};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use axum::extract::State;
use axum::http::header::HeaderName;
use axum::http::{HeaderMap, HeaderValue, StatusCode as AxumStatusCode};
use axum::response::IntoResponse;
use axum::routing::get;
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use chrono::{Duration as ChronoDuration, Utc};
use oxi_auth_core::SystemClock;
use oxi_auth_core::access_key::Holder;
use oxi_auth_core::keys::{Ed25519KeyPair, KeyDomain, KeyState};
use oxi_auth_core::ports::{
    AccessKeyStore, KeyActor, KeyMetadataStore, NewKeyRequest, NewService, ServiceStore,
    SigningKeyMetadata,
};
use oxi_auth_verify::{TokenVerifier, VerifyError, bearer_token};
use oxi_auth_verify_core::{AccessPolicy, PrincipalKind, Reason, verify_access_token};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, ExtendedKeyUsagePurpose, IsCa,
    Issuer, KeyPair, KeyUsagePurpose,
};
use reqwest::StatusCode;
use rustls::pki_types::pem::PemObject;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use rustls::{ClientConfig, ProtocolVersion, RootCertStore, ServerConfig};
use serde::Deserialize;
use serde_json::{Value, json};
use tokio::net::TcpListener;
use tokio::task::{JoinHandle, JoinSet};
use uuid::Uuid;

use infra::{SharedInfra, TestDatabase};

const REPOSITORY: &str = concat!(env!("CARGO_MANIFEST_DIR"), "/../..");
const ISSUER: &str = "https://auth.example.test";
const AUDIENCE: &str = "https://api.example.test";
const PASSWORD: &str = "copper lantern quiet river";
const DEFAULT_GO_IMAGE: &str =
    "golang:1.27.5@sha256:3e9fdd830830e9c6005d172aefd8a14aa1fd193c9975c6cb244b7810173f6d1a";
const INTERNAL_BUILTIN_SERVICE_ENV: &str = "OXI_AUTH_INTERNAL_RUN_BUILTIN_SERVICE";
const INSTANCE_ID_HEADER: &str = "x-oxi-instance-id";
const MAX_PORT_BIND_ATTEMPTS: usize = 5;
const DOCKER_CONTAINER_PREFIX: &str = "oxi-live-svc-";
/// Canonical order of all 9 verifier languages hosted in `oxi-auth-verify/examples/<lang>`.
const AUTH_FFI_LANGUAGES: [&str; 9] = [
    "rust",
    "c23",
    "cpp23",
    "r",
    "mojo",
    "dart",
    "go",
    "python",
    "typescript",
];

fn go_image() -> String {
    std::env::var("GO_IMAGE").unwrap_or_else(|_| DEFAULT_GO_IMAGE.to_owned())
}

struct Site {
    dir: PathBuf,
    valkey_url: String,
    valkey_prefix: String,
    http: reqwest::Client,
    /// Kept last: drops the ephemeral PostgreSQL database only after everything else stops.
    database: TestDatabase,
}

impl Drop for Site {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

struct TempDirGuard {
    path: PathBuf,
}

impl TempDirGuard {
    fn new(prefix: &str) -> Self {
        let path = std::env::temp_dir().join(format!("{prefix}-{}", Uuid::now_v7().simple()));
        std::fs::create_dir_all(&path).unwrap();
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

#[cfg(unix)]
fn configure_isolated_process_group(cmd: &mut Command) {
    use std::os::unix::process::CommandExt;
    cmd.process_group(0);
}

#[cfg(unix)]
fn kill_process_group(pid: u32) {
    let pgid = format!("-{pid}");
    let _ = Command::new("kill")
        .args(["-KILL", "--", &pgid])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn fresh_docker_container_name() -> String {
    format!("{DOCKER_CONTAINER_PREFIX}{}", Uuid::now_v7().simple())
}

fn is_docker_program(program: &OsStr) -> bool {
    Path::new(program)
        .file_name()
        .and_then(OsStr::to_str)
        .is_some_and(|name| name == "docker" || name.eq_ignore_ascii_case("docker.exe"))
}

fn extract_docker_container_name_from_args<I, S>(args: I) -> Option<String>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let mut iter = args.into_iter();
    if iter.next()?.as_ref() != "run" {
        return None;
    }
    while let Some(arg) = iter.next() {
        let arg = arg.as_ref();
        if arg == "--" {
            break;
        }
        if arg == "--name" {
            return iter.next().map(|v| v.as_ref().to_owned());
        }
        if let Some(value) = arg.strip_prefix("--name=") {
            return (!value.is_empty()).then(|| value.to_owned());
        }
    }
    None
}

fn ensure_docker_run_name(args: &mut Vec<String>) -> Option<String> {
    if args.first().map(String::as_str) != Some("run") {
        return None;
    }
    if let Some(existing) = extract_docker_container_name_from_args(args.iter()) {
        return Some(existing);
    }
    let name = fresh_docker_container_name();
    args.insert(1, "--name".to_owned());
    args.insert(2, name.clone());
    Some(name)
}

fn extract_docker_container_name(cmd: &Command) -> Option<String> {
    if !is_docker_program(cmd.get_program()) {
        return None;
    }
    let args: Vec<String> = cmd
        .get_args()
        .map(|arg| arg.to_string_lossy().into_owned())
        .collect();
    extract_docker_container_name_from_args(args.iter())
}

fn remove_docker_container(name: &str) {
    let _ = Command::new("docker")
        .args(["rm", "-f", name])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
}

fn read_docker_container_state(name: &str) -> Option<String> {
    let output = Command::new("docker")
        .args([
            "inspect",
            "--format",
            "{{.State.Pid}}|{{.State.StartedAt}}|{{.RestartCount}}",
            name,
        ])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8(output.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_owned())
}

fn parse_linux_proc_stat_starttime(stat: &str) -> Option<String> {
    let after_comm = stat.rsplit_once(')')?.1;
    // Field 22 (`starttime`) is 0-indexed field 19 after field 2 (`comm`).
    let starttime = after_comm.split_ascii_whitespace().nth(19)?;
    starttime.parse::<u64>().ok()?;
    Some(starttime.to_owned())
}

fn read_linux_proc_starttime(pid: u32) -> Option<String> {
    let stat = std::fs::read_to_string(format!("/proc/{pid}/stat")).ok()?;
    parse_linux_proc_stat_starttime(&stat)
}

fn is_addr_in_use_log(logs: &str) -> bool {
    let lower = logs.to_ascii_lowercase();
    lower.contains("address already in use")
        || lower.contains("addrinuse")
        || lower.contains("eaddrinuse")
}

struct Server {
    process: Child,
    port: u16,
    log: PathBuf,
}

impl Server {
    fn signal_sighup(&self) {
        let status = Command::new("kill")
            .args(["-HUP", &self.process.id().to_string()])
            .status()
            .unwrap();
        assert!(status.success(), "kill -HUP {} failed", self.process.id());
    }

    fn journal(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        #[cfg(unix)]
        kill_process_group(self.process.id());
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn write_secret_file(path: &Path, content: &str) {
    let parent = path.parent().unwrap();
    let name = path.file_name().unwrap().to_string_lossy();
    let tmp = parent.join(format!("{name}.tmp.{}", Uuid::now_v7().simple()));
    std::fs::write(&tmp, content).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600)).unwrap();
    }
    std::fs::rename(&tmp, path).unwrap();
}

fn key_seed_hex(byte: u8) -> String {
    hex::encode([byte; 32])
}

fn access_keypair(kid: &str, seed_byte: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed(kid, KeyDomain::AccessJwt, [seed_byte; 32]).unwrap()
}

fn initial_keys_json() -> Value {
    json!({
        "access_jwt": { "active_kid": "access-1", "active_seed_hex": key_seed_hex(1) },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": key_seed_hex(11) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_seed_hex(21) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_seed_hex(31) }
    })
}

fn rotated_keys_json(
    next_kid: &str,
    next_seed_byte: u8,
    retired_kid: &str,
    retired_seed_byte: u8,
) -> Value {
    let retired = access_keypair(retired_kid, retired_seed_byte);
    json!({
        "access_jwt": {
            "active_kid": next_kid,
            "active_seed_hex": key_seed_hex(next_seed_byte),
            "retired_public_keys": [
                {
                    "kid": retired_kid,
                    "public_x_hex": hex::encode(retired.verifying_key().as_bytes())
                }
            ]
        },
        "id_jwt": { "active_kid": "id-1", "active_seed_hex": key_seed_hex(11) },
        "sealing_keys": { "active_key_id": "seal-1", "active_key_hex": key_seed_hex(21) },
        "refresh_keys": { "active_key_id": "refresh-1", "active_key_hex": key_seed_hex(31) }
    })
}

impl Site {
    async fn new() -> Self {
        oxi_auth_axum::telemetry::install_aws_lc_provider().unwrap();
        let infra = SharedInfra::get().await;
        let id = Uuid::now_v7().simple();
        let dir = std::env::temp_dir().join(format!("oxi-auth-live-{id}"));
        std::fs::create_dir(&dir).unwrap();
        let keys = initial_keys_json();
        let sign_in_rules = json!({ "email_code_counts": false });
        for (name, content) in [
            ("keys", keys.to_string()),
            ("salt", "pseudonym-salt-for-tests".to_owned()),
            ("password", PASSWORD.to_owned()),
            ("sign_in_rules", sign_in_rules.to_string()),
        ] {
            write_secret_file(&dir.join(name), &content);
        }
        Self {
            dir,
            valkey_url: infra.valkey_url(0),
            valkey_prefix: format!("live_{id}"),
            http: reqwest::Client::new(),
            database: infra.create_database().await,
        }
    }

    fn command(&self) -> Command {
        let mut command = Command::new(env!("CARGO_BIN_EXE_oxi-auth-server"));
        let breached = "crates/oxi-auth-providers/testdata/breached-test.bin";
        command
            .env("OXI_AUTH_SCHEMA", "auth")
            .env("OXI_AUTH_DEPLOYMENT_REALM", "prod-realm")
            .env("OXI_AUTH_ISSUER", "https://auth.example.test")
            .env("OXI_AUTH_AUDIENCE", "oxi-api")
            .env("OXI_AUTH_BREACH_FILE", Path::new(REPOSITORY).join(breached))
            .args(["--database-url", &self.database.tenant_dsn])
            .args(["--identity-database-url", &self.database.identity_dsn])
            .args(["--issuer", ISSUER, "--audience", AUDIENCE])
            .args(["--rp-origin", "http://localhost:8085"])
            .args(["--valkey-url", &self.valkey_url])
            .args(["--valkey-prefix", &self.valkey_prefix])
            .arg("--keyring-file")
            .arg(self.dir.join("keys"))
            .arg("--pseudonym-salt-file")
            .arg(self.dir.join("salt"))
            .arg("--sign-in-rules-file")
            .arg(self.dir.join("sign_in_rules"));
        command
    }

    /// An organization with an owner.
    fn bootstrap(&self, slug: &str, second_factor: bool) -> Uuid {
        let output = self
            .command()
            .args(["bootstrap", "--tenant-name", slug])
            .args(["--require-mfa", &second_factor.to_string()])
            .args(["--admin-identifier", &login(slug), "--admin-password-file"])
            .arg(self.dir.join("password"))
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
        let stdout = String::from_utf8(output.stdout).unwrap();
        // The answer is the last line; warnings may come before it.
        let created: Value = serde_json::from_str(stdout.lines().last().unwrap()).unwrap();
        created["tenant_id"].as_str().unwrap().parse().unwrap()
    }

    async fn serve(&self) -> (Server, String) {
        for attempt in 1..=MAX_PORT_BIND_ATTEMPTS {
            let port = pick_free_port();
            let log = self.dir.join(format!("server-{port}.log"));
            let mut command = self.command();
            #[cfg(unix)]
            configure_isolated_process_group(&mut command);
            let process = command
                .args(["--bind", &format!("127.0.0.1:{port}")])
                .stderr(File::create(&log).unwrap())
                .spawn()
                .unwrap();
            let mut server = Server { process, port, log };
            let url = format!("http://127.0.0.1:{port}");
            let started = Instant::now();
            loop {
                if self
                    .http
                    .get(format!("{url}/readyz"))
                    .send()
                    .await
                    .is_ok_and(|answer| answer.status().is_success())
                {
                    return (server, url);
                }
                if let Some(status) = server.process.try_wait().unwrap() {
                    let logs = server.journal();
                    if attempt < MAX_PORT_BIND_ATTEMPTS && is_addr_in_use_log(&logs) {
                        break;
                    }
                    panic!("the server exited before ready ({status}): {logs}");
                }
                assert!(
                    started.elapsed() < Duration::from_secs(60),
                    "the server is not ready: {}",
                    server.journal()
                );
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
        }
        panic!("the server failed to bind a free port after {MAX_PORT_BIND_ATTEMPTS} attempts");
    }

    async fn sign_in(&self, url: &str, slug: &str, tenant: Uuid) -> (StatusCode, Value) {
        let body = json!({
            "tenant_id": tenant,
            "identifier": login(slug),
            "password": PASSWORD,
            "issue_id_token": true
        });
        self.post(format!("{url}/v1/auth/login"), body).await
    }

    /// A token for a program of this organization, got with its key.
    async fn service_token(&self, url: &str, tenant: Uuid) -> Value {
        let store = self.database.connect(1, 1).await;
        let (service, by) = (Uuid::now_v7(), KeyActor::System);
        let new = NewService {
            id: service,
            client_id: "report".to_owned(),
            name: "Report".to_owned(),
            audiences: BTreeSet::from([AUDIENCE.to_owned()]),
        };
        store
            .add_service(tenant, by, new, &SystemClock)
            .await
            .unwrap();
        let request = NewKeyRequest {
            holder: Holder::Service {
                organization: tenant,
                service,
            },
            expires_at: None,
            by,
        };
        let key = store
            .issue_access_key(request, &SystemClock)
            .await
            .unwrap()
            .key
            .text;
        store.close().await;
        let answer = self
            .http
            .post(format!("{url}/v1/auth/oauth/token"))
            .bearer_auth(key.expose_secret())
            .header("content-type", "application/json")
            .body(json!({ "audience": AUDIENCE }).to_string())
            .send()
            .await
            .unwrap();
        assert_eq!(answer.status(), StatusCode::OK);
        let answer: Value = serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap();
        answer["access_token"].clone()
    }

    async fn post(&self, address: String, body: Value) -> (StatusCode, Value) {
        let answer = self
            .http
            .post(address)
            .header("content-type", "application/json")
            .body(body.to_string())
            .send()
            .await
            .unwrap();
        let status = answer.status();
        (
            status,
            serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap(),
        )
    }
}

fn reserved_ports() -> &'static Mutex<BTreeSet<u16>> {
    static RESERVED_PORTS: OnceLock<Mutex<BTreeSet<u16>>> = OnceLock::new();
    RESERVED_PORTS.get_or_init(|| Mutex::new(BTreeSet::new()))
}

fn bind_unique_std_loopback() -> (std::net::TcpListener, u16) {
    let mut guard = reserved_ports().lock().unwrap_or_else(|e| e.into_inner());
    let mut colliding = Vec::new();
    for _ in 0..512 {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        if guard.insert(port) {
            return (listener, port);
        }
        // Keep colliding sockets bound until an unreserved port is returned so the OS does not
        // immediately recycle a port reserved by another concurrent test.
        colliding.push(listener);
    }
    panic!("failed to allocate unique free loopback port after 512 attempts");
}

fn pick_free_port() -> u16 {
    let (listener, port) = bind_unique_std_loopback();
    drop(listener);
    port
}

fn bind_unique_tokio_loopback() -> (TcpListener, u16) {
    let (std_listener, port) = bind_unique_std_loopback();
    std_listener.set_nonblocking(true).unwrap();
    let listener = TcpListener::from_std(std_listener).unwrap();
    (listener, port)
}

fn current_unix_secs() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .ok()
        .and_then(|d| i64::try_from(d.as_secs()).ok())
        .unwrap_or_default()
}

fn sign_access_jwt(signer: &Ed25519KeyPair, claims: &Value) -> String {
    let header = json!({
        "alg": "EdDSA",
        "typ": "at+jwt",
        "kid": signer.kid(),
    });
    let encoded_header = URL_SAFE_NO_PAD.encode(serde_json::to_vec(&header).unwrap());
    let encoded_claims = URL_SAFE_NO_PAD.encode(serde_json::to_vec(claims).unwrap());
    let signing_input = format!("{encoded_header}.{encoded_claims}");
    let signature = signer.sign(signing_input.as_bytes());
    let encoded_sig = URL_SAFE_NO_PAD.encode(signature.to_bytes());
    format!("{signing_input}.{encoded_sig}")
}

struct ForgedNegativeTokens {
    expired: String,
    foreign_iss: String,
    foreign_aud: String,
    unknown_key: String,
}

fn forge_negative_access_tokens(valid_access_token: &str, now_unix: i64) -> ForgedNegativeTokens {
    let base_claims = jwt_part_str(valid_access_token, 1);
    let active_signer = access_keypair("access-1", 1);
    let foreign_signer = access_keypair("foreign-unknown-1", 99);

    let mut expired_claims = base_claims.clone();
    expired_claims["iat"] = json!(now_unix - 600);
    expired_claims["nbf"] = json!(now_unix - 600);
    expired_claims["exp"] = json!(now_unix - 300);
    expired_claims["auth_time"] = json!(now_unix - 600);

    let mut foreign_iss_claims = base_claims.clone();
    foreign_iss_claims["iss"] = json!("https://foreign-issuer.example.test");

    let mut foreign_aud_claims = base_claims.clone();
    foreign_aud_claims["aud"] = json!("https://foreign-audience.example.test");

    ForgedNegativeTokens {
        expired: sign_access_jwt(&active_signer, &expired_claims),
        foreign_iss: sign_access_jwt(&active_signer, &foreign_iss_claims),
        foreign_aud: sign_access_jwt(&active_signer, &foreign_aud_claims),
        unknown_key: sign_access_jwt(&foreign_signer, &base_claims),
    }
}

fn generate_self_signed_ca(common_name: &str) -> (CertificateParams, KeyPair, String) {
    let ca_key = KeyPair::generate().unwrap();
    let mut ca_params = CertificateParams::new(Vec::new()).unwrap();
    ca_params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);
    ca_params.key_usages = vec![KeyUsagePurpose::KeyCertSign, KeyUsagePurpose::CrlSign];
    let mut dn = DistinguishedName::new();
    dn.push(DnType::CommonName, common_name);
    ca_params.distinguished_name = dn;
    let ca_cert = ca_params.self_signed(&ca_key).unwrap();
    let ca_pem = ca_cert.pem();
    (ca_params, ca_key, ca_pem)
}

fn write_world_readable_pem(path: &Path, pem: &str) {
    std::fs::write(path, pem).unwrap();
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        // Readable by containerized language runtimes (e.g., Go/Node in Docker).
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o644)).unwrap();
    }
}

fn login(slug: &str) -> String {
    format!("owner@{slug}.example.test")
}

fn jwt_part_str(token: &str, number: usize) -> Value {
    let part = token.split('.').nth(number).unwrap();
    serde_json::from_slice(&URL_SAFE_NO_PAD.decode(part).unwrap()).unwrap()
}

fn part(token: &Value, number: usize) -> Value {
    jwt_part_str(token.as_str().unwrap(), number)
}

fn corrupt_jwt_signature(token: &str) -> String {
    let mut parts: Vec<&str> = token.split('.').collect();
    assert_eq!(parts.len(), 3, "expected 3-segment JWT");
    let mut sig = URL_SAFE_NO_PAD.decode(parts[2]).unwrap();
    assert!(!sig.is_empty());
    sig[0] ^= 0xff;
    let bad_sig = URL_SAFE_NO_PAD.encode(&sig);
    parts[2] = &bad_sig;
    parts.join(".")
}

/// Strict TLS 1.3 `rustls` HTTPS loopback proxy with an ephemeral `rcgen` CA written to
/// `ca_cert_path` (plus an unrelated `untrusted_ca_cert_path` for negative TLS verification
/// checks), forwarding decrypted HTTP/1.1 traffic to `oxi-auth-server`.
struct Tls13LoopbackProxy {
    port: u16,
    ca_cert_path: PathBuf,
    ca_pem: String,
    untrusted_ca_cert_path: PathBuf,
    untrusted_ca_pem: String,
    tls13_handshakes: Arc<AtomicUsize>,
    rejected_handshakes: Arc<AtomicUsize>,
    task: JoinHandle<()>,
}

impl Drop for Tls13LoopbackProxy {
    fn drop(&mut self) {
        self.task.abort();
    }
}

impl Tls13LoopbackProxy {
    async fn start(upstream_port: u16, dir: &Path) -> Self {
        let (ca_params, ca_key, ca_pem) = generate_self_signed_ca("oxi-auth-live-harness-ca");
        let ca_cert_path = dir.join("ca.pem");
        write_world_readable_pem(&ca_cert_path, &ca_pem);

        let (_untrusted_params, _untrusted_key, untrusted_ca_pem) =
            generate_self_signed_ca("oxi-auth-live-harness-untrusted-ca");
        let untrusted_ca_cert_path = dir.join("untrusted-ca.pem");
        write_world_readable_pem(&untrusted_ca_cert_path, &untrusted_ca_pem);

        let leaf_key = KeyPair::generate().unwrap();
        let mut leaf_params =
            CertificateParams::new(vec!["127.0.0.1".to_owned(), "localhost".to_owned()]).unwrap();
        // Python 3.13+ checks the issuer key identifier when validating the chain.
        leaf_params.use_authority_key_identifier_extension = true;
        leaf_params.key_usages = vec![KeyUsagePurpose::DigitalSignature];
        leaf_params.extended_key_usages = vec![ExtendedKeyUsagePurpose::ServerAuth];
        let leaf_cert = leaf_params
            .signed_by(&leaf_key, &Issuer::new(ca_params, ca_key))
            .unwrap();

        let leaf_der = CertificateDer::from_pem_slice(leaf_cert.pem().as_bytes()).unwrap();
        let leaf_key_der =
            PrivateKeyDer::from_pem_slice(leaf_key.serialize_pem().as_bytes()).unwrap();

        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let mut server_cfg = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&[&rustls::version::TLS13])
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![leaf_der], leaf_key_der)
            .unwrap();
        server_cfg.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(server_cfg));

        let (listener, port) = bind_unique_tokio_loopback();
        let tls13_handshakes = Arc::new(AtomicUsize::new(0));
        let rejected_handshakes = Arc::new(AtomicUsize::new(0));
        let accepted_counter = Arc::clone(&tls13_handshakes);
        let rejected_counter = Arc::clone(&rejected_handshakes);

        let task = tokio::spawn(async move {
            while let Ok((inbound, _)) = listener.accept().await {
                let acceptor = acceptor.clone();
                let accepted_counter = Arc::clone(&accepted_counter);
                let rejected_counter = Arc::clone(&rejected_counter);
                tokio::spawn(async move {
                    match acceptor.accept(inbound).await {
                        Ok(mut tls_stream) => {
                            let (_, conn) = tls_stream.get_ref();
                            if conn.protocol_version() == Some(ProtocolVersion::TLSv1_3) {
                                accepted_counter.fetch_add(1, Ordering::Relaxed);
                            }
                            if let Ok(mut upstream) =
                                tokio::net::TcpStream::connect(("127.0.0.1", upstream_port)).await
                            {
                                let _ =
                                    tokio::io::copy_bidirectional(&mut tls_stream, &mut upstream)
                                        .await;
                            }
                        }
                        Err(_) => {
                            rejected_counter.fetch_add(1, Ordering::Relaxed);
                        }
                    }
                });
            }
        });

        Self {
            port,
            ca_cert_path,
            ca_pem,
            untrusted_ca_cert_path,
            untrusted_ca_pem,
            tls13_handshakes,
            rejected_handshakes,
            task,
        }
    }

    fn base_url(&self) -> String {
        format!("https://127.0.0.1:{}", self.port)
    }

    fn tls13_handshakes(&self) -> usize {
        self.tls13_handshakes.load(Ordering::Relaxed)
    }

    fn rejected_handshakes(&self) -> usize {
        self.rejected_handshakes.load(Ordering::Relaxed)
    }
}

fn build_tls_client(
    ca_pem: Option<&[u8]>,
    versions: &[&'static rustls::SupportedProtocolVersion],
) -> Result<reqwest::Client, String> {
    let mut roots = RootCertStore::from_iter(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    if let Some(pem) = ca_pem {
        let mut added = 0usize;
        for cert in CertificateDer::pem_slice_iter(pem) {
            let der = cert.map_err(|e| format!("invalid CA PEM certificate: {e}"))?;
            roots
                .add(der)
                .map_err(|e| format!("failed to add CA certificate to root store: {e}"))?;
            added += 1;
        }
        if added == 0 {
            return Err("AUTH_CA_CERT contained no PEM certificates".to_owned());
        }
    }
    let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
    let tls = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(versions)
        .map_err(|e| format!("TLS protocol config error: {e}"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
    reqwest::Client::builder()
        .use_preconfigured_tls(tls)
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(10))
        .build()
        .map_err(|e| format!("reqwest client build failed: {e}"))
}

#[derive(Debug, Clone)]
struct LiveSession {
    access_token: String,
    id_token: String,
    sub: String,
    tenant_id: String,
    place_id: String,
    kid: String,
}

/// Shared live auth stack for testing any number of verifier HTTP services against a single
/// `oxi-auth-server` (PG 19 + Valkey 9 + strict TLS 1.3 HTTPS proxy + `SIGHUP` rotation).
struct LiveAuthHarness {
    proxy: Tls13LoopbackProxy,
    server: Server,
    https: reqwest::Client,
    plain_http: reqwest::Client,
    tenant: Uuid,
    strict_tenant: Uuid,
    /// Kept last: drops `TestDatabase` only after `server` and `proxy` stop.
    site: Site,
}

impl LiveAuthHarness {
    async fn start() -> Self {
        let site = Site::new().await;
        let tenant = site.bootstrap("open", false);
        let strict_tenant = site.bootstrap("strict", true);
        let (server, _plain_url) = site.serve().await;
        let proxy = Tls13LoopbackProxy::start(server.port, &site.dir).await;
        let https = build_tls_client(Some(proxy.ca_pem.as_bytes()), &[&rustls::version::TLS13])
            .expect("TLS 1.3 test client");
        let plain_http = reqwest::Client::builder()
            .redirect(reqwest::redirect::Policy::none())
            .connect_timeout(Duration::from_secs(3))
            .timeout(Duration::from_secs(10))
            .build()
            .unwrap();

        // Confirm the HTTPS loopback proxy strictly enforces TLS 1.3 and rejects TLS 1.2.
        let tls12_client =
            build_tls_client(Some(proxy.ca_pem.as_bytes()), &[&rustls::version::TLS12])
                .expect("TLS 1.2 negative probe client");
        let tls12_res = tls12_client
            .get(format!("{}/readyz", proxy.base_url()))
            .send()
            .await;
        assert!(
            tls12_res.is_err(),
            "HTTPS loopback proxy must reject TLS 1.2 clients, got: {tls12_res:?}"
        );
        assert!(
            proxy.rejected_handshakes() >= 1,
            "expected TLS 1.2 handshake rejection to be observed by proxy"
        );

        // Confirm an unrelated CA does NOT verify the proxy leaf certificate.
        let untrusted_client = build_tls_client(
            Some(proxy.untrusted_ca_pem.as_bytes()),
            &[&rustls::version::TLS13],
        )
        .expect("untrusted CA negative probe client");
        let untrusted_res = untrusted_client
            .get(format!("{}/readyz", proxy.base_url()))
            .send()
            .await;
        assert!(
            untrusted_res.is_err(),
            "TLS 1.3 client trusting unrelated CA must reject proxy certificate, got: {untrusted_res:?}"
        );

        let ready = https
            .get(format!("{}/readyz", proxy.base_url()))
            .send()
            .await
            .expect("TLS 1.3 /readyz request through proxy");
        assert_eq!(ready.status(), StatusCode::OK);
        assert!(
            proxy.tls13_handshakes() >= 1,
            "expected TLS 1.3 handshake to be observed by proxy"
        );

        Self {
            proxy,
            server,
            https,
            plain_http,
            tenant,
            strict_tenant,
            site,
        }
    }

    fn jwks_url(&self) -> String {
        format!("{}/.well-known/jwks.json", self.proxy.base_url())
    }

    fn me_url(&self) -> String {
        format!("{}/v1/auth/me", self.proxy.base_url())
    }

    fn ca_cert_path(&self) -> &Path {
        &self.proxy.ca_cert_path
    }

    fn untrusted_ca_cert_path(&self) -> &Path {
        &self.proxy.untrusted_ca_cert_path
    }

    /// Exact 6-variable contract environment passed to every live HTTP verifier service.
    fn contract_env_with_ca(&self, port: u16, ca_cert_path: &Path) -> Vec<(String, String)> {
        vec![
            ("PORT".to_owned(), port.to_string()),
            ("AUTH_ISSUER".to_owned(), ISSUER.to_owned()),
            ("AUTH_AUDIENCE".to_owned(), AUDIENCE.to_owned()),
            ("AUTH_JWKS_URL".to_owned(), self.jwks_url()),
            (
                "AUTH_CA_CERT".to_owned(),
                ca_cert_path.to_string_lossy().into_owned(),
            ),
            ("AUTH_ME_URL".to_owned(), self.me_url()),
        ]
    }

    async fn jwks_kids(&self) -> BTreeSet<String> {
        let resp = self.https.get(self.jwks_url()).send().await.unwrap();
        assert_eq!(resp.status(), StatusCode::OK);
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        body["keys"]
            .as_array()
            .unwrap()
            .iter()
            .map(|entry| entry["kid"].as_str().unwrap().to_owned())
            .collect()
    }

    async fn login(&self, slug: &str, tenant: Uuid) -> (StatusCode, Value) {
        let resp = self
            .https
            .post(format!("{}/v1/auth/login", self.proxy.base_url()))
            .header("content-type", "application/json")
            .body(
                json!({
                    "tenant_id": tenant,
                    "identifier": login(slug),
                    "password": PASSWORD,
                    "issue_id_token": true
                })
                .to_string(),
            )
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        (status, body)
    }

    async fn sign_in(&self) -> LiveSession {
        let (status, body) = self.login("open", self.tenant).await;
        assert_eq!(status, StatusCode::OK, "login failed: {body}");
        let access_token = body["access_token"].as_str().unwrap().to_owned();
        let id_token = body["id_token_jwt"].as_str().unwrap().to_owned();
        let header = jwt_part_str(&access_token, 0);
        let claims = jwt_part_str(&access_token, 1);
        assert_eq!(header["typ"], "at+jwt");
        assert_eq!(jwt_part_str(&id_token, 0)["typ"], "JWT");
        LiveSession {
            access_token,
            id_token,
            sub: claims["sub"].as_str().unwrap().to_owned(),
            tenant_id: claims["tenant_id"].as_str().unwrap().to_owned(),
            place_id: claims["place_id"].as_str().unwrap().to_owned(),
            kid: header["kid"].as_str().unwrap().to_owned(),
        }
    }

    async fn logout(&self, access_token: &str) {
        let resp = self
            .https
            .post(format!("{}/v1/auth/logout", self.proxy.base_url()))
            .bearer_auth(access_token)
            .header("content-type", "application/json")
            .body("{}")
            .send()
            .await
            .unwrap();
        let status = resp.status();
        let body: Value = serde_json::from_slice(&resp.bytes().await.unwrap()).unwrap();
        assert_eq!(status, StatusCode::OK, "logout failed: {body}");
        assert_eq!(body["revoked"], true, "expected revoked=true: {body}");

        // Confirm `/v1/auth/me` over TLS 1.3 immediately reflects session revocation.
        let me = self
            .https
            .get(self.me_url())
            .bearer_auth(access_token)
            .send()
            .await
            .unwrap();
        assert_eq!(
            me.status(),
            StatusCode::UNAUTHORIZED,
            "expected /v1/auth/me to reject revoked session"
        );
    }

    /// Stage `next_kid` in PostgreSQL (aged past `SIGNING_START_DELAY_SECS`), atomically replace
    /// the keys file with `next_kid` active and `retired_kid` retired, send `SIGHUP`, and wait for
    /// `/.well-known/jwks.json` and freshly issued access tokens to switch to `next_kid`.
    async fn rotate_access_key_via_sighup(
        &self,
        next_kid: &str,
        next_seed_byte: u8,
        retired_kid: &str,
        retired_seed_byte: u8,
    ) {
        let next_key = access_keypair(next_kid, next_seed_byte);
        let store = self.site.database.connect(1, 1).await;
        store
            .upsert_key_metadata(SigningKeyMetadata {
                kid: next_kid.to_owned(),
                domain: KeyDomain::AccessJwt,
                public_x_b64: next_key.public_key_base64url(),
                state: KeyState::Staged,
                set_generation: 2,
                created_at: Utc::now() - ChronoDuration::hours(1),
                promoted_at: None,
                retired_at: None,
                revoked_at: None,
            })
            .await
            .unwrap();
        store.close().await;

        let next_doc = rotated_keys_json(next_kid, next_seed_byte, retired_kid, retired_seed_byte);
        write_secret_file(&self.site.dir.join("keys"), &next_doc.to_string());
        self.server.signal_sighup();

        let deadline = Instant::now() + Duration::from_secs(10);
        loop {
            let kids = self.jwks_kids().await;
            if kids.contains(next_kid) && kids.contains(retired_kid) {
                break;
            }
            assert!(
                Instant::now() < deadline,
                "JWKS did not publish {next_kid} + {retired_kid} after SIGHUP; saw {kids:?}; log:\n{}",
                self.server.journal()
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

#[derive(Debug)]
enum SpawnFailure {
    AddrInUse(String),
    Exited { status: ExitStatus, logs: String },
    TimedOut { logs: String },
}

struct RunningService {
    name: String,
    port: u16,
    initial_pid: u32,
    initial_proc_starttime: Option<String>,
    initial_instance_id: Option<String>,
    docker_container: Option<String>,
    initial_docker_state: Option<String>,
    log: PathBuf,
    process: Child,
}

impl RunningService {
    fn base_url(&self) -> String {
        format!("http://127.0.0.1:{}", self.port)
    }

    fn logs(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap_or_default()
    }

    async fn assert_alive_no_restart(&mut self, http: &reqwest::Client, stage: &str) {
        let exited = self.process.try_wait().unwrap();
        assert!(
            exited.is_none(),
            "service '{}' exited unexpectedly during {stage}: {exited:?}\nlogs:\n{}",
            self.name,
            self.logs()
        );
        assert_eq!(
            self.process.id(),
            self.initial_pid,
            "service '{}' PID changed during {stage}",
            self.name
        );
        if let Some(expected_starttime) = &self.initial_proc_starttime {
            let current = read_linux_proc_starttime(self.initial_pid);
            assert_eq!(
                current.as_deref(),
                Some(expected_starttime.as_str()),
                "service '{}' OS process starttime changed during {stage} (pid={})\nlogs:\n{}",
                self.name,
                self.initial_pid,
                self.logs()
            );
        }
        if let (Some(container), Some(expected_state)) =
            (&self.docker_container, &self.initial_docker_state)
        {
            let current = read_docker_container_state(container);
            assert_eq!(
                current.as_deref(),
                Some(expected_state.as_str()),
                "service '{}' Docker container '{container}' restarted or changed state during {stage}\nlogs:\n{}",
                self.name,
                self.logs()
            );
        }

        let health_url = format!("{}/healthz", self.base_url());
        let resp = http.get(&health_url).send().await.unwrap_or_else(|err| {
            panic!(
                "service '{}' /healthz failed during {stage}: {err}\nlogs:\n{}",
                self.name,
                self.logs()
            );
        });
        assert_eq!(
            resp.status(),
            StatusCode::OK,
            "service '{}' /healthz returned {} during {stage}\nlogs:\n{}",
            self.name,
            resp.status(),
            self.logs()
        );
        let current_instance_id = resp
            .headers()
            .get(INSTANCE_ID_HEADER)
            .and_then(|v| v.to_str().ok())
            .filter(|v| !v.is_empty())
            .map(str::to_owned);
        let body = resp.text().await.unwrap_or_default();
        assert_eq!(
            body.trim(),
            "ok",
            "service '{}' /healthz body changed during {stage}: {body:?}\nlogs:\n{}",
            self.name,
            self.logs()
        );
        assert_instance_id_unchanged(
            &self.name,
            stage,
            self.initial_instance_id.as_deref(),
            current_instance_id.as_deref(),
            &self.logs(),
        );
    }

    async fn spawn(
        harness: &LiveAuthHarness,
        name: &str,
        cmd: &mut Command,
        extra_env: &[(&str, &str)],
    ) -> Self {
        Self::try_spawn_with_ca(
            harness,
            name,
            cmd,
            extra_env,
            harness.ca_cert_path(),
            Duration::from_secs(60),
        )
        .await
        .unwrap_or_else(|err| panic_on_spawn_failure(name, err))
    }

    async fn try_spawn_with_ca(
        harness: &LiveAuthHarness,
        name: &str,
        cmd: &mut Command,
        extra_env: &[(&str, &str)],
        ca_cert_path: &Path,
        timeout: Duration,
    ) -> Result<Self, SpawnFailure> {
        let ports: Vec<u16> = (0..MAX_PORT_BIND_ATTEMPTS)
            .map(|_| pick_free_port())
            .collect();
        Self::spawn_with_port_candidates(
            harness,
            name,
            cmd,
            extra_env,
            ca_cert_path,
            &ports,
            timeout,
        )
        .await
    }

    async fn spawn_with_port_candidates(
        harness: &LiveAuthHarness,
        name: &str,
        cmd: &mut Command,
        extra_env: &[(&str, &str)],
        ca_cert_path: &Path,
        ports: &[u16],
        timeout: Duration,
    ) -> Result<Self, SpawnFailure> {
        assert!(!ports.is_empty(), "expected at least one candidate port");
        let mut last_err = None;
        for (idx, &port) in ports.iter().enumerate() {
            match Self::try_spawn_once(harness, name, cmd, extra_env, ca_cert_path, port, timeout)
                .await
            {
                Ok(service) => return Ok(service),
                Err(SpawnFailure::AddrInUse(logs)) if idx + 1 < ports.len() => {
                    last_err = Some(SpawnFailure::AddrInUse(logs));
                }
                Err(err) => return Err(err),
            }
        }
        Err(last_err.unwrap_or(SpawnFailure::AddrInUse(String::new())))
    }

    async fn try_spawn_once(
        harness: &LiveAuthHarness,
        name: &str,
        cmd: &mut Command,
        extra_env: &[(&str, &str)],
        ca_cert_path: &Path,
        port: u16,
        timeout: Duration,
    ) -> Result<Self, SpawnFailure> {
        let safe_name: String = name
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .collect();
        let log = harness.site.dir.join(format!("svc-{safe_name}-{port}.log"));
        let stdout = File::create(&log).unwrap();
        let stderr = stdout.try_clone().unwrap();

        #[cfg(unix)]
        configure_isolated_process_group(cmd);

        let docker_container = extract_docker_container_name(cmd);

        for (key, value) in extra_env {
            cmd.env(key, value);
        }
        for (key, value) in harness.contract_env_with_ca(port, ca_cert_path) {
            cmd.env(key, value);
        }
        let process = cmd
            .stdin(Stdio::null())
            .stdout(Stdio::from(stdout))
            .stderr(Stdio::from(stderr))
            .spawn()
            .unwrap_or_else(|err| panic!("failed to spawn live service '{name}': {err}"));
        let initial_pid = process.id();
        let initial_proc_starttime = read_linux_proc_starttime(initial_pid);
        let mut service = Self {
            name: name.to_owned(),
            port,
            initial_pid,
            initial_proc_starttime,
            initial_instance_id: None,
            docker_container,
            initial_docker_state: None,
            log,
            process,
        };
        service.wait_healthy(&harness.plain_http, timeout).await?;
        Ok(service)
    }

    async fn wait_healthy(
        &mut self,
        http: &reqwest::Client,
        timeout: Duration,
    ) -> Result<(), SpawnFailure> {
        let deadline = Instant::now() + timeout;
        let health_url = format!("{}/healthz", self.base_url());
        loop {
            if let Ok(resp) = http.get(&health_url).send().await
                && resp.status() == StatusCode::OK
            {
                let instance_id = resp
                    .headers()
                    .get(INSTANCE_ID_HEADER)
                    .and_then(|v| v.to_str().ok())
                    .filter(|v| !v.is_empty())
                    .map(str::to_owned);
                let body = resp.text().await.unwrap_or_default();
                if body.trim() == "ok" {
                    self.initial_instance_id = instance_id;
                    if let Some(container) = &self.docker_container {
                        let state = read_docker_container_state(container);
                        if let Some(ref s) = state {
                            assert!(
                                s.ends_with("|0"),
                                "service '{}' Docker container '{container}' already had restarts at startup: {s}",
                                self.name
                            );
                        }
                        self.initial_docker_state = state;
                    }
                    return Ok(());
                }
            }
            if let Some(status) = self.process.try_wait().unwrap() {
                let logs = self.logs();
                if is_addr_in_use_log(&logs) {
                    return Err(SpawnFailure::AddrInUse(logs));
                }
                return Err(SpawnFailure::Exited { status, logs });
            }
            if Instant::now() >= deadline {
                return Err(SpawnFailure::TimedOut { logs: self.logs() });
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }
}

impl Drop for RunningService {
    fn drop(&mut self) {
        if let Some(container_name) = &self.docker_container {
            remove_docker_container(container_name);
        }
        #[cfg(unix)]
        kill_process_group(self.initial_pid);
        let _ = self.process.kill();
        let _ = self.process.wait();
    }
}

fn panic_on_spawn_failure(name: &str, err: SpawnFailure) -> ! {
    match err {
        SpawnFailure::AddrInUse(logs) => {
            panic!("service '{name}' failed to bind a free port (AddrInUse)\nlogs:\n{logs}")
        }
        SpawnFailure::Exited { status, logs } => {
            panic!("service '{name}' exited before /healthz readiness ({status})\nlogs:\n{logs}")
        }
        SpawnFailure::TimedOut { logs } => {
            panic!("service '{name}' timed out waiting for /healthz readiness\nlogs:\n{logs}")
        }
    }
}

fn assert_instance_id_unchanged(
    name: &str,
    stage: &str,
    expected: Option<&str>,
    observed: Option<&str>,
    logs: &str,
) {
    if let Some(expected_id) = expected {
        assert_eq!(
            observed,
            Some(expected_id),
            "[{name}] {stage}: service instance id changed (service restarted!); expected={expected_id:?}, observed={observed:?}\nlogs:\n{logs}"
        );
    }
}

async fn get_protected(
    http: &reqwest::Client,
    base_url: &str,
    auth_header: Option<&str>,
) -> (StatusCode, String, Option<String>, Vec<u8>) {
    let mut req = http.get(format!("{base_url}/protected"));
    if let Some(value) = auth_header {
        req = req.header("authorization", value);
    }
    let resp = req.send().await.unwrap_or_else(|err| {
        panic!("HTTP error calling {base_url}/protected: {err}");
    });
    let status = resp.status();
    let content_type = resp
        .headers()
        .get("content-type")
        .and_then(|v| v.to_str().ok())
        .unwrap_or_default()
        .to_owned();
    let instance_id = resp
        .headers()
        .get(INSTANCE_ID_HEADER)
        .and_then(|v| v.to_str().ok())
        .filter(|v| !v.is_empty())
        .map(str::to_owned);
    let body = resp.bytes().await.unwrap().to_vec();
    (status, content_type, instance_id, body)
}

fn assert_untrusted_ca_status(name: &str, status: StatusCode, body: &[u8], logs: &str) {
    let text = String::from_utf8_lossy(body);
    assert_ne!(
        status,
        StatusCode::OK,
        "[{name}] untrusted AUTH_CA_CERT check MUST NEVER accept a token (got 200 OK: {text}); TLS certificate verification may be disabled!\nlogs:\n{logs}"
    );
    assert!(
        matches!(
            status,
            StatusCode::SERVICE_UNAVAILABLE | StatusCode::UNAUTHORIZED
        ),
        "[{name}] untrusted AUTH_CA_CERT check expected 503 or 401, got {status} body={text}\nlogs:\n{logs}"
    );
}

async fn assert_service_rejects_untrusted_ca(
    harness: &LiveAuthHarness,
    name: &str,
    cmd: &mut Command,
    extra_env: &[(&str, &str)],
    live_access_token: &str,
    require_http_refusal: bool,
) {
    // Confirm the token is genuinely live and accepted by `/v1/auth/me` over the trusted CA.
    let me = harness
        .https
        .get(harness.me_url())
        .bearer_auth(live_access_token)
        .send()
        .await
        .unwrap();
    assert_eq!(
        me.status(),
        StatusCode::OK,
        "precondition failed: live access token must be accepted by /v1/auth/me before untrusted-CA check"
    );

    let rejected_before = harness.proxy.rejected_handshakes();
    let untrusted_name = format!("{name}-untrusted-ca");
    match RunningService::try_spawn_with_ca(
        harness,
        &untrusted_name,
        cmd,
        extra_env,
        harness.untrusted_ca_cert_path(),
        Duration::from_secs(20),
    )
    .await
    {
        Ok(service) => {
            let bearer = format!("Bearer {live_access_token}");
            let (status, _ct, _instance_id, body) =
                get_protected(&harness.plain_http, &service.base_url(), Some(&bearer)).await;
            assert_untrusted_ca_status(&service.name, status, &body, &service.logs());
            if require_http_refusal {
                assert!(
                    harness.proxy.rejected_handshakes() > rejected_before,
                    "[{}] expected proxy to observe rejected TLS handshake with untrusted AUTH_CA_CERT (before={}, after={})\nlogs:\n{}",
                    service.name,
                    rejected_before,
                    harness.proxy.rejected_handshakes(),
                    service.logs()
                );
            }
        }
        Err(SpawnFailure::Exited { status, logs }) if !require_http_refusal => {
            assert!(
                !status.success(),
                "[{untrusted_name}] exited with success ({status}) instead of refusing untrusted AUTH_CA_CERT\nlogs:\n{logs}"
            );
        }
        Err(err) => panic_on_spawn_failure(&untrusted_name, err),
    }
}

fn assert_protected_ok(
    name: &str,
    stage: &str,
    status: StatusCode,
    content_type: &str,
    body: &[u8],
    session: &LiveSession,
    logs: &str,
) {
    let text = String::from_utf8_lossy(body);
    assert_eq!(
        status,
        StatusCode::OK,
        "[{name}] {stage}: expected 200 OK, got {status} body={text}\nlogs:\n{logs}"
    );
    assert!(
        content_type
            .to_ascii_lowercase()
            .contains("application/json"),
        "[{name}] {stage}: expected application/json Content-Type, got '{content_type}' body={text}"
    );
    let parsed: Value = serde_json::from_slice(body).unwrap_or_else(|err| {
        panic!("[{name}] {stage}: invalid JSON response ({err}): {text}");
    });
    assert_eq!(
        parsed["sub"].as_str(),
        Some(session.sub.as_str()),
        "[{name}] {stage}: sub mismatch in {parsed}"
    );
    assert_eq!(
        parsed["tenant_id"].as_str(),
        Some(session.tenant_id.as_str()),
        "[{name}] {stage}: tenant_id mismatch in {parsed}"
    );
    assert_eq!(
        parsed["place_id"].as_str(),
        Some(session.place_id.as_str()),
        "[{name}] {stage}: place_id mismatch in {parsed}"
    );
    assert_eq!(
        parsed["principal_kind"].as_str(),
        Some("interactive"),
        "[{name}] {stage}: principal_kind mismatch in {parsed}"
    );
}

fn assert_protected_unauthorized(
    name: &str,
    case: &str,
    status: StatusCode,
    content_type: &str,
    body: &[u8],
    logs: &str,
) {
    let text = String::from_utf8_lossy(body);
    assert_eq!(
        status,
        StatusCode::UNAUTHORIZED,
        "[{name}] {case}: expected 401 Unauthorized, got {status} body={text}\nlogs:\n{logs}"
    );
    assert!(
        content_type
            .to_ascii_lowercase()
            .contains("application/json"),
        "[{name}] {case}: expected application/json Content-Type on 401, got '{content_type}' body={text}"
    );
    let parsed: Value = serde_json::from_slice(body).unwrap_or_else(|err| {
        panic!("[{name}] {case}: invalid JSON error body ({err}): {text}");
    });
    let error_code = parsed["error"].as_str().unwrap_or_default();
    assert!(
        !error_code.is_empty(),
        "[{name}] {case}: expected non-empty string 'error' field in {parsed}"
    );
}

/// Run the full 4-step live verifier scenario against a list of already-running services sharing
/// one live `oxi-auth-server` + strict TLS 1.3 HTTPS loopback proxy, without restarting any
/// service between steps:
///
/// a) Sign in -> `GET /protected` -> 200 + matching `sub`, `tenant_id`, `place_id`, `principal_kind`
/// b) Missing header, malformed header, corrupted signature, ID or enrollment token, expired access token,
///    foreign `iss`, foreign `aud`, unknown Ed25519 signing key -> 401 + `{"error": ...}`
/// c) `POST /v1/auth/logout` -> same access token on `GET /protected` -> 401 (via `AUTH_ME_URL`)
/// d) `SIGHUP` hot rotation (`access-1` -> `access-2`) -> fresh `access-2` token -> 200 on the
///    exact same running service process without restart.
async fn run_live_services_against_shared_harness(
    harness: &LiveAuthHarness,
    services: &mut [RunningService],
) {
    assert!(!services.is_empty(), "expected at least one live service");

    // Ensure initial JWKS only contains `access-1` so step (d) genuinely forces key reload.
    let initial_kids = harness.jwks_kids().await;
    assert_eq!(
        initial_kids,
        BTreeSet::from(["access-1".to_owned()]),
        "initial JWKS must publish only access-1 before rotation"
    );

    // Step (a): Sign in and verify live access token across all services.
    let session_v1 = harness.sign_in().await;
    assert_eq!(session_v1.kid, "access-1");
    let bearer_v1 = format!("Bearer {}", session_v1.access_token);
    for svc in services.iter_mut() {
        svc.assert_alive_no_restart(&harness.plain_http, "step-a-before")
            .await;
        let (status, ct, instance_id, body) =
            get_protected(&harness.plain_http, &svc.base_url(), Some(&bearer_v1)).await;
        assert_instance_id_unchanged(
            &svc.name,
            "step-a-login",
            svc.initial_instance_id.as_deref(),
            instance_id.as_deref(),
            &svc.logs(),
        );
        assert_protected_ok(
            &svc.name,
            "step-a-login",
            status,
            &ct,
            &body,
            &session_v1,
            &svc.logs(),
        );
    }

    // Step (b): Reject missing header, malformed auth, corrupted signature, ID token,
    // expired access token, foreign `iss`, foreign `aud`, and unknown Ed25519 key.
    let bad_sig = format!("Bearer {}", corrupt_jwt_signature(&session_v1.access_token));
    let id_as_bearer = format!("Bearer {}", session_v1.id_token);
    let (status, enrollment) = harness.login("strict", harness.strict_tenant).await;
    assert_eq!(status, StatusCode::ACCEPTED);
    let enrollment_bearer = format!(
        "Bearer {}",
        enrollment["enrollment_token"].as_str().unwrap()
    );
    let forged = forge_negative_access_tokens(&session_v1.access_token, current_unix_secs());
    let expired_bearer = format!("Bearer {}", forged.expired);
    let foreign_iss_bearer = format!("Bearer {}", forged.foreign_iss);
    let foreign_aud_bearer = format!("Bearer {}", forged.foreign_aud);
    let unknown_key_bearer = format!("Bearer {}", forged.unknown_key);
    let negative_cases = [
        ("step-b-missing-header", None),
        ("step-b-non-bearer", Some("Basic dXNlcjpwYXNz")),
        ("step-b-empty-bearer", Some("Bearer ")),
        ("step-b-corrupted-signature", Some(bad_sig.as_str())),
        ("step-b-id-token-as-bearer", Some(id_as_bearer.as_str())),
        (
            "step-b-enrollment-as-bearer",
            Some(enrollment_bearer.as_str()),
        ),
        ("step-b-expired-access-token", Some(expired_bearer.as_str())),
        (
            "step-b-foreign-issuer-token",
            Some(foreign_iss_bearer.as_str()),
        ),
        (
            "step-b-foreign-audience-token",
            Some(foreign_aud_bearer.as_str()),
        ),
        (
            "step-b-unknown-signing-key-token",
            Some(unknown_key_bearer.as_str()),
        ),
    ];
    for svc in services.iter_mut() {
        for (case, header) in negative_cases {
            let (status, ct, _instance_id, body) =
                get_protected(&harness.plain_http, &svc.base_url(), header).await;
            assert_protected_unauthorized(&svc.name, case, status, &ct, &body, &svc.logs());
        }
    }

    // Step (c): Logout on `oxi-auth-server` -> same access token rejected via `AUTH_ME_URL`.
    harness.logout(&session_v1.access_token).await;
    for svc in services.iter_mut() {
        let (status, ct, _instance_id, body) =
            get_protected(&harness.plain_http, &svc.base_url(), Some(&bearer_v1)).await;
        assert_protected_unauthorized(
            &svc.name,
            "step-c-revoked-after-logout",
            status,
            &ct,
            &body,
            &svc.logs(),
        );
        svc.assert_alive_no_restart(&harness.plain_http, "step-c-after-logout")
            .await;
    }

    // Step (d): Hot SIGHUP key rotation (`access-1` -> `access-2`) without restarting any service.
    harness
        .rotate_access_key_via_sighup("access-2", 2, "access-1", 1)
        .await;
    let session_v2 = {
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            let session = harness.sign_in().await;
            if session.kid == "access-2" {
                break session;
            }
            assert!(
                Instant::now() < deadline,
                "server did not issue kid=access-2 after SIGHUP; got {}",
                session.kid
            );
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    let bearer_v2 = format!("Bearer {}", session_v2.access_token);

    // Poll all running services concurrently so every service's unknown-kid cooldown (up to 30s per
    // the access token contract) elapses once in parallel rather than serially per language.
    let mut waiters = JoinSet::new();
    for (idx, svc) in services.iter().enumerate() {
        let http = harness.plain_http.clone();
        let name = svc.name.clone();
        let base_url = svc.base_url();
        let bearer = bearer_v2.clone();
        let session = session_v2.clone();
        waiters.spawn(async move {
            let deadline = Instant::now() + Duration::from_secs(45);
            loop {
                let (status, ct, instance_id, body) =
                    get_protected(&http, &base_url, Some(&bearer)).await;
                if status == StatusCode::OK {
                    return Ok::<_, (usize, String)>((idx, status, ct, instance_id, body, session));
                }
                if status != StatusCode::UNAUTHORIZED {
                    return Err((
                        idx,
                        format!(
                            "[{name}] step-d-sighup: unexpected status {status} while awaiting JWKS reload: {}",
                            String::from_utf8_lossy(&body)
                        ),
                    ));
                }
                if Instant::now() >= deadline {
                    return Err((
                        idx,
                        format!(
                            "[{name}] step-d-sighup: timed out waiting for service to reload kid=access-2 without restart (last 401: {})",
                            String::from_utf8_lossy(&body)
                        ),
                    ));
                }
                tokio::time::sleep(Duration::from_millis(250)).await;
            }
        });
    }
    while let Some(joined) = waiters.join_next().await {
        match joined.unwrap() {
            Ok((idx, status, ct, instance_id, body, session)) => {
                let svc = &mut services[idx];
                svc.assert_alive_no_restart(&harness.plain_http, "step-d-after-sighup")
                    .await;
                assert_instance_id_unchanged(
                    &svc.name,
                    "step-d-sighup-access-2",
                    svc.initial_instance_id.as_deref(),
                    instance_id.as_deref(),
                    &svc.logs(),
                );
                assert_protected_ok(
                    &svc.name,
                    "step-d-sighup-access-2",
                    status,
                    &ct,
                    &body,
                    &session,
                    &svc.logs(),
                );
            }
            Err((idx, message)) => {
                let logs = services[idx].logs();
                panic!("{message}\nlogs:\n{logs}");
            }
        }
    }

    assert!(
        harness.proxy.tls13_handshakes() > services.len(),
        "expected at least one TLS 1.3 handshake per service plus harness through proxy, saw {}",
        harness.proxy.tls13_handshakes()
    );
}

/// Universal runner for any single HTTP verifier service implementing the 6-env contract
/// (`PORT`, `AUTH_ISSUER`, `AUTH_AUDIENCE`, `AUTH_JWKS_URL`, `AUTH_CA_CERT`, `AUTH_ME_URL`,
/// `GET /healthz`, `GET /protected`).
async fn run_live_service_suite(name: &str, cmd: &mut Command, extra_env: &[(&str, &str)]) {
    let harness = LiveAuthHarness::start().await;
    let service = RunningService::spawn(&harness, name, cmd, extra_env).await;
    if name == "builtin-rust" {
        assert!(
            service.initial_instance_id.is_some(),
            "built-in Rust service must emit {INSTANCE_ID_HEADER} for live no-restart verification"
        );
    }
    let mut services = vec![service];
    run_live_services_against_shared_harness(&harness, &mut services).await;
    drop(services);

    let ca_check_session = harness.sign_in().await;
    assert_service_rejects_untrusted_ca(
        &harness,
        name,
        cmd,
        extra_env,
        &ca_check_session.access_token,
        name == "builtin-rust",
    )
    .await;
}

// ============================================================================
// Discovery for external `oxi-auth-verify` checkouts and downloaded release archives
// ============================================================================

#[derive(Debug, Clone)]
struct DiscoveredService {
    name: String,
    program: PathBuf,
    args: Vec<String>,
    cwd: Option<PathBuf>,
    extra_env: Vec<(String, String)>,
}

impl DiscoveredService {
    fn to_command(&self) -> (Command, Vec<(String, String)>) {
        let mut cmd = Command::new(&self.program);
        let mut args = self.args.clone();
        if is_docker_program(self.program.as_os_str()) {
            ensure_docker_run_name(&mut args);
        }
        cmd.args(&args);
        if let Some(cwd) = &self.cwd {
            cmd.current_dir(cwd);
        }
        (cmd, self.extra_env.clone())
    }
}

#[derive(Debug, Deserialize)]
struct ServiceManifestFile {
    services: Vec<ManifestServiceEntry>,
}

#[derive(Debug, Deserialize)]
struct ManifestServiceEntry {
    name: String,
    cmd: Vec<String>,
    #[serde(default)]
    cwd: Option<String>,
    #[serde(default)]
    env: BTreeMap<String, String>,
}

fn find_in_path(binary: &str) -> Option<PathBuf> {
    let path_var = std::env::var_os("PATH")?;
    for dir in std::env::split_paths(&path_var) {
        let candidate = dir.join(binary);
        if is_executable_file(&candidate) {
            return Some(candidate);
        }
    }
    None
}

fn is_executable_file(path: &Path) -> bool {
    let Ok(meta) = std::fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn resolve_manifest_path(base: &Path, raw: &str) -> PathBuf {
    let path = Path::new(raw);
    if path.is_absolute() {
        path.to_path_buf()
    } else if raw.starts_with("./") || raw.starts_with("../") || raw.contains('/') {
        base.join(path)
    } else {
        path.to_path_buf()
    }
}

fn library_path_env(root: &Path) -> Vec<(String, String)> {
    let lib_dir = root.join("lib");
    if !lib_dir.is_dir() {
        return Vec::new();
    }
    let var = if cfg!(target_os = "macos") {
        "DYLD_LIBRARY_PATH"
    } else {
        "LD_LIBRARY_PATH"
    };
    let lib_str = lib_dir.to_string_lossy().into_owned();
    let combined = match std::env::var(var) {
        Ok(existing) if !existing.is_empty() => format!("{lib_str}:{existing}"),
        _ => lib_str,
    };
    vec![(var.to_owned(), combined)]
}

fn extract_release_archive(archive: &Path, dest: &Path) -> Result<PathBuf, String> {
    std::fs::create_dir_all(dest).map_err(|e| format!("create extract dir: {e}"))?;
    let name = archive
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or_default()
        .to_ascii_lowercase();
    let status = if name.ends_with(".tar.gz") || name.ends_with(".tgz") {
        Command::new("tar")
            .args(["-xzf"])
            .arg(archive)
            .arg("-C")
            .arg(dest)
            .status()
            .map_err(|e| format!("run tar -xzf: {e}"))?
    } else if name.ends_with(".tar") {
        Command::new("tar")
            .args(["-xf"])
            .arg(archive)
            .arg("-C")
            .arg(dest)
            .status()
            .map_err(|e| format!("run tar -xf: {e}"))?
    } else if name.ends_with(".zip") {
        Command::new("unzip")
            .args(["-q"])
            .arg(archive)
            .arg("-d")
            .arg(dest)
            .status()
            .map_err(|e| format!("run unzip: {e}"))?
    } else {
        return Err(format!(
            "unsupported archive format for {}: expected .tar.gz, .tgz, .tar, or .zip",
            archive.display()
        ));
    };
    if !status.success() {
        return Err(format!(
            "extracting {} failed with {status}",
            archive.display()
        ));
    }

    // Unwrap a single top-level directory (standard GitHub release archive layout).
    let mut entries = std::fs::read_dir(dest)
        .map_err(|e| format!("read extract dir: {e}"))?
        .filter_map(Result::ok)
        .collect::<Vec<_>>();
    if entries.len() == 1 {
        let only = entries.pop().unwrap().path();
        if only.is_dir() {
            return Ok(only);
        }
    }
    Ok(dest.to_path_buf())
}

fn parse_manifest_entries(
    entries: Vec<ManifestServiceEntry>,
    base_dir: &Path,
    filter: Option<&BTreeSet<String>>,
) -> Result<Vec<DiscoveredService>, String> {
    let mut out = Vec::new();
    for entry in entries {
        if let Some(allowed) = filter
            && !allowed.contains(&entry.name)
        {
            continue;
        }
        let Some((head, tail)) = entry.cmd.split_first() else {
            return Err(format!("manifest service '{}' has empty cmd", entry.name));
        };
        let cwd = entry.cwd.as_deref().map(|raw| base_dir.join(raw));
        let program = resolve_manifest_path(cwd.as_deref().unwrap_or(base_dir), head);
        let extra_env = entry.env.into_iter().collect();
        out.push(DiscoveredService {
            name: entry.name,
            program,
            args: tail.to_vec(),
            cwd,
            extra_env,
        });
    }
    Ok(out)
}

fn discover_one_language(
    root: &Path,
    lang: &str,
    ca_cert_path: &Path,
) -> Result<Option<DiscoveredService>, String> {
    let example_dir = root.join("examples").join(lang);
    let mut base_env = library_path_env(root);
    base_env.push((
        "OXI_AUTH_FFI_ROOT".to_owned(),
        root.to_string_lossy().into_owned(),
    ));

    // Priority 1: explicit `examples/<lang>/run.sh` launcher.
    let run_sh = example_dir.join("run.sh");
    if run_sh.is_file() {
        return Ok(Some(DiscoveredService {
            name: format!("oxi-auth-verify:{lang}"),
            program: PathBuf::from("bash"),
            args: vec![run_sh.to_string_lossy().into_owned()],
            cwd: Some(example_dir),
            extra_env: base_env,
        }));
    }

    // Priority 2: prebuilt executable binary (source checkout or downloaded release).
    let prebuilt_candidates = [
        example_dir.join("service"),
        root.join("bin").join(format!("example-{lang}")),
        root.join("bin").join(format!("oxi-auth-example-{lang}")),
    ];
    for candidate in prebuilt_candidates {
        if is_executable_file(&candidate) {
            return Ok(Some(DiscoveredService {
                name: format!("oxi-auth-verify:{lang}"),
                program: candidate,
                args: Vec::new(),
                cwd: example_dir.is_dir().then_some(example_dir),
                extra_env: base_env,
            }));
        }
    }

    if !example_dir.is_dir() {
        return Ok(None);
    }

    // Priority 3: language-specific source fallbacks when no `run.sh` or prebuilt binary exists.
    match lang {
        "rust" if example_dir.join("Cargo.toml").is_file() => {
            if find_in_path("cargo").is_some() {
                return Ok(Some(DiscoveredService {
                    name: "oxi-auth-verify:rust".to_owned(),
                    program: PathBuf::from("cargo"),
                    args: vec![
                        "run".to_owned(),
                        "--quiet".to_owned(),
                        "--locked".to_owned(),
                    ],
                    cwd: Some(example_dir),
                    extra_env: base_env,
                }));
            }
        }
        "go" if example_dir.join("main.go").is_file() => {
            if find_in_path("go").is_some() {
                return Ok(Some(DiscoveredService {
                    name: "oxi-auth-verify:go".to_owned(),
                    program: PathBuf::from("go"),
                    args: vec!["run".to_owned(), ".".to_owned()],
                    cwd: Some(example_dir),
                    extra_env: base_env,
                }));
            }
            if find_in_path("docker").is_some() {
                let args = build_go_docker_run_args(root, ca_cert_path);
                return Ok(Some(DiscoveredService {
                    name: "oxi-auth-verify:go".to_owned(),
                    program: PathBuf::from("docker"),
                    args,
                    cwd: None,
                    extra_env: Vec::new(),
                }));
            }
        }
        "python" => {
            if let Some(script) = first_existing(&example_dir, &["service.py", "main.py"]) {
                if example_dir.join("pyproject.toml").is_file() && find_in_path("uv").is_some() {
                    return Ok(Some(DiscoveredService {
                        name: "oxi-auth-verify:python".to_owned(),
                        program: PathBuf::from("uv"),
                        args: vec![
                            "run".to_owned(),
                            "--quiet".to_owned(),
                            "--no-dev".to_owned(),
                            script.to_string_lossy().into_owned(),
                        ],
                        cwd: Some(example_dir),
                        extra_env: base_env,
                    }));
                }
                if find_in_path("python3").is_some() {
                    return Ok(Some(DiscoveredService {
                        name: "oxi-auth-verify:python".to_owned(),
                        program: PathBuf::from("python3"),
                        args: vec![script.to_string_lossy().into_owned()],
                        cwd: Some(example_dir),
                        extra_env: base_env,
                    }));
                }
            }
        }
        "typescript" => {
            if let Some(script) = first_existing(
                &example_dir,
                &["service.ts", "service.mjs", "main.ts", "main.mjs"],
            ) {
                base_env.push((
                    "NODE_EXTRA_CA_CERTS".to_owned(),
                    ca_cert_path.to_string_lossy().into_owned(),
                ));
                if find_in_path("bun").is_some() {
                    return Ok(Some(DiscoveredService {
                        name: "oxi-auth-verify:typescript".to_owned(),
                        program: PathBuf::from("bun"),
                        args: vec![script.to_string_lossy().into_owned()],
                        cwd: Some(example_dir),
                        extra_env: base_env,
                    }));
                }
                if find_in_path("node").is_some() {
                    return Ok(Some(DiscoveredService {
                        name: "oxi-auth-verify:typescript".to_owned(),
                        program: PathBuf::from("node"),
                        args: vec![script.to_string_lossy().into_owned()],
                        cwd: Some(example_dir),
                        extra_env: base_env,
                    }));
                }
            }
        }
        "r" => {
            if let Some(script) = first_existing(&example_dir, &["service.R", "main.R"])
                && find_in_path("Rscript").is_some()
            {
                return Ok(Some(DiscoveredService {
                    name: "oxi-auth-verify:r".to_owned(),
                    program: PathBuf::from("Rscript"),
                    args: vec![script.to_string_lossy().into_owned()],
                    cwd: Some(example_dir),
                    extra_env: base_env,
                }));
            }
        }
        "mojo" => {
            if let Some(script) = first_existing(&example_dir, &["service.mojo", "main.mojo"])
                && find_in_path("mojo").is_some()
            {
                return Ok(Some(DiscoveredService {
                    name: "oxi-auth-verify:mojo".to_owned(),
                    program: PathBuf::from("mojo"),
                    args: vec!["run".to_owned(), script.to_string_lossy().into_owned()],
                    cwd: Some(example_dir),
                    extra_env: base_env,
                }));
            }
        }
        "dart" => {
            if let Some(script) = first_existing(
                &example_dir,
                &["bin/service.dart", "service.dart", "main.dart"],
            ) && find_in_path("dart").is_some()
            {
                return Ok(Some(DiscoveredService {
                    name: "oxi-auth-verify:dart".to_owned(),
                    program: PathBuf::from("dart"),
                    args: vec!["run".to_owned(), script.to_string_lossy().into_owned()],
                    cwd: Some(example_dir),
                    extra_env: base_env,
                }));
            }
        }
        _ => {}
    }

    Ok(None)
}

fn first_existing(dir: &Path, candidates: &[&str]) -> Option<PathBuf> {
    candidates
        .iter()
        .map(|rel| dir.join(rel))
        .find(|path| path.is_file())
}

fn build_go_docker_run_args(root: &Path, ca_cert_path: &Path) -> Vec<String> {
    let ca_file_name = ca_cert_path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("ca.pem");
    let ca_dir = ca_cert_path.parent().unwrap_or_else(|| Path::new("/tmp"));
    let container_ca = format!("/certs/{ca_file_name}");
    let uid_gid = docker_uid_gid();
    let mut args = vec![
        "run".to_owned(),
        "--rm".to_owned(),
        "--network".to_owned(),
        "host".to_owned(),
        "--memory".to_owned(),
        "2g".to_owned(),
        "--user".to_owned(),
        uid_gid,
        "--tmpfs".to_owned(),
        "/tmp:exec".to_owned(),
        "--env".to_owned(),
        "HOME=/tmp".to_owned(),
        "--env".to_owned(),
        "GOPROXY=off".to_owned(),
        "--env".to_owned(),
        "PORT".to_owned(),
        "--env".to_owned(),
        "AUTH_ISSUER".to_owned(),
        "--env".to_owned(),
        "AUTH_AUDIENCE".to_owned(),
        "--env".to_owned(),
        "AUTH_JWKS_URL".to_owned(),
        "--env".to_owned(),
        "AUTH_ME_URL".to_owned(),
        "--env".to_owned(),
        format!("AUTH_CA_CERT={container_ca}"),
        "--env".to_owned(),
        format!("SSL_CERT_FILE={container_ca}"),
        "--volume".to_owned(),
        format!("{}:/oxi-auth-verify:ro", root.display()),
        "--volume".to_owned(),
        format!("{}:/certs:ro", ca_dir.display()),
        "--workdir".to_owned(),
        "/oxi-auth-verify/examples/go".to_owned(),
        go_image(),
        "go".to_owned(),
        "run".to_owned(),
        ".".to_owned(),
    ];
    ensure_docker_run_name(&mut args);
    args
}

fn docker_uid_gid() -> String {
    let uid = Command::new("id")
        .arg("-u")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1000".to_owned());
    let gid = Command::new("id")
        .arg("-g")
        .output()
        .ok()
        .map(|o| String::from_utf8_lossy(&o.stdout).trim().to_owned())
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "1000".to_owned());
    format!("{uid}:{gid}")
}

fn prepare_examples(
    source: &Path,
    platform: Option<&Path>,
    work: &Path,
    filter: Option<&BTreeSet<String>>,
) -> Result<PathBuf, String> {
    if let Some(filter) = filter
        && let Some(unknown) = filter
            .iter()
            .find(|lang| !AUTH_FFI_LANGUAGES.contains(&lang.as_str()))
    {
        return Err(format!("unknown OXI_AUTH_FFI_LANGS entry: {unknown}"));
    }

    let root = if source.is_file() {
        extract_release_archive(source, &work.join("source"))?
    } else {
        source
            .canonicalize()
            .map_err(|e| format!("resolve {}: {e}", source.display()))?
    };
    if !root.join("crates/auth-ffi/Cargo.toml").is_file() {
        if platform.is_some() || root.join("include/oxi_auth_verify.h").is_file() {
            return Err("a platform archive has no examples; set OXI_AUTH_FFI_DIR to the matching oxi-auth-verify tag source".into());
        }
        return Ok(root);
    }

    let dist = platform
        .map(|archive| extract_release_archive(archive, &work.join("platform")))
        .transpose()?
        .unwrap_or_default();
    let out = work.join("prepared");
    let status = Command::new("bash")
        .arg(Path::new(REPOSITORY).join("scripts/prepare-live-verifiers.sh"))
        .arg(root)
        .arg(&out)
        .arg(dist)
        .args(
            AUTH_FFI_LANGUAGES
                .into_iter()
                .filter(|lang| filter.is_none_or(|allowed| allowed.contains(*lang))),
        )
        .status()
        .map_err(|e| format!("prepare oxi-auth-verify examples: {e}"))?;
    if !status.success() {
        return Err(format!(
            "building oxi-auth-verify examples failed: {status}"
        ));
    }
    Ok(out)
}

fn discover_verifier_services(
    root: &Path,
    ca_cert_path: &Path,
    lang_filter: Option<&BTreeSet<String>>,
    require_all: bool,
) -> Result<(Vec<DiscoveredService>, Vec<String>), String> {
    let requested = AUTH_FFI_LANGUAGES
        .into_iter()
        .filter(|lang| lang_filter.is_none_or(|allowed| allowed.contains(*lang)));
    let manifest_path = ["live-services.json", "examples/manifest.json"]
        .map(|path| root.join(path))
        .into_iter()
        .find(|path| path.is_file());
    let mut skipped = Vec::new();
    let discovered = if let Some(path) = manifest_path {
        let text =
            std::fs::read_to_string(&path).map_err(|e| format!("read {}: {e}", path.display()))?;
        let manifest: ServiceManifestFile =
            serde_json::from_str(&text).map_err(|e| format!("parse {}: {e}", path.display()))?;
        let services = parse_manifest_entries(
            manifest.services,
            path.parent().unwrap_or(root),
            lang_filter,
        )?;
        skipped.extend(
            requested
                .filter(|lang| !services.iter().any(|svc| svc.name == *lang))
                .map(str::to_owned),
        );
        services
    } else {
        let mut services = Vec::new();
        for lang in requested {
            match discover_one_language(root, lang, ca_cert_path)? {
                Some(svc) => services.push(svc),
                None => skipped.push(lang.to_owned()),
            }
        }
        services
    };

    if require_all && !skipped.is_empty() {
        return Err(format!(
            "OXI_AUTH_FFI_REQUIRE_ALL is set, but these languages had no runnable service under {}: {}",
            root.display(),
            skipped.join(", ")
        ));
    }

    Ok((discovered, skipped))
}

fn load_custom_live_services(raw: &str) -> Result<Vec<DiscoveredService>, String> {
    let trimmed = raw.trim();
    let (json_text, base_dir) = if trimmed.starts_with('[') || trimmed.starts_with('{') {
        (trimmed.to_owned(), PathBuf::from(REPOSITORY))
    } else {
        let path = PathBuf::from(trimmed);
        let text = std::fs::read_to_string(&path)
            .map_err(|e| format!("read OXI_AUTH_LIVE_SERVICES '{}': {e}", path.display()))?;
        let base = path
            .parent()
            .map(Path::to_path_buf)
            .unwrap_or_else(|| PathBuf::from(REPOSITORY));
        (text, base)
    };

    if json_text.trim_start().starts_with('[') {
        let entries: Vec<ManifestServiceEntry> = serde_json::from_str(&json_text)
            .map_err(|e| format!("parse OXI_AUTH_LIVE_SERVICES array: {e}"))?;
        parse_manifest_entries(entries, &base_dir, None)
    } else {
        let manifest: ServiceManifestFile = serde_json::from_str(&json_text)
            .map_err(|e| format!("parse OXI_AUTH_LIVE_SERVICES object: {e}"))?;
        parse_manifest_entries(manifest.services, &base_dir, None)
    }
}

fn parse_lang_filter(raw: Option<&str>) -> Option<BTreeSet<String>> {
    let items: BTreeSet<String> = raw?
        .split(',')
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_ascii_lowercase)
        .collect();
    (!items.is_empty()).then_some(items)
}

// ============================================================================
// Built-in Rust reference HTTP service (runs as a real OS subprocess via the
// exact 6-env contract so `run_live_service_suite` is always self-tested).
// ============================================================================

fn builtin_rust_service_command() -> Command {
    let exe = std::env::current_exe().expect("current test binary path");
    let mut cmd = Command::new(exe);
    cmd.args(["--exact", "builtin_rust_service_process", "--nocapture"])
        .env(INTERNAL_BUILTIN_SERVICE_ENV, "1");
    cmd
}

struct BuiltinServiceState {
    instance_id: String,
    verifier: TokenVerifier,
    me_url: Option<String>,
    http: reqwest::Client,
}

impl BuiltinServiceState {
    fn instance_id_header(&self) -> [(HeaderName, HeaderValue); 1] {
        [(
            HeaderName::from_static(INSTANCE_ID_HEADER),
            HeaderValue::from_str(&self.instance_id).expect("valid instance id header"),
        )]
    }
}

#[test]
fn reference_service_uses_only_contract_v3_principals() {
    assert_eq!(
        PrincipalKind::ALL.map(PrincipalKind::as_str),
        ["interactive", "service"]
    );
    for retired in ["guest", "kiosk"] {
        assert_eq!(PrincipalKind::from_name(retired), None);
    }
}

async fn builtin_healthz(State(state): State<Arc<BuiltinServiceState>>) -> impl IntoResponse {
    (state.instance_id_header(), "ok")
}

async fn builtin_protected(
    State(state): State<Arc<BuiltinServiceState>>,
    headers: HeaderMap,
) -> impl IntoResponse {
    let instance_header = state.instance_id_header();
    let Ok(Some(token)) = bearer_token(&headers) else {
        return (
            AxumStatusCode::UNAUTHORIZED,
            instance_header,
            Json(json!({ "error": "missing_or_invalid_authorization" })),
        );
    };

    let claims = match state.verifier.verify_bearer(token).await {
        Ok(claims) => claims,
        Err(VerifyError::KeysUnavailable(_)) => {
            return (
                AxumStatusCode::SERVICE_UNAVAILABLE,
                instance_header,
                Json(json!({ "error": "keys_unavailable" })),
            );
        }
        Err(_) => {
            return (
                AxumStatusCode::UNAUTHORIZED,
                instance_header,
                Json(json!({ "error": "invalid_token" })),
            );
        }
    };

    if let Some(me_url) = &state.me_url {
        match state.http.get(me_url).bearer_auth(token).send().await {
            Ok(resp) if resp.status() == StatusCode::OK => {}
            Ok(resp)
                if resp.status() == StatusCode::UNAUTHORIZED
                    || resp.status() == StatusCode::FORBIDDEN =>
            {
                return (
                    AxumStatusCode::UNAUTHORIZED,
                    instance_header,
                    Json(json!({ "error": "session_revoked" })),
                );
            }
            _ => {
                return (
                    AxumStatusCode::SERVICE_UNAVAILABLE,
                    instance_header,
                    Json(json!({ "error": "auth_unreachable" })),
                );
            }
        }
    }

    (
        AxumStatusCode::OK,
        instance_header,
        Json(json!({
            "sub": claims.sub,
            "tenant_id": claims.tenant_id,
            "place_id": claims.place_id,
            "principal_kind": claims.principal_kind.as_str(),
        })),
    )
}

#[tokio::test]
async fn builtin_rust_service_process() {
    if std::env::var(INTERNAL_BUILTIN_SERVICE_ENV).as_deref() != Ok("1") {
        return;
    }
    let port: u16 = std::env::var("PORT")
        .expect("PORT env")
        .parse()
        .expect("valid PORT");
    let issuer = std::env::var("AUTH_ISSUER").expect("AUTH_ISSUER env");
    let audience = std::env::var("AUTH_AUDIENCE").expect("AUTH_AUDIENCE env");
    let jwks_url = std::env::var("AUTH_JWKS_URL").expect("AUTH_JWKS_URL env");
    let ca_cert = std::env::var("AUTH_CA_CERT").ok().filter(|v| !v.is_empty());
    let me_url = std::env::var("AUTH_ME_URL").ok().filter(|v| !v.is_empty());

    let ca_bytes = ca_cert
        .as_deref()
        .map(|path| std::fs::read(path).expect("read AUTH_CA_CERT"));
    let http = build_tls_client(ca_bytes.as_deref(), &[&rustls::version::TLS13])
        .expect("TLS 1.3 HTTP client");
    let policy = AccessPolicy::new(&issuer, &audience, &[PrincipalKind::Interactive])
        .expect("valid access policy");
    let verifier = match ca_bytes.as_deref() {
        Some(ca) => TokenVerifier::with_ca_pem(&jwks_url, policy, ca),
        None => TokenVerifier::new(&jwks_url, policy),
    }
    .expect("configure verifier for the live server");
    let state = Arc::new(BuiltinServiceState {
        instance_id: Uuid::now_v7().to_string(),
        verifier,
        me_url,
        http,
    });
    let app = Router::new()
        .route("/healthz", get(builtin_healthz))
        .route("/protected", get(builtin_protected))
        .with_state(state);
    let listener = TcpListener::bind(("127.0.0.1", port))
        .await
        .expect("bind builtin rust service");
    axum::serve(listener, app)
        .await
        .expect("serve builtin rust service");
}

// ============================================================================
// Tests
// ============================================================================

#[tokio::test]
async fn interactive_verifier_accepts_only_the_access_token_of_a_person() {
    let site = Site::new().await;
    // The owner of the first organization still has to enroll a second factor.
    let (strict, tenant) = (
        site.bootstrap("strict", true),
        site.bootstrap("open", false),
    );
    let (_server, url) = site.serve().await;

    let (status, enrollment) = site.sign_in(&url, "strict", strict).await;
    assert_eq!(status, StatusCode::ACCEPTED, "{enrollment}");
    let (status, session) = site.sign_in(&url, "open", tenant).await;
    assert_eq!(status, StatusCode::OK, "{session}");
    let tokens = json!({
        "access": session["access_token"],
        "id": session["id_token_jwt"],
        "second_factor": enrollment["enrollment_token"],
        "service": site.service_token(&url, tenant).await
    });
    let types: Vec<Value> = ["access", "id", "second_factor", "service"]
        .iter()
        .map(|name| part(&tokens[name], 0)["typ"].clone())
        .collect();
    assert_eq!(types, ["at+jwt", "JWT", "mfa-enroll+jwt", "at+jwt"]);

    let policy = AccessPolicy::new(ISSUER, AUDIENCE, &[PrincipalKind::Interactive]).unwrap();
    let verifier = TokenVerifier::new(&format!("{url}/.well-known/jwks.json"), policy).unwrap();
    let access = verifier
        .verify_bearer(tokens["access"].as_str().unwrap())
        .await
        .unwrap();
    let mut claims = part(&tokens["access"], 1);
    claims["kid"] = json!("access-1");
    assert_eq!(serde_json::to_value(access).unwrap(), claims);

    for (name, reason) in [
        ("id", Reason::HeaderTyp),
        ("second_factor", Reason::HeaderTyp),
        ("service", Reason::PrincipalKindNotAllowed),
    ] {
        let result = verifier.verify_bearer(tokens[name].as_str().unwrap()).await;
        let Err(VerifyError::Refused(refused)) = result else {
            panic!("{name} must be refused by the interactive verifier");
        };
        assert_eq!(refused.reason(), reason, "{name}");
    }
}

#[tokio::test]
async fn python_strict_x509_accepts_the_live_proxy_certificate() {
    let harness = LiveAuthHarness::start().await;
    let ca = harness.ca_cert_path().to_owned();
    let url = format!("{}/readyz", harness.proxy.base_url());
    let status = tokio::task::spawn_blocking(move || {
        Command::new("python3")
            .args([
                "-c",
                r"
import ssl, sys, urllib.request
context = ssl.create_default_context(cafile=sys.argv[1])
context.verify_flags |= ssl.VERIFY_X509_STRICT
context.minimum_version = ssl.TLSVersion.TLSv1_3
with urllib.request.urlopen(sys.argv[2], context=context, timeout=5) as response:
    assert response.status == 200
",
            ])
            .arg(ca)
            .arg(url)
            .status()
            .unwrap()
    })
    .await
    .unwrap();
    assert!(
        status.success(),
        "strict Python HTTPS probe failed: {status}"
    );
}

#[tokio::test]
async fn live_harness_verifies_builtin_rust_service_over_tls13_logout_and_sighup() {
    let mut cmd = builtin_rust_service_command();
    run_live_service_suite("builtin-rust", &mut cmd, &[]).await;
}

#[tokio::test]
async fn live_harness_verifies_external_services_when_configured() {
    let setting = |key| std::env::var(key).ok().filter(|v| !v.trim().is_empty());
    let source = setting("OXI_AUTH_FFI_DIR");
    let archive = setting("OXI_AUTH_FFI_RELEASE_ARCHIVE");
    let custom_services = setting("OXI_AUTH_LIVE_SERVICES");
    let lang_filter = parse_lang_filter(setting("OXI_AUTH_FFI_LANGS").as_deref());
    let require_all = setting("OXI_AUTH_FFI_REQUIRE_ALL")
        .is_some_and(|v| matches!(v.as_str(), "1" | "true" | "yes"));

    let input = source.as_ref().or(archive.as_ref());
    if input.is_none() {
        assert!(
            !require_all && lang_filter.is_none(),
            "OXI_AUTH_FFI_REQUIRE_ALL or OXI_AUTH_FFI_LANGS requires an explicit source (OXI_AUTH_FFI_DIR)"
        );
        if custom_services.is_none() {
            eprintln!("no external verifier source or service configured; skipping external suite");
            return;
        }
    }

    let work = TempDirGuard::new("oxi-auth-examples");
    let ffi_source = input.map(|path| {
        let platform = source.as_ref().and(archive.as_deref()).map(Path::new);
        prepare_examples(Path::new(path), platform, work.path(), lang_filter.as_ref())
            .unwrap_or_else(|err| panic!("failed to prepare external services: {err}"))
    });

    let harness = Arc::new(LiveAuthHarness::start().await);
    let discover = |ca: &Path| {
        let mut specs = Vec::new();
        if let Some(source) = ffi_source.as_deref() {
            let (found, skipped) =
                discover_verifier_services(source, ca, lang_filter.as_ref(), require_all)
                    .unwrap_or_else(|err| {
                        panic!("failed to discover oxi-auth-verify services: {err}")
                    });
            if !skipped.is_empty() && ca == harness.ca_cert_path() {
                eprintln!(
                    "skipped unavailable oxi-auth-verify languages: {}",
                    skipped.join(", ")
                );
            }
            specs.extend(found);
        }
        if let Some(raw) = custom_services.as_deref() {
            let found = load_custom_live_services(raw)
                .unwrap_or_else(|err| panic!("failed to parse OXI_AUTH_LIVE_SERVICES: {err}"));
            specs.extend(found);
        }

        specs
    };
    let specs = discover(harness.ca_cert_path());
    assert!(
        !specs.is_empty(),
        "external oxi-auth-verify live test was configured, but zero runnable services were discovered"
    );

    let mut starts = JoinSet::new();
    for spec in specs {
        let harness = Arc::clone(&harness);
        starts.spawn(async move {
            let (mut cmd, extra_owned) = spec.to_command();
            let extra_refs: Vec<_> = extra_owned
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            RunningService::spawn(&harness, &spec.name, &mut cmd, &extra_refs).await
        });
    }
    let mut running = starts.join_all().await;
    running.sort_by(|a, b| a.name.cmp(&b.name));
    let names: Vec<_> = running.iter().map(|s| s.name.clone()).collect();
    println!("running 4-step live suite against: {}", names.join(", "));
    run_live_services_against_shared_harness(&harness, &mut running).await;
    drop(running);

    // Negative AUTH_CA_CERT check: re-discover with an unrelated CA so Docker / Node / Python
    // runtimes also receive `untrusted-ca.pem`, and confirm none accept a valid live token.
    let ca_check_session = harness.sign_in().await;
    let untrusted_specs = discover(harness.untrusted_ca_cert_path());
    assert_eq!(
        untrusted_specs
            .iter()
            .map(|s| s.name.clone())
            .collect::<BTreeSet<_>>(),
        names.into_iter().collect()
    );
    for spec in &untrusted_specs {
        let (mut cmd, extra_owned) = spec.to_command();
        let extra_refs: Vec<(&str, &str)> = extra_owned
            .iter()
            .map(|(k, v)| (k.as_str(), v.as_str()))
            .collect();
        assert_service_rejects_untrusted_ca(
            &harness,
            &spec.name,
            &mut cmd,
            &extra_refs,
            &ca_check_session.access_token,
            false,
        )
        .await;
    }
}

#[test]
fn strict_mode_needs_an_explicit_source_even_with_custom_services() {
    for custom in ["", "[]"] {
        let result = Command::new(std::env::current_exe().unwrap())
            .env_remove("OXI_AUTH_FFI_LANGS")
            .env_remove("OXI_AUTH_FFI_DIR")
            .env_remove("OXI_AUTH_FFI_RELEASE_ARCHIVE")
            .env("OXI_AUTH_FFI_REQUIRE_ALL", "1")
            .env("OXI_AUTH_LIVE_SERVICES", custom)
            .args([
                "--exact",
                "live_harness_verifies_external_services_when_configured",
                "--nocapture",
            ])
            .output()
            .unwrap();
        assert!(!result.status.success());
        assert!(String::from_utf8_lossy(&result.stderr).contains("requires an explicit source"));
    }
}

#[test]
fn discover_verifier_services_supports_all_9_languages_manifest_and_release_archive() {
    let work_guard = TempDirGuard::new("oxi-auth-verify-discovery");
    let work = work_guard.path();
    let ca_path = work.join("ca.pem");
    std::fs::write(&ca_path, "dummy-ca").unwrap();

    // 1. Source checkout with all 9 language directories (`examples/<lang>/run.sh`).
    let checkout = work.join("checkout");
    for lang in AUTH_FFI_LANGUAGES {
        let dir = checkout.join("examples").join(lang);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("run.sh"), "#!/usr/bin/env bash\nexit 0\n").unwrap();
    }
    let (all, skipped) = discover_verifier_services(&checkout, &ca_path, None, true).unwrap();
    assert!(skipped.is_empty());
    let names: Vec<&str> = all.iter().map(|s| s.name.as_str()).collect();
    assert_eq!(
        names,
        vec![
            "oxi-auth-verify:rust",
            "oxi-auth-verify:c23",
            "oxi-auth-verify:cpp23",
            "oxi-auth-verify:r",
            "oxi-auth-verify:mojo",
            "oxi-auth-verify:dart",
            "oxi-auth-verify:go",
            "oxi-auth-verify:python",
            "oxi-auth-verify:typescript",
        ]
    );

    // Language filter narrows discovery cleanly.
    let subset = parse_lang_filter(Some("rust, go, typescript"));
    let (filtered, skipped) =
        discover_verifier_services(&checkout, &ca_path, subset.as_ref(), true).unwrap();
    assert!(skipped.is_empty());
    assert_eq!(
        filtered.iter().map(|s| s.name.as_str()).collect::<Vec<_>>(),
        vec![
            "oxi-auth-verify:rust",
            "oxi-auth-verify:go",
            "oxi-auth-verify:typescript"
        ]
    );

    let typo = parse_lang_filter(Some("rust,pythno"));
    let err = prepare_examples(&checkout, None, work, typo.as_ref()).unwrap_err();
    assert!(err.contains("pythno"));

    // Missing language fails loudly when `require_all = true`.
    let partial = work.join("partial");
    std::fs::create_dir_all(partial.join("examples/rust")).unwrap();
    std::fs::write(partial.join("examples/rust/run.sh"), "#!/bin/sh\n").unwrap();
    let err = discover_verifier_services(&partial, &ca_path, None, true).unwrap_err();
    assert!(err.contains("c23") && err.contains("typescript"), "{err}");

    // A platform bundle by itself cannot provide the examples.
    let platform = work.join("platform");
    std::fs::create_dir_all(platform.join("include")).unwrap();
    std::fs::write(platform.join("include/oxi_auth_verify.h"), "").unwrap();
    let err = prepare_examples(&platform, None, work, None).unwrap_err();
    assert!(err.contains("OXI_AUTH_FFI_DIR"));

    // 2. A custom source archive with a wrapper directory and a partial manifest.
    let release_stage = work.join("release-stage");
    let wrapped = release_stage.join("custom-services");
    std::fs::create_dir_all(wrapped.join("bin")).unwrap();
    std::fs::create_dir_all(wrapped.join("lib")).unwrap();
    let manifest = json!({
        "services": [
            {
                "name": "c23",
                "cmd": ["./bin/example-c23"],
                "cwd": ".",
                "env": { "LD_LIBRARY_PATH": "./lib" }
            },
            {
                "name": "dart",
                "cmd": ["./bin/example-dart"],
                "cwd": "."
            }
        ]
    });
    std::fs::write(wrapped.join("live-services.json"), manifest.to_string()).unwrap();
    let archive = work.join("custom-services.tar.gz");
    let tar_status = Command::new("tar")
        .args(["-czf"])
        .arg(&archive)
        .arg("-C")
        .arg(&release_stage)
        .arg("custom-services")
        .status()
        .unwrap();
    assert!(tar_status.success());

    let extracted = prepare_examples(&archive, None, work, None).unwrap();
    let err = discover_verifier_services(&extracted, &ca_path, None, true).unwrap_err();
    assert!(err.contains("rust") && err.contains("typescript"), "{err}");
    let subset = parse_lang_filter(Some("c23,dart"));
    let (from_archive, skipped) =
        discover_verifier_services(&extracted, &ca_path, subset.as_ref(), true).unwrap();
    assert!(skipped.is_empty());
    assert_eq!(from_archive.len(), 2);
    assert_eq!(from_archive[0].name, "c23");
    assert!(
        from_archive[0]
            .program
            .ends_with("custom-services/bin/example-c23"),
        "{:?}",
        from_archive[0].program
    );
    assert_eq!(from_archive[1].name, "dart");

    // 3. Inline `OXI_AUTH_LIVE_SERVICES` JSON parsing.
    let inline = load_custom_live_services(
        r#"[{"name":"custom-rust","cmd":["/usr/bin/env","true"],"env":{"FOO":"bar"}}]"#,
    )
    .unwrap();
    assert_eq!(inline.len(), 1);
    assert_eq!(inline[0].name, "custom-rust");
    assert_eq!(
        inline[0].extra_env,
        vec![("FOO".to_owned(), "bar".to_owned())]
    );
}

#[test]
fn forged_negative_access_tokens_fail_for_exact_expected_reasons() {
    let now = current_unix_secs();
    let active_signer = access_keypair("access-1", 1);
    let foreign_signer = access_keypair("foreign-unknown-1", 99);
    let base_claims = json!({
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": Uuid::now_v7().to_string(),
        "client_id": "web",
        "jti": Uuid::now_v7().to_string(),
        "token_use": "access",
        "principal_kind": "interactive",
        "tenant_id": Uuid::now_v7().to_string(),
        "place_id": Uuid::now_v7().to_string(),
        "sid": Uuid::now_v7().to_string(),
        "membership_ver": 1,
        "auth_time": now - 10,
        "iat": now - 10,
        "nbf": now - 10,
        "exp": now + 300,
        "scopes": [],
        "amr": ["pwd"],
    });
    let valid_token = sign_access_jwt(&active_signer, &base_claims);
    let policy =
        AccessPolicy::new(ISSUER, AUDIENCE, &[PrincipalKind::Interactive]).expect("access policy");
    let server_pub =
        oxi_auth_verify_core::PublicKey::from_bytes(active_signer.verifying_key().as_bytes())
            .expect("server public key");
    let foreign_pub =
        oxi_auth_verify_core::PublicKey::from_bytes(foreign_signer.verifying_key().as_bytes())
            .expect("foreign public key");
    let server_lookup = |kid: &str| (kid == "access-1").then(|| server_pub.clone());
    let foreign_lookup = |kid: &str| (kid == "foreign-unknown-1").then(|| foreign_pub.clone());

    assert!(
        verify_access_token(valid_token.as_bytes(), &policy, server_lookup, now).is_ok(),
        "baseline re-signed access token must verify cleanly"
    );

    let forged = forge_negative_access_tokens(&valid_token, now);
    assert_eq!(
        verify_access_token(forged.expired.as_bytes(), &policy, server_lookup, now)
            .unwrap_err()
            .reason(),
        Reason::Expired
    );
    assert_eq!(
        verify_access_token(forged.foreign_iss.as_bytes(), &policy, server_lookup, now)
            .unwrap_err()
            .reason(),
        Reason::IssMismatch
    );
    assert_eq!(
        verify_access_token(forged.foreign_aud.as_bytes(), &policy, server_lookup, now)
            .unwrap_err()
            .reason(),
        Reason::AudMismatch
    );
    assert_eq!(
        verify_access_token(forged.unknown_key.as_bytes(), &policy, server_lookup, now)
            .unwrap_err()
            .reason(),
        Reason::KeyUnknown
    );
    assert!(
        verify_access_token(forged.unknown_key.as_bytes(), &policy, foreign_lookup, now).is_ok(),
        "unknown-key negative token must have valid format, claims, and signature under its own key"
    );
}

#[test]
fn docker_run_commands_receive_unique_container_names_for_cleanup() {
    let work_guard = TempDirGuard::new("oxi-docker-args-test");
    let ca_path = work_guard.path().join("ca.pem");
    let args_a = build_go_docker_run_args(work_guard.path(), &ca_path);
    let args_b = build_go_docker_run_args(work_guard.path(), &ca_path);
    let name_a = extract_docker_container_name_from_args(args_a.iter())
        .expect("go docker args must include --name");
    let name_b = extract_docker_container_name_from_args(args_b.iter())
        .expect("go docker args must include --name");
    assert!(name_a.starts_with(DOCKER_CONTAINER_PREFIX), "{name_a}");
    assert!(name_b.starts_with(DOCKER_CONTAINER_PREFIX), "{name_b}");
    assert_ne!(name_a, name_b, "container names must be unique per launch");

    let discovered = DiscoveredService {
        name: "custom-docker".to_owned(),
        program: PathBuf::from("docker"),
        args: vec![
            "run".to_owned(),
            "--rm".to_owned(),
            "alpine:latest".to_owned(),
            "true".to_owned(),
        ],
        cwd: None,
        extra_env: Vec::new(),
    };
    let (cmd, _) = discovered.to_command();
    let injected = extract_docker_container_name(&cmd)
        .expect("DiscoveredService::to_command must inject --name for docker run");
    assert!(injected.starts_with(DOCKER_CONTAINER_PREFIX), "{injected}");

    assert_eq!(
        extract_docker_container_name_from_args(["run", "--name=oxi-live-svc-custom", "alpine"]),
        Some("oxi-live-svc-custom".to_owned())
    );
    assert_eq!(
        extract_docker_container_name_from_args(["ps", "--name", "ignored"]),
        None
    );
}

#[test]
fn process_stability_helpers_parse_proc_stat_and_detect_restarts() {
    let synthetic = "12345 (svc (v2) helper) S 1 12345 12345 0 -1 4194304 10 0 0 0 1 2 0 0 20 0 4 0 987654321 1000 50";
    assert_eq!(
        parse_linux_proc_stat_starttime(synthetic).as_deref(),
        Some("987654321")
    );
    #[cfg(target_os = "linux")]
    assert!(
        read_linux_proc_starttime(std::process::id()).is_some(),
        "expected /proc/<pid>/stat starttime to be readable on Linux"
    );

    assert_instance_id_unchanged("svc", "same", Some("inst-1"), Some("inst-1"), "");
    let changed = std::panic::catch_unwind(|| {
        assert_instance_id_unchanged("svc", "restarted", Some("inst-1"), Some("inst-2"), "");
    });
    assert!(
        changed.is_err(),
        "changing instance id must fail no-restart assertion"
    );
}

#[test]
fn pick_free_port_returns_distinct_ports_across_parallel_threads() {
    let threads: Vec<_> = (0..16)
        .map(|_| std::thread::spawn(|| (0..16).map(|_| pick_free_port()).collect::<Vec<u16>>()))
        .collect();
    let mut all = BTreeSet::new();
    for handle in threads {
        for port in handle.join().expect("port allocator thread joined") {
            assert_ne!(port, 0);
            assert!(
                all.insert(port),
                "pick_free_port returned duplicate port {port} across concurrent callers"
            );
        }
    }
    assert_eq!(all.len(), 256);
}

#[tokio::test]
async fn running_service_retries_when_first_port_is_in_use() {
    let harness = LiveAuthHarness::start().await;
    let occupied_listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let occupied_port = occupied_listener.local_addr().unwrap().port();
    let free_port = pick_free_port();

    let mut cmd = builtin_rust_service_command();
    let service = RunningService::spawn_with_port_candidates(
        &harness,
        "builtin-rust-retry",
        &mut cmd,
        &[],
        harness.ca_cert_path(),
        &[occupied_port, free_port],
        Duration::from_secs(30),
    )
    .await
    .expect("spawn should retry and bind second port after AddrInUse on first port");

    assert_eq!(service.port, free_port);
    drop(occupied_listener);
}

#[test]
fn untrusted_ca_status_check_rejects_200_and_accepts_401_or_503() {
    assert_untrusted_ca_status("svc", StatusCode::SERVICE_UNAVAILABLE, b"{}", "");
    assert_untrusted_ca_status("svc", StatusCode::UNAUTHORIZED, b"{}", "");
    let accepted_200 = std::panic::catch_unwind(|| {
        assert_untrusted_ca_status("svc", StatusCode::OK, b"{\"sub\":\"ok\"}", "");
    });
    assert!(
        accepted_200.is_err(),
        "untrusted AUTH_CA_CERT check must fail loudly on 200 OK"
    );
}

#[test]
fn temp_dir_guard_removes_directory_on_panic() {
    let leaked_path = Arc::new(Mutex::new(None::<PathBuf>));
    let capture = Arc::clone(&leaked_path);
    let result = std::panic::catch_unwind(move || {
        let guard = TempDirGuard::new("oxi-tempdir-guard-panic");
        let path = guard.path().to_path_buf();
        std::fs::write(path.join("marker.txt"), "data").unwrap();
        assert!(path.is_dir());
        *capture.lock().unwrap() = Some(path);
        panic!("simulated assertion failure inside discovery test");
    });
    assert!(result.is_err());
    let path = leaked_path
        .lock()
        .unwrap()
        .clone()
        .expect("path captured before panic");
    assert!(
        !path.exists(),
        "TempDirGuard must remove {} during stack unwind",
        path.display()
    );
}

#[tokio::test]
async fn running_service_drop_kills_wrapper_process_group_and_releases_port() {
    let harness = LiveAuthHarness::start().await;
    let script_path = harness.site.dir.join("wrapper-run.sh");
    let pid_file = harness.site.dir.join("grandchild.pid");
    let exe = std::env::current_exe().expect("current test binary path");

    // Deliberately omit `exec` so `bash` spawns the HTTP server as a child process (just like
    // `bash run.sh`, `cargo run`, `go run`, `uv run`, `dart run`).
    let script = "#!/usr/bin/env bash\n\
set -euo pipefail\n\
\"$BUILTIN_EXE\" --exact builtin_rust_service_process --nocapture &\n\
echo \"$!\" > \"$GRANDCHILD_PID_FILE\"\n\
wait\n";
    std::fs::write(&script_path, script).unwrap();

    let mut cmd = Command::new("bash");
    cmd.arg(&script_path);
    let exe_str = exe.to_string_lossy().into_owned();
    let pid_file_str = pid_file.to_string_lossy().into_owned();
    let extra = [
        (INTERNAL_BUILTIN_SERVICE_ENV, "1"),
        ("BUILTIN_EXE", exe_str.as_str()),
        ("GRANDCHILD_PID_FILE", pid_file_str.as_str()),
    ];

    let service = RunningService::spawn(&harness, "wrapper-grandchild", &mut cmd, &extra).await;
    let port = service.port;
    let grandchild_pid: u32 = std::fs::read_to_string(&pid_file)
        .expect("grandchild pid file written")
        .trim()
        .parse()
        .expect("valid grandchild pid");
    assert_ne!(
        grandchild_pid, service.initial_pid,
        "wrapper test must spawn a separate grandchild PID"
    );

    let alive_before = Command::new("kill")
        .args(["-0", &grandchild_pid.to_string()])
        .status()
        .unwrap()
        .success();
    assert!(alive_before, "grandchild should be alive before drop");

    drop(service);

    let deadline = Instant::now() + Duration::from_secs(2);
    let mut grandchild_dead = false;
    let mut port_released = false;
    while Instant::now() < deadline {
        grandchild_dead = !Command::new("kill")
            .args(["-0", &grandchild_pid.to_string()])
            .status()
            .unwrap()
            .success();
        port_released = std::net::TcpListener::bind(("127.0.0.1", port)).is_ok();
        if grandchild_dead && port_released {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    if !grandchild_dead {
        let _ = Command::new("kill")
            .args(["-KILL", &grandchild_pid.to_string()])
            .status();
    }
    assert!(
        grandchild_dead && port_released,
        "dropping RunningService leaked grandchild pid={grandchild_pid} (dead={grandchild_dead}, port_released={port_released})"
    );
}
