//! One RustFS for the whole test process, and a bucket of its own for every test.

use std::process::{Child, Command, Stdio};
use std::sync::{Arc, OnceLock};
use std::time::Duration;

use aws_sdk_s3::Client;
use aws_sdk_s3::config::SharedHttpClient;
use aws_sdk_s3::primitives::ByteStream;
use aws_sdk_s3::types::{
    BucketVersioningStatus, DefaultRetention, ObjectLockConfiguration, ObjectLockEnabled,
    ObjectLockRetentionMode, ObjectLockRule, VersioningConfiguration,
};
use chrono::{DateTime, TimeZone, Utc};
use oxi_auth_core::SecretString;
use oxi_auth_core::erasure::{Code, ErasureJournal, ForeignLine, JournalEntry, JournalLine};
use uuid::Uuid;

use super::faults::{Faults, Flaky};
use crate::journal::S3Journal;
use crate::settings::{Lock, Settings, SigningKeys, Sites};
use crate::start::connect;

const IMAGE: &str =
    "rustfs/rustfs@sha256:69bd3c4d8d79b74723bfd68c9fbd9085155d4d4b44a5a136d87502f3075cc68c";
pub const ADMIN: (&str, &str) = ("journal-admin", "journal-admin-secret");

/// A server that lives as long as the test process: it waits for the end of its input.
struct RustFs {
    name: String,
    endpoint: String,
    certificate: String,
    _container: Child,
}

static SERVER: OnceLock<RustFs> = OnceLock::new();

fn server() -> &'static RustFs {
    SERVER.get_or_init(|| {
        let name = format!("oxi-auth-test-journal-{}", Uuid::now_v7().simple());
        let signed = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
        let certificate = signed.cert.pem();
        let key = signed.signing_key.serialize_pem();
        let script = "mkdir -p /tmp/tls && printf %s \"$CERT\" > /tmp/tls/rustfs_cert.pem \
                      && printf %s \"$KEY\" > /tmp/tls/rustfs_key.pem \
                      && { /entrypoint.sh rustfs /data >/tmp/log 2>&1 & exec cat >/dev/null; }";
        let container = Command::new("docker")
            .args(["run", "--rm", "-i", "--name", &name, "--log-driver", "none"])
            .args(["--memory", "768m", "--tmpfs", "/data:size=256m,mode=1777"])
            .args(["-e", "RUSTFS_TLS_PATH=/tmp/tls", "-e", "CERT", "-e", "KEY"])
            .arg(format!("-eRUSTFS_ACCESS_KEY={}", ADMIN.0))
            .arg(format!("-eRUSTFS_SECRET_KEY={}", ADMIN.1))
            .args(["-p", "127.0.0.1::9000", "--entrypoint", "sh", IMAGE, "-c"])
            .arg(script)
            .env("CERT", &certificate)
            .env("KEY", &key)
            .stdin(Stdio::piped())
            .stdout(Stdio::null())
            .stderr(Stdio::inherit())
            .spawn()
            .unwrap();
        let port = (0..600).find_map(|_| {
            std::thread::sleep(Duration::from_millis(100));
            let out = Command::new("docker")
                .args(["port", &name, "9000/tcp"])
                .output()
                .unwrap();
            let text = String::from_utf8(out.stdout).unwrap();
            text.lines().next()?.rsplit(':').next()?.parse::<u16>().ok()
        });
        RustFs {
            endpoint: format!("https://localhost:{}", port.expect("RustFS has no port")),
            name,
            certificate,
            _container: container,
        }
    })
}

/// How the bucket keeps versions.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Keeps {
    Nothing,
    Versions,
    Locked(ObjectLockRetention),
}

pub type ObjectLockRetention = (&'static str, i32);
pub const COMPLIANCE: Keeps = Keeps::Locked(("COMPLIANCE", 2));

pub struct Storage {
    pub settings: Settings,
    pub admin: Client,
    /// Of this test alone: connections die together with the runtime of the test.
    http: SharedHttpClient,
}

/// The settings take the authority as a file, as a project gives it.
fn trusting(certificate: &str) -> SharedHttpClient {
    let name = format!("oxi-auth-test-{}.pem", Uuid::now_v7().simple());
    let file = std::env::temp_dir().join(name);
    std::fs::write(&file, certificate).unwrap();
    let http = crate::http::client(Some(&file));
    std::fs::remove_file(&file).unwrap();
    http.unwrap()
}

impl Storage {
    pub async fn with(keeps: Keeps) -> Self {
        let server = tokio::task::spawn_blocking(server).await.unwrap();
        let settings = Settings {
            endpoint: server.endpoint.parse().unwrap(),
            region: "us-east-1".to_owned(),
            bucket: format!("journal-{}", Uuid::now_v7().simple()),
            prefix: "reader/".to_owned(),
            access_key_id: ADMIN.0.to_owned(),
            secret_access_key: SecretString::from(ADMIN.1),
            trusted_ca_file: None,
            sites: Sites {
                database: "west-1".to_owned(),
                journal: "east-1".to_owned(),
                database_host: "192.0.2.1".to_owned(),
            },
            lock: Lock::Without,
            keys: SigningKeys::one("k1", SecretString::from("0123456789abcdef".repeat(2))),
        };
        let http = trusting(&server.certificate);
        let admin = connect(&settings, http.clone()).client().clone();
        for _ in 0..240 {
            if admin.list_buckets().send().await.is_ok() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        let storage = Self {
            settings,
            admin,
            http,
        };
        storage.create_bucket(keeps).await;
        storage
    }

    async fn create_bucket(&self, keeps: Keeps) {
        let bucket = &self.settings.bucket;
        self.admin
            .create_bucket()
            .bucket(bucket)
            .object_lock_enabled_for_bucket(matches!(keeps, Keeps::Locked(_)))
            .send()
            .await
            .unwrap();
        match keeps {
            Keeps::Nothing => {}
            Keeps::Versions => {
                let on = VersioningConfiguration::builder()
                    .status(BucketVersioningStatus::Enabled)
                    .build();
                self.admin
                    .put_bucket_versioning()
                    .bucket(bucket)
                    .versioning_configuration(on)
                    .send()
                    .await
                    .unwrap();
            }
            Keeps::Locked((mode, days)) => {
                let retention = DefaultRetention::builder()
                    .mode(ObjectLockRetentionMode::from(mode))
                    .days(days)
                    .build();
                let rule = ObjectLockRule::builder().default_retention(retention);
                let lock = ObjectLockConfiguration::builder()
                    .object_lock_enabled(ObjectLockEnabled::Enabled)
                    .rule(rule.build())
                    .build();
                self.admin
                    .put_object_lock_configuration()
                    .bucket(bucket)
                    .object_lock_configuration(lock)
                    .send()
                    .await
                    .unwrap();
            }
        }
    }

    pub fn http(&self) -> SharedHttpClient {
        self.http.clone()
    }

    /// One server of the project.
    pub fn journal(&self) -> S3Journal {
        let bucket = connect(&self.settings, self.http());
        S3Journal::new(bucket, self.settings.keys.clone())
    }

    /// A server that stops as `faults` say.
    pub fn failing(&self, faults: &Arc<Faults>) -> S3Journal {
        let http = SharedHttpClient::new(Flaky::new(self.http(), faults.clone()));
        S3Journal::new(connect(&self.settings, http), self.settings.keys.clone())
    }

    pub fn key(&self, place: &str) -> String {
        format!("{}{place}", self.settings.prefix)
    }

    /// The same bucket seen by somebody with other signing keys.
    pub fn with_keys(&self, keys: SigningKeys) -> S3Journal {
        S3Journal::new(connect(&self.settings, self.http()), keys)
    }

    /// Names in the bucket, whatever has happened to them.
    pub async fn places(&self) -> Vec<String> {
        let bucket = connect(&self.settings, self.http());
        let (found, _) = bucket.list("", None, usize::MAX).await.unwrap();
        found.into_iter().map(|object| object.place).collect()
    }

    pub async fn text(&self, place: &str) -> String {
        let answer = self
            .admin
            .get_object()
            .bucket(&self.settings.bucket)
            .key(self.key(place))
            .send()
            .await
            .unwrap();
        let body = answer.body.collect().await.unwrap().to_vec();
        String::from_utf8(body).unwrap()
    }

    /// An ordinary write, as somebody with the right to write would do it.
    pub async fn overwrite(&self, place: &str, text: String) {
        self.admin
            .put_object()
            .bucket(&self.settings.bucket)
            .key(self.key(place))
            .body(ByteStream::from(text.into_bytes()))
            .send()
            .await
            .unwrap();
    }

    /// An ordinary deletion: the object is hidden, its version stays.
    pub async fn hide(&self, place: &str) {
        self.admin
            .delete_object()
            .bucket(&self.settings.bucket)
            .key(self.key(place))
            .send()
            .await
            .unwrap();
    }

    /// Every version. Whether it worked says the bucket.
    pub async fn destroy(&self, place: &str) -> bool {
        let bucket = &self.settings.bucket;
        let key = self.key(place);
        let list = self.admin.list_object_versions().bucket(bucket);
        let list = list.prefix(&key).send().await.unwrap();
        let versions = list.versions().iter().map(|one| one.version_id());
        let markers = list.delete_markers().iter().map(|one| one.version_id());
        for version in versions.chain(markers).collect::<Vec<_>>() {
            let delete = self.admin.delete_object().bucket(bucket).key(&key);
            let delete = delete.version_id(version.unwrap());
            if delete.send().await.is_err() {
                return false;
            }
        }
        true
    }

    /// Replace the object as if it had been written like this from the beginning.
    pub async fn forge(&self, place: &str, text: String) {
        assert!(self.destroy(place).await);
        self.overwrite(place, text).await;
    }
}

/// Make a key that may do only what `actions` say.
pub async fn access_key(bucket: &str, on_objects: &[&str], on_bucket: &[&str]) -> (String, String) {
    let name = format!("k{}", &Uuid::now_v7().simple().to_string()[12..]);
    let secret = format!("secret-{name}");
    let policy = serde_json::json!({
        "Version": "2012-10-17",
        "Statement": [
            {"Effect": "Allow", "Action": on_objects,
             "Resource": [format!("arn:aws:s3:::{bucket}/*")]},
            {"Effect": "Allow", "Action": on_bucket,
             "Resource": [format!("arn:aws:s3:::{bucket}")]}
        ]
    });
    let user = serde_json::json!({"secretKey": secret, "status": "enabled"});
    let calls = [
        (format!("add-canned-policy?name={name}"), policy.to_string()),
        (format!("add-user?accessKey={name}"), user.to_string()),
        (
            format!("set-user-or-group-policy?policyName={name}&userOrGroup={name}&isGroup=false"),
            String::new(),
        ),
    ];
    for (call, body) in calls {
        let out = Command::new("docker")
            .args(["exec", &server().name, "curl", "-sSk", "--fail-with-body"])
            .args(["--aws-sigv4", "aws:amz:us-east-1:s3"])
            .args(["--user", &format!("{}:{}", ADMIN.0, ADMIN.1)])
            .args(["-X", "PUT", "--data-binary", &body])
            .arg(format!("https://localhost:9000/rustfs/admin/v3/{call}"))
            .output()
            .unwrap();
        assert!(out.status.success(), "{call}: {out:?}");
    }
    (name, secret)
}

pub fn moment(seconds: i64) -> DateTime<Utc> {
    Utc.timestamp_opt(1_790_000_000 + seconds, 0).unwrap()
}

/// The erasure number `n` of a test.
pub fn line(n: u128) -> JournalLine {
    ForeignLine {
        erasure: Uuid::from_u128(n),
        people: Code::new("auth_reader").unwrap(),
        person: Uuid::from_u128(1_000_000 + n),
        joined: Some(Vec::new()),
        sealed_at: moment(i64::try_from(n).unwrap()),
        origin: Code::new("oxi-auth").unwrap(),
        project: [].into(),
        rest: serde_json::Map::new(),
    }
    .into()
}

/// Everything in the journal, page by page.
pub async fn read_all(journal: &S3Journal) -> Vec<JournalEntry> {
    let mut entries = Vec::new();
    let mut cursor: Option<String> = None;
    loop {
        let page = journal.read(cursor.as_deref()).await.unwrap();
        entries.extend(page.entries);
        match page.next {
            Some(next) => cursor = Some(next),
            None => return entries,
        }
    }
}

pub fn lines(numbers: impl IntoIterator<Item = u128>) -> Vec<JournalEntry> {
    let entries = numbers.into_iter().map(|n| JournalEntry::Line(line(n)));
    entries.collect()
}

pub fn link(seq: u64) -> String {
    format!("chain/{seq:020}")
}

pub fn line_place(n: u128) -> String {
    format!("lines/{}", Uuid::from_u128(n))
}
