//! The few things the journal does with a bucket.

use std::time::Duration;

use aws_sdk_s3::Client;
use aws_sdk_s3::error::{ProvideErrorMetadata, SdkError};
use aws_sdk_s3::primitives::ByteStream;
use chrono::{DateTime, Utc};
use oxi_auth_core::erasure::{Code, JournalError};
use thiserror::Error;

/// Names in one answer of the storage.
const PAGE: i32 = 1_000;
/// How many times a listing is repeated if the storage answers with a transient trailing `/`
/// during a concurrent write (for example RustFS `scan_dir` meeting an object directory
/// mid-commit). A genuinely stored trailing-slash object remains present across every attempt and
/// is still returned to the caller as damage.
const LIST_ATTEMPTS: u64 = 5;

/// Why the storage did not do it. Nothing of it says whether an object got there.
#[non_exhaustive]
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum StorageError {
    #[error("no answer from the storage")]
    Unreachable,
    #[error("the storage refuses this key")]
    Refused,
    /// The code of the storage, such as `NoSuchBucket`.
    #[error("the storage answered {0}")]
    Answered(String),
    /// Other servers took every place this one tried.
    #[error("other servers write to the journal without a pause")]
    Busy,
}

const UNREACHABLE: Code = Code::fixed("journal_unreachable");
const REFUSED: Code = Code::fixed("journal_refused");
const BUSY: Code = Code::fixed("journal_busy");
const STORAGE_FAILED: Code = Code::fixed("journal_storage_failed");

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Created {
    New,
    /// Somebody was here first, maybe this very request whose answer was lost.
    Exists,
}

/// One name of the bucket with everything that ever happened to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Object {
    pub place: String,
    /// The oldest version, the only one the journal has written.
    first: Option<String>,
    versions: usize,
    hidden: bool,
}

impl Object {
    /// The only version of an object nobody has touched. A bucket keeps the first version when
    /// somebody writes over it or deletes it, but an ordinary read no longer shows that one.
    pub fn untouched(&self) -> Option<&str> {
        self.first
            .as_deref()
            .filter(|_| self.versions == 1 && !self.hidden)
    }

    /// The oldest version written at this place, even if newer versions or delete markers exist.
    pub fn first_version(&self) -> Option<&str> {
        self.first.as_deref()
    }

    pub const fn versions(&self) -> usize {
        self.versions
    }

    pub const fn hidden(&self) -> bool {
        self.hidden
    }
}

#[derive(Debug, Clone)]
pub(crate) struct Bucket {
    client: Client,
    name: String,
    prefix: String,
}

impl Bucket {
    pub fn new(client: Client, name: String, prefix: String) -> Self {
        Self {
            client,
            name,
            prefix,
        }
    }

    pub fn client(&self) -> &Client {
        &self.client
    }

    pub fn name(&self) -> &str {
        &self.name
    }

    pub fn key(&self, place: &str) -> String {
        format!("{}{place}", self.prefix)
    }

    /// Write an object that is not there yet. Of several writers exactly one gets [`Created::New`].
    pub async fn create(&self, place: &str, text: String) -> Result<Created, StorageError> {
        let answer = self
            .client
            .put_object()
            .bucket(&self.name)
            .key(self.key(place))
            .if_none_match("*")
            .content_type("application/json")
            .body(ByteStream::from(text.into_bytes()))
            .send()
            .await;
        match answer {
            Ok(_) => Ok(Created::New),
            Err(e) => match failure(&e) {
                StorageError::Answered(code) if code == "PreconditionFailed" => Ok(Created::Exists),
                other => Err(other),
            },
        }
    }

    pub async fn text(&self, place: &str, version: &str) -> Result<String, StorageError> {
        let answer = self
            .client
            .get_object()
            .bucket(&self.name)
            .key(self.key(place))
            .version_id(version)
            .send()
            .await
            .map_err(|e| failure(&e))?;
        let body = answer.body.collect().await;
        let bytes = body.map_err(|_| StorageError::Unreachable)?.to_vec();
        String::from_utf8(bytes).map_err(|_| StorageError::Answered("NotText".to_owned()))
    }

    /// Names that start with `folder`, in order, after the place `after`. At least `at_least` of
    /// them unless there are fewer; the flag says that more may follow.
    pub async fn list(
        &self,
        folder: &str,
        after: Option<&str>,
        at_least: usize,
    ) -> Result<(Vec<Object>, bool), StorageError> {
        let mut attempt = 0_u64;
        loop {
            let may_retry = attempt + 1 < LIST_ATTEMPTS;
            let (found, more, saw_trailing_slash) =
                self.list_once(folder, after, at_least, may_retry).await?;
            attempt += 1;
            if !saw_trailing_slash || !may_retry {
                return Ok((found, more));
            }
            if attempt == 1 {
                tokio::task::yield_now().await;
            } else {
                tokio::time::sleep(Duration::from_millis(5 * attempt)).await;
            }
        }
    }

    async fn list_once(
        &self,
        folder: &str,
        after: Option<&str>,
        at_least: usize,
        stop_on_trailing_slash: bool,
    ) -> Result<(Vec<Object>, bool, bool), StorageError> {
        let mut found: Vec<Object> = Vec::new();
        let mut saw_trailing_slash = false;
        let (mut key, mut version) = (after.map(|place| self.key(place)), None);
        loop {
            let page = self
                .client
                .list_object_versions()
                .bucket(&self.name)
                .prefix(self.key(folder))
                .max_keys(PAGE)
                .set_key_marker(key)
                .set_version_id_marker(version)
                .send()
                .await
                .map_err(|e| failure(&e))?;
            // Versions of one name come the newest first, so the last one seen is the oldest.
            for one in page.versions() {
                let object = self.entry(&mut found, one.key())?;
                if object.place.ends_with('/') {
                    saw_trailing_slash = true;
                }
                object.versions += 1;
                object.first = one.version_id().map(str::to_owned);
            }
            for one in page.delete_markers() {
                let object = self.entry(&mut found, one.key())?;
                if object.place.ends_with('/') {
                    saw_trailing_slash = true;
                }
                object.hidden = true;
            }
            if saw_trailing_slash && stop_on_trailing_slash {
                return Ok((Vec::new(), false, true));
            }
            found.sort_by(|a, b| a.place.cmp(&b.place));
            if page.is_truncated() != Some(true) {
                return Ok((found, false, saw_trailing_slash));
            }
            key = page.next_key_marker().map(str::to_owned);
            version = page.next_version_id_marker().map(str::to_owned);
            if key.is_none() {
                return Err(StorageError::Answered("NoNextKeyMarker".to_owned()));
            }
            // The next page may still say something about the last name of this one.
            if found.len() > at_least {
                found.pop();
                return Ok((found, true, saw_trailing_slash));
            }
        }
    }

    fn entry<'a>(
        &self,
        found: &'a mut Vec<Object>,
        key: Option<&str>,
    ) -> Result<&'a mut Object, StorageError> {
        let place = key
            .and_then(|key| key.strip_prefix(&self.prefix))
            .ok_or_else(|| StorageError::Answered("ForeignName".to_owned()))?;
        let at = match found.iter().rposition(|object| object.place == place) {
            Some(at) => at,
            None => {
                found.push(Object {
                    place: place.to_owned(),
                    first: None,
                    versions: 0,
                    hidden: false,
                });
                found.len() - 1
            }
        };
        Ok(&mut found[at])
    }

    pub async fn find(&self, place: &str) -> Result<Option<Object>, StorageError> {
        let (found, _) = self.list(place, None, 1).await?;
        Ok(found.into_iter().find(|object| object.place == place))
    }

    /// Until when the bucket refuses to destroy this version.
    pub async fn locked_until(
        &self,
        place: &str,
        version: &str,
    ) -> Result<Option<DateTime<Utc>>, StorageError> {
        let answer = self
            .client
            .head_object()
            .bucket(&self.name)
            .key(self.key(place))
            .version_id(version)
            .send()
            .await
            .map_err(|e| failure(&e))?;
        let until = answer.object_lock_retain_until_date();
        Ok(until.and_then(|until| DateTime::from_timestamp(until.secs(), until.subsec_nanos())))
    }

    pub async fn destroy(&self, place: &str, version: &str) -> Result<(), StorageError> {
        self.client
            .delete_object()
            .bucket(&self.name)
            .key(self.key(place))
            .version_id(version)
            .send()
            .await
            .map(|_| ())
            .map_err(|e| failure(&e))
    }
}

pub(crate) fn failure<E, R>(error: &SdkError<E, R>) -> StorageError
where
    E: ProvideErrorMetadata,
{
    let code = match error {
        SdkError::ServiceError(answer) => answer.err().code(),
        _ => return StorageError::Unreachable,
    };
    match code {
        Some("AccessDenied" | "InvalidAccessKeyId" | "SignatureDoesNotMatch") => {
            StorageError::Refused
        }
        Some(code) => StorageError::Answered(code.to_owned()),
        None => StorageError::Answered("NoCode".to_owned()),
    }
}

impl From<StorageError> for JournalError {
    fn from(error: StorageError) -> Self {
        let code = match error {
            StorageError::Unreachable => UNREACHABLE,
            StorageError::Refused => REFUSED,
            StorageError::Answered(_) => STORAGE_FAILED,
            StorageError::Busy => BUSY,
        };
        Self { code }
    }
}
