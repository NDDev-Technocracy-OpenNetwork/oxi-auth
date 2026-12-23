//! What stops the journal from starting, and what it warns about.

use oxi_auth_core::SecretString;
use oxi_auth_core::erasure::ErasureJournal;

use super::storage::{COMPLIANCE, Keeps, Storage, access_key, line, lines, read_all};
use crate::bucket::StorageError;
use crate::settings::{Lock, Settings};
use crate::start::{
    StartError, Weakness, check_addresses, check_bucket, check_settings, connect, weaknesses_of,
};

const TWO_DAYS: Lock = Lock::Compliance { at_least_days: 2 };

#[tokio::test]
async fn a_setting_that_cannot_be_right_is_named() {
    let good = Storage::with(Keeps::Versions).await.settings;
    assert_eq!(check_settings(&good), Ok(()));
    let refused = |change: &dyn Fn(&mut Settings)| {
        let mut settings = good.clone();
        change(&mut settings);
        check_settings(&settings).unwrap_err()
    };
    let same = refused(&|s| s.sites.journal = " West-1 ".to_owned());
    assert_eq!(same, StartError::SameSite("west-1".to_owned()));
    let named = |error: StartError| match error {
        StartError::Setting(name, _) => name,
        other => panic!("{other:?}"),
    };
    for (name, error) in [
        (
            "endpoint",
            refused(&|s| s.endpoint = "http://storage.example".parse().unwrap()),
        ),
        ("bucket", refused(&|s| s.bucket = " ".to_owned())),
        ("prefix", refused(&|s| s.prefix = "reader".to_owned())),
        (
            "sites.database",
            refused(&|s| s.sites.database = String::new()),
        ),
        (
            "sites.journal",
            refused(&|s| s.sites.journal = " ".to_owned()),
        ),
        (
            "keys.current",
            refused(&|s| s.keys.current = "k2".to_owned()),
        ),
        (
            "keys",
            refused(&|s| {
                let short = SecretString::from("x".repeat(31));
                s.keys.all.insert("k0".to_owned(), short);
            }),
        ),
    ] {
        assert_eq!(named(error), name);
    }
    let shown = format!("{good:?}");
    assert!(
        !shown.contains("secret") && !shown.contains("0123456789abcdef"),
        "{shown}"
    );
}

#[tokio::test]
async fn a_storage_next_to_the_database_is_refused() {
    let good = Storage::with(Keeps::Versions).await.settings;
    let check = async |endpoint: &str, database: &str| {
        let mut sites = good.sites.clone();
        sites.database_host = database.to_owned();
        check_addresses(&endpoint.parse().unwrap(), &sites).await
    };
    let away = "https://192.0.2.10:9000";
    assert_eq!(check(away, "192.0.2.1").await, Ok(()));
    assert_eq!(check(away, "/var/run/postgresql").await, Ok(()));
    for (endpoint, database) in [
        (away, "192.0.2.10"),
        ("https://localhost:9000", "192.0.2.1"),
        ("https://[::1]:9000", "192.0.2.1"),
        ("https://[::ffff:192.0.2.10]", "192.0.2.10"),
        ("https://0.0.0.0:9000", "192.0.2.1"),
    ] {
        let answer = check(endpoint, database).await;
        assert_eq!(answer, Err(StartError::SameAddress), "{endpoint}");
    }
    let unknown = check(away, "nowhere.invalid").await;
    assert_eq!(
        unknown,
        Err(StartError::UnknownHost("nowhere.invalid".to_owned()))
    );
    let empty = check(away, "").await;
    assert!(matches!(
        empty,
        Err(StartError::Setting("sites.database_host", _))
    ));
}

#[tokio::test]
async fn a_bucket_that_keeps_too_little_is_refused() {
    let no_lock = Err(StartError::NoLock { demanded: 2 });
    for (keeps, lock, expected) in [
        (Keeps::Nothing, Lock::Without, Err(StartError::NoVersions)),
        (Keeps::Versions, Lock::Without, Ok(())),
        (Keeps::Versions, TWO_DAYS, no_lock.clone()),
        (Keeps::Locked(("GOVERNANCE", 9)), TWO_DAYS, no_lock.clone()),
        (Keeps::Locked(("COMPLIANCE", 1)), TWO_DAYS, no_lock),
        (COMPLIANCE, TWO_DAYS, Ok(())),
    ] {
        let storage = Storage::with(keeps).await;
        let bucket = connect(&storage.settings, storage.http());
        // The second start finds the object of the first one.
        for _ in 0..2 {
            assert_eq!(check_bucket(&bucket, lock).await, expected, "{keeps:?}");
        }
    }
    let mut storage = Storage::with(Keeps::Versions).await;
    storage.settings.bucket = "no-such-bucket".to_owned();
    let missing = check_bucket(&connect(&storage.settings, storage.http()), TWO_DAYS).await;
    assert!(
        matches!(missing, Err(StartError::Storage(StorageError::Answered(_)))),
        "{missing:?}"
    );
}

/// The rights of the README: with them the server works and there is nothing to warn about.
#[tokio::test]
async fn a_key_that_may_too_much_is_told_from_one_that_may_enough() {
    let mut storage = Storage::with(COMPLIANCE).await;
    let strong = connect(&storage.settings, storage.http());
    assert_eq!(
        weaknesses_of(&strong, TWO_DAYS).await.unwrap(),
        [
            Weakness::KeyChangesLock,
            Weakness::KeyChangesVersions,
            Weakness::KeyDeletes
        ]
    );
    assert_eq!(
        weaknesses_of(&strong, Lock::Without).await.unwrap()[0],
        Weakness::WithoutLock
    );
    // The attempts have changed nothing.
    assert_eq!(check_bucket(&strong, TWO_DAYS).await, Ok(()));

    let objects = ["s3:PutObject", "s3:GetObject", "s3:GetObjectVersion"];
    let bucket = [
        "s3:ListBucketVersions",
        "s3:GetBucketVersioning",
        "s3:GetBucketObjectLockConfiguration",
    ];
    let (name, secret) = access_key(&storage.settings.bucket, &objects, &bucket).await;
    storage.settings.access_key_id = name;
    storage.settings.secret_access_key = SecretString::from(secret);
    let weak = connect(&storage.settings, storage.http());
    assert_eq!(check_bucket(&weak, TWO_DAYS).await, Ok(()));
    assert_eq!(weaknesses_of(&weak, TWO_DAYS).await.unwrap(), []);
    let journal = storage.journal();
    for n in 1..=2 {
        journal.append(&line(n)).await.unwrap();
    }
    assert_eq!(read_all(&journal).await, lines(1..=2));

    storage.settings.secret_access_key = SecretString::from("a wrong secret of the key");
    let refused = storage.journal().append(&line(3)).await.unwrap_err();
    assert_eq!(refused.code.as_str(), "journal_refused");
}
