//! `operator-key`: the only way to a key of the role Operator.

use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::Output;

use oxi_auth_core::access_key::{Door, PresentedKey, check_key};
use oxi_auth_core::ports::AccessKeyStore;
use serde_json::Value;

use crate::support::Installation;

fn run(site: &Installation, args: &[&str]) -> Output {
    let mut command = site.command();
    command.arg("operator-key").args(args).output().unwrap()
}

fn told(output: &Output) -> Value {
    assert!(output.status.success(), "{output:?}");
    serde_json::from_slice(&output.stdout).unwrap()
}

/// Whether the key in the file opens this door right now.
async fn opens(site: &Installation, file: &Path, door: Door) -> bool {
    let text = std::fs::read_to_string(file).unwrap();
    let key = PresentedKey::parse(&text).unwrap();
    let store = site.database.connect(1, 1).await;
    let stored = store.find_key(&key).await.unwrap();
    store.close().await;
    check_key(&key, stored.as_ref(), door, chrono::Utc::now()).is_ok()
}

#[tokio::test]
async fn key_of_operator_is_issued_replaced_and_revoked_by_the_command() {
    let site = Installation::new().await;
    let (first, second) = (site.dir.join("first"), site.dir.join("second"));
    let path = |file: &Path| file.to_str().unwrap().to_owned();
    assert_eq!(told(&run(&site, &["list"]))["door_open"], false);

    let issued = run(&site, &["issue", "--key-file", &path(&first)]);
    let begins_with = told(&issued)["begins_with"].as_str().unwrap().to_owned();
    let text = std::fs::read_to_string(&first).unwrap();
    assert!(text.starts_with(&begins_with));
    let mode = std::fs::metadata(&first).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o600);
    assert!(opens(&site, &first, Door::Operator).await);
    assert!(!opens(&site, &first, Door::Public).await);
    assert_eq!(told(&run(&site, &["list"]))["door_open"], true);

    let replace = [
        "replace",
        "--key",
        &begins_with,
        "--key-file",
        &path(&second),
    ];
    let replaced = run(&site, &replace);
    told(&replaced);
    assert!(
        opens(&site, &first, Door::Operator).await && opens(&site, &second, Door::Operator).await
    );

    let revoked = run(&site, &["revoke", "--key", &begins_with]);
    assert_eq!(told(&revoked)["door_open"], true);
    assert!(
        !opens(&site, &first, Door::Operator).await && opens(&site, &second, Door::Operator).await
    );

    // The secret is in the file and in nothing that was printed.
    let list = run(&site, &["list"]);
    assert_eq!(told(&list)["keys"].as_array().unwrap().len(), 2);
    for file in [&first, &second] {
        let text = std::fs::read_to_string(file).unwrap();
        let secret = text.rsplit('_').next().unwrap();
        for output in [&issued, &replaced, &revoked, &list] {
            let printed = [&output.stdout[..], &output.stderr[..]].concat();
            assert!(!String::from_utf8(printed).unwrap().contains(secret));
        }
    }
}

#[tokio::test]
async fn nothing_is_issued_when_the_text_has_nowhere_to_go() {
    let site = Installation::new().await;
    let file = site.dir.join("taken");
    std::fs::write(&file, "something of somebody else").unwrap();
    let missing = site.dir.join("no/such/folder");
    for place in [&file, &missing] {
        let refused = run(&site, &["issue", "--key-file", place.to_str().unwrap()]);
        assert!(!refused.status.success());
    }
    assert_eq!(
        std::fs::read_to_string(&file).unwrap(),
        "something of somebody else"
    );
    assert_eq!(
        told(&run(&site, &["list"]))["keys"]
            .as_array()
            .unwrap()
            .len(),
        0
    );

    // A refused change leaves no empty file behind.
    for number in ["1", "2", "3"] {
        let file = site.dir.join(number);
        let output = run(&site, &["issue", "--key-file", file.to_str().unwrap()]);
        assert_eq!(output.status.success(), number != "3", "{output:?}");
        assert_eq!(file.exists(), number != "3");
    }
}
