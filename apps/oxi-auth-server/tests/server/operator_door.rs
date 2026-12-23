//! The way in for Operator: a socket that the network cannot reach.

use std::fs::Permissions;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::support::{Installation, Server, eventually};

/// A folder like the one mounted into a container, with these rights.
fn folder(site: &Installation, mode: u32) -> PathBuf {
    let folder = site.dir.join("door");
    std::fs::create_dir(&folder).unwrap();
    std::fs::set_permissions(&folder, Permissions::from_mode(mode)).unwrap();
    folder.join("operator.sock")
}

fn issue(site: &Installation, name: &str) -> String {
    let file = site.dir.join(name);
    let mut command = site.command();
    command
        .args(["operator-key", "issue", "--key-file"])
        .arg(&file);
    let output = command.output().unwrap();
    assert!(output.status.success(), "{output:?}");
    std::fs::read_to_string(file).unwrap()
}

fn revoke(site: &Installation, key: &str) {
    let (begins_with, _) = key.rsplit_once('_').unwrap();
    let mut command = site.command();
    command.args(["operator-key", "revoke", "--key", begins_with]);
    assert!(command.output().unwrap().status.success());
}

/// Ask through the socket who the key belongs to, as `ssh -L` does.
async fn at_the_door(socket: &Path, key: &str) -> Option<(StatusCode, Value)> {
    let http = reqwest::Client::builder()
        .unix_socket(socket)
        .build()
        .unwrap();
    let answer = http
        .get("http://door/v1/auth/keys/current")
        .bearer_auth(key)
        .send()
        .await
        .ok()?;
    let status = answer.status();
    let body = serde_json::from_slice(&answer.bytes().await.unwrap()).unwrap();
    Some((status, body))
}

async fn outside(server: &Server, key: &str) -> StatusCode {
    server
        .get("/v1/auth/keys/current", Some(key))
        .await
        .unwrap()
        .0
}

#[tokio::test]
async fn door_opens_with_the_first_key_and_shuts_with_the_last_one() {
    let site = Installation::with_alice().await;
    site.write_keys("keys", 1, &[]);
    let socket = folder(&site, 0o750);
    let server = site
        .serve_with("keys", &["--operator-socket", socket.to_str().unwrap()])
        .await;
    assert!(!socket.exists());

    let key = issue(&site, "first");
    eventually!("the door opens", socket.exists());
    let mode = std::fs::metadata(&socket).unwrap().permissions().mode();
    assert_eq!(mode & 0o777, 0o660);
    let (status, caller) = at_the_door(&socket, &key).await.unwrap();
    assert_eq!(
        (status, &caller["caller"]),
        (StatusCode::OK, &json!("operator"))
    );

    // The same key at the address of the server, and somebody else's token at the door.
    assert_eq!(outside(&server, &key).await, StatusCode::UNAUTHORIZED);
    assert!(server.journal().contains("operator_key_outside"));
    let person = site.sign_in(&server).await;
    let (status, _) = at_the_door(&socket, &person).await.unwrap();
    assert_eq!(status, StatusCode::UNAUTHORIZED);

    revoke(&site, &key);
    if let Some((status, _)) = at_the_door(&socket, &key).await {
        assert_eq!(status, StatusCode::UNAUTHORIZED);
    }
    eventually!("the door shuts", !socket.exists());

    // A new key opens it again without a restart, and the end of the server takes it away.
    let key = issue(&site, "second");
    eventually!("the door opens again", socket.exists());
    assert_eq!(at_the_door(&socket, &key).await.unwrap().0, StatusCode::OK);
    server.signal("TERM");
    eventually!("the server leaves no door behind", !socket.exists());
}

#[tokio::test]
async fn door_stays_shut_where_everybody_may_enter() {
    let site = Installation::with_alice().await;
    site.write_keys("keys", 1, &[]);
    let socket = folder(&site, 0o755);
    issue(&site, "key");
    let server = site
        .serve_with("keys", &["--operator-socket", socket.to_str().unwrap()])
        .await;
    eventually!(
        "the journal says why",
        server.journal().contains("operator_door_failed")
    );
    assert!(!socket.exists());
    // Everything else works.
    site.sign_in(&server).await;

    std::fs::set_permissions(socket.parent().unwrap(), Permissions::from_mode(0o750)).unwrap();
    eventually!("the door opens once the folder is right", socket.exists());
}

#[tokio::test]
async fn door_stays_shut_when_group_can_write_folder() {
    let site = Installation::with_alice().await;
    site.write_keys("keys", 1, &[]);
    let socket = folder(&site, 0o770);
    issue(&site, "key");
    let server = site
        .serve_with("keys", &["--operator-socket", socket.to_str().unwrap()])
        .await;
    eventually!(
        "group-writable folder is refused",
        server.journal().contains("operator_door_failed")
    );
    assert!(!socket.exists());

    std::fs::set_permissions(socket.parent().unwrap(), Permissions::from_mode(0o750)).unwrap();
    eventually!(
        "the door opens once group write is removed",
        socket.exists()
    );
    server.stop();
}

#[tokio::test]
async fn socket_of_a_killed_server_is_replaced_and_a_foreign_file_is_not() {
    let site = Installation::with_alice().await;
    site.write_keys("keys", 1, &[]);
    let socket = folder(&site, 0o750);
    let options = ["--operator-socket", socket.to_str().unwrap()];
    let key = issue(&site, "key");
    let mut killed = site.serve_with("keys", &options).await;
    eventually!("the door opens", socket.exists());

    // Another copy with the same name does not take the door away.
    let second = site.serve_with("keys", &options).await;
    eventually!(
        "the second copy is told to choose its own name",
        second.journal().contains("operator_door_failed")
    );
    assert_eq!(at_the_door(&socket, &key).await.unwrap().0, StatusCode::OK);

    killed.process.kill().unwrap();
    killed.process.wait().unwrap();
    assert!(socket.exists());
    eventually!(
        "the second copy takes over",
        at_the_door(&socket, &key)
            .await
            .is_some_and(|(status, _)| status == StatusCode::OK)
    );
    second.stop();
    eventually!("the door shuts cleanly", !socket.exists());

    // A foreign regular file at the socket path must never be replaced or modified.
    const FOREIGN_CONTENT: &str = "not-a-operator-socket";
    std::fs::write(&socket, FOREIGN_CONTENT).unwrap();
    let third = site.serve_with("keys", &options).await;
    eventually!(
        "the foreign regular file is refused",
        third.journal().contains("operator_door_failed")
            && third.journal().contains("is no socket")
    );
    assert!(
        std::fs::symlink_metadata(&socket)
            .unwrap()
            .file_type()
            .is_file(),
        "foreign regular file must not be replaced by a socket"
    );
    assert_eq!(std::fs::read_to_string(&socket).unwrap(), FOREIGN_CONTENT);

    // Once the foreign file is removed, the same running server opens the door cleanly.
    std::fs::remove_file(&socket).unwrap();
    eventually!(
        "the door opens after the foreign file is removed",
        at_the_door(&socket, &key)
            .await
            .is_some_and(|(status, _)| status == StatusCode::OK)
    );
    third.stop();
}

#[tokio::test]
async fn operator_manages_services_and_keys_through_the_door() {
    let site = Installation::with_alice().await;
    site.write_keys("keys", 1, &[]);
    let socket = folder(&site, 0o750);
    let key = issue(&site, "operator");
    let server = site
        .serve_with("keys", &["--operator-socket", socket.to_str().unwrap()])
        .await;
    eventually!("the door opens", socket.exists());

    let http = reqwest::Client::builder()
        .unix_socket(socket.as_path())
        .build()
        .unwrap();
    let tenant = site.tenant.to_string();
    let service_id = uuid::Uuid::now_v7();
    let service_url = format!("http://door/v1/auth/services/{service_id}");

    // Add a service and issue a key for it as Operator through the operator door.
    let added = http
        .put(&service_url)
        .bearer_auth(&key)
        .header("x-tenant-id", &tenant)
        .json(&json!({ "client_id": "operator-made", "name": "Operator Made" }))
        .send()
        .await
        .unwrap();
    assert_eq!(added.status(), StatusCode::CREATED);

    let listed = http
        .get("http://door/v1/auth/services")
        .bearer_auth(&key)
        .header("x-tenant-id", &tenant)
        .send()
        .await
        .unwrap();
    assert_eq!(listed.status(), StatusCode::OK);
    let services: Value = listed.json().await.unwrap();
    assert_eq!(services[0]["client_id"], "operator-made");

    let issued = http
        .post(format!("{service_url}/keys"))
        .bearer_auth(&key)
        .header("x-tenant-id", &tenant)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(issued.status(), StatusCode::CREATED);
    let issued_body: Value = issued.json().await.unwrap();
    let service_key = issued_body["key"].as_str().unwrap();

    // The service key works immediately at the public HTTP address.
    let (status, me) = server.get("/v1/auth/me", Some(service_key)).await.unwrap();
    assert_eq!(
        (status, &me["subject"]),
        (StatusCode::OK, &json!("service:operator-made"))
    );

    // Operator cannot exchange its key for a service token, and a person's JWT is refused at the door.
    let refused_token = http
        .post("http://door/v1/auth/oauth/token")
        .bearer_auth(&key)
        .header("x-tenant-id", &tenant)
        .json(&json!({}))
        .send()
        .await
        .unwrap();
    assert_eq!(refused_token.status(), StatusCode::FORBIDDEN);

    let alice_jwt = site.sign_in(&server).await;
    let refused_alice = http
        .get("http://door/v1/auth/services")
        .bearer_auth(&alice_jwt)
        .header("x-tenant-id", &tenant)
        .send()
        .await
        .unwrap();
    assert_eq!(refused_alice.status(), StatusCode::UNAUTHORIZED);

    server.stop();
}
