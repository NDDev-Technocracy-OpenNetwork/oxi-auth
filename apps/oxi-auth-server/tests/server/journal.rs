//! What the journal of a running server tells about a failure. The names are described in
//! `docs/events.md`.

use std::collections::BTreeSet;

use reqwest::StatusCode;
use serde_json::{Value, json};

use crate::support::{Gate, IDENTIFIER, Installation, PASSWORD, Server, eventually};

fn request_failures(server: &Server) -> Vec<Value> {
    server
        .journal()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| line["target"] == "oxi_auth.request")
        .collect()
}

#[tokio::test]
async fn lost_database_is_told_from_a_wrong_password() {
    let mut site = Installation::with_alice().await;
    let mut gate = Gate::before(&mut site).await;
    site.write_keys("keys", 1, &[]);
    let server = site.serve("keys").await;
    let login = async |password: &str| {
        let body = json!({
            "tenant_id": site.tenant, "identifier": IDENTIFIER, "password": password
        });
        let request = site.http.post(format!("{}/v1/auth/login", server.url));
        let request = request.header("content-type", "application/json");
        request
            .body(body.to_string())
            .send()
            .await
            .unwrap()
            .status()
    };
    assert_eq!(
        login("wrong-password-of-a-person").await,
        StatusCode::UNAUTHORIZED
    );
    assert!(request_failures(&server).is_empty());

    gate.close().await;
    assert_eq!(login(PASSWORD).await, StatusCode::SERVICE_UNAVAILABLE);
    let failures = request_failures(&server);
    assert_eq!(failures.len(), 1, "{failures:?}");
    assert_eq!(failures[0]["event"], "store_unavailable");
    assert_eq!(failures[0]["message"], "request failed: store_unavailable");
    let fields = &failures[0]["fields"];
    assert_eq!(fields["error_category"], "database");
    assert_eq!(fields["route_template"], "/v1/auth/login");
    assert_eq!(fields["status_class"], "5xx");
    assert_eq!(fields["trace_id"].as_str().unwrap().len(), 32);
    eventually!(
        "the keys cannot be read either",
        server.journal().contains("signing keys cannot be read")
    );
    assert_eq!(server.readiness().await.0, StatusCode::SERVICE_UNAVAILABLE);
    assert!(
        server
            .journal()
            .contains("not ready: PostgreSQL does not answer")
    );

    gate.open().await;
    eventually!(
        "the keys are in order again",
        server.journal().contains("signing keys are in order again")
    );
    assert_eq!(login(PASSWORD).await, StatusCode::OK);
}

/// Events of the module itself, not of the libraries it uses.
fn own_events(server: &Server) -> Vec<Value> {
    server
        .journal()
        .lines()
        .filter_map(|line| serde_json::from_str::<Value>(line).ok())
        .filter(|line| {
            let target = line["target"].as_str().unwrap_or_default();
            target.starts_with("oxi_auth")
        })
        .collect()
}

fn names(server: &Server) -> BTreeSet<String> {
    own_events(server)
        .iter()
        .filter_map(|line| Some(line["event"].as_str()?.to_owned()))
        .collect()
}

/// The profile hides every text, so the name alone has to tell the failures apart.
#[tokio::test]
async fn strict_journal_tells_every_failure_by_its_name() {
    let mut site = Installation::with_alice().await;
    let mut gate = Gate::before(&mut site).await;
    site.write_keys("old", 1, &[]);
    site.write_keys("new", 2, &[1]);
    let nobody = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let closed_port = nobody.local_addr().unwrap().port();
    drop(nobody);
    let templates = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/oxi-auth-providers/tests/mail/templates"
    );
    let providers = json!({ "mail": {
        "languages": ["kk", "ru", "en"],
        "templates_dir": templates,
        "servers": [{ "name": "main", "smtp": {
            "host": "localhost",
            "port": closed_port,
            "encryption": "tls",
            "hello_name": "auth.example",
            "username": "acme",
            "password": "mail-server-password"
        }}],
        "sender": { "server": "main", "name": "Acme", "address": "no-reply@example.com" }
    }});
    let providers_file = site.dir.join("providers");
    crate::support::write_secret_file(&providers_file, &providers.to_string());
    let strict = ["--residency", "kz-pd-strict", "--providers-config-file"];
    let options = [&strict[..], &[providers_file.to_str().unwrap()]].concat();

    let server = site.serve_with("old", &options).await;
    let post = async |path: &str, body: Value| {
        let request = site.http.post(format!("{}{path}", server.url));
        let request = request.header("content-type", "application/json");
        let response = request.body(body.to_string()).send().await.unwrap();
        response.status()
    };
    let login = json!({
        "tenant_id": site.tenant, "identifier": IDENTIFIER, "password": PASSWORD
    });

    let broken = [
        ("key_file_syntax_error", r#"{ "misplaced-secret"#),
        (
            "key_file_wrong_value",
            r#"{ "access_jwt": "misplaced-secret" }"#,
        ),
        ("key_file_unknown_field", r#"{ "misplaced-secret": 1 }"#),
        ("key_file_missing_field", "{}"),
    ];
    for (name, content) in broken {
        assert!(!names(&server).contains(name));
        crate::support::write_secret_file(&site.dir.join("old"), content);
        server.signal("HUP");
        eventually!("the kind of the mistake", names(&server).contains(name));
    }
    std::fs::remove_file(site.dir.join("old")).unwrap();
    server.signal("HUP");
    eventually!(
        "the missing file",
        names(&server).contains("key_file_unreadable")
    );

    // A version with an unpublished key waits, and that is not a mistake in the file.
    let waiting = site.serve_with("new", &options).await;
    eventually!("the waiting key", names(&waiting).contains("new_key_waits"));

    let letter = json!({
        "tenant_id": site.tenant, "email": IDENTIFIER, "purpose": "address_validation"
    });
    assert!(!post("/v1/auth/email-otp/start", letter).await.is_success());
    assert!(names(&server).contains("mail_server_unreachable"));

    gate.close().await;
    assert_eq!(
        post("/v1/auth/login", login).await,
        StatusCode::SERVICE_UNAVAILABLE
    );
    assert_eq!(server.readiness().await.0, StatusCode::SERVICE_UNAVAILABLE);
    eventually!(
        "the unreadable keys",
        names(&server).contains("signing_keys_unreadable")
    );
    let seen = names(&server);
    for name in [
        "server_started",
        "store_unavailable",
        "postgres_unavailable",
    ] {
        assert!(seen.contains(name), "{name}: {seen:?}");
    }
    assert!(!seen.contains("new_key_waits"));

    for server in [&server, &waiting] {
        for line in own_events(server) {
            assert!(line["event"].is_string(), "an event without a name: {line}");
            assert_eq!(line["message"], "[REDACTED_FREE_TEXT]");
        }
        let journal = server.journal();
        for hidden in [
            "misplaced-secret",
            "mail-server-password",
            IDENTIFIER,
            PASSWORD,
            &site.tenant.to_string(),
        ] {
            assert!(!journal.contains(hidden), "{hidden} is in the journal");
        }
    }
}
