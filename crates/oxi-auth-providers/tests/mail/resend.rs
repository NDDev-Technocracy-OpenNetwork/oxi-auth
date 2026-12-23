//! Resend is a third party, so its side is a local HTTP server.

use oxi_auth_core::SecretString;
use oxi_auth_core::mail::{MailDelay, MailError, MailRefusal, MailSender};
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{MailServer, ResendServer, SenderAddress};
use serde_json::{Value, json};
use wiremock::matchers::{header, method, path};
use wiremock::{Mock, MockServer, ResponseTemplate};

use crate::setup::{CODE, READER, code_mail, config};

fn sender(server: &MockServer) -> ProjectMailSender {
    let mut config = config(MailServer::Resend(ResendServer {
        endpoint: format!("{}/emails", server.uri()),
        api_key: SecretString::new("re_test_key"),
    }));
    if let Some(project) = &mut config.project {
        project.reply_to = Some(SenderAddress {
            name: crate::test_text::get("reply_name").to_owned(),
            address: "help@one.example".to_owned(),
        });
    }
    ProjectMailSender::new(config).unwrap()
}

#[tokio::test]
async fn the_same_letter_goes_through_resend() {
    let server = MockServer::start().await;
    let mail = code_mail("kk");
    Mock::given(method("POST"))
        .and(path("/emails"))
        .and(header("authorization", "Bearer re_test_key"))
        .and(header("idempotency-key", mail.id.to_string()))
        .respond_with(ResponseTemplate::new(200).set_body_json(json!({ "id": "em_1" })))
        .expect(1)
        .mount(&server)
        .await;
    sender(&server).send(&mail).await.unwrap();

    let requests = server.received_requests().await.unwrap();
    let body: Value = requests[0].body_json().unwrap();
    assert_eq!(body["from"], crate::test_text::get("formatted_from"));
    assert_eq!(body["reply_to"], crate::test_text::get("formatted_reply"));
    assert_eq!(body["to"], json!([READER]));
    assert_eq!(body["subject"], crate::test_text::get("mail_subject_ru"));
    assert_eq!(body["headers"]["Auto-Submitted"], "auto-generated");
    assert_eq!(body["headers"]["Content-Language"], "kk");
    for part in ["text", "html"] {
        assert!(body[part].as_str().unwrap().contains(CODE), "{part}");
    }
}

#[tokio::test]
async fn refusals_are_told_apart() {
    for (status, name, later) in [
        (401, "missing_api_key", Ok(MailDelay::Credentials)),
        (403, "invalid_api_key", Ok(MailDelay::Credentials)),
        (422, "invalid_from_address", Ok(MailDelay::Sender)),
        (
            409,
            "concurrent_idempotent_requests",
            Ok(MailDelay::Deferred),
        ),
        (429, "rate_limit_exceeded", Ok(MailDelay::Deferred)),
        (500, "application_error", Ok(MailDelay::Deferred)),
        (422, "validation_error", Err(MailRefusal::Content)),
        (
            409,
            "invalid_idempotent_request",
            Err(MailRefusal::Duplicate),
        ),
    ] {
        let server = MockServer::start().await;
        Mock::given(method("POST"))
            .respond_with(ResponseTemplate::new(status).set_body_json(json!({
                "name": name,
                "message": format!("something about {READER}"),
            })))
            .mount(&server)
            .await;
        let status = Some(status);
        let expected = match later {
            Ok(reason) => MailError::Later { reason, status },
            Err(reason) => MailError::Never { reason, status },
        };
        let sent = sender(&server).send(&code_mail("kk")).await;
        assert_eq!(sent, Err(expected), "{name}");
    }
}
