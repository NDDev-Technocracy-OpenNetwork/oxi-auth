//! What must never leave: letters in the clear, to a stranger's server, or to a planted recipient.

use oxi_auth_core::mail::{MailDelay, MailError, MailKind, MailRecipient, MailRefusal, MailSender};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::{AuthError, SecretString};
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{
    MailServer, MailTemplates, ResendServer, SmtpEncryption, SmtpServer,
};

use crate::mailpit::{Encryption, Mailpit};
use crate::setup::{code_mail, config, project_templates, rules, sender, settings};

const BROKEN_TLS: MailError = MailError::Later {
    reason: MailDelay::Encryption,
    status: None,
};

#[tokio::test]
async fn a_server_without_encryption_gets_nothing() {
    let server = Mailpit::start(Encryption::None).await;
    for encryption in [SmtpEncryption::StartTls, SmtpEncryption::Tls] {
        let settings = SmtpServer {
            encryption,
            ..server.settings()
        };
        let sent = sender(settings).send(&code_mail("ru")).await;
        assert_eq!(sent, Err(BROKEN_TLS), "{encryption:?}");
    }
    assert_eq!(server.count().await, 0);
}

#[tokio::test]
async fn an_unknown_certificate_or_another_name_in_it_is_refused() {
    for encryption in [Encryption::StartTls, Encryption::Tls] {
        let server = Mailpit::start(encryption).await;
        let public_authorities_only = SmtpServer {
            trusted_ca_pem: None,
            ..server.settings()
        };
        let another_name = SmtpServer {
            host: "127.0.0.1".to_owned(),
            ..server.settings()
        };
        for settings in [public_authorities_only, another_name] {
            let sent = sender(settings).send(&code_mail("ru")).await;
            assert_eq!(sent, Err(BROKEN_TLS));
        }
        assert_eq!(server.count().await, 0);
        // The same server is fine with the right settings.
        sender(server.settings())
            .send(&code_mail("ru"))
            .await
            .unwrap();
    }
}

#[tokio::test]
async fn a_line_break_cannot_add_a_recipient() {
    let server = Mailpit::start(Encryption::StartTls).await;

    let ready = sender(server.settings());
    for address in [
        "aigul@example.org\r\nBcc: spy@evil.example",
        "aigul@example.org\nBcc: spy@evil.example",
        "aigul@example.org, spy@evil.example",
        "aigul@example.org> RCPT TO:<spy@evil.example",
        "Bcc: spy@evil.example\r\n <aigul@example.org>",
        "",
    ] {
        let mut mail = code_mail("ru");
        mail.recipient = MailRecipient::from_verified(address);
        assert_eq!(
            ready.send(&mail).await,
            Err(MailError::never(MailRefusal::Recipient)),
            "{address:?}"
        );
    }

    for name in [
        crate::test_text::get("sender_with_crlf"),
        crate::test_text::get("sender_with_newline"),
        crate::test_text::get("sender_with_separator"),
        " ",
    ] {
        let mut config = config(MailServer::Smtp(server.settings()));
        config.project = Some(settings(name, "hello@two.example", "main"));
        assert!(
            matches!(
                ProjectMailSender::new(config),
                Err(AuthError::InvalidConfig(_))
            ),
            "{name:?}"
        );
    }

    // A subject may carry a person's name, and that comes from outside.
    let mut templates = project_templates();
    for template in &mut templates {
        if template.kind == MailKind::SIGN_IN_CODE {
            template.subject = crate::test_text::get("templated_subject").to_owned();
        }
    }
    let mut config = config(MailServer::Smtp(server.settings()));
    config.templates = MailTemplates::new(rules(), Default::default(), &templates).unwrap();
    let named = ProjectMailSender::new(config).unwrap();
    for name in [
        crate::test_text::get("name_with_crlf"),
        crate::test_text::get("name_with_separator"),
    ] {
        let mut mail = code_mail("ru");
        mail.data = mail.data.text("person_name", name);
        assert_eq!(
            named.send(&mail).await,
            Err(MailError::never(MailRefusal::Subject)),
            "{name:?}"
        );
    }
    assert_eq!(server.count().await, 0);

    let mut mail = code_mail("ru");
    mail.data = mail
        .data
        .text("person_name", crate::test_text::get("given_name"));
    named.send(&mail).await.unwrap();
    assert_eq!(
        server.latest().await["Subject"],
        crate::test_text::get("recipient_subject")
    );
}

#[tokio::test]
async fn a_place_without_any_sender_cannot_write() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let mut config = config(MailServer::Smtp(server.settings()));
    config.project = None;
    let sender = ProjectMailSender::new(config).unwrap();
    assert_eq!(
        sender.send(&code_mail("ru")).await,
        Err(MailError::never(MailRefusal::NoSender))
    );
    assert_eq!(server.count().await, 0);
}

#[test]
fn resend_is_refused_where_data_must_stay_in_the_country() {
    let resend = || {
        MailServer::Resend(ResendServer {
            endpoint: "https://api.resend.com/emails".to_owned(),
            api_key: SecretString::new("re_test_key"),
        })
    };
    for (residency, allowed) in [
        (ResidencyProfile::None, true),
        (ResidencyProfile::Gdpr, true),
        (ResidencyProfile::KzPdStrict, false),
        (ResidencyProfile::RuFz152Strict, false),
    ] {
        let mut config = config(resend());
        config.residency = residency;
        assert_eq!(
            ProjectMailSender::new(config).is_ok(),
            allowed,
            "{residency:?}"
        );
    }
    let mut config = config(MailServer::Resend(ResendServer {
        endpoint: "http://api.resend.com/emails".to_owned(),
        api_key: SecretString::new("re_test_key"),
    }));
    config.residency = ResidencyProfile::None;
    assert!(ProjectMailSender::new(config).is_err(), "plain HTTP");
}
