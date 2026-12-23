use std::collections::BTreeMap;
use std::time::Instant;

use oxi_auth_core::mail::{Mail, MailData, MailKind, MailPlace, MailSender};
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{MailServer, MailTemplate, MailTemplates};
use uuid::Uuid;

use crate::mailpit::{Encryption, Mailpit};
use crate::setup::{
    CODE, READER, code_mail, config, language, project_templates, rules, sender, settings,
};

#[tokio::test]
async fn letters_arrive_whole_in_three_languages() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let sender = sender(server.settings());
    let expected = [
        (
            "kk",
            crate::test_text::get("mail_subject_ru"),
            crate::test_text::get("mail_greeting_ru"),
            crate::test_text::get("mail_validity_ru"),
        ),
        (
            "ru",
            crate::test_text::get("mail_subject_kk"),
            crate::test_text::get("mail_greeting_kk"),
            crate::test_text::get("mail_validity_kk"),
        ),
        (
            "en",
            crate::test_text::get("mail_subject_en"),
            crate::test_text::get("mail_greeting_en"),
            "The code is valid for 10 minutes.",
        ),
    ];
    for (tag, subject, hello, validity) in expected {
        let mut mail = code_mail(tag);
        mail.data = mail
            .data
            .text("person_name", crate::test_text::get("mail_recipient"));
        sender.send(&mail).await.unwrap();

        let letter = server.latest().await;
        assert_eq!(letter["Subject"], subject);
        assert_eq!(letter["From"]["Name"], crate::test_text::get("project"));
        assert_eq!(letter["From"]["Address"], "no-reply@one.example");
        assert_eq!(letter["To"][0]["Address"], READER);
        for part in ["Text", "HTML"] {
            let body = letter[part].as_str().unwrap();
            for wanted in [hello, CODE, validity] {
                assert!(body.contains(wanted), "{tag} {part}: {body}");
            }
        }

        let headers = server.latest_headers().await;
        assert_eq!(headers["Auto-Submitted"][0], "auto-generated");
        assert_eq!(headers["X-Auto-Response-Suppress"][0], "All");
        assert_eq!(headers["Content-Language"][0], tag);
        assert_eq!(
            headers["Message-Id"][0],
            format!("<{}@one.example>", mail.id)
        );
        assert!(headers["Date"][0].is_string());
        for absent in ["Precedence", "List-Unsubscribe", "Bcc"] {
            assert!(headers[absent].is_null(), "{absent}");
        }
        // Old servers on the way pass only ASCII unchanged.
        assert!(server.latest_raw().await.is_ascii());
    }
}

#[tokio::test]
async fn tls_from_the_first_byte_works_too() {
    let server = Mailpit::start(Encryption::Tls).await;
    sender(server.settings())
        .send(&code_mail("ru"))
        .await
        .unwrap();
    assert_eq!(server.count().await, 1);
}

#[tokio::test]
async fn every_kind_of_letter_can_be_sent() {
    let server = Mailpit::start(Encryption::Tls).await;
    let sender = sender(server.settings());
    let code = MailData::new().text("code", CODE).number("minutes", 1);
    let letters = [
        (
            MailKind::SECOND_FACTOR_CODE,
            code.clone(),
            crate::test_text::get("code_subject"),
        ),
        (
            MailKind::ADDRESS_CODE,
            code.clone(),
            crate::test_text::get("code_subject"),
        ),
        (
            MailKind::MERGE_CODE,
            code.clone(),
            crate::test_text::get("code_subject"),
        ),
        (
            MailKind::PASSWORD_RESET,
            code,
            crate::test_text::get("code_subject"),
        ),
        (
            MailKind::INVITATION,
            MailData::new()
                .text("link", "https://one.example/join?a=1&b=2")
                .text("inviter_name", crate::test_text::get("inviting_party"))
                .number("days", 3),
            "https://one.example/join?a=1&b=2",
        ),
        (
            MailKind::SECURITY_ALERT,
            MailData::new()
                .text("event", "password_changed")
                .text("time", crate::test_text::get("alert_detail")),
            crate::test_text::get("alert_text"),
        ),
    ];
    for (kind, data, wanted) in letters {
        let mail = Mail {
            kind,
            data,
            ..code_mail("ru")
        };
        sender.send(&mail).await.unwrap();
        let text = server.latest().await["Text"].to_string();
        assert!(text.contains(wanted), "{}: {text}", mail.kind);
    }
}

/// A branch without its own settings writes as its organization, and an organization without any
/// writes as the project.
#[tokio::test]
async fn settings_come_from_the_deepest_place_that_has_them() {
    let project_server = Mailpit::start(Encryption::StartTls).await;
    let theatre_server = Mailpit::start(Encryption::Tls).await;
    let [theatre, stage, box_office, museum] = [(); 4].map(|()| Uuid::now_v7());

    let mut templates = project_templates();
    let own_text = |place, text: &str| MailTemplate {
        place: Some(place),
        kind: MailKind::SIGN_IN_CODE,
        language: language("ru"),
        subject: crate::test_text::get("custom_subject").to_owned(),
        text: format!("{text}: {{{{ code }}}}"),
        html: format!("<p>{text}: {{{{ code }}}}</p>"),
    };
    templates.push(own_text(theatre, crate::test_text::get("theatre_text")));
    templates.push(own_text(
        box_office,
        crate::test_text::get("box_office_text"),
    ));
    let languages = BTreeMap::from([(theatre, language("ru")), (stage, language("en"))]);

    let mut config = config(MailServer::Smtp(project_server.settings()));
    config.templates = MailTemplates::new(rules(), languages, &templates).unwrap();
    config.servers.insert(
        "theatre".to_owned(),
        MailServer::Smtp(theatre_server.settings()),
    );
    config.places.insert(
        theatre,
        settings(
            crate::test_text::get("venue"),
            "hello@two.example",
            "theatre",
        ),
    );
    config.places.insert(
        box_office,
        settings(
            crate::test_text::get("box_office_name"),
            "tickets@two.example",
            "theatre",
        ),
    );
    let sender = ProjectMailSender::new(config).unwrap();

    let send = async |place: MailPlace, tag: Option<&str>, server: &Mailpit| {
        let mail = Mail {
            place,
            language: tag.map(language),
            ..code_mail("ru")
        };
        sender.send(&mail).await.unwrap();
        let letter = server.latest().await;
        (
            letter["From"]["Address"].as_str().unwrap().to_owned(),
            letter["Text"].as_str().unwrap().to_owned(),
        )
    };
    let theatre_place = || MailPlace::root(theatre);

    // The branch has its own sender and text, but the language of the theatre.
    let (from, text) = send(theatre_place().child(box_office), None, &theatre_server).await;
    assert_eq!(from, "tickets@two.example");
    assert!(
        text.contains(crate::test_text::get("box_office_text")),
        "{text}"
    );
    // The branch has only a language: the sender is the theatre's.
    let (from, text) = send(theatre_place().child(stage), None, &theatre_server).await;
    assert_eq!(from, "hello@two.example");
    assert!(text.contains("Your sign-in code"), "{text}");
    // The branch has nothing at all.
    let nothing = theatre_place().child(stage).child(Uuid::now_v7());
    let (from, text) = send(nothing, Some("ru-KZ"), &theatre_server).await;
    assert_eq!(from, "hello@two.example");
    assert!(
        text.contains(crate::test_text::get("theatre_text")),
        "{text}"
    );
    // The theatre has replaced the Russian text only, so Kazakh comes from the project.
    let (_, text) = send(theatre_place(), Some("kk"), &theatre_server).await;
    assert!(
        text.contains(crate::test_text::get("project_text")),
        "{text}"
    );
    // Another organization has nothing: the project writes, in its first language.
    let (from, text) = send(MailPlace::root(museum), Some("fr"), &project_server).await;
    assert_eq!(from, "no-reply@one.example");
    assert!(
        text.contains(crate::test_text::get("project_text")),
        "{text}"
    );

    assert_eq!(theatre_server.count().await, 4);
    assert_eq!(project_server.count().await, 1);
}

#[tokio::test]
async fn a_name_with_html_or_a_template_stays_text() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let sender = sender(server.settings());
    let name = r#"<img src=x onerror="alert(1)"> {{ code }} {% if 1 %}"#;
    let mut mail = code_mail("en");
    mail.data = mail.data.text("person_name", name);
    sender.send(&mail).await.unwrap();

    let letter = server.latest().await;
    let html = letter["HTML"].as_str().unwrap();
    assert!(!html.contains("<img"), "{html}");
    assert!(html.contains("&lt;img src=x"), "{html}");
    assert!(letter["Text"].as_str().unwrap().contains(name));
    // The code is in the letter once: the one in the name was not filled in.
    assert_eq!(letter["Text"].as_str().unwrap().matches(CODE).count(), 1);
    assert_eq!(html.matches(CODE).count(), 1);
}

#[tokio::test]
async fn two_hundred_letters_one_after_another() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let sender = sender(server.settings());
    let start = Instant::now();
    sender.send(&code_mail("kk")).await.unwrap();
    println!("one letter: {:?}", start.elapsed());
    let start = Instant::now();
    for _ in 0..200 {
        sender.send(&code_mail("kk")).await.unwrap();
    }
    println!("200 letters in a row: {:?}", start.elapsed());
    assert_eq!(server.count().await, 201);
}
