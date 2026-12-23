//! Every mistake in a template stops the start, and names the template.

use std::collections::{BTreeMap, BTreeSet};
use std::time::{Duration, Instant};

use chrono::FixedOffset;
use oxi_auth_core::contact::Email;
use oxi_auth_core::letters::{DeviceName, SecurityEvent, SecurityLetter};
use oxi_auth_core::mail::{MailData, MailKind, MailKindSpec, MailVariable};
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{
    MailServer, MailTemplate, MailTemplates, ResendServer, read_template_dir, starter_templates,
};
use uuid::Uuid;

use crate::setup::{CODE, code_mail, config, language, project_templates, rules, settings};

fn load(templates: &[MailTemplate]) -> Result<MailTemplates, String> {
    MailTemplates::new(rules(), BTreeMap::new(), templates).map_err(|err| err.to_string())
}

fn sign_in(html: &str) -> MailTemplate {
    MailTemplate {
        place: None,
        kind: MailKind::SIGN_IN_CODE,
        language: language("ru"),
        subject: crate::test_text::get("template_subject").to_owned(),
        text: "{{ code }}".to_owned(),
        html: html.to_owned(),
    }
}

/// The same check an editor of texts gets before saving, without a server.
fn problem(template: &MailTemplate) -> String {
    let problem = rules().check(template).unwrap_err().to_string();
    // A broken template must stop the start as well.
    let mut templates = project_templates();
    templates.retain(|other| {
        (&other.kind, &other.language) != (&template.kind, &template.language)
            || template.place.is_some()
    });
    templates.push(template.clone());
    assert_eq!(load(&templates).unwrap_err(), problem);
    problem
}

#[test]
fn templates_of_the_tests_are_complete() {
    load(&project_templates()).unwrap();
}

/// The set a project starts with is the one all these tests use, for every built-in kind.
#[test]
fn starter_templates_are_complete_in_their_languages() {
    let order = |template: &MailTemplate| (template.kind.to_string(), template.language.clone());
    let mut starter = starter_templates(&rules().languages);
    let mut files = project_templates();
    starter.sort_by_key(order);
    files.sort_by_key(order);
    assert_eq!(format!("{starter:?}"), format!("{files:?}"));
    load(&starter).unwrap();
    let english = starter_templates(&[language("en"), language("de")]);
    assert_eq!(english.len(), rules().kinds.len());
}

/// Whoever reads the letter instead of the person must gain nothing by it.
#[test]
fn a_letter_about_security_says_what_happened_and_changes_nothing() {
    let sender = ProjectMailSender::new(config(MailServer::Resend(ResendServer {
        endpoint: "https://mail.example".to_owned(),
        api_key: "key".into(),
    })))
    .unwrap();
    let site = "https://acme.example";
    let mut said = BTreeSet::new();
    for (locale, unknown) in [
        ("kk", crate::test_text::get("unknown_ru")),
        ("ru", crate::test_text::get("unknown_kk")),
        ("en", "unknown"),
    ] {
        for &event in SecurityEvent::ALL {
            let detail = match event {
                SecurityEvent::AddressAdded
                | SecurityEvent::AddressRemoved
                | SecurityEvent::AddressLeaving => Some("a***@b.example"),
                SecurityEvent::PhoneAdded
                | SecurityEvent::PhoneRemoved
                | SecurityEvent::PhoneLeaving => Some("+***78"),
                SecurityEvent::AccountLinked
                | SecurityEvent::AccountUnlinked
                | SecurityEvent::AccountLeaving => Some("GitHub"),
                SecurityEvent::SecondFactorAdded | SecurityEvent::SecondFactorRemoved => {
                    Some("passkey")
                }
                _ => None,
            };
            let at = chrono::DateTime::from_timestamp(1_797_958_800, 0).unwrap();
            let until = matches!(
                event,
                SecurityEvent::AddressLeaving
                    | SecurityEvent::PhoneLeaving
                    | SecurityEvent::AccountLeaving
            )
            .then_some(at + chrono::TimeDelta::days(7));
            let letter = SecurityLetter {
                id: Uuid::now_v7(),
                person_id: Uuid::now_v7(),
                recipient: Email::parse("aigul@example.org").unwrap(),
                locale: Some(locale.to_owned()),
                event,
                detail: detail.map(str::to_owned),
                at,
                until,
                site: Some(site.to_owned()),
                device: Some(DeviceName::from_user_agent("curl")),
                place: Vec::new(),
                failures: 0,
            };
            let seen = sender
                .preview(&letter.mail(FixedOffset::east_opt(5 * 3600).unwrap()))
                .unwrap();
            assert_eq!(seen.language, language(locale));
            // The page shows these as a slash.
            let html = seen.html.replace("&#x2f;", "/");
            for body in [&seen.text, &html] {
                assert!(body.contains("2026-12-22 22:00 (UTC+5)"), "{body}");
                if until.is_some() {
                    assert!(body.contains("2026-12-29 22:00 (UTC+5)"), "{body}");
                }
                assert!(body.contains(unknown), "{body}");
                assert_eq!(body.matches("://").count(), 1, "{body}");
                assert!(body.contains(site) && !body.contains("href"), "{body}");
                let named = detail.filter(|detail| *detail != "passkey");
                assert!(named.is_none_or(|detail| body.contains(detail)), "{body}");
            }
            let what = seen.text.lines().nth(2).unwrap().to_owned();
            assert!(said.insert(what), "two events say the same: {}", seen.text);
        }
    }
}

#[test]
fn a_letter_can_be_seen_without_sending_it() {
    let place = Uuid::now_v7();
    let mut config = config(MailServer::Resend(ResendServer {
        endpoint: "https://mail.example".to_owned(),
        api_key: "key".into(),
    }));
    config.places.insert(
        place,
        settings(crate::test_text::get("venue"), "hello@two.example", "main"),
    );
    let sender = ProjectMailSender::new(config).unwrap();
    let mut mail = code_mail("ru");
    assert_eq!(
        sender.preview(&mail).unwrap().from.name,
        crate::test_text::get("project")
    );
    mail.place = mail.place.child(place);
    let seen = sender.preview(&mail).unwrap();
    assert_eq!(
        seen.from,
        settings(crate::test_text::get("venue"), "hello@two.example", "main").from
    );
    assert_eq!(seen.language, language("ru"));
    assert!(seen.subject.contains(crate::test_text::get("venue")) && seen.text.contains(CODE));
    assert!(seen.html.contains(CODE) && !format!("{seen:?}").contains(CODE));
    mail.data = MailData::new();
    assert!(sender.preview(&mail).is_err());
}

#[test]
fn a_missing_language_is_named() {
    let mut templates = project_templates();
    templates.retain(|template| {
        template.kind != MailKind::PASSWORD_RESET || template.language != language("kk")
    });
    let err = load(&templates).unwrap_err();
    assert_eq!(
        err,
        "mail templates are not usable; password_reset/kk: is missing"
    );
}

#[test]
fn mistakes_are_named_with_their_template() {
    for (html, wanted) in [
        ("{{ code }} {{ kod }}", "unknown variable `kod`"),
        // Not reached with any data, found anyway.
        (
            "{{ code }}{% if false %}{{ kod }}{% endif %}",
            "unknown variable `kod`",
        ),
        ("{{ code.length }}", "unknown variable `code.length`"),
        ("{{ code }} {% if minutes %}", "syntax error"),
        (crate::test_text::get("html_example"), "`code` is missing"),
        ("  \n", "is empty"),
        ("{{ code|safe }}", "unknown filter"),
        ("{{ code|upper }}", "unknown filter"),
        ("{{ code }} {{ person_name }}", "check that it is given"),
        ("{{ code }} {{ range(3) }}", "unknown variable `range`"),
    ] {
        let err = problem(&sign_in(html));
        assert!(err.contains("sign_in_code/ru (html): "), "{html}: {err}");
        assert!(err.contains(wanted), "{html}: {err}");
    }
}

#[test]
fn a_template_of_a_place_is_named_with_the_place() {
    let place = Uuid::now_v7();
    let mut template = sign_in("{{ kod }}");
    template.place = Some(place);
    let err = problem(&template);
    assert!(
        err.contains(&format!("{place}/sign_in_code/ru (html)")),
        "{err}"
    );
}

#[test]
fn unknown_kinds_languages_and_repeats_are_refused() {
    let mut unknown_language = sign_in("{{ code }}");
    unknown_language.language = language("de");
    assert!(problem(&unknown_language).contains("sign_in_code/de: the project does not list"));

    let mut unknown_kind = sign_in("{{ code }}");
    unknown_kind.kind = MailKind::project("loan_overdue").unwrap();
    assert!(problem(&unknown_kind).contains("loan_overdue/ru: unknown kind"));

    let mut twice = project_templates();
    twice.push(sign_in("{{ code }}"));
    assert!(
        load(&twice)
            .unwrap_err()
            .contains("sign_in_code/ru: is given twice")
    );

    let place = Uuid::now_v7();
    let foreign = BTreeMap::from([(place, language("de"))]);
    let err = MailTemplates::new(rules(), foreign, &project_templates()).unwrap_err();
    assert!(err.to_string().contains(&place.to_string()), "{err}");
}

#[test]
fn a_code_in_the_subject_needs_permission() {
    let mut template = sign_in("{{ code }}");
    for subject in ["{{ code }}", crate::test_text::get("template_assignment")] {
        template.subject = subject.to_owned();
        assert!(problem(&template).contains("(subject): `code` in the subject"));
        let mut allowing = rules();
        allowing.secret_in_subject = true;
        allowing.check(&template).unwrap();
    }
    template.subject = crate::test_text::get("invalid_subject").to_owned();
    assert!(problem(&template).contains("(subject): must be a single line"));
}

#[test]
fn size_and_time_are_limited() {
    let start = Instant::now();
    let numbers = format!("[{}]", vec!["1"; 200].join(","));
    let endless = format!(
        "{{{{ code }}}}{0}x{1}",
        format!("{{% for a in {numbers} %}}").repeat(5),
        "{% endfor %}".repeat(5)
    );
    for html in [
        endless.as_str(),
        "{{ code }}{{ 'x' * 90000000 }}",
        "{{ code }}{% for a in [1] * 90000000 %}x{% endfor %}",
    ] {
        assert!(
            problem(&sign_in(html)).contains("ran out of fuel"),
            "{html}"
        );
    }
    assert!(problem(&sign_in(&"x".repeat(65 * 1024))).contains("is larger than"));
    assert!(
        start.elapsed() < Duration::from_secs(5),
        "{:?}",
        start.elapsed()
    );
}

#[test]
fn a_project_adds_its_own_kind() {
    let kind = MailKind::project("loan_overdue").unwrap();
    let mut rules = rules();
    rules.kinds = vec![MailKindSpec {
        kind: kind.clone(),
        variables: vec![MailVariable::text("book"), MailVariable::number("days")],
    }];
    let text = "{{ book }}: {{ days }}";
    let template = |tag| MailTemplate {
        kind: kind.clone(),
        language: language(tag),
        text: text.to_owned(),
        ..sign_in(text)
    };
    let templates = ["kk", "ru", "en"].map(template);
    MailTemplates::new(rules, BTreeMap::new(), &templates).unwrap();
}

#[test]
fn stray_and_missing_files_are_reported() {
    let dir = std::env::temp_dir().join(format!("oxi-auth-mail-{}", Uuid::now_v7()));
    let kind = dir.join("sign_in_code");
    std::fs::create_dir_all(&kind).unwrap();
    for file in ["ru.txt", "ru.subject.txt", "ru.htm"] {
        std::fs::write(kind.join(file), "x").unwrap();
    }
    let err = read_template_dir(&dir, None).unwrap_err().to_string();
    std::fs::remove_dir_all(&dir).unwrap();
    assert!(
        err.contains("sign_in_code/ru.htm: is not a template file"),
        "{err}"
    );
    assert!(err.contains("sign_in_code/ru: needs a subject"), "{err}");
    assert!(read_template_dir(&dir, None).is_err());
}
