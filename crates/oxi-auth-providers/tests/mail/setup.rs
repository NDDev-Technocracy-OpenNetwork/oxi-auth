//! The project used in the tests: Kazakh, Russian and English texts from `templates/`.

use std::collections::BTreeMap;
use std::path::Path;

use oxi_auth_core::mail::{Language, Mail, MailData, MailKind, MailPlace, MailRecipient};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{
    MailConfig, MailServer, MailSettings, MailTemplate, MailTemplates, SenderAddress, SmtpServer,
    TemplateRules, read_template_dir,
};
use uuid::Uuid;

pub const CODE: &str = "12345678";
pub const READER: &str = "aigul@example.org";

pub fn language(tag: &str) -> Language {
    tag.parse().unwrap()
}

pub fn rules() -> TemplateRules {
    TemplateRules {
        languages: ["kk", "ru", "en"].map(language).to_vec(),
        kinds: oxi_auth_core::mail::MailKindSpec::built_in(),
        secret_in_subject: false,
    }
}

pub fn project_templates() -> Vec<MailTemplate> {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/mail/templates");
    read_template_dir(&dir, None).unwrap()
}

pub fn settings(name: &str, address: &str, server: &str) -> MailSettings {
    MailSettings {
        from: SenderAddress {
            name: name.to_owned(),
            address: address.to_owned(),
        },
        reply_to: None,
        server: server.to_owned(),
    }
}

/// A project with one server and one sender.
pub fn config(server: MailServer) -> MailConfig {
    MailConfig {
        residency: ResidencyProfile::Gdpr,
        templates: MailTemplates::new(rules(), BTreeMap::new(), &project_templates()).unwrap(),
        servers: BTreeMap::from([("main".to_owned(), server)]),
        project: Some(settings(
            crate::test_text::get("project"),
            "no-reply@one.example",
            "main",
        )),
        places: BTreeMap::new(),
    }
}

pub fn sender(server: SmtpServer) -> ProjectMailSender {
    ProjectMailSender::new(config(MailServer::Smtp(server))).unwrap()
}

pub fn code_mail(tag: &str) -> Mail {
    Mail {
        id: Uuid::now_v7(),
        place: MailPlace::root(Uuid::now_v7()),
        language: Some(language(tag)),
        kind: MailKind::SIGN_IN_CODE,
        recipient: MailRecipient::from_verified(READER),
        data: MailData::new().text("code", CODE).number("minutes", 10),
    }
}
