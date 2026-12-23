//! Letters of the rental: its own words, its own mail server, and a sender for each branch.

use std::collections::BTreeMap;

use oxi_auth_core::AuthResult;
use oxi_auth_core::mail::{Language, MailKind, MailKindSpec};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{
    MailConfig, MailServer, MailSettings, MailTemplates, SenderAddress, TemplateRules,
    starter_templates,
};
use uuid::Uuid;

/// `branches` write under their own name. Everybody else hears from the company.
///
/// The module checks every text here: a letter without its code, or with an unknown variable, stops
/// the start of the application.
pub fn sender(
    server: MailServer,
    company: SenderAddress,
    branches: BTreeMap<Uuid, SenderAddress>,
) -> AuthResult<ProjectMailSender> {
    let languages: Vec<Language> = vec!["kk".parse()?, "ru".parse()?, "en".parse()?];
    let mut letters = starter_templates(&languages);
    // The texts of the module fit any project. The rental replaces what it wants to say itself.
    for letter in &mut letters {
        if letter.kind == MailKind::ADDRESS_CODE && letter.language.as_str() == "en" {
            letter.subject = "Welcome to {{ sender_name }}".to_owned();
        }
    }
    let rules = TemplateRules {
        languages,
        kinds: MailKindSpec::built_in(),
        secret_in_subject: false,
    };
    let settings = |from| MailSettings {
        from,
        reply_to: None,
        server: "main".to_owned(),
    };
    ProjectMailSender::new(MailConfig {
        residency: ResidencyProfile::KzPdStrict,
        templates: MailTemplates::new(rules, BTreeMap::new(), &letters)?,
        servers: BTreeMap::from([("main".to_owned(), server)]),
        project: Some(settings(company)),
        places: branches
            .into_iter()
            .map(|(branch, from)| (branch, settings(from)))
            .collect(),
    })
}
