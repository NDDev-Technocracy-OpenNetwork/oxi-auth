//! Texts a new project starts with.

use oxi_auth_core::mail::{Language, MailKind};

use super::templates::MailTemplate;

/// Every built-in kind of letter in the languages of the list that exist here: Kazakh (`kk`),
/// Russian (`ru`) and English (`en`).
///
/// They name nobody but the sender, so they fit any project. Replace what sounds wrong for yours.
/// A language that is not here is missing in the answer, and `MailTemplates::new` then names every
/// text the project has to write.
#[must_use]
pub fn starter_templates(languages: &[Language]) -> Vec<MailTemplate> {
    STARTER
        .iter()
        .filter_map(|starter| {
            let language = languages
                .iter()
                .find(|language| language.as_str() == starter.language)?;
            Some(MailTemplate {
                place: None,
                kind: starter.kind.clone(),
                language: language.clone(),
                subject: starter.subject.to_owned(),
                text: starter.text.to_owned(),
                html: starter.html.to_owned(),
            })
        })
        .collect()
}

struct Starter {
    kind: MailKind,
    language: &'static str,
    subject: &'static str,
    text: &'static str,
    html: &'static str,
}

macro_rules! starter {
    ($($kind:ident $dir:literal: $($language:literal)*;)*) => {
        &[$($(Starter {
            kind: MailKind::$kind,
            language: $language,
            subject: starter!(@file $dir, $language, ".subject.txt"),
            text: starter!(@file $dir, $language, ".txt"),
            html: starter!(@file $dir, $language, ".html"),
        },)*)*]
    };
    (@file $dir:literal, $language:literal, $end:literal) => {
        include_str!(concat!(
            "../../tests/mail/templates/", $dir, "/", $language, $end
        ))
    };
}

const STARTER: &[Starter] = starter! {
    SIGN_IN_CODE "sign_in_code": "kk" "ru" "en";
    SECOND_FACTOR_CODE "second_factor_code": "kk" "ru" "en";
    DEVICE_CODE "device_code": "kk" "ru" "en";
    ADDRESS_CODE "address_code": "kk" "ru" "en";
    MERGE_CODE "merge_code": "kk" "ru" "en";
    PASSWORD_RESET "password_reset": "kk" "ru" "en";
    INVITATION "invitation": "kk" "ru" "en";
    SECURITY_ALERT "security_alert": "kk" "ru" "en";
};
