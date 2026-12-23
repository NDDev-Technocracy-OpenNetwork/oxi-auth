//! The `mail` section of the providers file: servers, senders and template directories.
//!
//! An error names the field and never repeats its value, as everywhere in that file.

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::time::Duration;

use oxi_auth_core::mail::{Language, MailKindSpec};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::{AuthResult, SecretString};
use oxi_auth_providers::ProjectMailSender;
use oxi_auth_providers::mail::{
    MailConfig, MailServer, MailSettings, MailTemplate, MailTemplates, ResendServer, SenderAddress,
    SmtpEncryption, SmtpServer, TemplateRules, read_template_dir,
};
use serde::Deserialize;
use uuid::Uuid;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MailFileSchema {
    /// All languages of the project. The first one is for people whose own is not among them.
    languages: Vec<Language>,
    /// `<kind>/<language>.subject.txt`, `.txt` and `.html` for every kind and language.
    templates_dir: PathBuf,
    /// Show the code in the subject, and so on a locked phone.
    #[serde(default)]
    code_in_subject: bool,
    servers: Vec<ServerEntry>,
    /// Sender for places without their own.
    #[serde(default)]
    sender: Option<SenderEntry>,
    #[serde(default)]
    places: Vec<PlaceEntry>,
}

/// A server with a name of the project's choice, over SMTP or at Resend.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ServerEntry {
    name: String,
    smtp: Option<SmtpEntry>,
    resend: Option<ResendEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SmtpEntry {
    host: String,
    port: u16,
    encryption: EncryptionEntry,
    hello_name: String,
    username: String,
    password: SecretString,
    #[serde(default)]
    trusted_ca_file: Option<PathBuf>,
    #[serde(default = "default_timeout_secs")]
    timeout_secs: u64,
    #[serde(default = "default_max_concurrent")]
    max_concurrent: usize,
    #[serde(default)]
    allow_legacy_tls12: bool,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ResendEntry {
    endpoint: String,
    api_key: SecretString,
}

#[derive(Clone, Copy, Deserialize)]
#[serde(rename_all = "snake_case")]
enum EncryptionEntry {
    Tls,
    Starttls,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SenderEntry {
    server: String,
    name: String,
    address: String,
    #[serde(default)]
    reply_to: Option<AddressEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AddressEntry {
    name: String,
    address: String,
}

/// Everything but the id is optional: what is missing comes from the place above or the project.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PlaceEntry {
    place_id: Uuid,
    #[serde(default)]
    sender: Option<SenderEntry>,
    #[serde(default)]
    language: Option<Language>,
    #[serde(default)]
    templates_dir: Option<PathBuf>,
}

const fn default_timeout_secs() -> u64 {
    15
}

const fn default_max_concurrent() -> usize {
    4
}

/// Reports the mistakes a first letter would otherwise run into: templates, senders, servers and
/// residency.
pub fn build_sender(
    file: MailFileSchema,
    residency: ResidencyProfile,
) -> Result<ProjectMailSender, String> {
    if file.servers.is_empty() {
        return Err("mail.servers: there is no server".to_owned());
    }
    let mut servers = BTreeMap::new();
    for (index, entry) in file.servers.into_iter().enumerate() {
        let field = format!("mail.servers[{index}]");
        let name = entry.name.clone();
        if servers.insert(name, entry.load(&field)?).is_some() {
            return Err(format!("{field}.name: another server has the same name"));
        }
    }
    let settings = |entry: SenderEntry, field: &str| entry.load(field, &servers);
    let project = file
        .sender
        .map(|sender| settings(sender, "mail.sender"))
        .transpose()?;

    let mut templates = read_templates(&file.templates_dir, None, "mail.templates_dir")?;
    let mut place_languages = BTreeMap::new();
    let mut places = BTreeMap::new();
    let mut seen = BTreeSet::new();
    for (index, entry) in file.places.into_iter().enumerate() {
        let field = format!("mail.places[{index}]");
        if !seen.insert(entry.place_id) {
            return Err(format!("{field}.place_id: the place is listed twice"));
        }
        if let Some(dir) = &entry.templates_dir {
            let field = format!("{field}.templates_dir");
            templates.extend(read_templates(dir, Some(entry.place_id), &field)?);
        }
        if let Some(language) = entry.language {
            place_languages.insert(entry.place_id, language);
        }
        if let Some(sender) = entry.sender {
            let sender = settings(sender, &format!("{field}.sender"))?;
            places.insert(entry.place_id, sender);
        }
    }
    let rules = TemplateRules {
        languages: file.languages,
        kinds: MailKindSpec::built_in(),
        secret_in_subject: file.code_in_subject,
    };
    let templates = MailTemplates::new(rules, place_languages, &templates)
        .map_err(|e| format!("mail.languages, mail.templates_dir, mail.places: {e}"))?;
    ProjectMailSender::new(MailConfig {
        residency,
        templates,
        servers,
        project,
        places,
    })
    .map_err(|e| format!("mail.servers: {e}"))
}

fn read_templates(
    dir: &Path,
    place: Option<Uuid>,
    field: &str,
) -> Result<Vec<MailTemplate>, String> {
    read_template_dir(dir, place).map_err(|e| format!("{field}: {e}"))
}

impl ServerEntry {
    fn load(self, field: &str) -> Result<MailServer, String> {
        match (self.smtp, self.resend) {
            (Some(smtp), None) => smtp.load(&format!("{field}.smtp")).map(MailServer::Smtp),
            (None, Some(resend)) => {
                let field = format!("{field}.resend");
                let server = ResendServer {
                    endpoint: resend.endpoint,
                    api_key: resend.api_key,
                };
                named(server.validate(), &field, &["endpoint", "api_key"])?;
                Ok(MailServer::Resend(server))
            }
            _ => Err(format!("{field}: give either `smtp` or `resend`")),
        }
    }
}

impl SmtpEntry {
    fn load(self, field: &str) -> Result<SmtpServer, String> {
        let trusted_ca_pem = self
            .trusted_ca_file
            .map(|path| {
                std::fs::read_to_string(&path)
                    .map_err(|e| format!("{field}.trusted_ca_file cannot be read: {e}"))
            })
            .transpose()?;
        let server = SmtpServer {
            host: self.host,
            port: self.port,
            encryption: match self.encryption {
                EncryptionEntry::Tls => SmtpEncryption::Tls,
                EncryptionEntry::Starttls => SmtpEncryption::StartTls,
            },
            hello_name: self.hello_name,
            username: self.username,
            password: self.password,
            trusted_ca_pem,
            timeout: Duration::from_secs(self.timeout_secs),
            max_concurrent: self.max_concurrent,
            allow_legacy_tls12: self.allow_legacy_tls12,
        };
        named(
            server.validate(),
            field,
            &[
                "host",
                "hello_name",
                "username",
                "password",
                "timeout_secs",
                "max_concurrent",
            ],
        )?;
        Ok(server)
    }
}

impl SenderEntry {
    fn load(
        self,
        field: &str,
        servers: &BTreeMap<String, MailServer>,
    ) -> Result<MailSettings, String> {
        if !servers.contains_key(&self.server) {
            let names: Vec<String> = (0..servers.len())
                .map(|index| format!("mail.servers[{index}].name"))
                .collect();
            return Err(format!(
                "{field}.server: no server has this name, compare it with {}",
                names.join(", ")
            ));
        }
        let from = SenderAddress {
            name: self.name,
            address: self.address,
        };
        named(from.validate(), field, &["name", "address"])?;
        let reply_to = self.reply_to.map(|entry| SenderAddress {
            name: entry.name,
            address: entry.address,
        });
        if let Some(reply_to) = &reply_to {
            let field = format!("{field}.reply_to");
            named(reply_to.validate(), &field, &["name", "address"])?;
        }
        Ok(MailSettings {
            from,
            reply_to,
            server: self.server,
        })
    }
}

/// Put the fields a check has looked at in front of its message.
fn named(checked: AuthResult<()>, field: &str, looked_at: &[&str]) -> Result<(), String> {
    checked.map_err(|e| {
        let fields: Vec<String> = looked_at
            .iter()
            .map(|name| format!("{field}.{name}"))
            .collect();
        format!("{}: {e}", fields.join(", "))
    })
}

/// Every field of the section but `trusted_ca_file`, for the common check of configuration errors.
#[cfg(test)]
pub fn complete_section() -> serde_json::Value {
    let templates = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../crates/oxi-auth-providers/tests/mail/templates"
    );
    let address = serde_json::json!({ "name": "Help", "address": "help@example.com" });
    let sender = |server: &str| {
        serde_json::json!({
            "server": server,
            "name": "Acme",
            "address": "no-reply@example.com",
            "reply_to": address
        })
    };
    serde_json::json!({
        "languages": ["kk", "ru", "en"],
        "templates_dir": templates,
        "code_in_subject": false,
        "servers": [
            {
                "name": "own",
                "smtp": {
                    "host": "mail.example.com",
                    "port": 465,
                    "encryption": "tls",
                    "hello_name": "auth.example.com",
                    "username": "acme",
                    "password": "password",
                    "timeout_secs": 15,
                    "max_concurrent": 4
                }
            },
            {
                "name": "resend",
                "resend": { "endpoint": "https://mail.example", "api_key": "key" }
            }
        ],
        "sender": sender("own"),
        "places": [{
            "place_id": "00000000-0000-0000-0000-000000000001",
            "sender": sender("resend"),
            "language": "ru",
            "templates_dir": templates
        }]
    })
}

#[cfg(test)]
mod tests {
    use serde_json::{Value, json};

    use super::*;

    fn templates_dir() -> String {
        let root = env!("CARGO_MANIFEST_DIR");
        format!("{root}/../../crates/oxi-auth-providers/tests/mail/templates")
    }

    fn smtp() -> Value {
        json!({
            "host": "mail.one.example",
            "port": 465,
            "encryption": "tls",
            "hello_name": "auth.one.example",
            "username": "acme",
            "password": "acme-mail-password"
        })
    }

    fn file(server: Value) -> Value {
        json!({
            "languages": ["kk", "ru", "en"],
            "templates_dir": templates_dir(),
            "servers": [server],
            "sender": {
                "server": "main",
                "name": crate::test_text::get("project"),
                "address": "no-reply@one.example",
                "reply_to": { "name": crate::test_text::get("reply_name"), "address": "help@one.example" }
            },
            "places": [{
                "place_id": Uuid::from_u128(1),
                "language": "ru",
                "sender": { "server": "main", "name": crate::test_text::get("venue"), "address": "hello@two.example" }
            }]
        })
    }

    fn over_smtp(smtp: Value) -> Value {
        file(json!({ "name": "main", "smtp": smtp }))
    }

    fn build(file: Value, residency: ResidencyProfile) -> Result<ProjectMailSender, String> {
        let file = serde_json::from_value(file).map_err(|e| e.to_string())?;
        build_sender(file, residency)
    }

    #[test]
    fn a_complete_section_is_accepted() {
        build(over_smtp(smtp()), ResidencyProfile::KzPdStrict).unwrap();
    }

    #[test]
    fn there_is_no_way_to_ask_for_mail_in_the_clear() {
        for mode in ["opportunistic", "none", "plain", ""] {
            let mut server = smtp();
            server["encryption"] = json!(mode);
            let err = build(over_smtp(server), ResidencyProfile::None).unwrap_err();
            assert!(err.contains("unknown variant"), "{mode}: {err}");
        }
        let mut server = smtp();
        server.as_object_mut().unwrap().remove("encryption");
        assert!(build(over_smtp(server), ResidencyProfile::None).is_err());
    }

    #[test]
    fn resend_does_not_start_where_data_must_stay_in_the_country() {
        let resend = || {
            file(json!({
                "name": "main",
                "resend": {
                    "endpoint": "https://api.resend.com/emails",
                    "api_key": "re_test_key"
                }
            }))
        };
        build(resend(), ResidencyProfile::Gdpr).unwrap();
        for residency in [
            ResidencyProfile::KzPdStrict,
            ResidencyProfile::RuFz152Strict,
        ] {
            assert!(build(resend(), residency).unwrap_err().contains("Resend"));
        }
    }

    #[test]
    fn mistakes_stop_the_start() {
        let mistakes: [(&str, Value, &str); 6] = [
            (
                "languages",
                json!(["kk", "ru", "en", "de"]),
                "sign_in_code/de: is missing",
            ),
            ("languages", json!([]), "no language"),
            ("templates_dir", json!("/nonexistent"), "cannot be read"),
            (
                "servers",
                json!([{ "name": "main" }]),
                "mail.servers[0]: give either",
            ),
            ("servers", json!([]), "mail.servers: there is no server"),
            ("sender_name", json!("x"), "unknown field"),
        ];
        for (key, value, wanted) in mistakes {
            let mut file = over_smtp(smtp());
            file[key] = value;
            let err = build(file, ResidencyProfile::None).unwrap_err();
            assert!(err.contains(wanted), "{key}: {err}");
        }
        let mut twice = over_smtp(smtp());
        let place = twice["places"][0].clone();
        twice["places"].as_array_mut().unwrap().push(place);
        let err = build(twice, ResidencyProfile::None).unwrap_err();
        assert!(err.contains("listed twice"), "{err}");
    }
}
