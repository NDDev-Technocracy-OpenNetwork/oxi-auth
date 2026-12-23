//! Picks the sender, the server and the texts by place, then sends.

use std::collections::BTreeMap;
use std::fmt;
use std::str::FromStr;
use std::sync::Arc;

use lettre::Address;
use lettre::message::Mailbox;
use oxi_auth_core::mail::{Language, Mail, MailDelay, MailError, MailRefusal, MailSender};
use oxi_auth_core::privacy::ResidencyProfile;
use oxi_auth_core::{AuthError, AuthResult};
use uuid::Uuid;

use super::message::build_message;
use super::resend::{ResendServer, ResendTransport};
use super::smtp::{SmtpServer, SmtpTransport};
use super::templates::{MailTemplates, is_header_text};

/// Everything needed to send letters of a project and its places.
#[derive(Debug)]
pub struct MailConfig {
    pub residency: ResidencyProfile,
    pub templates: MailTemplates,
    /// Servers by a name of the project's choice. Places may share one.
    pub servers: BTreeMap<String, MailServer>,
    /// Used by places without a sender anywhere on their path. Without it they cannot send.
    pub project: Option<MailSettings>,
    pub places: BTreeMap<Uuid, MailSettings>,
}

#[derive(Debug, Clone)]
pub enum MailServer {
    Smtp(SmtpServer),
    Resend(ResendServer),
}

/// On whose behalf letters go and through which server.
#[derive(Debug, Clone)]
pub struct MailSettings {
    pub from: SenderAddress,
    /// Where answers go. Without it they go to `from`.
    pub reply_to: Option<SenderAddress>,
    /// Key in [`MailConfig::servers`].
    pub server: String,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SenderAddress {
    /// Shown to the person. Templates see it as `sender_name`.
    pub name: String,
    pub address: String,
}

/// A letter as the person would see it.
#[derive(Clone, PartialEq, Eq)]
pub struct MailPreview {
    pub from: SenderAddress,
    pub language: Language,
    pub subject: String,
    pub text: String,
    pub html: String,
}

/// A letter may carry a code, so only its language is shown.
impl fmt::Debug for MailPreview {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MailPreview")
            .field("language", &self.language)
            .finish_non_exhaustive()
    }
}

/// The mail sender of a project: templates, places, and SMTP or Resend behind them.
#[derive(Clone)]
pub struct ProjectMailSender {
    templates: Arc<MailTemplates>,
    project: Option<Route>,
    places: BTreeMap<Uuid, Route>,
}

impl fmt::Debug for ProjectMailSender {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ProjectMailSender")
            .field("templates", &self.templates)
            .field("has_project_sender", &self.project.is_some())
            .field("places", &self.places.keys())
            .finish_non_exhaustive()
    }
}

#[derive(Clone)]
struct Route {
    name: String,
    from: Mailbox,
    reply_to: Option<Mailbox>,
    transport: Transport,
}

#[derive(Clone)]
enum Transport {
    Smtp(SmtpTransport),
    Resend(ResendTransport),
}

impl ProjectMailSender {
    pub fn new(config: MailConfig) -> AuthResult<Self> {
        let transports = config
            .servers
            .into_iter()
            .map(|(name, server)| Ok((name, Transport::new(server, config.residency)?)))
            .collect::<AuthResult<BTreeMap<_, _>>>()?;
        Ok(Self {
            templates: Arc::new(config.templates),
            project: config
                .project
                .map(|settings| Route::new(settings, &transports))
                .transpose()?,
            places: config
                .places
                .into_iter()
                .map(|(place, settings)| Ok((place, Route::new(settings, &transports)?)))
                .collect::<AuthResult<_>>()?,
        })
    }

    /// What [`send`](MailSender::send) would deliver, without a mail server: for the tests of a
    /// project and for an editor of texts.
    pub fn preview(&self, mail: &Mail) -> Result<MailPreview, MailError> {
        let route = self.route(mail)?;
        let rendered = self
            .templates
            .render(mail, &route.name)
            .map_err(MailError::never)?;
        Ok(MailPreview {
            from: SenderAddress {
                name: route.name.clone(),
                address: route.from.email.to_string(),
            },
            language: rendered.language,
            subject: rendered.subject,
            text: rendered.text,
            html: rendered.html,
        })
    }

    fn route(&self, mail: &Mail) -> Result<&Route, MailError> {
        mail.place
            .deepest_first()
            .find_map(|place| self.places.get(place))
            .or(self.project.as_ref())
            .ok_or(MailError::never(MailRefusal::NoSender))
    }

    async fn deliver(&self, mail: &Mail) -> Result<(), MailError> {
        let route = self.route(mail)?;
        let raw_recipient = mail.recipient.expose();
        if !is_header_text(raw_recipient) {
            return Err(MailError::never(MailRefusal::Recipient));
        }
        let recipient = Address::from_str(raw_recipient)
            .map_err(|_| MailError::never(MailRefusal::Recipient))?;
        let rendered = self
            .templates
            .render(mail, &route.name)
            .map_err(MailError::never)?;
        let reply_to = route.reply_to.as_ref();
        match &route.transport {
            Transport::Smtp(smtp) => {
                let message = build_message(mail.id, &route.from, reply_to, &recipient, rendered)?;
                smtp.send(&message).await
            }
            Transport::Resend(resend) => {
                resend
                    .send(mail.id, &route.from, reply_to, &recipient, &rendered)
                    .await
            }
        }
    }
}

impl MailSender for ProjectMailSender {
    async fn send(&self, mail: &Mail) -> Result<(), MailError> {
        let result = self.deliver(mail).await;
        if let Err(err) = &result {
            report(mail, *err);
        }
        result
    }
}

/// The kind and the reason only: no address, subject, place or text of the server. Strict profiles
/// show neither fields nor text of ours, so every reason has its own event name.
fn report(mail: &Mail, err: MailError) {
    // An event needs its name at compile time.
    macro_rules! tell {
        (name: $name:literal, $category:literal) => {
            tracing::warn!(
                name: $name,
                target: "oxi_auth.mail",
                error_category = $category,
                kind = %mail.kind,
                error = %err,
                "mail was not sent"
            )
        };
    }
    match err {
        MailError::Later { reason, .. } => match reason {
            MailDelay::Unreachable => tell!(name: "mail_server_unreachable", "upstream"),
            MailDelay::Timeout => tell!(name: "mail_server_timeout", "timeout"),
            MailDelay::Deferred => tell!(name: "mail_deferred", "upstream"),
            MailDelay::Encryption => tell!(name: "mail_encryption_failed", "config"),
            MailDelay::Credentials => tell!(name: "mail_credentials_refused", "config"),
            MailDelay::Sender => tell!(name: "mail_sender_refused", "config"),
        },
        MailError::Never { reason, .. } => match reason {
            MailRefusal::Recipient => tell!(name: "mail_recipient_refused", "validation"),
            MailRefusal::Content => tell!(name: "mail_content_refused", "upstream"),
            MailRefusal::Template => tell!(name: "mail_template_failed", "config"),
            MailRefusal::Data => tell!(name: "mail_data_mismatch", "internal"),
            MailRefusal::Subject => tell!(name: "mail_subject_invalid", "internal"),
            MailRefusal::NoSender => tell!(name: "mail_sender_missing", "config"),
            MailRefusal::Duplicate => tell!(name: "mail_duplicate", "conflict"),
        },
    }
}

impl Transport {
    fn new(server: MailServer, residency: ResidencyProfile) -> AuthResult<Self> {
        match server {
            MailServer::Smtp(server) => Ok(Self::Smtp(SmtpTransport::new(server)?)),
            MailServer::Resend(server) => match residency {
                ResidencyProfile::None | ResidencyProfile::Gdpr => {
                    Ok(Self::Resend(ResendTransport::new(server)?))
                }
                ResidencyProfile::KzPdStrict | ResidencyProfile::RuFz152Strict => {
                    Err(AuthError::InvalidConfig(
                        "Resend keeps addresses abroad, which this residency profile forbids"
                            .to_owned(),
                    ))
                }
            },
        }
    }
}

impl Route {
    fn new(settings: MailSettings, transports: &BTreeMap<String, Transport>) -> AuthResult<Self> {
        let transport = transports.get(&settings.server).ok_or_else(|| {
            AuthError::InvalidConfig("a sender names an unknown mail server".to_owned())
        })?;
        Ok(Self {
            from: mailbox(&settings.from)?,
            reply_to: settings.reply_to.as_ref().map(mailbox).transpose()?,
            name: settings.from.name,
            transport: transport.clone(),
        })
    }
}

impl SenderAddress {
    /// The name is one line of text and the address can be written from.
    pub fn validate(&self) -> AuthResult<()> {
        mailbox(self).map(drop)
    }
}

fn mailbox(sender: &SenderAddress) -> AuthResult<Mailbox> {
    if !is_header_text(&sender.name) {
        return Err(AuthError::InvalidConfig(
            "sender name must be a single line of text".to_owned(),
        ));
    }
    // An address outside of ASCII needs a server extension that many servers do not have.
    let address = is_header_text(&sender.address)
        .then(|| Address::from_str(&sender.address).ok())
        .flatten()
        .filter(|address| AsRef::<str>::as_ref(address).is_ascii())
        .ok_or_else(|| {
            AuthError::InvalidConfig(
                "sender address must be a valid address in ASCII, with an IDN domain as xn--"
                    .to_owned(),
            )
        })?;
    Ok(Mailbox::new(Some(sender.name.clone()), address))
}
