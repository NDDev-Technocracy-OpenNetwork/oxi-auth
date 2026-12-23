//! Letters over the project's own mail server or Resend, from templates the project brings.
//!
//! DKIM is signed by the mail server, not here: the key lives in one place next to its DNS record,
//! and a server that rewrites a letter does not break the signature.

mod letters;
mod message;
mod resend;
mod sender;
mod smtp;
mod starter;
mod template_dir;
mod templates;

pub use letters::LetterCourier;
pub use resend::ResendServer;
pub use sender::{
    MailConfig, MailPreview, MailServer, MailSettings, ProjectMailSender, SenderAddress,
};
pub use smtp::{SmtpEncryption, SmtpServer};
pub use starter::starter_templates;
pub use template_dir::read_template_dir;
pub use templates::{
    MailTemplate, MailTemplates, TemplatePart, TemplateProblem, TemplateProblems, TemplateRules,
};
