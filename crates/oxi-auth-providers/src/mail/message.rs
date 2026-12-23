//! Builds the letter itself. Names and subjects outside of ASCII are encoded by `lettre`.

use std::time::SystemTime;

use lettre::message::header::{HeaderName, HeaderValue};
use lettre::message::{Mailbox, MultiPart};
use lettre::{Address, Message};
use oxi_auth_core::mail::{MailError, MailRefusal};
use uuid::Uuid;

use super::templates::RenderedMail;

/// Headers every letter carries besides the usual ones.
///
/// `Auto-Submitted` (RFC 3834) and the Exchange header keep vacation replies away. There is no
/// `Precedence: bulk` or `List-Unsubscribe`: these letters are answers to what a person did, and
/// marking them as a mailing brings them closer to the spam folder.
pub(super) fn service_headers(mail: &RenderedMail) -> [(&'static str, &str); 3] {
    [
        ("Auto-Submitted", "auto-generated"),
        ("X-Auto-Response-Suppress", "All"),
        ("Content-Language", mail.language.as_str()),
    ]
}

pub(super) fn build_message(
    id: Uuid,
    from: &Mailbox,
    reply_to: Option<&Mailbox>,
    recipient: &Address,
    mail: RenderedMail,
) -> Result<Message, MailError> {
    let mut builder = Message::builder()
        .from(from.clone())
        .to(Mailbox::new(None, recipient.clone()))
        .subject(mail.subject.as_str())
        .date(SystemTime::now())
        .message_id(Some(format!("<{id}@{}>", from.email.domain())));
    if let Some(reply_to) = reply_to {
        builder = builder.reply_to(reply_to.clone());
    }
    for (name, value) in service_headers(&mail) {
        builder = builder.raw_header(HeaderValue::new(
            HeaderName::new_from_ascii_str(name),
            value.to_owned(),
        ));
    }
    builder
        .multipart(MultiPart::alternative_plain_html(mail.text, mail.html))
        .map_err(|_| MailError::never(MailRefusal::Content))
}
