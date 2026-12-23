use std::fmt::Write;
use std::sync::{Arc, Mutex};

use oxi_auth_core::mail::{MailRecipient, MailSender};
use tracing::field::{Field, Visit};
use tracing::span::{Attributes, Id, Record};
use tracing::{Event, Metadata, Subscriber};

use crate::mailpit::{Encryption, Mailpit, PASSWORD};
use crate::setup::{CODE, READER, code_mail, sender};

/// Writes down everything any library says, at every level.
#[derive(Clone, Default)]
struct Everything(Arc<Mutex<String>>);

impl Visit for Everything {
    fn record_debug(&mut self, field: &Field, value: &dyn std::fmt::Debug) {
        writeln!(self.0.lock().unwrap(), "{field}={value:?}").unwrap();
    }
}

impl Subscriber for Everything {
    fn enabled(&self, _: &Metadata<'_>) -> bool {
        true
    }
    fn new_span(&self, span: &Attributes<'_>) -> Id {
        span.record(&mut self.clone());
        Id::from_u64(1)
    }
    fn record(&self, _: &Id, values: &Record<'_>) {
        values.record(&mut self.clone());
    }
    fn record_follows_from(&self, _: &Id, _: &Id) {}
    fn event(&self, event: &Event<'_>) {
        writeln!(self.0.lock().unwrap(), "event={}", event.metadata().name()).unwrap();
        event.record(&mut self.clone());
    }
    fn enter(&self, _: &Id) {}
    fn exit(&self, _: &Id) {}
}

#[tokio::test]
async fn the_log_has_the_reason_and_nothing_personal() {
    let server = Mailpit::start(Encryption::StartTls).await;
    let sender = sender(server.settings());
    let log = Everything::default();
    // While `tracing` knows a single subscriber, it asks the current thread whether an event is
    // wanted and remembers the answer for the whole process. Another test then switches our event
    // off. A second live subscriber makes it ask all of them.
    let _second = tracing::Dispatch::new(log.clone());
    let guard = tracing::subscriber::set_default(log.clone());

    sender.send(&code_mail("ru")).await.unwrap();
    server.refuse("Recipient", 550).await;
    sender.send(&code_mail("ru")).await.unwrap_err();
    let mut broken = code_mail("ru");
    broken.recipient = MailRecipient::from_verified(format!("{READER}\r\nBcc: x@evil.example"));
    sender.send(&broken).await.unwrap_err();
    drop(guard);

    let log = log.0.lock().unwrap();
    assert!(
        log.contains("mail is undeliverable: recipient (status 550)"),
        "{log}"
    );
    assert!(log.contains("sign_in_code"), "{log}");
    assert_eq!(
        log.matches("event=mail_recipient_refused").count(),
        2,
        "{log}"
    );
    for hidden in [
        READER,
        "aigul",
        "evil",
        CODE,
        crate::test_text::get("private_log_label"),
        PASSWORD,
        "Chaos",
    ] {
        assert!(!log.contains(hidden), "{hidden} is in the log: {log}");
    }
}
