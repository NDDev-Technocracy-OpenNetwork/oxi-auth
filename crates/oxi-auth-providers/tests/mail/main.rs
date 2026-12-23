//! Letters end to end: templates, a real mail server in a container, and Resend as an outer edge.

#[path = "../../../../tests/i18n/mod.rs"]
mod test_text;

mod delivery;
mod failures;
mod log;
mod mailpit;
mod refusals;
mod resend;
mod setup;
mod templates;
