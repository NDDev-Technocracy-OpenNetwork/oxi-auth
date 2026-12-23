//! Letters that warn a person about a change of their account.
//!
//! A letter is written down in the transaction of the change and sent afterwards, so neither can be
//! there without the other. It says what happened, when and where, and names the site to go to. It
//! has no link that changes anything: a stranger who reads the mail must gain nothing by it.

use std::fmt;

use chrono::{DateTime, FixedOffset, TimeDelta, Utc};
use uuid::Uuid;

use crate::contact::{ContactKind, Email};
use crate::mail::{Language, Mail, MailData, MailKind, MailPlace, MailRecipient};

/// A warning about something older would only frighten.
pub const LETTER_LIFETIME: TimeDelta = TimeDelta::hours(24);
/// While one copy of the server sends letters, the others leave them alone for this long. It has to
/// stop before that, or the same letter goes twice.
pub const LETTER_LEASE: TimeDelta = TimeDelta::minutes(5);
const LONGEST_PAUSE_MINUTES: i64 = 60;

/// What a person is warned about.
#[non_exhaustive]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SecurityEvent {
    PasswordChanged,
    /// Somebody has signed in from a device the person has not used before.
    NewDevice,
    /// Too many failures: devices the person has not used before are locked out.
    UnknownDevicesClosed,
    AddressAdded,
    AddressRemoved,
    AddressLeaving,
    PhoneAdded,
    PhoneRemoved,
    PhoneLeaving,
    AccountLinked,
    AccountUnlinked,
    AccountLeaving,
    SecondFactorAdded,
    SecondFactorRemoved,
}

impl SecurityEvent {
    pub const ALL: &[Self] = &[
        Self::PasswordChanged,
        Self::NewDevice,
        Self::UnknownDevicesClosed,
        Self::AddressAdded,
        Self::AddressRemoved,
        Self::AddressLeaving,
        Self::PhoneAdded,
        Self::PhoneRemoved,
        Self::PhoneLeaving,
        Self::AccountLinked,
        Self::AccountUnlinked,
        Self::AccountLeaving,
        Self::SecondFactorAdded,
        Self::SecondFactorRemoved,
    ];

    /// Machine-readable template codes matching [`Self::ALL`].
    pub const ALL_CODES: &[&str] = &[
        Self::PasswordChanged.as_str(),
        Self::NewDevice.as_str(),
        Self::UnknownDevicesClosed.as_str(),
        Self::AddressAdded.as_str(),
        Self::AddressRemoved.as_str(),
        Self::AddressLeaving.as_str(),
        Self::PhoneAdded.as_str(),
        Self::PhoneRemoved.as_str(),
        Self::PhoneLeaving.as_str(),
        Self::AccountLinked.as_str(),
        Self::AccountUnlinked.as_str(),
        Self::AccountLeaving.as_str(),
        Self::SecondFactorAdded.as_str(),
        Self::SecondFactorRemoved.as_str(),
    ];

    /// The word of the store and of the templates.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::PasswordChanged => "password_changed",
            Self::NewDevice => "new_device",
            Self::UnknownDevicesClosed => "unknown_devices_closed",
            Self::AddressAdded => "address_added",
            Self::AddressRemoved => "address_removed",
            Self::AddressLeaving => "address_leaving",
            Self::PhoneAdded => "phone_added",
            Self::PhoneRemoved => "phone_removed",
            Self::PhoneLeaving => "phone_leaving",
            Self::AccountLinked => "account_linked",
            Self::AccountUnlinked => "account_unlinked",
            Self::AccountLeaving => "account_leaving",
            Self::SecondFactorAdded => "second_factor_added",
            Self::SecondFactorRemoved => "second_factor_removed",
        }
    }

    pub const fn contact_added(kind: ContactKind) -> Self {
        match kind {
            ContactKind::Email => Self::AddressAdded,
            ContactKind::Phone => Self::PhoneAdded,
        }
    }

    pub const fn contact_removed(kind: ContactKind) -> Self {
        match kind {
            ContactKind::Email => Self::AddressRemoved,
            ContactKind::Phone => Self::PhoneRemoved,
        }
    }

    pub const fn contact_leaving(kind: ContactKind) -> Self {
        match kind {
            ContactKind::Email => Self::AddressLeaving,
            ContactKind::Phone => Self::PhoneLeaving,
        }
    }

    /// `None` for a word of a newer version.
    pub fn from_code(code: &str) -> Option<Self> {
        Self::ALL
            .iter()
            .copied()
            .find(|event| event.as_str() == code)
    }
}

/// When and where a person or somebody in their place changes something.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Occasion {
    pub at: DateTime<Utc>,
    /// Organization and place whose name the letter comes in. Without them the project writes.
    pub place: Option<(Uuid, Uuid)>,
    /// Address of the site, `https://host`, for the person to go to. It comes from the settings of
    /// the server and never from a request.
    pub site: Option<String>,
    pub device: Option<DeviceName>,
}

impl Occasion {
    /// A change nobody made over a site: by a command of the server or in a transaction of the
    /// project.
    pub const fn at(at: DateTime<Utc>) -> Self {
        Self {
            at,
            place: None,
            site: None,
            device: None,
        }
    }

    #[must_use]
    pub const fn of_place(mut self, tenant_id: Uuid, place_id: Uuid) -> Self {
        self.place = Some((tenant_id, place_id));
        self
    }

    #[must_use]
    pub fn on_site(mut self, origin: impl Into<String>) -> Self {
        self.site = Some(origin.into());
        self
    }

    #[must_use]
    pub fn from_device(mut self, device: DeviceName) -> Self {
        self.device = Some(device);
        self
    }
}

/// Browser and system of a device in words of our own.
///
/// `User-Agent` is written by whoever sends the request. If its text went into the letter, a thief
/// would write to the owner in our name.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceName(String);

impl DeviceName {
    /// Of a device that says nothing we know. Templates translate this word.
    pub const UNKNOWN: &str = "unknown";

    pub fn from_user_agent(user_agent: &str) -> Self {
        // The order matters: every browser also calls itself by the names below its own.
        const BROWSERS: [(&str, &str); 9] = [
            ("Edg", "Edge"),
            ("OPR/", "Opera"),
            ("YaBrowser/", "Yandex Browser"),
            ("SamsungBrowser/", "Samsung Internet"),
            ("Firefox/", "Firefox"),
            ("FxiOS/", "Firefox"),
            ("CriOS/", "Chrome"),
            ("Chrome/", "Chrome"),
            ("Safari/", "Safari"),
        ];
        const SYSTEMS: [(&str, &str); 8] = [
            ("iPhone", "iPhone"),
            ("iPad", "iPad"),
            ("Android", "Android"),
            ("Windows", "Windows"),
            ("CrOS", "ChromeOS"),
            ("Mac OS X", "macOS"),
            ("Macintosh", "macOS"),
            ("Linux", "Linux"),
        ];
        let find = |words: &[(&str, &'static str)]| {
            words
                .iter()
                .find(|(mark, _)| user_agent.contains(mark))
                .map(|(_, name)| *name)
        };
        Self(match (find(&BROWSERS), find(&SYSTEMS)) {
            (Some(browser), Some(system)) => format!("{browser}, {system}"),
            (Some(name), None) | (None, Some(name)) => name.to_owned(),
            (None, None) => Self::UNKNOWN.to_owned(),
        })
    }

    /// Takes a name back from the store, where only [`Self::from_user_agent`] puts it.
    pub const fn from_stored(name: String) -> Self {
        Self(name)
    }

    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// `None` when nothing in the `User-Agent` matched a known browser or system.
    pub fn known(&self) -> Option<&str> {
        (self.0 != Self::UNKNOWN).then_some(self.0.as_str())
    }
}

/// A letter that is due.
#[derive(Clone, PartialEq, Eq)]
pub struct SecurityLetter {
    /// The same in every attempt, so that a mail server can drop a repeated one.
    pub id: Uuid,
    pub person_id: Uuid,
    pub recipient: Email,
    /// Of the person.
    pub locale: Option<String>,
    pub event: SecurityEvent,
    /// The address without its middle, or the name of the external account.
    pub detail: Option<String>,
    pub at: DateTime<Utc>,
    /// When a scheduled removal will take effect, for `*_leaving` events.
    pub until: Option<DateTime<Utc>>,
    pub site: Option<String>,
    pub device: Option<DeviceName>,
    /// The place that writes and everything above it, the root first. Empty for the project.
    pub place: Vec<Uuid>,
    pub failures: u32,
}

impl fmt::Debug for SecurityLetter {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SecurityLetter")
            .field("id", &self.id)
            .field("event", &self.event)
            .field("failures", &self.failures)
            .finish_non_exhaustive()
    }
}

impl SecurityLetter {
    /// When to try again after one more failure: in 1, 2, 4 minutes and so on up to an hour.
    pub fn next_try(&self, now: DateTime<Utc>) -> DateTime<Utc> {
        let minutes = 1_i64
            .checked_shl(self.failures)
            .filter(|minutes| *minutes > 0)
            .unwrap_or(LONGEST_PAUSE_MINUTES)
            .min(LONGEST_PAUSE_MINUTES);
        now.checked_add_signed(TimeDelta::minutes(minutes))
            .unwrap_or(DateTime::<Utc>::MAX_UTC)
    }

    /// `offset` of the people who read the letter, at the moment it tells about: a time that is
    /// hours off would look like somebody else's sign-in.
    pub fn mail(&self, offset: FixedOffset) -> Mail {
        let mut data = MailData::new()
            .text("event", self.event.as_str())
            .text("time", local_time(self.at, offset));
        let until = self.until.map(|until| local_time(until, offset));
        let optional = [
            ("detail", self.detail.as_deref()),
            ("until", until.as_deref()),
            ("device", self.device.as_ref().map(DeviceName::as_str)),
            ("site", self.site.as_deref()),
        ];
        for (name, value) in optional {
            if let Some(value) = value {
                data = data.text(name, value);
            }
        }
        let mut place = self.place.iter().copied();
        // Nobody has settings for the nil id, so the project writes.
        let root = MailPlace::root(place.next().unwrap_or_default());
        Mail {
            id: self.id,
            place: place.fold(root, MailPlace::child),
            language: self
                .locale
                .as_deref()
                .and_then(|locale| locale.parse::<Language>().ok()),
            kind: MailKind::SECURITY_ALERT,
            recipient: MailRecipient::from_verified(self.recipient.key()),
            data,
        }
    }
}

/// `2026-12-22 22:45 (UTC+5)`.
fn local_time(at: DateTime<Utc>, offset: FixedOffset) -> String {
    let minutes = offset.local_minus_utc() / 60;
    let sign = if minutes < 0 { '-' } else { '+' };
    let zone = match (minutes.abs() / 60, minutes.abs() % 60) {
        (0, 0) => "UTC".to_owned(),
        (hours, 0) => format!("UTC{sign}{hours}"),
        (hours, minutes) => format!("UTC{sign}{hours}:{minutes:02}"),
    };
    let local = at.with_timezone(&offset).format("%Y-%m-%d %H:%M");
    format!("{local} ({zone})")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_device_is_named_only_in_our_words() {
        for (text, expected) in [
            (
                "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) \
                 Chrome/161.0.0.0 Safari/537.36",
                "Chrome, Windows",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) Chrome/161.0.0.0 Safari/537.36 Edg/161.0.0.0",
                "Edge, Windows",
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) Chrome/160.0 YaBrowser/26.12 Safari/537.36",
                "Yandex Browser, Windows",
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 20_1 like Mac OS X) Version/20.1 Mobile \
                 Safari/604.1",
                "Safari, iPhone",
            ),
            (
                "Mozilla/5.0 (Linux; Android 17) SamsungBrowser/30.0 Chrome/150.0 Safari/537.36",
                "Samsung Internet, Android",
            ),
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:145.0) Firefox/145.0",
                "Firefox, Linux",
            ),
            ("Your account is stolen, call +7 701 Windows", "Windows"),
            ("Your account is stolen, call +7 701", "unknown"),
        ] {
            assert_eq!(DeviceName::from_user_agent(text).as_str(), expected);
        }
        assert_eq!(
            DeviceName::from_user_agent("Mozilla/5.0 (Macintosh) CriOS/140.0").known(),
            Some("Chrome, macOS")
        );
        assert_eq!(
            DeviceName::from_user_agent("Your account is stolen, call +7 701").known(),
            None
        );
    }

    #[test]
    fn pauses_grow_to_an_hour() {
        let now = DateTime::from_timestamp(0, 0).unwrap();
        let pause = |failures| {
            let letter = SecurityLetter {
                id: Uuid::nil(),
                person_id: Uuid::nil(),
                recipient: Email::parse("a@example.org").unwrap(),
                locale: None,
                event: SecurityEvent::NewDevice,
                detail: None,
                at: now,
                until: None,
                site: None,
                device: None,
                place: Vec::new(),
                failures,
            };
            (letter.next_try(now) - now).num_minutes()
        };
        let pauses: Vec<i64> = (0..=7).map(pause).collect();
        assert_eq!(pauses, [1, 2, 4, 8, 16, 32, 60, 60]);
        assert_eq!((pause(62), pause(63), pause(u32::MAX)), (60, 60, 60));
    }

    #[test]
    fn the_time_is_the_one_on_the_clock_of_the_reader() {
        let at = DateTime::from_timestamp(1_797_961_500, 0).unwrap();
        for (seconds, expected) in [
            (0, "2026-12-22 17:45 (UTC)"),
            (5 * 3600, "2026-12-22 22:45 (UTC+5)"),
            (7 * 3600, "2026-12-23 00:45 (UTC+7)"),
            (5 * 3600 + 1800, "2026-12-22 23:15 (UTC+5:30)"),
            (-9 * 3600 - 1800, "2026-12-22 08:15 (UTC-9:30)"),
        ] {
            let offset = FixedOffset::east_opt(seconds).unwrap();
            assert_eq!(local_time(at, offset), expected);
        }
    }

    #[test]
    fn every_event_has_a_word() {
        for (&event, &code) in SecurityEvent::ALL.iter().zip(SecurityEvent::ALL_CODES) {
            assert_eq!(event.as_str(), code);
            assert_eq!(SecurityEvent::from_code(event.as_str()), Some(event));
        }
        assert_eq!(SecurityEvent::ALL.len(), SecurityEvent::ALL_CODES.len());
        assert_eq!(SecurityEvent::from_code("of a newer version"), None);
    }
}
