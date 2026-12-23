//! What a person has proved.

use std::collections::BTreeSet;
use std::fmt;

/// One way to prove who somebody is, as it is written in a session.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Proof {
    Password,
    /// A code from a letter to an address the person has proved.
    EmailCode,
    /// A code from a voice call or SMS to a phone number the person has proved.
    PhoneCode,
    /// An account at an external provider, such as `apple`.
    External(String),
    /// How the person named themself in a way of the project, such as the number of a member card.
    /// It is printed on the card, so it proves nothing. It stands here for the session and the
    /// journal.
    Own(String),
    /// A code from an application.
    Totp,
    RecoveryCode,
    Passkey,
    /// The PIN of the screen. It confirms what a project allows it to, and never signs in.
    ScreenPin,
}

impl Proof {
    /// Read a stored proof. One this version does not know proves nothing.
    pub fn parse(text: &str) -> Option<Self> {
        Some(match text {
            "pwd" => Self::Password,
            "email_code" => Self::EmailCode,
            "phone_code" => Self::PhoneCode,
            "totp" => Self::Totp,
            "recovery_code" => Self::RecoveryCode,
            "passkey" => Self::Passkey,
            "screen_pin" => Self::ScreenPin,
            _ => match text.split_once(':')? {
                ("oauth", provider) if !provider.is_empty() => Self::External(provider.to_owned()),
                ("own", way) if !way.is_empty() => Self::Own(way.to_owned()),
                _ => return None,
            },
        })
    }
}

impl fmt::Display for Proof {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Password => f.write_str("pwd"),
            Self::EmailCode => f.write_str("email_code"),
            Self::PhoneCode => f.write_str("phone_code"),
            Self::External(provider) => write!(f, "oauth:{provider}"),
            Self::Own(way) => write!(f, "own:{way}"),
            Self::Totp => f.write_str("totp"),
            Self::RecoveryCode => f.write_str("recovery_code"),
            Self::Passkey => f.write_str("passkey"),
            Self::ScreenPin => f.write_str("screen_pin"),
        }
    }
}

/// Everything proved in one sign-in. The order does not matter, and nothing counts twice.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Proofs(BTreeSet<Proof>);

impl Proofs {
    pub fn of(proof: Proof) -> Self {
        Self(BTreeSet::from([proof]))
    }

    #[must_use]
    pub fn and(mut self, proof: Proof) -> Self {
        self.0.insert(proof);
        self
    }

    /// Read what a session or an unfinished sign-in holds.
    pub fn parse<'a>(texts: impl IntoIterator<Item = &'a str>) -> Self {
        Self(texts.into_iter().filter_map(Proof::parse).collect())
    }

    pub fn contains(&self, proof: &Proof) -> bool {
        self.0.contains(proof)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Proof> {
        self.0.iter()
    }

    pub(super) fn has_external(&self) -> bool {
        self.iter().any(|proof| matches!(proof, Proof::External(_)))
    }

    /// A passkey, a code from an application, or what stands in for it.
    pub(super) fn has_strong(&self) -> bool {
        [Proof::Passkey, Proof::Totp, Proof::RecoveryCode]
            .iter()
            .any(|proof| self.contains(proof))
    }
}

impl FromIterator<Proof> for Proofs {
    fn from_iter<T: IntoIterator<Item = Proof>>(proofs: T) -> Self {
        Self(proofs.into_iter().collect())
    }
}
