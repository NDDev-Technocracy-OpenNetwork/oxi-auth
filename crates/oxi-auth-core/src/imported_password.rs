//! Password hashes brought over from an older project.
//!
//! A project keeps the hashes of its people when it moves to this module. [`mark_imported_hash`]
//! accepts such a hash and marks it with [`IMPORTED_PREFIX`]. The mark says that the hash was made
//! elsewhere: before hashing, this module brings a password to one Unicode form, and the older
//! projects did not. Parameters cannot tell that, because some projects used the same ones.
//!
//! The first sign-in replaces an imported hash with an own one, and the mark goes away.

use argon2::password_hash::{PasswordHash, PasswordVerifier as _};
use argon2::{Algorithm, Argon2, Params, Version};

use crate::password::MAX_PHC_BYTES;

/// Stands in the database before a hash that another project made.
pub const IMPORTED_PREFIX: &str = "imported:";
/// Memory of one check of an imported Argon2id hash: 64 MiB.
pub const MAX_IMPORTED_MEMORY_KIB: u32 = 65_536;
/// Lanes of an imported Argon2id hash.
pub const MAX_IMPORTED_LANES: u32 = 4;
/// Memory multiplied by passes: 64 MiB three times.
pub const MAX_IMPORTED_WORK_KIB: u64 = 3 * 65_536;
/// The most expensive hash that is accepted. Nobody has this password.
pub const COSTLIEST_IMPORTED: &str = "imported:$argon2id$v=19$m=65536,t=3,p=4$AAAAAAAAAAAAAAAAAAAAAA$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
/// A shorter digest could be met by a wrong password.
const MIN_DIGEST_BYTES: usize = 16;

/// Prepare a hash of another project for storage.
///
/// `None` means that the text is not a password that can be checked: a mark of an erased person,
/// an unknown algorithm, or parameters above the limits. Such a person gets no password at all, so
/// that no other rule counts it as a way to sign in.
pub fn mark_imported_hash(hash: &str) -> Option<String> {
    ImportedHash::parse(hash).map(|_| format!("{IMPORTED_PREFIX}{hash}"))
}

/// An Argon2id hash with the parameters of another project.
pub(crate) struct ImportedHash<'a>(PasswordHash<'a>);

impl<'a> ImportedHash<'a> {
    /// Read a hash without its mark.
    pub(crate) fn parse(hash: &'a str) -> Option<Self> {
        if hash.len() > MAX_PHC_BYTES {
            return None;
        }
        let parsed = PasswordHash::new(hash).ok()?;
        let params = Params::try_from(&parsed).ok()?;
        let work = u64::from(params.m_cost()) * u64::from(params.t_cost());
        let accepted = parsed.algorithm == Algorithm::Argon2id.ident()
            && parsed.version == Some(Version::V0x13.into())
            && parsed.salt.is_some()
            && parsed.hash.is_some_and(|d| d.len() >= MIN_DIGEST_BYTES)
            // `keyid` and `data` belong to a secret of the project, and nobody has it here.
            && parsed.params.iter().all(|(name, _)| ["m", "t", "p"].contains(&name.as_str()))
            && params.m_cost() <= MAX_IMPORTED_MEMORY_KIB
            && params.p_cost() <= MAX_IMPORTED_LANES
            && work <= MAX_IMPORTED_WORK_KIB;
        accepted.then_some(Self(parsed))
    }

    pub(crate) fn matches(&self, password: &str) -> bool {
        Argon2::default()
            .verify_password(password.as_bytes(), &self.0)
            .is_ok()
    }
}
