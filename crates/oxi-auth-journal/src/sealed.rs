//! An object of the journal: a text and its signature.

use hmac::{Hmac, KeyInit, Mac};
use oxi_auth_core::erasure::LineError;
use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::settings::SigningKeys;

const CONTEXT: &str = "oxi-auth.erasure-journal.v1";

/// `body` is a text and not a nested object: the signature covers exactly the bytes it was made
/// over, whatever a later version does with the order of fields.
#[derive(Serialize, Deserialize)]
struct Envelope {
    key: String,
    mac: String,
    body: String,
}

/// Sign `content` for this place. The same object under another name is not accepted.
pub(crate) fn seal<T: Serialize>(
    keys: &SigningKeys,
    place: &str,
    content: &T,
) -> Result<String, LineError> {
    let body = serde_json::to_string(content).map_err(|_| damaged("cannot encode journal body"))?;
    let mac = mac(keys, &keys.current, place, &body)?;
    let envelope = Envelope {
        key: keys.current.clone(),
        mac: hex::encode(mac.finalize().into_bytes()),
        body,
    };
    serde_json::to_string(&envelope).map_err(|_| damaged("cannot encode journal envelope"))
}

pub(crate) fn open<T: DeserializeOwned>(
    keys: &SigningKeys,
    place: &str,
    text: &str,
) -> Result<T, LineError> {
    let envelope: Envelope =
        serde_json::from_str(text).map_err(|_| damaged("invalid journal envelope"))?;
    let signature =
        hex::decode(&envelope.mac).map_err(|_| damaged("invalid journal signature encoding"))?;
    mac(keys, &envelope.key, place, &envelope.body)?
        .verify_slice(&signature)
        .map_err(|_| damaged("the signature is wrong"))?;
    serde_json::from_str(&envelope.body).map_err(|_| damaged("invalid journal payload"))
}

/// SHA-256 of an object or of a line.
pub(crate) fn digest(text: &str) -> String {
    hex::encode(Sha256::digest(text))
}

pub(crate) fn damaged(why: impl std::fmt::Display) -> LineError {
    LineError::Damaged(why.to_string())
}

fn mac(keys: &SigningKeys, key: &str, place: &str, body: &str) -> Result<Hmac<Sha256>, LineError> {
    let secret = keys
        .all
        .get(key)
        .ok_or_else(|| damaged("no key to check the signature with"))?;
    let mut mac = Hmac::new_from_slice(secret.expose_secret().as_bytes())
        .map_err(|_| damaged("invalid signing key length"))?;
    // Lengths of the first two parts are fixed by the zero bytes: neither can contain one.
    for part in [CONTEXT, place, body] {
        mac.update(part.as_bytes());
        mac.update(&[0]);
    }
    Ok(mac)
}

#[cfg(test)]
mod tests {
    use oxi_auth_core::SecretString;

    use super::*;

    fn keys(name: &str, secret: &str) -> SigningKeys {
        SigningKeys::one(name, SecretString::from(secret.repeat(32)))
    }

    #[test]
    fn a_signature_belongs_to_one_place_one_text_and_one_key() {
        let mine = keys("k1", "a");
        let text = seal(&mine, "chain/1", &7_u32).unwrap();
        assert_eq!(open::<u32>(&mine, "chain/1", &text), Ok(7));
        assert!(open::<u32>(&mine, "chain/2", &text).is_err());
        assert!(open::<u32>(&mine, "chain/1", &text.replace("\"7\"", "\"8\"")).is_err());
        assert!(open::<u32>(&keys("k1", "b"), "chain/1", &text).is_err());
        assert!(open::<u32>(&keys("k2", "a"), "chain/1", &text).is_err());
        assert!(open::<u32>(&mine, "chain/1", "7").is_err());
    }

    #[test]
    fn a_former_key_still_reads_and_no_longer_signs() {
        let old = keys("k1", "a");
        let mut both = keys("k2", "b");
        both.all.extend(old.all.clone());
        let before = seal(&old, "chain/1", &1_u32).unwrap();
        assert_eq!(open::<u32>(&both, "chain/1", &before), Ok(1));
        let after = seal(&both, "chain/2", &2_u32).unwrap();
        assert!(open::<u32>(&old, "chain/2", &after).is_err());
    }
}
