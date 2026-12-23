use std::fmt;
use std::sync::Arc;

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use oxi_auth_core::factors::PasskeyRecord;
use oxi_auth_core::ports::{
    CompletedPasskeyAuthentication, CompletedPasskeyRegistration, PasskeyCeremonyProvider,
};
use oxi_auth_core::{AuthError, AuthResult};
use url::Url;
use uuid::Uuid;
use webauthn_rs::prelude::{
    CredentialID, Passkey, PasskeyAuthentication, PasskeyRegistration, PublicKeyCredential,
    RegisterPublicKeyCredential, Webauthn, WebauthnBuilder,
};

/// Relying-Party configuration for pure-Rust `webauthn-rs` Level 3 Passkeys.
#[derive(Debug, Clone)]
pub struct PasskeyConfig {
    pub rp_id: String,
    pub rp_origin: Url,
    pub rp_name: String,
}

impl PasskeyConfig {
    pub fn new(
        rp_id: impl Into<String>,
        rp_origin: &str,
        rp_name: impl Into<String>,
    ) -> AuthResult<Self> {
        let rp_id = rp_id.into();
        let rp_name = rp_name.into();
        if rp_id.trim().is_empty() || rp_name.trim().is_empty() {
            return Err(AuthError::InvalidConfig(
                "rp_id and rp_name must not be empty".to_owned(),
            ));
        }
        let rp_origin = Url::parse(rp_origin)
            .map_err(|e| AuthError::InvalidConfig(format!("invalid rp_origin URL: {e}")))?;
        let is_loopback = matches!(
            rp_origin.host_str(),
            Some("localhost" | "127.0.0.1" | "::1")
        );
        if rp_origin.scheme() != "https" && !(rp_origin.scheme() == "http" && is_loopback) {
            return Err(AuthError::InvalidConfig(
                "rp_origin must use https (http is permitted only for loopback)".to_owned(),
            ));
        }
        Ok(Self {
            rp_id,
            rp_origin,
            rp_name,
        })
    }
}

/// Pure-Rust `webauthn-rs` Level 3 Passkey ceremony adapter implementing [`PasskeyCeremonyProvider`].
#[derive(Clone)]
pub struct WebAuthnPasskeyProvider {
    rp_id: String,
    webauthn: Arc<Webauthn>,
}

impl fmt::Debug for WebAuthnPasskeyProvider {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebAuthnPasskeyProvider")
            .field("rp_id", &self.rp_id)
            .finish()
    }
}

impl WebAuthnPasskeyProvider {
    pub fn new(config: &PasskeyConfig) -> AuthResult<Self> {
        let webauthn = WebauthnBuilder::new(&config.rp_id, &config.rp_origin)
            .map_err(|e| AuthError::InvalidConfig(format!("invalid webauthn config: {e}")))?
            .rp_name(&config.rp_name)
            .build()
            .map_err(|e| AuthError::InvalidConfig(format!("failed building webauthn: {e}")))?;
        Ok(Self {
            rp_id: config.rp_id.clone(),
            webauthn: Arc::new(webauthn),
        })
    }
}

impl PasskeyCeremonyProvider for WebAuthnPasskeyProvider {
    fn rp_id(&self) -> &str {
        &self.rp_id
    }

    fn start_registration(
        &self,
        person_id: Uuid,
        username: &str,
        display_name: &str,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<(serde_json::Value, serde_json::Value)> {
        let exclude: Vec<CredentialID> = existing_passkeys
            .iter()
            .filter_map(|rec| serde_json::from_value::<Passkey>(rec.credential_json.clone()).ok())
            .map(|pk| pk.cred_id().clone())
            .collect();
        let exclude_opt = if exclude.is_empty() {
            None
        } else {
            Some(exclude)
        };

        let (ccr, reg_state) = self
            .webauthn
            .start_passkey_registration(person_id, username, display_name, exclude_opt)
            .map_err(|e| AuthError::PasskeyError(format!("start registration failed: {e}")))?;

        let options_json = serde_json::to_value(&ccr).map_err(|e| {
            AuthError::Serialization(format!("failed serializing WebAuthn ccr: {e}"))
        })?;
        let state_json = serde_json::to_value(&reg_state).map_err(|e| {
            AuthError::Serialization(format!("failed serializing WebAuthn reg_state: {e}"))
        })?;
        Ok((options_json, state_json))
    }

    fn finish_registration(
        &self,
        credential_payload: serde_json::Value,
        stored_state_json: serde_json::Value,
    ) -> AuthResult<CompletedPasskeyRegistration> {
        let reg_cred: RegisterPublicKeyCredential = serde_json::from_value(credential_payload)
            .map_err(|e| {
                AuthError::PasskeyError(format!("invalid registration credential: {e}"))
            })?;
        let reg_state: PasskeyRegistration = serde_json::from_value(stored_state_json)
            .map_err(|e| AuthError::PasskeyError(format!("invalid registration state: {e}")))?;

        let passkey = self
            .webauthn
            .finish_passkey_registration(&reg_cred, &reg_state)
            .map_err(|e| {
                AuthError::PasskeyError(format!("registration verification failed: {e}"))
            })?;

        let credential_id = URL_SAFE_NO_PAD.encode(passkey.cred_id().as_slice());
        let credential_json = serde_json::to_value(&passkey).map_err(|e| {
            AuthError::Serialization(format!("failed serializing registered passkey: {e}"))
        })?;

        // Extract Level 3 backup flags (BE / BS) and sign counter from the serialized Passkey metadata.
        let (backup_eligible, backup_state, sign_count) = extract_passkey_flags(&credential_json);

        Ok(CompletedPasskeyRegistration {
            credential_id,
            credential_json,
            sign_count,
            backup_eligible,
            backup_state,
        })
    }

    fn start_authentication(
        &self,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<(serde_json::Value, serde_json::Value)> {
        if existing_passkeys.is_empty() {
            return Err(AuthError::PasskeyError(
                "no registered passkeys found for account".to_owned(),
            ));
        }
        let passkeys: Vec<Passkey> = existing_passkeys
            .iter()
            .map(|rec| {
                serde_json::from_value::<Passkey>(rec.credential_json.clone()).map_err(|e| {
                    AuthError::Serialization(format!("corrupt stored passkey JSON: {e}"))
                })
            })
            .collect::<AuthResult<Vec<_>>>()?;

        let (rcr, auth_state) = self
            .webauthn
            .start_passkey_authentication(&passkeys)
            .map_err(|e| AuthError::PasskeyError(format!("start authentication failed: {e}")))?;

        let mut options_json = serde_json::to_value(&rcr).map_err(|e| {
            AuthError::Serialization(format!("failed serializing WebAuthn rcr: {e}"))
        })?;
        // Never disclose raw allowCredentials credential IDs over unauthenticated start endpoints.
        strip_allow_credentials(&mut options_json);
        let state_json = serde_json::to_value(&auth_state).map_err(|e| {
            AuthError::Serialization(format!("failed serializing WebAuthn auth_state: {e}"))
        })?;
        Ok((options_json, state_json))
    }

    fn start_decoy_authentication(&self) -> AuthResult<serde_json::Value> {
        let (rcr, _unused_state) =
            self.webauthn
                .start_passkey_authentication(&[])
                .map_err(|e| {
                    AuthError::PasskeyError(format!("start decoy authentication failed: {e}"))
                })?;
        let mut options_json = serde_json::to_value(&rcr).map_err(|e| {
            AuthError::Serialization(format!("failed serializing WebAuthn decoy rcr: {e}"))
        })?;
        strip_allow_credentials(&mut options_json);
        Ok(options_json)
    }

    fn finish_authentication(
        &self,
        credential_payload: serde_json::Value,
        stored_state_json: serde_json::Value,
        existing_passkeys: &[PasskeyRecord],
    ) -> AuthResult<CompletedPasskeyAuthentication> {
        let auth_cred: PublicKeyCredential =
            serde_json::from_value(credential_payload).map_err(|e| {
                AuthError::PasskeyError(format!("invalid authentication credential: {e}"))
            })?;
        let auth_state: PasskeyAuthentication = serde_json::from_value(stored_state_json)
            .map_err(|e| AuthError::PasskeyError(format!("invalid authentication state: {e}")))?;

        let auth_result = self
            .webauthn
            .finish_passkey_authentication(&auth_cred, &auth_state)
            .map_err(|e| {
                AuthError::PasskeyError(format!("authentication verification failed: {e}"))
            })?;

        let matched_cred_id = URL_SAFE_NO_PAD.encode(auth_result.cred_id().as_slice());

        // Require an exact match among active stored credentials (prevent fall-through!).
        let stored_rec = existing_passkeys
            .iter()
            .find(|rec| rec.credential_id == matched_cred_id && rec.revoked_at.is_none())
            .ok_or_else(|| {
                AuthError::PasskeyError(
                    "authenticated credential not found in active user passkeys".to_owned(),
                )
            })?;

        let mut passkey: Passkey = serde_json::from_value(stored_rec.credential_json.clone())
            .map_err(|e| AuthError::Serialization(format!("corrupt passkey JSON: {e}")))?;
        let _ = passkey.update_credential(&auth_result);
        let updated_json = serde_json::to_value(&passkey).map_err(|e| {
            AuthError::Serialization(format!("failed serializing updated passkey: {e}"))
        })?;

        let new_sign_count = auth_result.counter();
        let new_backup_state = auth_result.backup_state();

        Ok(CompletedPasskeyAuthentication {
            credential_id: matched_cred_id,
            prev_sign_count: stored_rec.sign_count,
            new_sign_count,
            new_backup_state,
            updated_credential_json: updated_json,
        })
    }
}

fn extract_passkey_flags(cred_json: &serde_json::Value) -> (bool, bool, u32) {
    let cred = cred_json.get("cred").unwrap_or(cred_json);
    let be = cred
        .get("backup_eligible")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let bs = cred
        .get("backup_state")
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false);
    let counter = cred
        .get("counter")
        .and_then(serde_json::Value::as_u64)
        .and_then(|c| u32::try_from(c).ok())
        .unwrap_or(0);
    (be, bs, counter)
}

fn strip_allow_credentials(options_json: &mut serde_json::Value) {
    if let Some(pk) = options_json
        .get_mut("publicKey")
        .and_then(serde_json::Value::as_object_mut)
    {
        pk.remove("allowCredentials");
    }
}

#[cfg(test)]
mod tests {
    use chrono::Utc;
    use p256::ecdsa::signature::Signer;
    use p256::ecdsa::{DerSignature, SigningKey};
    use sha2::{Digest, Sha256};

    use super::*;

    fn encode_cbor_bstr(bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::with_capacity(bytes.len() + 3);
        let len = bytes.len();
        if len < 24 {
            out.push(0x40 | (len as u8));
        } else if len <= 0xff {
            out.push(0x58);
            out.push(len as u8);
        } else {
            out.push(0x59);
            out.extend_from_slice(&(len as u16).to_be_bytes());
        }
        out.extend_from_slice(bytes);
        out
    }

    fn build_es256_cose_key(signing_key: &SigningKey) -> Vec<u8> {
        let point = signing_key.verifying_key().to_sec1_point(false);
        let x = point.x().expect("P-256 x coordinate");
        let y = point.y().expect("P-256 y coordinate");
        let mut cose = Vec::with_capacity(77);
        cose.push(0xa5); // map(5)
        cose.extend_from_slice(&[0x01, 0x02]); // 1 (kty): 2 (EC2)
        cose.extend_from_slice(&[0x03, 0x26]); // 3 (alg): -7 (ES256)
        cose.extend_from_slice(&[0x20, 0x01]); // -1 (crv): 1 (P-256)
        cose.push(0x21); // -2 (x)
        cose.extend_from_slice(&encode_cbor_bstr(x.as_slice()));
        cose.push(0x22); // -3 (y)
        cose.extend_from_slice(&encode_cbor_bstr(y.as_slice()));
        cose
    }

    fn build_es256_registration_credential(
        rp_id: &str,
        rp_origin: &str,
        challenge_b64: &str,
        cred_id: &[u8],
        signing_key: &SigningKey,
    ) -> serde_json::Value {
        let rp_id_hash = Sha256::digest(rp_id.as_bytes());
        let cose_key = build_es256_cose_key(signing_key);

        // authData = rpIdHash(32) || flags(UP|UV|BE|BS|AT = 0x5d) || signCount(4) || aaguid(16) || credIdLen(2) || credId || coseKey
        let mut auth_data = Vec::with_capacity(55 + cred_id.len() + cose_key.len());
        auth_data.extend_from_slice(&rp_id_hash);
        auth_data.push(0x5d);
        auth_data.extend_from_slice(&0u32.to_be_bytes());
        auth_data.extend_from_slice(&[0u8; 16]);
        auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
        auth_data.extend_from_slice(cred_id);
        auth_data.extend_from_slice(&cose_key);

        // attestationObject = { "fmt": "none", "attStmt": {}, "authData": bstr(auth_data) }
        let mut att_obj = Vec::with_capacity(32 + auth_data.len());
        att_obj.push(0xa3); // map(3)
        att_obj.push(0x63);
        att_obj.extend_from_slice(b"fmt");
        att_obj.push(0x64);
        att_obj.extend_from_slice(b"none");
        att_obj.push(0x67);
        att_obj.extend_from_slice(b"attStmt");
        att_obj.push(0xa0); // map(0)
        att_obj.push(0x68);
        att_obj.extend_from_slice(b"authData");
        att_obj.extend_from_slice(&encode_cbor_bstr(&auth_data));

        let client_data_json = serde_json::json!({
            "type": "webauthn.create",
            "challenge": challenge_b64,
            "origin": rp_origin,
            "crossOrigin": false,
        })
        .to_string();

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);
        serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "response": {
                "attestationObject": URL_SAFE_NO_PAD.encode(&att_obj),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
            }
        })
    }

    fn build_es256_assertion_credential(
        rp_id: &str,
        rp_origin: &str,
        challenge_b64: &str,
        cred_id: &[u8],
        signing_key: &SigningKey,
        sign_count: u32,
    ) -> serde_json::Value {
        let client_data_json = serde_json::json!({
            "type": "webauthn.get",
            "challenge": challenge_b64,
            "origin": rp_origin,
            "crossOrigin": false,
        })
        .to_string();
        let client_data_hash = Sha256::digest(client_data_json.as_bytes());

        // authData = rpIdHash(32) || flags(UP|UV|BE|BS = 0x1d) || signCount(4)
        let mut auth_data = Vec::with_capacity(37);
        auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
        auth_data.push(0x1d);
        auth_data.extend_from_slice(&sign_count.to_be_bytes());

        let mut signed_payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
        signed_payload.extend_from_slice(&auth_data);
        signed_payload.extend_from_slice(&client_data_hash);
        let signature: DerSignature = signing_key.sign(&signed_payload);

        let cred_id_b64 = URL_SAFE_NO_PAD.encode(cred_id);
        serde_json::json!({
            "id": cred_id_b64,
            "rawId": cred_id_b64,
            "type": "public-key",
            "response": {
                "authenticatorData": URL_SAFE_NO_PAD.encode(&auth_data),
                "clientDataJSON": URL_SAFE_NO_PAD.encode(client_data_json.as_bytes()),
                "signature": URL_SAFE_NO_PAD.encode(signature.as_bytes()),
            }
        })
    }

    fn json_type_tag(val: &serde_json::Value) -> &'static str {
        match val {
            serde_json::Value::Null => "null",
            serde_json::Value::Bool(_) => "bool",
            serde_json::Value::Number(_) => "number",
            serde_json::Value::String(_) => "string",
            serde_json::Value::Array(_) => "array",
            serde_json::Value::Object(_) => "object",
        }
    }

    #[test]
    fn decoy_options_match_real_start_authentication_output_without_credential_ids() {
        let rp_id = "auth.example.test";
        let rp_origin = "https://auth.example.test";
        let cfg = PasskeyConfig::new(rp_id, rp_origin, "Operator").unwrap();
        let provider = WebAuthnPasskeyProvider::new(&cfg).unwrap();

        let person_id = Uuid::now_v7();
        let signing_key = SigningKey::from_bytes(&[0x42u8; 32].into()).unwrap();
        let cred_id = b"real-cred-id-0123456789";

        // Perform a genuine WebAuthn registration ceremony so start_authentication runs on a real Passkey.
        let (reg_options, reg_state) = provider
            .start_registration(person_id, "alice@example.test", "Alice", &[])
            .unwrap();
        let reg_challenge = reg_options["publicKey"]["challenge"].as_str().unwrap();
        let reg_cred = build_es256_registration_credential(
            rp_id,
            rp_origin,
            reg_challenge,
            cred_id,
            &signing_key,
        );
        let registered = provider.finish_registration(reg_cred, reg_state).unwrap();
        let stored_record = PasskeyRecord {
            id: Uuid::now_v7(),
            person_id,
            rp_id: rp_id.to_owned(),
            credential_id: registered.credential_id.clone(),
            credential_json: registered.credential_json,
            sign_count: registered.sign_count,
            backup_eligible: registered.backup_eligible,
            backup_state: registered.backup_state,
            label: "Primary Passkey".to_owned(),
            created_at: Utc::now(),
            last_used_at: None,
            revoked_at: None,
        };

        let (real_options, auth_state) = provider
            .start_authentication(std::slice::from_ref(&stored_record))
            .unwrap();
        let decoy_options = provider.start_decoy_authentication().unwrap();

        // Top-level keys must be identical.
        let real_top_keys: Vec<&str> = real_options
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        let decoy_top_keys: Vec<&str> = decoy_options
            .as_object()
            .unwrap()
            .keys()
            .map(String::as_str)
            .collect();
        assert_eq!(decoy_top_keys, real_top_keys);

        // `publicKey` keys, JSON types, timeout, rpId, and userVerification must match real output exactly.
        let real_pk = real_options["publicKey"].as_object().unwrap();
        let decoy_pk = decoy_options["publicKey"].as_object().unwrap();
        let real_keys: Vec<&str> = real_pk.keys().map(String::as_str).collect();
        let decoy_keys: Vec<&str> = decoy_pk.keys().map(String::as_str).collect();
        assert_eq!(decoy_keys, real_keys);

        for key in &real_keys {
            assert_eq!(
                json_type_tag(&decoy_pk[*key]),
                json_type_tag(&real_pk[*key]),
                "JSON type mismatch for publicKey.{key}"
            );
        }
        assert!(
            !real_pk.contains_key("allowCredentials"),
            "real options must not disclose allowCredentials"
        );
        assert!(
            !decoy_pk.contains_key("allowCredentials"),
            "decoy options must not disclose allowCredentials"
        );
        assert_eq!(decoy_pk["timeout"], real_pk["timeout"]);
        assert_eq!(
            decoy_pk["timeout"].as_u64(),
            Some(u64::try_from(webauthn_rs::DEFAULT_AUTHENTICATOR_TIMEOUT.as_millis()).unwrap())
        );
        assert_eq!(decoy_pk["rpId"], real_pk["rpId"]);
        assert_eq!(decoy_pk["rpId"], rp_id);
        assert_eq!(decoy_pk["userVerification"], real_pk["userVerification"]);
        assert_eq!(decoy_pk["userVerification"], "required");

        let real_chal = real_pk["challenge"].as_str().unwrap();
        let decoy_chal = decoy_pk["challenge"].as_str().unwrap();
        assert_ne!(real_chal, decoy_chal);
        assert_eq!(URL_SAFE_NO_PAD.decode(real_chal).unwrap().len(), 32);
        assert_eq!(URL_SAFE_NO_PAD.decode(decoy_chal).unwrap().len(), 32);

        let serialized_real = serde_json::to_string(&real_options).unwrap();
        assert!(!serialized_real.contains(&registered.credential_id));

        // Prove the real start_authentication challenge also completes end-to-end assertion verification.
        let assertion =
            build_es256_assertion_credential(rp_id, rp_origin, real_chal, cred_id, &signing_key, 0);
        let auth_done = provider
            .finish_authentication(assertion, auth_state, std::slice::from_ref(&stored_record))
            .unwrap();
        assert_eq!(auth_done.credential_id, registered.credential_id);
    }
}
