//! Client-side proofs: WebAuthn ES256 credentials.

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use sha2::{Digest, Sha256};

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

fn build_es256_cose_key(signing_key: &p256::ecdsa::SigningKey) -> Vec<u8> {
    let point = signing_key.verifying_key().to_sec1_point(false);
    let x = point.x().expect("P-256 x coordinate");
    let y = point.y().expect("P-256 y coordinate");
    let mut cose = Vec::with_capacity(77);
    cose.push(0xa5);
    cose.extend_from_slice(&[0x01, 0x02]);
    cose.extend_from_slice(&[0x03, 0x26]);
    cose.extend_from_slice(&[0x20, 0x01]);
    cose.push(0x21);
    cose.extend_from_slice(&encode_cbor_bstr(x.as_slice()));
    cose.push(0x22);
    cose.extend_from_slice(&encode_cbor_bstr(y.as_slice()));
    cose
}

pub fn build_es256_registration_credential(
    rp_id: &str,
    rp_origin: &str,
    challenge_b64: &str,
    cred_id: &[u8],
    signing_key: &p256::ecdsa::SigningKey,
) -> serde_json::Value {
    let rp_id_hash = Sha256::digest(rp_id.as_bytes());
    let cose_key = build_es256_cose_key(signing_key);

    let mut auth_data = Vec::with_capacity(55 + cred_id.len() + cose_key.len());
    auth_data.extend_from_slice(&rp_id_hash);
    auth_data.push(0x5d);
    auth_data.extend_from_slice(&0u32.to_be_bytes());
    auth_data.extend_from_slice(&[0u8; 16]);
    auth_data.extend_from_slice(&(cred_id.len() as u16).to_be_bytes());
    auth_data.extend_from_slice(cred_id);
    auth_data.extend_from_slice(&cose_key);

    let mut att_obj = Vec::with_capacity(32 + auth_data.len());
    att_obj.push(0xa3);
    att_obj.push(0x63);
    att_obj.extend_from_slice(b"fmt");
    att_obj.push(0x64);
    att_obj.extend_from_slice(b"none");
    att_obj.push(0x67);
    att_obj.extend_from_slice(b"attStmt");
    att_obj.push(0xa0);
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

pub fn build_es256_assertion_credential(
    rp_id: &str,
    rp_origin: &str,
    challenge_b64: &str,
    cred_id: &[u8],
    signing_key: &p256::ecdsa::SigningKey,
    sign_count: u32,
) -> serde_json::Value {
    use p256::ecdsa::signature::Signer as P256Signer;

    let client_data_json = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge_b64,
        "origin": rp_origin,
        "crossOrigin": false,
    })
    .to_string();
    let client_data_hash = Sha256::digest(client_data_json.as_bytes());

    let mut auth_data = Vec::with_capacity(37);
    auth_data.extend_from_slice(&Sha256::digest(rp_id.as_bytes()));
    auth_data.push(0x1d);
    auth_data.extend_from_slice(&sign_count.to_be_bytes());

    let mut signed_payload = Vec::with_capacity(auth_data.len() + client_data_hash.len());
    signed_payload.extend_from_slice(&auth_data);
    signed_payload.extend_from_slice(&client_data_hash);
    let signature: p256::ecdsa::DerSignature = signing_key.sign(&signed_payload);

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
