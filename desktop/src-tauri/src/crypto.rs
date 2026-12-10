use std::collections::HashMap;

use aes_gcm::{
    aead::{Aead, KeyInit, Payload},
    Aes256Gcm, Key, Nonce,
};
use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use p256::{
    ecdh::EphemeralSecret,
    pkcs8::{DecodePublicKey, EncodePublicKey},
    PublicKey,
};
use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use crate::protocol::{build_frame_header, normalize_join_code, parse_frame_header, HEADER_SIZE};

pub struct EphemeralIdentity {
    pub secret: EphemeralSecret,
    pub public_key_b64: String,
}

pub fn create_ephemeral_keypair() -> Result<EphemeralIdentity, String> {
    let secret = EphemeralSecret::random(&mut OsRng);
    let pub_key = PublicKey::from(&secret);
    let spki = pub_key
        .to_public_key_der()
        .map_err(|e| format!("Failed to encode SPKI public key: {e}"))?;
    Ok(EphemeralIdentity {
        secret,
        public_key_b64: B64.encode(spki.as_bytes()),
    })
}

pub struct DerivedSession {
    pub cipher: Aes256Gcm,
    pub safety_code: String,
}

pub fn derive_session_key(
    secret: EphemeralSecret,
    local_pub_b64: &str,
    remote_pub_b64: &str,
    join_code: &str,
) -> Result<DerivedSession, String> {
    let normalized = normalize_join_code(join_code);
    if normalized.is_empty() {
        return Err("Join code required for key derivation".to_string());
    }

    let remote_der = B64
        .decode(remote_pub_b64)
        .map_err(|e| format!("Invalid remote base64 key: {e}"))?;
    let remote_pub = PublicKey::from_public_key_der(&remote_der)
        .map_err(|e| format!("Invalid remote SPKI key: {e}"))?;

    let shared = secret.diffie_hellman(&remote_pub);

    let mut keys = [local_pub_b64.to_string(), remote_pub_b64.to_string()];
    keys.sort();
    let ordered = keys.join("|");

    let mut psk_hasher = Sha256::new();
    psk_hasher.update(format!("freesend-unlimited-psk:{normalized}").as_bytes());
    let psk_salt = psk_hasher.finalize();

    let hk = Hkdf::<Sha256>::new(Some(&psk_salt), shared.raw_secret_bytes());

    let mut aes_key_bytes = [0u8; 32];
    hk.expand(format!("freesend-session-v1:{ordered}").as_bytes(), &mut aes_key_bytes)
        .map_err(|_| "HKDF session expand failed".to_string())?;

    let mut sas_bytes = [0u8; 8];
    hk.expand(format!("freesend-sas-v1:{ordered}").as_bytes(), &mut sas_bytes)
        .map_err(|_| "HKDF SAS expand failed".to_string())?;

    let sas_hex = hex::encode_upper(sas_bytes);
    let safety_code = format!("{}-{}", &sas_hex[0..4], &sas_hex[4..8]);
    let cipher = Aes256Gcm::new(Key::<Aes256Gcm>::from_slice(&aes_key_bytes));

    Ok(DerivedSession {
        cipher,
        safety_code,
    })
}

fn build_iv(sender_role: u32, seq: u64) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[0..4].copy_from_slice(&sender_role.to_be_bytes());
    iv[4..12].copy_from_slice(&seq.to_be_bytes());
    iv
}

pub fn encrypt_frame(
    cipher: &Aes256Gcm,
    frame_type: u8,
    sender_role: u32,
    seq: u64,
    meta_a: u32,
    meta_b: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let header = build_frame_header(frame_type, sender_role, seq, meta_a, meta_b);
    let iv = build_iv(sender_role, seq);
    let ciphertext = cipher
        .encrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: plaintext,
                aad: &header,
            },
        )
        .map_err(|_| "AES-GCM encryption failed".to_string())?;

    let mut out = Vec::with_capacity(HEADER_SIZE + ciphertext.len());
    out.extend_from_slice(&header);
    out.extend_from_slice(&ciphertext);
    Ok(out)
}

#[allow(dead_code)]
pub struct DecryptedFrame {
    pub frame_type: u8,
    pub sender_role: u32,
    pub seq: u64,
    pub meta_a: u32,
    pub meta_b: u64,
    pub plaintext: Vec<u8>,
}

pub fn decrypt_frame(
    cipher: &Aes256Gcm,
    frame: &[u8],
    last_seq_by_role: Option<&mut HashMap<u32, u64>>,
) -> Result<DecryptedFrame, String> {
    let parsed = parse_frame_header(frame)?;
    if let Some(ref map) = last_seq_by_role {
        let prev = map.get(&parsed.sender_role).copied().unwrap_or(0);
        if parsed.seq <= prev {
            return Err(format!("Replay or out-of-order frame ({} <= {prev})", parsed.seq));
        }
    }

    let iv = build_iv(parsed.sender_role, parsed.seq);
    let plaintext = cipher
        .decrypt(
            Nonce::from_slice(&iv),
            Payload {
                msg: parsed.ciphertext,
                aad: parsed.header,
            },
        )
        .map_err(|_| "AES-GCM decryption/authentication failed".to_string())?;

    if let Some(map) = last_seq_by_role {
        map.insert(parsed.sender_role, parsed.seq);
    }

    Ok(DecryptedFrame {
        frame_type: parsed.frame_type,
        sender_role: parsed.sender_role,
        seq: parsed.seq,
        meta_a: parsed.meta_a,
        meta_b: parsed.meta_b,
        plaintext,
    })
}
