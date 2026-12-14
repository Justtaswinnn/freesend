use std::collections::HashMap;
use std::sync::Arc;

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use hkdf::Hkdf;
use p256::{
    ecdh::EphemeralSecret,
    pkcs8::{DecodePublicKey, EncodePublicKey},
    PublicKey,
};
use rand::rngs::OsRng;
use ring::aead::{Aad, LessSafeKey, Nonce, UnboundKey, AES_256_GCM};
use ring::hmac;
use sha2::{Digest, Sha256};

use crate::protocol::{
    build_frame_header, normalize_join_code, parse_frame_header, AEAD_TAG_SIZE, HEADER_SIZE,
};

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

/// Hardware-accelerated AES-256-GCM session cipher backed by `ring`.
pub struct SessionCipher(LessSafeKey);

pub struct DerivedSession {
    pub cipher: Arc<SessionCipher>,
    pub safety_code: String,
    pub tcp_auth_key: [u8; 32],
    pub session_id: [u8; 16],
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

    let local_clean = local_pub_b64.trim();
    let remote_clean = remote_pub_b64.trim();
    let remote_der = B64
        .decode(remote_clean)
        .map_err(|e| format!("Invalid remote base64 key: {e}"))?;
    let remote_pub = PublicKey::from_public_key_der(&remote_der)
        .map_err(|e| format!("Invalid remote SPKI key: {e}"))?;

    let shared = secret.diffie_hellman(&remote_pub);

    let mut keys = [local_clean.to_string(), remote_clean.to_string()];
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

    let mut tcp_auth_key = [0u8; 32];
    hk.expand(format!("freesend-tcp-auth-v2:{ordered}").as_bytes(), &mut tcp_auth_key)
        .map_err(|_| "HKDF TCP auth expand failed".to_string())?;

    let mut session_id = [0u8; 16];
    hk.expand(format!("freesend-tcp-id-v2:{ordered}").as_bytes(), &mut session_id)
        .map_err(|_| "HKDF TCP session ID expand failed".to_string())?;

    let sas_hex = hex::encode_upper(sas_bytes);
    let safety_code = format!("{}-{}", &sas_hex[0..4], &sas_hex[4..8]);
    let unbound = UnboundKey::new(&AES_256_GCM, &aes_key_bytes)
        .map_err(|_| "Failed initializing AES-256-GCM key".to_string())?;
    let cipher = Arc::new(SessionCipher(LessSafeKey::new(unbound)));

    Ok(DerivedSession {
        cipher,
        safety_code,
        tcp_auth_key,
        session_id,
    })
}

#[inline]
fn build_iv(sender_role: u32, seq: u64) -> [u8; 12] {
    let mut iv = [0u8; 12];
    iv[0..4].copy_from_slice(&sender_role.to_be_bytes());
    iv[4..12].copy_from_slice(&seq.to_be_bytes());
    iv
}

pub fn encrypt_frame(
    cipher: &SessionCipher,
    frame_type: u8,
    sender_role: u32,
    seq: u64,
    meta_a: u32,
    meta_b: u64,
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    let total_len = HEADER_SIZE + plaintext.len() + AEAD_TAG_SIZE;
    let mut out = Vec::with_capacity(total_len);
    let header = build_frame_header(frame_type, sender_role, seq, meta_a, meta_b);
    out.extend_from_slice(&header);
    out.extend_from_slice(plaintext);

    let iv = build_iv(sender_role, seq);
    let tag = cipher
        .0
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(&header),
            &mut out[HEADER_SIZE..HEADER_SIZE + plaintext.len()],
        )
        .map_err(|_| "AES-GCM encryption failed".to_string())?;
    out.extend_from_slice(tag.as_ref());
    Ok(out)
}

/// Encrypts a frame completely in-place inside `buf`.
///
/// Caller must ensure `buf` already holds the plaintext at `payload_offset..payload_offset + payload_len`,
/// `payload_offset >= prefix_len + HEADER_SIZE`, and `buf.len() >= payload_offset + payload_len + AEAD_TAG_SIZE`.
/// Writes the 4-byte length prefix (if `write_len_prefix` is true) right before the 26-byte header,
/// seals the payload in-place, writes the 16-byte tag, and returns `(start_offset, total_packet_bytes)`.
pub fn seal_frame_in_place(
    cipher: &SessionCipher,
    frame_type: u8,
    sender_role: u32,
    seq: u64,
    meta_a: u32,
    meta_b: u64,
    buf: &mut [u8],
    payload_offset: usize,
    payload_len: usize,
    write_len_prefix: bool,
) -> Result<(usize, usize), String> {
    let header_start = payload_offset
        .checked_sub(HEADER_SIZE)
        .ok_or_else(|| "Buffer too small for frame header".to_string())?;
    let tag_start = payload_offset + payload_len;
    let frame_end = tag_start + AEAD_TAG_SIZE;
    if frame_end > buf.len() {
        return Err("Buffer too small for AEAD tag".to_string());
    }

    let header = build_frame_header(frame_type, sender_role, seq, meta_a, meta_b);
    buf[header_start..payload_offset].copy_from_slice(&header);

    let iv = build_iv(sender_role, seq);
    let tag = cipher
        .0
        .seal_in_place_separate_tag(
            Nonce::assume_unique_for_key(iv),
            Aad::from(&header),
            &mut buf[payload_offset..tag_start],
        )
        .map_err(|_| "AES-GCM encryption failed".to_string())?;
    buf[tag_start..frame_end].copy_from_slice(tag.as_ref());

    let frame_len = HEADER_SIZE + payload_len + AEAD_TAG_SIZE;
    if write_len_prefix {
        let prefix_start = header_start
            .checked_sub(4)
            .ok_or_else(|| "Buffer too small for length prefix".to_string())?;
        buf[prefix_start..header_start].copy_from_slice(&(frame_len as u32).to_be_bytes());
        Ok((prefix_start, frame_len + 4))
    } else {
        Ok((header_start, frame_len))
    }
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

pub struct InPlaceDecrypted {
    pub frame_type: u8,
    pub sender_role: u32,
    pub seq: u64,
    pub meta_a: u32,
    pub meta_b: u64,
    pub plain_start: usize,
    pub plain_end: usize,
}

#[allow(dead_code)]
pub fn decrypt_frame_in_place(
    cipher: &SessionCipher,
    frame: &mut [u8],
    last_seq_by_role: Option<&mut HashMap<u32, u64>>,
) -> Result<InPlaceDecrypted, String> {
    decrypt_frame_in_place_excluding_role(cipher, frame, last_seq_by_role, None)
}

pub fn decrypt_frame_in_place_excluding_role(
    cipher: &SessionCipher,
    frame: &mut [u8],
    last_seq_by_role: Option<&mut HashMap<u32, u64>>,
    disallowed_role: Option<u32>,
) -> Result<InPlaceDecrypted, String> {
    let parsed = parse_frame_header(frame)?;
    let frame_type = parsed.frame_type;
    let sender_role = parsed.sender_role;
    let seq = parsed.seq;
    let meta_a = parsed.meta_a;
    let meta_b = parsed.meta_b;

    if let Some(local_role) = disallowed_role {
        if sender_role == local_role {
            return Err(format!("Rejected reflected frame from local role {sender_role}"));
        }
    }

    if let Some(ref map) = last_seq_by_role {
        let prev = map.get(&sender_role).copied().unwrap_or(0);
        if seq <= prev {
            return Err(format!("Replay or out-of-order frame ({seq} <= {prev})"));
        }
    }

    let mut header_copy = [0u8; HEADER_SIZE];
    header_copy.copy_from_slice(&frame[0..HEADER_SIZE]);
    let iv = build_iv(sender_role, seq);

    let plain_len = cipher
        .0
        .open_in_place(
            Nonce::assume_unique_for_key(iv),
            Aad::from(&header_copy),
            &mut frame[HEADER_SIZE..],
        )
        .map_err(|_| "AES-GCM decryption/authentication failed".to_string())?
        .len();

    if let Some(map) = last_seq_by_role {
        map.insert(sender_role, seq);
    }

    Ok(InPlaceDecrypted {
        frame_type,
        sender_role,
        seq,
        meta_a,
        meta_b,
        plain_start: HEADER_SIZE,
        plain_end: HEADER_SIZE + plain_len,
    })
}

#[allow(dead_code)]
pub fn decrypt_frame(
    cipher: &SessionCipher,
    frame: &[u8],
    last_seq_by_role: Option<&mut HashMap<u32, u64>>,
) -> Result<DecryptedFrame, String> {
    decrypt_frame_excluding_role(cipher, frame, last_seq_by_role, None)
}

pub fn decrypt_frame_excluding_role(
    cipher: &SessionCipher,
    frame: &[u8],
    last_seq_by_role: Option<&mut HashMap<u32, u64>>,
    disallowed_role: Option<u32>,
) -> Result<DecryptedFrame, String> {
    let mut owned = frame.to_vec();
    let meta = decrypt_frame_in_place_excluding_role(cipher, &mut owned, last_seq_by_role, disallowed_role)?;
    owned.copy_within(meta.plain_start..meta.plain_end, 0);
    owned.truncate(meta.plain_end - meta.plain_start);
    Ok(DecryptedFrame {
        frame_type: meta.frame_type,
        sender_role: meta.sender_role,
        seq: meta.seq,
        meta_a: meta.meta_a,
        meta_b: meta.meta_b,
        plaintext: owned,
    })
}

pub fn sign_tcp_auth(auth_key: &[u8; 32], session_id: &[u8; 16], stream_idx: u32, challenge: &[u8; 16]) -> [u8; 32] {
    let key = hmac::Key::new(hmac::HMAC_SHA256, auth_key);
    let mut ctx = hmac::Context::with_key(&key);
    ctx.update(b"FSEND2");
    ctx.update(session_id);
    ctx.update(&stream_idx.to_be_bytes());
    ctx.update(challenge);
    let tag = ctx.sign();
    let mut out = [0u8; 32];
    out.copy_from_slice(tag.as_ref());
    out
}

pub fn verify_tcp_auth(
    auth_key: &[u8; 32],
    session_id: &[u8; 16],
    stream_idx: u32,
    challenge: &[u8; 16],
    candidate: &[u8],
) -> bool {
    let key = hmac::Key::new(hmac::HMAC_SHA256, auth_key);
    let mut msg = Vec::with_capacity(6 + 16 + 4 + 16);
    msg.extend_from_slice(b"FSEND2");
    msg.extend_from_slice(session_id);
    msg.extend_from_slice(&stream_idx.to_be_bytes());
    msg.extend_from_slice(challenge);
    hmac::verify(&key, &msg, candidate).is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::{FRAME_CHUNK, ROLE_INITIATOR};
    use aes_gcm::{
        aead::{Aead as _, KeyInit as _, Payload},
        Aes256Gcm as PureAes256Gcm, Key as PureKey, Nonce as PureNonce,
    };

    #[test]
    fn ring_cipher_is_wire_compatible_with_standard_aes_gcm_and_in_place() {
        let a = create_ephemeral_keypair().unwrap();
        let b = create_ephemeral_keypair().unwrap();
        let sa = derive_session_key(a.secret, &a.public_key_b64, &b.public_key_b64, "TEST-9988").unwrap();
        let sb = derive_session_key(b.secret, &b.public_key_b64, &a.public_key_b64, "test9988").unwrap();
        assert_eq!(sa.safety_code, sb.safety_code);
        assert_eq!(sa.tcp_auth_key, sb.tcp_auth_key);
        assert_eq!(sa.session_id, sb.session_id);

        let payload = b"hello high-speed ring aes-gcm wire compatibility check!";
        let frame = encrypt_frame(&sa.cipher, FRAME_CHUNK, ROLE_INITIATOR, 7, 2, 4096, payload).unwrap();

        let mut seq_map = HashMap::new();
        let dec = decrypt_frame(&sb.cipher, &frame, Some(&mut seq_map)).unwrap();
        assert_eq!(dec.plaintext, payload);
        assert_eq!(dec.meta_a, 2);
        assert_eq!(dec.meta_b, 4096);

        // Replay and role-reflection checks must fail
        assert!(decrypt_frame(&sb.cipher, &frame, Some(&mut seq_map)).is_err());
        let replay_frame = encrypt_frame(&sa.cipher, FRAME_CHUNK, ROLE_INITIATOR, 9, 0, 0, payload).unwrap();
        assert!(decrypt_frame_excluding_role(&sb.cipher, &replay_frame, Some(&mut seq_map), Some(ROLE_INITIATOR)).is_err());

        // In-place round-trip with 4-byte length prefix
        let mut buf = vec![0u8; 30 + payload.len() + AEAD_TAG_SIZE];
        buf[30..30 + payload.len()].copy_from_slice(payload);
        let (start, total) = seal_frame_in_place(
            &sa.cipher,
            FRAME_CHUNK,
            ROLE_INITIATOR,
            8,
            0,
            0,
            &mut buf,
            30,
            payload.len(),
            true,
        )
        .unwrap();
        assert_eq!(start, 0);
        let frame_len = u32::from_be_bytes(buf[0..4].try_into().unwrap()) as usize;
        assert_eq!(total, frame_len + 4);
        let dec_meta = decrypt_frame_in_place(&sb.cipher, &mut buf[4..total], Some(&mut seq_map)).unwrap();
        assert_eq!(&buf[4 + dec_meta.plain_start..4 + dec_meta.plain_end], payload);

        // Cross-check exact byte output with aes-gcm crate on identical key/IV/AAD
        #[allow(deprecated)]
        {
            let raw_key = [0x11u8; 32];
            let ring_cipher = SessionCipher(LessSafeKey::new(UnboundKey::new(&AES_256_GCM, &raw_key).unwrap()));
            let pure_cipher = PureAes256Gcm::new(PureKey::<PureAes256Gcm>::from_slice(&raw_key));
            let ring_frame = encrypt_frame(&ring_cipher, FRAME_CHUNK, ROLE_INITIATOR, 42, 1, 999, payload).unwrap();
            let iv = build_iv(ROLE_INITIATOR, 42);
            let header = build_frame_header(FRAME_CHUNK, ROLE_INITIATOR, 42, 1, 999);
            let pure_ct = pure_cipher
                .encrypt(PureNonce::from_slice(&iv), Payload { msg: payload, aad: &header })
                .unwrap();
            assert_eq!(&ring_frame[..HEADER_SIZE], &header);
            assert_eq!(&ring_frame[HEADER_SIZE..], &pure_ct[..]);
        }

        // HMAC auth check
        let chal = [0x77u8; 16];
        let mac = sign_tcp_auth(&sa.tcp_auth_key, &sa.session_id, 3, &chal);
        assert!(verify_tcp_auth(&sb.tcp_auth_key, &sb.session_id, 3, &chal, &mac));
        assert!(!verify_tcp_auth(&sb.tcp_auth_key, &sb.session_id, 4, &chal, &mac));
    }
}