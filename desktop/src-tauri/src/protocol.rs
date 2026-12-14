use rand::Rng;
use sha2::{Digest, Sha256};
use url::Url;

pub const PROTOCOL_VERSION: u8 = 1;
#[allow(dead_code)]
pub const CHUNK_SIZE: usize = 128 * 1024;
#[allow(dead_code)]
pub const WINDOW_BYTES: u64 = 4 * 1024 * 1024;
#[allow(dead_code)]
pub const ACK_INTERVAL_CHUNKS: usize = 8;

pub const NATIVE_CHUNK_SIZE: usize = 2 * 1024 * 1024; // 2 MiB chunk size for high-throughput native TCP/QUIC
pub const WS_CHUNK_SIZE: usize = 1024 * 1024; // 1 MiB chunk size for WebSocket relay
#[allow(dead_code)]
pub const NATIVE_WINDOW_BYTES: u64 = 64 * 1024 * 1024; // 64 MiB pipeline window
pub const NATIVE_ACK_INTERVAL_CHUNKS: usize = 8;
pub const DISK_IO_BUFFER_BYTES: usize = 8 * 1024 * 1024; // 8 MiB sequential disk buffer

pub const FRAME_CONTROL: u8 = 0x01;
pub const FRAME_CHUNK: u8 = 0x02;
pub const FRAME_ACK: u8 = 0x03;

pub const ROLE_INITIATOR: u32 = 1;
pub const ROLE_RESPONDER: u32 = 2;
pub const ROLE_DATA_STREAM_BASE: u32 = 100;

pub const HEADER_SIZE: usize = 26;
pub const AEAD_TAG_SIZE: usize = 16;
pub const RELAY_HEADER_SIZE: usize = 9;

const CODE_ALPHABET: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";

pub fn generate_join_code(length: usize) -> String {
    let mut rng = rand::thread_rng();
    let mut raw = String::with_capacity(length);
    for _ in 0..length {
        let idx = rng.gen_range(0..CODE_ALPHABET.len());
        raw.push(CODE_ALPHABET[idx] as char);
    }
    format_join_code(&raw)
}

pub fn format_join_code(code: &str) -> String {
    let clean = normalize_join_code(code);
    let mut parts = Vec::new();
    let bytes = clean.as_bytes();
    for chunk in bytes.chunks(4) {
        if let Ok(s) = std::str::from_utf8(chunk) {
            parts.push(s);
        }
    }
    parts.join("-")
}

pub fn normalize_join_code(input: &str) -> String {
    let mut value = input.trim().to_string();
    let has_scheme = value
        .split_once("://")
        .map(|(sch, _)| {
            !sch.is_empty() && sch.chars().all(|c| c.is_ascii_alphanumeric() || "+.-".contains(c))
        })
        .unwrap_or(false);
    let lower = value.to_ascii_lowercase();
    let has_param_hint = lower.contains("code=") || lower.contains("join=");

    if has_scheme || has_param_hint {
        let candidate = if has_scheme {
            value.clone()
        } else if value.starts_with('?') || value.starts_with('#') {
            format!("https://freesend.local/{value}")
        } else {
            format!("https://freesend.local/?{}", value.trim_start_matches('/'))
        };
        let Ok(parsed) = Url::parse(&candidate) else {
            return String::new();
        };
        let mut extracted = None;
        if let Some(frag) = parsed.fragment() {
            let frag_query = frag.split_once('?').map(|(_, q)| q).unwrap_or(frag);
            for (k, v) in url::form_urlencoded::parse(frag_query.as_bytes()) {
                if k == "code" || k == "join" {
                    extracted = Some(v.into_owned());
                    break;
                }
            }
        }
        if extracted.is_none() {
            for (k, v) in parsed.query_pairs() {
                if k == "code" || k == "join" {
                    extracted = Some(v.into_owned());
                    break;
                }
            }
        }
        let Some(found) = extracted else {
            return String::new();
        };
        value = found;
    }
    value
        .chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_uppercase()
}

pub fn derive_room_id(raw_code: &str) -> Result<String, String> {
    let normalized = normalize_join_code(raw_code);
    if normalized.is_empty() {
        return Err("Join code cannot be empty".to_string());
    }
    let mut hasher = Sha256::new();
    hasher.update(format!("freesend-unlimited-room-v1:{normalized}").as_bytes());
    Ok(hex::encode(hasher.finalize()))
}

pub fn build_frame_header(frame_type: u8, sender_role: u32, seq: u64, meta_a: u32, meta_b: u64) -> [u8; HEADER_SIZE] {
    let mut header = [0u8; HEADER_SIZE];
    header[0] = PROTOCOL_VERSION;
    header[1] = frame_type;
    header[2..6].copy_from_slice(&sender_role.to_be_bytes());
    header[6..14].copy_from_slice(&seq.to_be_bytes());
    header[14..18].copy_from_slice(&meta_a.to_be_bytes());
    header[18..26].copy_from_slice(&meta_b.to_be_bytes());
    header
}

pub struct ParsedHeader<'a> {
    pub frame_type: u8,
    pub sender_role: u32,
    pub seq: u64,
    pub meta_a: u32,
    pub meta_b: u64,
    #[allow(dead_code)]
    pub header: &'a [u8],
    #[allow(dead_code)]
    pub ciphertext: &'a [u8],
}

pub fn parse_frame_header(frame: &[u8]) -> Result<ParsedHeader<'_>, String> {
    if frame.len() < HEADER_SIZE + 16 {
        return Err("Malformed frame: too short".to_string());
    }
    if frame[0] != PROTOCOL_VERSION {
        return Err(format!("Unsupported protocol version: {}", frame[0]));
    }
    let frame_type = frame[1];
    let sender_role = u32::from_be_bytes(frame[2..6].try_into().unwrap());
    let seq = u64::from_be_bytes(frame[6..14].try_into().unwrap());
    let meta_a = u32::from_be_bytes(frame[14..18].try_into().unwrap());
    let meta_b = u64::from_be_bytes(frame[18..26].try_into().unwrap());
    Ok(ParsedHeader {
        frame_type,
        sender_role,
        seq,
        meta_a,
        meta_b,
        header: &frame[0..HEADER_SIZE],
        ciphertext: &frame[HEADER_SIZE..],
    })
}

pub fn wrap_relay_frame(target_peer_id_hex: Option<&str>, encrypted_frame: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(RELAY_HEADER_SIZE + encrypted_frame.len());
    if let Some(id_hex) = target_peer_id_hex {
        if let Ok(bytes) = hex::decode(id_hex) {
            if bytes.len() == 8 {
                out.push(0x01);
                out.extend_from_slice(&bytes);
                out.extend_from_slice(encrypted_frame);
                return out;
            }
        }
    }
    out.push(0x00);
    out.extend_from_slice(&[0u8; 8]);
    out.extend_from_slice(encrypted_frame);
    out
}

pub fn unwrap_relay_frame(packet: &[u8]) -> Result<(u8, String, &[u8]), String> {
    if packet.len() <= RELAY_HEADER_SIZE {
        return Err("Malformed relay packet".to_string());
    }
    let mode = packet[0];
    let peer_id_hex = hex::encode(&packet[1..9]);
    Ok((mode, peer_id_hex, &packet[RELAY_HEADER_SIZE..]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_room_derivation_and_framing() {
        assert_eq!(normalize_join_code("https://freesend.app/#code=k7m9-p2x4"), "K7M9P2X4");
        assert_eq!(normalize_join_code("HTTPS://FREESEND.APP/#code=k7m9%2Dp2x4"), "K7M9P2X4");
        assert_eq!(normalize_join_code("http://127.0.0.1:3000/"), "");
        assert_eq!(normalize_join_code("code=abcd-1234"), "ABCD1234");
        assert_eq!(
            derive_room_id("K7M9-P2X4").unwrap(),
            derive_room_id("k7m9p2x4").unwrap()
        );
        let wrapped = wrap_relay_frame(Some("0123456789abcdef"), &[9, 8, 7]);
        let (mode, peer, frame) = unwrap_relay_frame(&wrapped).unwrap();
        assert_eq!(mode, 1);
        assert_eq!(peer, "0123456789abcdef");
        assert_eq!(frame, &[9, 8, 7]);
    }
}
