/**
 * FreeSend — Shared binary framing, relay envelope helpers, room derivation, and formatting.
 * Runs identically in Node.js (>=20) and modern browsers (ES modules).
 */

export const PROTOCOL_VERSION = 1;
export const CHUNK_SIZE = 128 * 1024; // 128 KiB per chunk (safe for WebRTC SCTP & WS)
export const WINDOW_BYTES = 4 * 1024 * 1024; // 4 MiB max unacknowledged in-flight bytes
export const ACK_INTERVAL_CHUNKS = 8; // ACK every 1 MiB

export const FRAME_TYPE = Object.freeze({
  CONTROL: 0x01,
  CHUNK: 0x02,
  ACK: 0x03,
});

export const SENDER_ROLE = Object.freeze({
  INITIATOR: 1,
  RESPONDER: 2,
});

export const HEADER_SIZE = 26;
export const RELAY_HEADER_SIZE = 9; // 1 byte mode (0x00 broadcast, 0x01 unicast) + 8 byte peerId

const CODE_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';
const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

/**
 * Generate a human-readable join code (default 8 chars formatted XXXX-XXXX).
 * @param {number} [length=8]
 * @returns {string}
 */
export function generateJoinCode(length = 8) {
  const bytes = new Uint8Array(length);
  globalThis.crypto.getRandomValues(bytes);
  let raw = '';
  for (let i = 0; i < length; i++) {
    raw += CODE_ALPHABET[bytes[i] % CODE_ALPHABET.length];
  }
  return formatJoinCode(raw);
}

/**
 * Format a join code into 4-character hyphenated groups.
 * @param {string} code
 * @returns {string}
 */
export function formatJoinCode(code) {
  const clean = normalizeJoinCode(code);
  return clean.match(/.{1,4}/g)?.join('-') || clean;
}

/**
 * Normalize a join code or URL containing #code= / ?code= / ?join= into canonical form.
 * @param {string} input
 * @returns {string}
 */
export function normalizeJoinCode(input) {
  if (!input || typeof input !== 'string') return '';
  let value = input.trim();
  const hasScheme = /^[a-z][a-z0-9+.-]*:\/\//i.test(value);
  if (hasScheme || /(?:^|[?&#])(code|join)=/i.test(value)) {
    try {
      const normalizedInput = hasScheme
        ? value
        : value.startsWith('?') || value.startsWith('#')
          ? `https://freesend.local/${value}`
          : `https://freesend.local/?${value.replace(/^\/+/, '')}`;
      const url = new URL(normalizedInput);
      const hashParams = new URLSearchParams(url.hash.replace(/^#/, ''));
      const fromHash = hashParams.get('code') || hashParams.get('join');
      const fromQuery = url.searchParams.get('code') || url.searchParams.get('join');
      if (fromHash) value = fromHash;
      else if (fromQuery) value = fromQuery;
      else return '';
    } catch {
      return '';
    }
  }
  return value.replace(/[\s-]+/g, '').toUpperCase();
}

/**
 * Derive a hex room ID from the join code using SHA-256.
 * The signaling server only ever sees this hash, never the raw join code.
 * @param {string} rawCode
 * @returns {Promise<string>}
 */
export async function deriveRoomId(rawCode) {
  const normalized = normalizeJoinCode(rawCode);
  if (!normalized) throw new Error('Join code cannot be empty');
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) {
    throw new Error('End-to-end encryption requires HTTPS, localhost, or the FreeSend Desktop app.');
  }
  const data = textEncoder.encode(`freesend-unlimited-room-v1:${normalized}`);
  const digest = await subtle.digest('SHA-256', data);
  return bytesToHex(new Uint8Array(digest));
}

/**
 * Build a 26-byte authenticated header for an encrypted frame.
 */
export function buildFrameHeader({ frameType, senderRole, seq, metaA = 0, metaB = 0 }) {
  const header = new Uint8Array(HEADER_SIZE);
  const view = new DataView(header.buffer);
  view.setUint8(0, PROTOCOL_VERSION);
  view.setUint8(1, frameType);
  view.setUint32(2, senderRole >>> 0, false);
  view.setBigUint64(6, BigInt(seq), false);
  view.setUint32(14, metaA >>> 0, false);
  view.setBigUint64(18, BigInt(metaB), false);
  return header;
}

/**
 * Parse a 26-byte header from a binary frame.
 * @param {Uint8Array} frame
 */
export function parseFrameHeader(frame) {
  if (!(frame instanceof Uint8Array) || frame.byteLength < HEADER_SIZE + 16) {
    throw new Error('Malformed frame: too short');
  }
  const view = new DataView(frame.buffer, frame.byteOffset, HEADER_SIZE);
  const version = view.getUint8(0);
  if (version !== PROTOCOL_VERSION) {
    throw new Error(`Unsupported protocol version: ${version}`);
  }
  const frameType = view.getUint8(1);
  const senderRole = view.getUint32(2, false);
  const seq = view.getBigUint64(6, false);
  const metaA = view.getUint32(14, false);
  const metaB = Number(view.getBigUint64(18, false));
  const header = frame.subarray(0, HEADER_SIZE);
  const ciphertext = frame.subarray(HEADER_SIZE);
  return { version, frameType, senderRole, seq, metaA, metaB, header, ciphertext };
}

/**
 * Wrap an encrypted frame with a 9-byte WebSocket relay routing header.
 * Allows concurrent 1-to-Many E2EE streams without server inspecting payloads.
 * @param {string|null} targetPeerIdHex 16-char hex peerId or null for broadcast
 * @param {Uint8Array} encryptedFrame
 * @returns {Uint8Array}
 */
export function wrapRelayFrame(targetPeerIdHex, encryptedFrame) {
  const out = new Uint8Array(RELAY_HEADER_SIZE + encryptedFrame.byteLength);
  if (targetPeerIdHex && /^[a-fA-F0-9]{16}$/.test(targetPeerIdHex)) {
    out[0] = 0x01;
    out.set(hexToBytes(targetPeerIdHex), 1);
  } else {
    out[0] = 0x00;
  }
  out.set(encryptedFrame, RELAY_HEADER_SIZE);
  return out;
}

/**
 * Unwrap a 9-byte WebSocket relay routing header.
 * @param {Uint8Array} packet
 * @returns {{ mode: number, peerIdHex: string, frame: Uint8Array }}
 */
export function unwrapRelayFrame(packet) {
  if (!(packet instanceof Uint8Array) || packet.byteLength <= RELAY_HEADER_SIZE) {
    throw new Error('Malformed relay packet');
  }
  const mode = packet[0];
  const peerIdHex = bytesToHex(packet.subarray(1, 9));
  const frame = packet.subarray(RELAY_HEADER_SIZE);
  return { mode, peerIdHex, frame };
}

export function encodeJson(obj) {
  return textEncoder.encode(JSON.stringify(obj));
}

export function decodeJson(bytes) {
  return JSON.parse(textDecoder.decode(bytes));
}

export function bytesToHex(bytes) {
  let out = '';
  for (let i = 0; i < bytes.length; i++) {
    out += bytes[i].toString(16).padStart(2, '0');
  }
  return out;
}

export function hexToBytes(hex) {
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

export function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  const units = ['KB', 'MB', 'GB', 'TB', 'PB'];
  let val = bytes / 1024;
  let idx = 0;
  while (val >= 1024 && idx < units.length - 1) {
    val /= 1024;
    idx++;
  }
  return `${val >= 100 ? val.toFixed(0) : val >= 10 ? val.toFixed(1) : val.toFixed(2)} ${units[idx]}`;
}

export function formatDuration(seconds) {
  if (!Number.isFinite(seconds) || seconds < 0) return '--';
  const s = Math.ceil(seconds);
  if (s < 60) return `${s}s`;
  const m = Math.floor(s / 60);
  const remS = s % 60;
  if (m < 60) return `${m}m ${remS}s`;
  const h = Math.floor(m / 60);
  const remM = m % 60;
  return `${h}h ${remM}m`;
}
