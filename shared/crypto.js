/**
 * FreeSend — Shared WebCrypto E2EE helpers.
 * Uses ECDH P-256 + HKDF-SHA256 (bound to the join code) + AES-256-GCM.
 */

import {
  HEADER_SIZE,
  buildFrameHeader,
  parseFrameHeader,
  normalizeJoinCode,
  bytesToHex,
} from './protocol.js';

const textEncoder = new TextEncoder();

function getSubtle() {
  const s = globalThis.crypto?.subtle;
  if (!s) {
    throw new Error('End-to-end encryption requires HTTPS, localhost, or the FreeSend Desktop app.');
  }
  return s;
}

export async function createEphemeralKeyPair() {
  const subtle = getSubtle();
  const keyPair = await subtle.generateKey(
    { name: 'ECDH', namedCurve: 'P-256' },
    true,
    ['deriveBits']
  );
  const spki = await subtle.exportKey('spki', keyPair.publicKey);
  return {
    keyPair,
    publicKeyBase64: arrayBufferToBase64(spki),
  };
}

export async function deriveSessionKey({
  localKeyPair,
  localPublicKeyBase64,
  remotePublicKeyBase64,
  joinCode,
  extractable = false,
}) {
  const subtle = getSubtle();
  const normalizedCode = normalizeJoinCode(joinCode);
  if (!normalizedCode) throw new Error('Join code required for key derivation');

  const localCleanB64 = String(localPublicKeyBase64 || '').trim();
  const remoteCleanB64 = String(remotePublicKeyBase64 || '').trim();
  const remoteSpki = base64ToArrayBuffer(remoteCleanB64);
  const remotePubKey = await subtle.importKey(
    'spki',
    remoteSpki,
    { name: 'ECDH', namedCurve: 'P-256' },
    false,
    []
  );

  const sharedBits = await subtle.deriveBits(
    { name: 'ECDH', public: remotePubKey },
    localKeyPair.privateKey,
    256
  );

  const keysOrdered = [localCleanB64, remoteCleanB64].sort().join('|');
  const pskSaltInput = textEncoder.encode(`freesend-unlimited-psk:${normalizedCode}`);
  const pskSalt = await subtle.digest('SHA-256', pskSaltInput);

  const hkdfKey = await subtle.importKey('raw', sharedBits, 'HKDF', false, ['deriveKey', 'deriveBits']);

  const aesKey = await subtle.deriveKey(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: pskSalt,
      info: textEncoder.encode(`freesend-session-v1:${keysOrdered}`),
    },
    hkdfKey,
    { name: 'AES-GCM', length: 256 },
    Boolean(extractable),
    ['encrypt', 'decrypt']
  );

  const rawKey = extractable ? new Uint8Array(await subtle.exportKey('raw', aesKey)) : null;

  const sasBits = await subtle.deriveBits(
    {
      name: 'HKDF',
      hash: 'SHA-256',
      salt: pskSalt,
      info: textEncoder.encode(`freesend-sas-v1:${keysOrdered}`),
    },
    hkdfKey,
    64
  );

  const sasHex = bytesToHex(new Uint8Array(sasBits)).toUpperCase();
  const safetyCode = `${sasHex.slice(0, 4)}-${sasHex.slice(4, 8)}`;

  return { aesKey, rawKey, safetyCode };
}

export function buildIv(senderRole, seq) {
  const iv = new Uint8Array(12);
  const view = new DataView(iv.buffer);
  view.setUint32(0, senderRole >>> 0, false);
  view.setBigUint64(4, BigInt(seq), false);
  return iv;
}

export async function encryptFrame({
  aesKey,
  frameType,
  senderRole,
  seq,
  metaA = 0,
  metaB = 0,
  plaintext,
}) {
  const subtle = getSubtle();
  const header = buildFrameHeader({ frameType, senderRole, seq, metaA, metaB });
  const iv = buildIv(senderRole, seq);
  const cipherBuffer = await subtle.encrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: header,
      tagLength: 128,
    },
    aesKey,
    plaintext
  );
  const cipherBytes = new Uint8Array(cipherBuffer);
  const out = new Uint8Array(HEADER_SIZE + cipherBytes.byteLength);
  out.set(header, 0);
  out.set(cipherBytes, HEADER_SIZE);
  return out;
}

export async function decryptFrame({
  aesKey,
  frame,
  lastSeqByRole,
  expectedSenderRole = null,
  excludeSenderRole = null,
}) {
  const subtle = getSubtle();
  const parsed = parseFrameHeader(frame);
  if (expectedSenderRole !== null && parsed.senderRole !== expectedSenderRole) {
    throw new Error(`Unexpected frame sender role (${parsed.senderRole})`);
  }
  if (excludeSenderRole !== null && parsed.senderRole === excludeSenderRole) {
    throw new Error(`Rejected reflected frame from local role (${parsed.senderRole})`);
  }
  if (lastSeqByRole) {
    const prev = lastSeqByRole.get(parsed.senderRole) ?? 0n;
    if (parsed.seq <= prev) {
      throw new Error(`Replay or out-of-order frame detected (${parsed.seq} <= ${prev})`);
    }
  }
  const iv = buildIv(parsed.senderRole, parsed.seq);
  const plainBuffer = await subtle.decrypt(
    {
      name: 'AES-GCM',
      iv,
      additionalData: parsed.header,
      tagLength: 128,
    },
    aesKey,
    parsed.ciphertext
  );
  if (lastSeqByRole) {
    lastSeqByRole.set(parsed.senderRole, parsed.seq);
  }
  return {
    frameType: parsed.frameType,
    senderRole: parsed.senderRole,
    seq: parsed.seq,
    metaA: parsed.metaA,
    metaB: parsed.metaB,
    plaintext: new Uint8Array(plainBuffer),
  };
}

export function arrayBufferToBase64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  if (typeof Buffer !== 'undefined') {
    return Buffer.from(bytes).toString('base64');
  }
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToArrayBuffer(base64) {
  if (typeof Buffer !== 'undefined') {
    const buf = Buffer.from(base64, 'base64');
    return buf.buffer.slice(buf.byteOffset, buf.byteOffset + buf.byteLength);
  }
  const binary = atob(base64);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i++) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes.buffer;
}
