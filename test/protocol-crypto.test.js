import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';

import {
  FRAME_TYPE,
  SENDER_ROLE,
  generateJoinCode,
  formatJoinCode,
  normalizeJoinCode,
  deriveRoomId,
  wrapRelayFrame,
  unwrapRelayFrame,
  encodeJson,
  decodeJson,
  formatBytes,
} from '../shared/protocol.js';
import {
  createEphemeralKeyPair,
  deriveSessionKey,
  encryptFrame,
  decryptFrame,
} from '../shared/crypto.js';
import { StreamingSha256 } from '../shared/sha256.js';
import { encodeQrMatrix, renderQrToAscii } from '../shared/qr.js';

test('join code normalization, relay envelope, and hashed room derivation', async () => {
  const code = generateJoinCode(8);
  assert.match(code, /^[A-Z2-9]{4}-[A-Z2-9]{4}$/);

  assert.equal(normalizeJoinCode('k7m9 p2x4'), 'K7M9P2X4');
  assert.equal(normalizeJoinCode('https://freesend.app/#code=k7m9-p2x4'), 'K7M9P2X4');
  assert.equal(normalizeJoinCode('https://freesend.app/?join=ab12cd34'), 'AB12CD34');
  assert.equal(normalizeJoinCode('HTTPS://freesend.app/?code=xy99-2345'), 'XY992345');
  assert.equal(normalizeJoinCode('http://127.0.0.1:3000/'), '');
  assert.equal(normalizeJoinCode('code=ab12-cd34'), 'AB12CD34');
  assert.equal(formatJoinCode('abcd2345'), 'ABCD-2345');

  const r1 = await deriveRoomId('K7M9-P2X4');
  const r2 = await deriveRoomId('k7m9p2x4');
  const r3 = await deriveRoomId('K7M9-P2X5');
  assert.equal(r1, r2);
  assert.notEqual(r1, r3);
  assert.equal(r1.length, 64);

  const payload = new Uint8Array([1, 2, 3, 4, 5]);
  const wrapped = wrapRelayFrame('0123456789abcdef', payload);
  const unwrapped = unwrapRelayFrame(wrapped);
  assert.equal(unwrapped.mode, 1);
  assert.equal(unwrapped.peerIdHex, '0123456789abcdef');
  assert.deepEqual(unwrapped.frame, payload);
});

test('StreamingSha256 matches Node crypto SHA-256 across arbitrary chunk splits', () => {
  const data = crypto.randomBytes(300 * 1024 + 137);
  const expected = crypto.createHash('sha256').update(data).digest('hex');

  const hasher = new StreamingSha256();
  let off = 0;
  const sizes = [1, 63, 64, 65, 4096, 65535, 128 * 1024];
  let idx = 0;
  while (off < data.length) {
    const step = sizes[idx++ % sizes.length];
    const end = Math.min(off + step, data.length);
    hasher.update(data.subarray(off, end));
    off = end;
  }
  assert.equal(hasher.digestHex(), expected);

  // Verify non-Uint8Array TypedArrays and DataViews hash underlying byte slice accurately
  const rawBuf = new ArrayBuffer(12);
  const viewBytes = new Uint8Array(rawBuf, 2, 8);
  viewBytes.set([10, 20, 30, 40, 50, 60, 70, 80]);
  const expectedSliceHash = crypto.createHash('sha256').update(viewBytes).digest('hex');

  const dvHasher = new StreamingSha256();
  dvHasher.update(new DataView(rawBuf, 2, 8));
  assert.equal(dvHasher.digestHex(), expectedSliceHash);

  const u16Hasher = new StreamingSha256();
  u16Hasher.update(new Uint16Array(rawBuf, 2, 4));
  assert.equal(u16Hasher.digestHex(), expectedSliceHash);
});

test('ECDH + PSK-bound AES-256-GCM encryption, tamper detection, and replay protection', async () => {
  const alice = await createEphemeralKeyPair();
  const bob = await createEphemeralKeyPair();

  const aliceSession = await deriveSessionKey({
    localKeyPair: alice.keyPair,
    localPublicKeyBase64: alice.publicKeyBase64,
    remotePublicKeyBase64: bob.publicKeyBase64,
    joinCode: 'ABCD-2345',
  });
  const bobSession = await deriveSessionKey({
    localKeyPair: bob.keyPair,
    localPublicKeyBase64: bob.publicKeyBase64,
    remotePublicKeyBase64: alice.publicKeyBase64,
    joinCode: 'abcd2345',
  });

  assert.equal(aliceSession.safetyCode, bobSession.safetyCode);

  const payload = encodeJson({ hello: 'freesend', unlimited: true });
  const frame = await encryptFrame({
    aesKey: aliceSession.aesKey,
    frameType: FRAME_TYPE.CONTROL,
    senderRole: SENDER_ROLE.INITIATOR,
    seq: 1n,
    metaA: 3,
    metaB: 1024,
    plaintext: payload,
  });

  const bobSeqMap = new Map();
  const decrypted = await decryptFrame({
    aesKey: bobSession.aesKey,
    frame,
    lastSeqByRole: bobSeqMap,
  });
  assert.equal(decrypted.frameType, FRAME_TYPE.CONTROL);
  assert.equal(decrypted.metaA, 3);
  assert.equal(decrypted.metaB, 1024);
  assert.deepEqual(decodeJson(decrypted.plaintext), { hello: 'freesend', unlimited: true });

  await assert.rejects(
    decryptFrame({
      aesKey: bobSession.aesKey,
      frame,
      excludeSenderRole: SENDER_ROLE.INITIATOR,
    }),
    /reflected/i
  );

  await assert.rejects(
    decryptFrame({ aesKey: bobSession.aesKey, frame, lastSeqByRole: bobSeqMap }),
    /Replay/
  );

  const tampered = new Uint8Array(frame);
  tampered[15] ^= 0xff;
  await assert.rejects(decryptFrame({ aesKey: bobSession.aesKey, frame: tampered }));

  const eveSession = await deriveSessionKey({
    localKeyPair: bob.keyPair,
    localPublicKeyBase64: bob.publicKeyBase64,
    remotePublicKeyBase64: alice.publicKeyBase64,
    joinCode: 'WRONG-CODE',
  });
  assert.notEqual(eveSession.safetyCode, aliceSession.safetyCode);
  await assert.rejects(decryptFrame({ aesKey: eveSession.aesKey, frame }));
});

test('QR code encoder generates valid matrix and ASCII output', () => {
  const { size, modules } = encodeQrMatrix('https://freesend.local/#code=K7M9-P2X4');
  assert.ok(size >= 21 && (size - 17) % 4 === 0);
  assert.equal(modules[0][0], true);
  assert.equal(modules[3][3], true);
  assert.equal(modules[3][size - 4], true);
  assert.equal(modules[size - 4][3], true);
  assert.equal(modules[size - 8][8], true);

  const ascii = renderQrToAscii('https://freesend.local/#code=K7M9-P2X4');
  assert.ok(ascii.split('\n').length > 10);
});

test('formatBytes scales cleanly past 1 GB and 1 TB', () => {
  assert.equal(formatBytes(512), '512 B');
  assert.equal(formatBytes(2 * 1024 ** 3), '2.00 GB');
  assert.equal(formatBytes(5 * 1024 ** 4), '5.00 TB');
});
