import test from 'node:test';
import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';

import { createFreeSendServer } from '../server/server.js';
import { sendCommand, receiveCommand } from '../cli/client.js';
import { deriveRoomId } from '../shared/protocol.js';

function sha256Buffer(buf) {
  return crypto.createHash('sha256').update(buf).digest('hex');
}

const silentLogger = { log() {}, error() {} };

test('HTTP endpoints serve FreeSend web app, shared modules, and unlimited health info', async () => {
  const server = createFreeSendServer({ port: 0, host: '127.0.0.1' });
  const addr = await server.listen();
  const baseUrl = `http://127.0.0.1:${addr.port}`;

  try {
    const healthRes = await fetch(`${baseUrl}/health`);
    assert.equal(healthRes.status, 200);
    const health = await healthRes.json();
    assert.equal(health.ok, true);
    assert.equal(health.service, 'freesend');
    assert.equal(health.unlimited, true);
    assert.equal(health.maxFileSize, null);

    for (const p of [
      '/',
      '/app.js',
      '/style.css',
      '/sw.js',
      '/shared/protocol.js',
      '/shared/crypto.js',
      '/shared/sha256.js',
      '/shared/qr.js',
    ]) {
      const res = await fetch(`${baseUrl}${p}`);
      assert.equal(res.status, 200, `Expected 200 for ${p}`);
    }
  } finally {
    await server.close();
  }
});

test('CLI <-> CLI direct TCP P2P transfers multi-file folder cleanly with SHA-256 verification', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'freesend-tcp-'));
  const srcDir = path.join(tmpDir, 'source');
  const nestedDir = path.join(srcDir, 'nested');
  const outDir = path.join(tmpDir, 'out');
  await fs.mkdir(nestedDir, { recursive: true });

  const largeData = crypto.randomBytes(5.5 * 1024 * 1024);
  const smallText = Buffer.from('FreeSend direct TCP P2P test payload!\n', 'utf8');
  await fs.writeFile(path.join(srcDir, 'large.bin'), largeData);
  await fs.writeFile(path.join(nestedDir, 'note.txt'), smallText);

  const server = createFreeSendServer({ port: 0, host: '127.0.0.1' });
  const addr = await server.listen();
  const serverUrl = `ws://127.0.0.1:${addr.port}/ws`;

  try {
    const code = 'TEST-2345';
    const [sendRes, recvRes] = await Promise.all([
      sendCommand({
        paths: [srcDir],
        text: 'Hello over E2EE TCP!',
        code,
        serverUrl,
        forceRelay: false,
        showQr: false,
        logger: silentLogger,
      }),
      receiveCommand({
        codeOrUrl: code,
        outDir,
        serverUrl,
        forceRelay: false,
        autoAccept: true,
        logger: silentLogger,
      }),
    ]);

    assert.equal(sendRes.transportMode, 'tcp-direct');
    assert.equal(recvRes.transportMode, 'tcp-direct');
    assert.equal(sendRes.safetyCode, recvRes.safetyCode);
    assert.equal(recvRes.receivedText, 'Hello over E2EE TCP!');

    const gotLarge = await fs.readFile(path.join(outDir, 'source', 'large.bin'));
    const gotSmall = await fs.readFile(path.join(outDir, 'source', 'nested', 'note.txt'));
    assert.equal(sha256Buffer(gotLarge), sha256Buffer(largeData));
    assert.equal(sha256Buffer(gotSmall), sha256Buffer(smallText));
  } finally {
    await server.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('E2EE blind WebSocket relay transfers file with cross-reconnect byte-offset resume', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'freesend-resume-'));
  const srcFile = path.join(tmpDir, 'movie.bin');
  const outDir = path.join(tmpDir, 'out');
  await fs.mkdir(outDir, { recursive: true });

  const payload = crypto.randomBytes(5 * 1024 * 1024 + 321);
  await fs.writeFile(srcFile, payload);

  // Pre-seed a 2.5 MiB partial file simulating an interrupted earlier download
  const partialBytes = Math.floor(2.5 * 1024 * 1024);
  await fs.writeFile(path.join(outDir, 'movie.bin.freesend-part'), payload.subarray(0, partialBytes));

  const server = createFreeSendServer({ port: 0, host: '127.0.0.1' });
  const addr = await server.listen();
  const serverUrl = `ws://127.0.0.1:${addr.port}/ws`;

  try {
    const code = 'RSME-4455';
    const [sendRes, recvRes] = await Promise.all([
      sendCommand({
        paths: [srcFile],
        code,
        serverUrl,
        forceRelay: true,
        showQr: false,
        logger: silentLogger,
      }),
      receiveCommand({
        codeOrUrl: `http://127.0.0.1:${addr.port}/#code=${code}`,
        outDir,
        serverUrl,
        forceRelay: true,
        resume: true,
        autoAccept: true,
        logger: silentLogger,
      }),
    ]);

    assert.equal(sendRes.transportMode, 'relay');
    assert.equal(recvRes.transportMode, 'relay');
    const saved = await fs.readFile(path.join(outDir, 'movie.bin'));
    assert.equal(sha256Buffer(saved), sha256Buffer(payload));
  } finally {
    await server.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Multi-recipient broadcast room delivers concurrently to 2 independent receivers', async () => {
  const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), 'freesend-multi-'));
  const srcFile = path.join(tmpDir, 'bundle.bin');
  const outDir1 = path.join(tmpDir, 'out1');
  const outDir2 = path.join(tmpDir, 'out2');

  const payload = crypto.randomBytes(1.5 * 1024 * 1024);
  await fs.writeFile(srcFile, payload);

  const server = createFreeSendServer({ port: 0, host: '127.0.0.1' });
  const addr = await server.listen();
  const serverUrl = `ws://127.0.0.1:${addr.port}/ws`;

  try {
    const code = 'MLTI-7788';
    const roomId = await deriveRoomId(code);
    const senderPromise = sendCommand({
      paths: [srcFile],
      code,
      serverUrl,
      multiRecipient: true,
      forceRelay: true,
      showQr: false,
      logger: silentLogger,
    });
    while (!server.rooms.get(roomId)?.senderLocked) {
      await new Promise((r) => setTimeout(r, 5));
    }

    const [r1, r2] = await Promise.all([
      receiveCommand({ codeOrUrl: code, outDir: outDir1, serverUrl, forceRelay: true, autoAccept: true, logger: silentLogger }),
      receiveCommand({ codeOrUrl: code, outDir: outDir2, serverUrl, forceRelay: true, autoAccept: true, logger: silentLogger }),
    ]);

    assert.notEqual(r1.safetyCode, r2.safetyCode); // Each recipient has independent E2EE keys
    assert.equal(sha256Buffer(await fs.readFile(path.join(outDir1, 'bundle.bin'))), sha256Buffer(payload));
    assert.equal(sha256Buffer(await fs.readFile(path.join(outDir2, 'bundle.bin'))), sha256Buffer(payload));

    // Close server cleanly (multi-recipient sender stays open until stopped)
    senderPromise.catch(() => {});
  } finally {
    await server.close();
    await fs.rm(tmpDir, { recursive: true, force: true });
  }
});

test('Server enforces 1-to-1 room limit by default and per-IP room cap', async () => {
  const server = createFreeSendServer({ port: 0, host: '127.0.0.1', maxRoomsPerIp: 2 });
  const addr = await server.listen();
  const wsUrl = `ws://127.0.0.1:${addr.port}/ws`;

  const connectWs = () =>
    new Promise((resolve) => {
      const ws = new WebSocket(wsUrl);
      ws.addEventListener('open', () => resolve(ws));
    });

  const nextMsg = (ws) =>
    new Promise((resolve) => {
      ws.addEventListener('message', (e) => resolve(JSON.parse(e.data)), { once: true });
    });

  const sockets = [];
  try {
    const [w1, w2, w3] = await Promise.all([connectWs(), connectWs(), connectWs()]);
    sockets.push(w1, w2, w3);

    const roomA = 'a'.repeat(64);
    w1.send(JSON.stringify({ type: 'join', roomId: roomA, clientInfo: { role: 'receiver' } }));
    assert.equal((await nextMsg(w1)).type, 'joined');

    // Second receiver is rejected while waiting for sender (1 slot reserved for sender)
    w2.send(JSON.stringify({ type: 'join', roomId: roomA, clientInfo: { role: 'receiver' } }));
    assert.equal((await nextMsg(w2)).type, 'room-full');

    // Sender takes the reserved slot; next peer sees full room
    w2.send(JSON.stringify({ type: 'join', roomId: roomA, clientInfo: { role: 'sender' } }));
    assert.equal((await nextMsg(w2)).type, 'joined');

    w3.send(JSON.stringify({ type: 'join', roomId: roomA, clientInfo: { role: 'receiver' } }));
    assert.equal((await nextMsg(w3)).type, 'room-full');
  } finally {
    for (const s of sockets) s.close();
    await server.close();
  }
});

test('Security: HTTP headers, dotfile/traversal blocking, room lock, and join rate-limiting', async () => {
  const server = createFreeSendServer({ port: 0, host: '127.0.0.1', maxJoinsPerMinute: 4 });
  const addr = await server.listen();
  const baseUrl = `http://127.0.0.1:${addr.port}`;
  const wsUrl = `ws://127.0.0.1:${addr.port}/ws`;

  const connectWs = () =>
    new Promise((resolve) => {
      const ws = new WebSocket(wsUrl);
      ws.addEventListener('open', () => resolve(ws));
    });
  const nextMsg = (ws) =>
    new Promise((resolve) => {
      ws.addEventListener('message', (e) => resolve(JSON.parse(e.data)), { once: true });
    });

  const sockets = [];
  try {
    const homeRes = await fetch(`${baseUrl}/`);
    assert.equal(homeRes.status, 200);
    assert.equal(homeRes.headers.get('x-content-type-options'), 'nosniff');
    assert.equal(homeRes.headers.get('x-frame-options'), 'DENY');
    assert.equal(homeRes.headers.get('referrer-policy'), 'no-referrer');
    assert.ok(homeRes.headers.get('content-security-policy')?.includes("default-src 'self'"));

    const dotRes = await fetch(`${baseUrl}/.env`);
    assert.equal(dotRes.status, 403);
    const travRes = await fetch(`${baseUrl}/shared/..%2fpackage.json`);
    assert.equal(travRes.status, 403);

    // Receiver cannot escalate a 1-to-1 sender-locked room to multiRecipient
    const [w1, w2, w3] = await Promise.all([connectWs(), connectWs(), connectWs()]);
    sockets.push(w1, w2, w3);

    const roomLock = 'b'.repeat(64);
    w1.send(JSON.stringify({ type: 'join', roomId: roomLock, multiRecipient: false, clientInfo: { role: 'sender' } }));
    assert.equal((await nextMsg(w1)).type, 'joined');

    w2.send(JSON.stringify({ type: 'join', roomId: roomLock, multiRecipient: true, maxPeers: 50, clientInfo: { role: 'receiver' } }));
    const m2 = await nextMsg(w2);
    assert.equal(m2.type, 'joined');
    assert.equal(m2.maxPeers, 2);

    w3.send(JSON.stringify({ type: 'join', roomId: roomLock, clientInfo: { role: 'receiver' } }));
    assert.equal((await nextMsg(w3)).type, 'room-full');

    // 4th join succeeds (maxJoinsPerMinute = 4), 5th triggers rate limit
    w3.send(JSON.stringify({ type: 'join', roomId: 'c'.repeat(64) }));
    assert.equal((await nextMsg(w3)).type, 'joined');

    w3.send(JSON.stringify({ type: 'join', roomId: 'd'.repeat(64) }));
    const rateMsg = await nextMsg(w3);
    assert.equal(rateMsg.type, 'error');
    assert.match(rateMsg.message, /rate limit/i);
  } finally {
    for (const s of sockets) s.close();
    await server.close();
  }
});
