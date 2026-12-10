/**
 * FreeSend — Node.js CLI Transport & Unlimited Streaming Engine.
 * Supports:
 * - Parallel LAN/Direct TCP P2P upgrade (CLI <-> CLI)
 * - Unlimited E2EE blind WebSocket relay with 9-byte multi-peer routing (CLI <-> Web / CLI)
 * - 1-to-1 private rooms & --multi broadcast rooms
 * - Cross-reconnect byte-offset resume (.freesend-part) + full-file SHA-256 verification
 */

import fs from 'node:fs';
import fsp from 'node:fs/promises';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import crypto from 'node:crypto';
import readline from 'node:readline/promises';
import { once } from 'node:events';

import {
  CHUNK_SIZE,
  WINDOW_BYTES,
  ACK_INTERVAL_CHUNKS,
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
import { renderQrToAscii } from '../shared/qr.js';

function getLocalIpv4Addresses() {
  const result = [];
  const nets = os.networkInterfaces();
  for (const entries of Object.values(nets)) {
    if (!entries) continue;
    for (const info of entries) {
      if (info.family === 'IPv4' && !info.internal) {
        result.push(info.address);
      }
    }
  }
  if (!result.includes('127.0.0.1')) result.unshift('127.0.0.1');
  return result;
}

async function collectInputFiles(inputPaths) {
  const files = [];

  async function walk(targetPath, baseDir, rootName) {
    const stat = await fsp.stat(targetPath);
    if (stat.isDirectory()) {
      const entries = await fsp.readdir(targetPath, { withFileTypes: true });
      for (const entry of entries) {
        await walk(path.join(targetPath, entry.name), baseDir, rootName);
      }
    } else if (stat.isFile()) {
      const rel = baseDir
        ? path.posix.join(rootName, path.relative(baseDir, targetPath).split(path.sep).join('/'))
        : path.basename(targetPath);
      files.push({
        fullPath: path.resolve(targetPath),
        name: path.basename(targetPath),
        relativePath: rel,
        size: stat.size,
      });
    }
  }

  for (const p of inputPaths) {
    const resolved = path.resolve(p);
    const stat = await fsp.stat(resolved);
    if (stat.isDirectory()) {
      await walk(resolved, resolved, path.basename(resolved));
    } else if (stat.isFile()) {
      await walk(resolved, null, null);
    }
  }
  return files;
}

const WIN_RESERVED_RE = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;

function sanitizeOutputPath(outDir, relativePath) {
  const base = path.resolve(outDir);
  const parts = String(relativePath || 'download.bin')
    .replace(/\\/g, '/')
    .split('/')
    .map((seg) => seg.replace(/[\x00-\x1f<>:"|?*]/g, '_').trim())
    .filter((seg) => seg && seg !== '.' && seg !== '..')
    .map((seg) => (WIN_RESERVED_RE.test(seg) ? `_${seg}` : seg));
  let safeRel = parts.length > 0 ? parts.join(path.sep) : 'download.bin';
  if (safeRel.endsWith('.freesend-part')) {
    safeRel += '.bin';
  }
  const target = path.resolve(base, safeRel);
  if (target !== base && !target.startsWith(base + path.sep)) {
    throw new Error(`Unsafe relative path blocked: ${relativePath}`);
  }
  return target;
}

async function toUint8Array(data) {
  if (data instanceof Uint8Array) return data;
  if (data instanceof ArrayBuffer) return new Uint8Array(data);
  if (typeof Blob !== 'undefined' && data instanceof Blob) {
    return new Uint8Array(await data.arrayBuffer());
  }
  return new Uint8Array(Buffer.from(data));
}

function encodeTcpPacket(frame) {
  const header = Buffer.allocUnsafe(4);
  header.writeUInt32BE(frame.byteLength, 0);
  return Buffer.concat([header, Buffer.from(frame.buffer, frame.byteOffset, frame.byteLength)]);
}

function attachTcpFrameReader(socket, onFrame, onError = () => {}) {
  let buf = Buffer.alloc(0);
  let draining = false;
  let pendingData = false;

  async function drainFrames() {
    if (draining) {
      pendingData = true;
      return;
    }
    draining = true;
    try {
      do {
        pendingData = false;
        while (buf.length >= 4) {
          const len = buf.readUInt32BE(0);
          if (len > 8 * 1024 * 1024) {
            socket.destroy(new Error('TCP frame too large'));
            return;
          }
          if (buf.length < 4 + len) break;
          const frame = new Uint8Array(buf.subarray(4, 4 + len));
          buf = buf.subarray(4 + len);
          await onFrame(frame);
        }
      } while (pendingData);
    } catch (err) {
      onError(err);
    } finally {
      draining = false;
    }
  }

  socket.on('data', (chunk) => {
    buf = buf.length === 0 ? chunk : Buffer.concat([buf, chunk]);
    void drainFrames();
  });
}

async function tryConnectTcpEndpoint(endpoint, roomId, peerId, timeoutMs = 1200) {
  return new Promise((resolve, reject) => {
    const socket = net.createConnection({ host: endpoint.host, port: endpoint.port });
    let settled = false;
    const timer = setTimeout(() => {
      if (!settled) {
        settled = true;
        socket.destroy();
        reject(new Error('TCP probe timeout'));
      }
    }, timeoutMs);

    socket.once('error', (err) => {
      if (!settled) {
        settled = true;
        clearTimeout(timer);
        reject(err);
      }
    });

    socket.once('connect', () => {
      socket.setNoDelay(true);
      socket.write(Buffer.from(`FSEND1:${roomId}:${peerId}\n`, 'utf8'));
      let ackBuf = Buffer.alloc(0);
      const onAck = (chunk) => {
        ackBuf = Buffer.concat([ackBuf, chunk]);
        const idx = ackBuf.indexOf(0x0a);
        if (idx !== -1) {
          const line = ackBuf.subarray(0, idx).toString('utf8');
          const leftover = ackBuf.subarray(idx + 1);
          socket.off('data', onAck);
          if (!settled) {
            settled = true;
            clearTimeout(timer);
            if (line === 'OK') {
              resolve({ socket, leftover });
            } else {
              socket.destroy();
              reject(new Error('TCP handshake rejected'));
            }
          }
        }
      };
      socket.on('data', onAck);
    });
  });
}

async function probeTcpEndpointsParallel(endpoints, roomId, peerId) {
  if (!Array.isArray(endpoints) || endpoints.length === 0) return null;
  const attempts = endpoints.map((ep) => tryConnectTcpEndpoint(ep, roomId, peerId, 1200));
  try {
    const winner = await Promise.any(attempts);
    // Destroy any slower duplicate connections
    for (const p of attempts) {
      p.then((res) => {
        if (res && res.socket !== winner.socket) {
          try { res.socket.destroy(); } catch {}
        }
      }).catch(() => {});
    }
    return winner;
  } catch {
    return null;
  }
}

async function hashFilePrefix(filePath, byteCount) {
  const hash = crypto.createHash('sha256');
  if (byteCount <= 0) return hash;
  const handle = await fsp.open(filePath, 'r');
  const buf = Buffer.allocUnsafe(Math.min(1024 * 1024, byteCount));
  let pos = 0;
  try {
    while (pos < byteCount) {
      const toRead = Math.min(buf.length, byteCount - pos);
      const { bytesRead } = await handle.read(buf, 0, toRead, pos);
      if (bytesRead <= 0) break;
      hash.update(buf.subarray(0, bytesRead));
      pos += bytesRead;
    }
  } finally {
    await handle.close();
  }
  return hash;
}

function defaultWebOriginFromWs(wsUrl) {
  const u = new URL(wsUrl);
  const proto = u.protocol === 'wss:' ? 'https:' : 'http:';
  return `${proto}//${u.host}`;
}

/**
 * Send files/folders and/or encrypted text via Direct TCP P2P (CLI<->CLI) or Unlimited Relay (CLI<->Web/CLI).
 */
export async function sendCommand({
  paths = [],
  text = null,
  code = null,
  serverUrl = process.env.FREESEND_SERVER || 'ws://127.0.0.1:3000/ws',
  forceRelay = false,
  multiRecipient = false,
  showQr = true,
  deviceName = os.hostname() || 'FreeSend CLI',
  logger = console,
  onProgress = null,
}) {
  const files = paths.length > 0 ? await collectInputFiles(paths) : [];
  if (files.length === 0 && !text) {
    throw new Error('Provide at least one file/folder or --text to send.');
  }

  const joinCode = code ? formatJoinCode(code) : generateJoinCode(8);
  const roomId = await deriveRoomId(joinCode);
  const totalBytes = files.reduce((s, f) => s + f.size, 0);
  const shareUrl = `${defaultWebOriginFromWs(serverUrl)}/#code=${joinCode}`;
  const localKeys = await createEphemeralKeyPair();

  const peers = new Map(); // remotePeerId -> peerState
  let tcpServer = null;
  let tcpEndpoints = [];
  let ws = null;
  let closed = false;
  let completedCount = 0;

  let resolveDone;
  let rejectDone;
  const donePromise = new Promise((res, rej) => {
    resolveDone = res;
    rejectDone = rej;
  });

  function cleanup() {
    if (closed) return;
    closed = true;
    for (const p of peers.values()) {
      try { p.tcpSocket?.destroy(); } catch {}
    }
    peers.clear();
    try { tcpServer?.close(); } catch {}
    try { ws?.close(); } catch {}
  }

  function getOrCreatePeer(remotePeerId) {
    if (peers.has(remotePeerId)) return peers.get(remotePeerId);
    const state = {
      id: remotePeerId,
      aesKey: null,
      safetyCode: null,
      transportMode: null,
      tcpSocket: null,
      sendSeq: 1n,
      lastSeqByRole: new Map(),
      sentKeyExchange: false,
      manifestSent: false,
      transferring: false,
      ackedByFile: new Map(),
      ackWaiters: [],
      remoteCapabilities: {},
    };
    peers.set(remotePeerId, state);
    return state;
  }

  async function sendEncryptedTo(peerState, frameType, plaintext, metaA = 0, metaB = 0) {
    if (closed || !peerState.aesKey) throw new Error('Session closed');
    const seq = peerState.sendSeq++;
    const frame = await encryptFrame({
      aesKey: peerState.aesKey,
      frameType,
      senderRole: SENDER_ROLE.INITIATOR,
      seq,
      metaA,
      metaB,
      plaintext,
    });
    if (peerState.transportMode === 'tcp-direct' && peerState.tcpSocket && !peerState.tcpSocket.destroyed) {
      const ok = peerState.tcpSocket.write(encodeTcpPacket(frame));
      if (!ok) await once(peerState.tcpSocket, 'drain');
      return;
    }
    if (ws && ws.readyState === WebSocket.OPEN) {
      while (!closed && ws.bufferedAmount > 4 * 1024 * 1024) {
        await new Promise((r) => setTimeout(r, 10));
      }
      ws.send(wrapRelayFrame(peerState.id, frame));
      return;
    }
    throw new Error('Transport disconnected');
  }

  async function activateAndSendManifest(peerState, mode) {
    if (peerState.manifestSent || !peerState.aesKey || closed) return;
    peerState.manifestSent = true;
    peerState.transportMode = mode;
    logger.log(`Peer ${peerState.id.slice(0, 6)} connected! Transport: ${mode} | Safety Code: ${peerState.safetyCode}`);
    await sendEncryptedTo(
      peerState,
      FRAME_TYPE.CONTROL,
      encodeJson({
        kind: 'manifest',
        files: files.map((f) => ({
          name: f.name,
          relativePath: f.relativePath,
          size: f.size,
          type: 'application/octet-stream',
        })),
        text: text || null,
      })
    );
    if (files.length === 0 && text) {
      logger.log('Encrypted text delivered.');
      if (!multiRecipient) {
        cleanup();
        resolveDone({ joinCode, safetyCode: peerState.safetyCode, transportMode: mode, totalBytes: 0, filesCount: 0 });
      }
    }
  }

  async function streamFilesToPeer(peerState, offsets = {}) {
    if (peerState.transferring) return;
    peerState.transferring = true;
    const startMs = Date.now();
    let totalSent = 0;

    for (let fileIndex = 0; fileIndex < files.length; fileIndex++) {
      const f = files[fileIndex];
      const resumeOffset = Math.min(Math.max(Number(offsets[fileIndex] || 0), 0), f.size);
      const hasher = await hashFilePrefix(f.fullPath, resumeOffset);
      if (resumeOffset > 0) {
        totalSent += resumeOffset;
        peerState.ackedByFile.set(fileIndex, resumeOffset);
      }

      const handle = await fsp.open(f.fullPath, 'r');
      const chunkBuf = Buffer.allocUnsafe(CHUNK_SIZE);
      let offset = resumeOffset;
      try {
        while (offset < f.size) {
          if (closed) return;
          while (!closed) {
            const acked = peerState.ackedByFile.get(fileIndex) ?? 0;
            if (offset - acked < WINDOW_BYTES) break;
            await new Promise((resolve) => {
              const t = setTimeout(resolve, 40);
              peerState.ackWaiters.push(() => {
                clearTimeout(t);
                resolve();
              });
            });
          }
          const toRead = Math.min(CHUNK_SIZE, f.size - offset);
          const { bytesRead } = await handle.read(chunkBuf, 0, toRead, offset);
          if (bytesRead <= 0) break;
          const slice = chunkBuf.subarray(0, bytesRead);
          hasher.update(slice);
          await sendEncryptedTo(peerState, FRAME_TYPE.CHUNK, new Uint8Array(slice), fileIndex, offset);
          offset += bytesRead;
          totalSent += bytesRead;
          if (onProgress) {
            const elapsed = Math.max((Date.now() - startMs) / 1000, 0.05);
            onProgress({ totalSent, totalBytes, file: f.relativePath, speed: totalSent / elapsed });
          }
        }
      } finally {
        await handle.close();
      }

      const sha256 = hasher.digest('hex');
      await sendEncryptedTo(peerState, FRAME_TYPE.CONTROL, encodeJson({ kind: 'file-done', fileIndex, sha256 }));
    }

    await sendEncryptedTo(peerState, FRAME_TYPE.CONTROL, encodeJson({ kind: 'transfer-complete' }));
    peerState.totalSent = totalSent;
    peerState.awaitingFinalAck = true;
    logger.log(`\nTransfer sent to ${peerState.id.slice(0, 6)} (${formatBytes(totalSent)} via ${peerState.transportMode}); awaiting SHA-256 confirmation...`);
  }

  async function handleIncomingFrame(peerState, rawBytes) {
    if (!peerState.aesKey || closed) return;
    const decoded = await decryptFrame({
      aesKey: peerState.aesKey,
      frame: rawBytes,
      lastSeqByRole: peerState.lastSeqByRole,
    });
    if (decoded.frameType === FRAME_TYPE.ACK) {
      peerState.ackedByFile.set(decoded.metaA, decoded.metaB);
      peerState.ackWaiters.splice(0).forEach((fn) => fn());
    } else if (decoded.frameType === FRAME_TYPE.CONTROL) {
      const msg = decodeJson(decoded.plaintext);
      if (msg.kind === 'accept') {
        void streamFilesToPeer(peerState, msg.offsets || {}).catch((err) => {
          cleanup();
          rejectDone(err);
        });
      } else if (msg.kind === 'transfer-ack') {
        completedCount++;
        logger.log(`Recipient ${peerState.id.slice(0, 6)} verified SHA-256 ✓`);
        if (!multiRecipient) {
          const result = {
            joinCode,
            safetyCode: peerState.safetyCode,
            transportMode: peerState.transportMode,
            totalBytes: peerState.totalSent ?? 0,
            filesCount: files.length,
          };
          cleanup();
          resolveDone(result);
        }
      } else if (msg.kind === 'decline' || msg.kind === 'cancel') {
        if (!multiRecipient) {
          cleanup();
          rejectDone(new Error(`Transfer ${msg.kind}ed by recipient`));
        }
      }
    }
  }

  if (!forceRelay) {
    tcpServer = net.createServer((socket) => {
      socket.setNoDelay(true);
      let buf = Buffer.alloc(0);
      const onHandshake = (chunk) => {
        buf = Buffer.concat([buf, chunk]);
        const nl = buf.indexOf(0x0a);
        if (nl === -1) {
          if (buf.length > 512) socket.destroy();
          return;
        }
        const line = buf.subarray(0, nl).toString('utf8');
        const remainder = buf.subarray(nl + 1);
        socket.off('data', onHandshake);

        const parts = line.split(':');
        if (parts.length !== 3 || parts[0] !== 'FSEND1' || parts[1] !== roomId) {
          socket.destroy();
          return;
        }
        const remotePeerId = parts[2];
        const peerState = getOrCreatePeer(remotePeerId);
        if (peerState.tcpSocket) {
          socket.destroy();
          return;
        }
        peerState.tcpSocket = socket;
        socket.write(Buffer.from('OK\n', 'utf8'));
        attachTcpFrameReader(
          socket,
          (frame) => handleIncomingFrame(peerState, frame),
          (err) => {
            cleanup();
            rejectDone(err);
          }
        );
        if (remainder.length > 0) socket.emit('data', remainder);
      };
      socket.on('data', onHandshake);
      socket.on('error', () => {});
    });

    await new Promise((resolve) => tcpServer.listen(0, '0.0.0.0', resolve));
    const addr = tcpServer.address();
    tcpEndpoints = getLocalIpv4Addresses().map((host) => ({ host, port: addr.port }));
  }

  logger.log('');
  logger.log(`FreeSend — Ready to Share (${files.length} file(s), ${formatBytes(totalBytes)})`);
  logger.log(`Mode      : ${multiRecipient ? 'Multi-Recipient (up to 25)' : '1-to-1 Private'}`);
  logger.log(`Join Code : ${joinCode}`);
  logger.log(`Web Link  : ${shareUrl}`);
  if (showQr) {
    logger.log('\nScan QR with phone / browser:');
    logger.log(renderQrToAscii(shareUrl));
  }
  logger.log('\nWaiting for recipient...');

  ws = new WebSocket(serverUrl);
  ws.binaryType = 'arraybuffer';

  function sendKeyExchangeTo(peerState) {
    if (peerState.sentKeyExchange) return;
    peerState.sentKeyExchange = true;
    ws.send(
      JSON.stringify({
        type: 'key-exchange',
        to: peerState.id,
        publicKeyBase64: localKeys.publicKeyBase64,
        capabilities: {
          deviceName,
          supportsWebRTC: false,
          forceRelay,
          tcpEndpoints,
        },
      })
    );
  }

  ws.addEventListener('open', () => {
    ws.send(
      JSON.stringify({
        type: 'join',
        roomId,
        multiRecipient,
        maxPeers: multiRecipient ? 25 : 2,
        clientInfo: { deviceName, role: 'sender', supportsWebRTC: false },
      })
    );
  });

  let wsQueue = Promise.resolve();
  ws.addEventListener('message', (ev) => {
    wsQueue = wsQueue.then(async () => {
      try {
        if (typeof ev.data !== 'string') {
          const { peerIdHex, frame } = unwrapRelayFrame(await toUint8Array(ev.data));
          const peerState = peers.get(peerIdHex);
          if (peerState) await handleIncomingFrame(peerState, frame);
          return;
        }
        const msg = JSON.parse(ev.data);
        if (msg.type === 'joined' && msg.peers) {
          for (const p of msg.peers) {
            if (p.clientInfo?.role !== 'sender') sendKeyExchangeTo(getOrCreatePeer(p.peerId));
          }
        } else if (msg.type === 'peer-joined') {
          if (msg.clientInfo?.role !== 'sender') sendKeyExchangeTo(getOrCreatePeer(msg.peerId));
        } else if (msg.type === 'key-exchange' && msg.from && msg.capabilities?.role !== 'sender') {
          const peerState = getOrCreatePeer(msg.from);
          peerState.remoteCapabilities = msg.capabilities || {};
          sendKeyExchangeTo(peerState);
          if (!peerState.aesKey) {
            const derived = await deriveSessionKey({
              localKeyPair: localKeys.keyPair,
              localPublicKeyBase64: localKeys.publicKeyBase64,
              remotePublicKeyBase64: msg.publicKeyBase64,
              joinCode,
            });
            peerState.aesKey = derived.aesKey;
            peerState.safetyCode = derived.safetyCode;
            if (!peerState.remoteCapabilities.isCli || forceRelay || peerState.remoteCapabilities.forceRelay) {
              await activateAndSendManifest(peerState, 'relay');
            }
          }
        } else if (msg.type === 'transport-switch' && msg.from) {
          const peerState = getOrCreatePeer(msg.from);
          const mode = msg.mode === 'tcp-direct' && peerState.tcpSocket ? 'tcp-direct' : 'relay';
          await activateAndSendManifest(peerState, mode);
        } else if (msg.type === 'peer-left') {
          const peerState = peers.get(msg.peerId);
          if (peerState && !peerState.transferring && !multiRecipient && completedCount === 0) {
            cleanup();
            rejectDone(new Error('Recipient disconnected before transfer finished'));
          }
        }
      } catch (err) {
        cleanup();
        rejectDone(err);
      }
    });
  });

  ws.addEventListener('error', () => {
    cleanup();
    rejectDone(new Error(`Failed to connect to server at ${serverUrl}`));
  });

  ws.addEventListener('close', () => {
    if (!closed) {
      cleanup();
      if (multiRecipient) {
        resolveDone({ joinCode, completedCount, filesCount: files.length });
      } else {
        rejectDone(new Error('Signaling connection closed before transfer completed'));
      }
    }
  });

  return donePromise;
}

/**
 * Receive files/text from any FreeSend Web or CLI sender with auto-resume & SHA-256 verification.
 */
export async function receiveCommand({
  codeOrUrl,
  outDir = './downloads',
  serverUrl = process.env.FREESEND_SERVER || 'ws://127.0.0.1:3000/ws',
  forceRelay = false,
  autoAccept = false,
  resume = true,
  deviceName = os.hostname() || 'FreeSend CLI',
  logger = console,
  onProgress = null,
}) {
  const normalized = normalizeJoinCode(codeOrUrl);
  if (!normalized) throw new Error('Valid join code or URL is required');
  const joinCode = formatJoinCode(normalized);
  const roomId = await deriveRoomId(joinCode);

  await fsp.mkdir(outDir, { recursive: true });

  const localKeys = await createEphemeralKeyPair();
  const lastSeqByRole = new Map();
  let sendSeq = 1n;
  let localPeerId = null;
  let senderPeerId = null;
  let aesKey = null;
  let safetyCode = null;
  let transportMode = 'relay';
  let tcpSocket = null;
  let ws = null;
  let closed = false;

  let manifest = [];
  let manifestAccepted = false;
  let totalBytes = 0;
  let receivedTotal = 0;
  let startedAt = Date.now();
  const fileReceived = new Map();
  const chunksSinceAck = new Map();
  const writers = new Map(); // fileIndex -> { stream, partPath, finalPath, hasher }
  const savedPaths = [];
  let receivedText = null;

  let resolveDone;
  let rejectDone;
  const donePromise = new Promise((res, rej) => {
    resolveDone = res;
    rejectDone = rej;
  });

  async function sendEncrypted(frameType, plaintext, metaA = 0, metaB = 0) {
    if (closed || !aesKey) throw new Error('Session closed');
    const seq = sendSeq++;
    const frame = await encryptFrame({
      aesKey,
      frameType,
      senderRole: SENDER_ROLE.RESPONDER,
      seq,
      metaA,
      metaB,
      plaintext,
    });
    if (transportMode === 'tcp-direct' && tcpSocket && !tcpSocket.destroyed) {
      const ok = tcpSocket.write(encodeTcpPacket(frame));
      if (!ok) await once(tcpSocket, 'drain');
      return;
    }
    if (ws && ws.readyState === WebSocket.OPEN) {
      ws.send(wrapRelayFrame(senderPeerId, frame));
      return;
    }
    throw new Error('Transport disconnected');
  }

  async function sendControl(obj) {
    await sendEncrypted(FRAME_TYPE.CONTROL, encodeJson(obj), 0, 0);
  }

  async function sendAck(fileIndex, ackedBytes) {
    await sendEncrypted(FRAME_TYPE.ACK, new Uint8Array(0), fileIndex, ackedBytes);
  }

  function cleanup() {
    if (closed) return;
    closed = true;
    for (const w of writers.values()) {
      try { w.stream.destroy(); } catch {}
    }
    writers.clear();
    try { tcpSocket?.destroy(); } catch {}
    try { ws?.close(); } catch {}
  }

  async function handleIncomingFrame(rawBytes) {
    if (!aesKey || closed) return;
    const decoded = await decryptFrame({ aesKey, frame: rawBytes, lastSeqByRole });

    if (decoded.frameType === FRAME_TYPE.CONTROL) {
      const msg = decodeJson(decoded.plaintext);
      if (msg.kind === 'manifest') {
        manifest = msg.files || [];
        totalBytes = manifest.reduce((s, f) => s + (f.size || 0), 0);
        if (msg.text) {
          receivedText = msg.text;
          logger.log('\n--- Encrypted Text Received ---');
          logger.log(msg.text);
          logger.log('-------------------------------');
        }
        if (manifest.length === 0) {
          cleanup();
          resolveDone({ joinCode, safetyCode, transportMode, savedPaths, receivedText, totalBytes: 0 });
          return;
        }

        const resumeOffsets = {};
        logger.log(`\nIncoming ${manifest.length} file(s), total ${formatBytes(totalBytes)}:`);
        for (let i = 0; i < manifest.length; i++) {
          const f = manifest[i];
          const finalPath = sanitizeOutputPath(outDir, f.relativePath || f.name);
          const partPath = `${finalPath}.freesend-part`;
          let existing = 0;
          if (resume) {
            try {
              const st = await fsp.stat(partPath);
              if (st.isFile() && st.size > 0 && st.size < f.size) {
                existing = st.size;
                resumeOffsets[i] = existing;
              }
            } catch {}
          }
          logger.log(`  - ${f.relativePath || f.name} (${formatBytes(f.size)})${existing > 0 ? ` [resuming from ${formatBytes(existing)}]` : ''}`);
        }

        let accepted = autoAccept;
        if (!accepted) {
          const rl = readline.createInterface({ input: process.stdin, output: process.stdout });
          const ans = await rl.question(`\nSave to ${path.resolve(outDir)}? [Y/n] `);
          rl.close();
          accepted = !ans.trim() || /^y(es)?$/i.test(ans.trim());
        }

        if (!accepted) {
          await sendControl({ kind: 'decline' });
          cleanup();
          rejectDone(new Error('Transfer declined by user'));
          return;
        }

        // Pre-open partial writers & hash prefixes before sending accept
        for (const [idxStr, off] of Object.entries(resumeOffsets)) {
          const idx = Number(idxStr);
          const meta = manifest[idx];
          const finalPath = sanitizeOutputPath(outDir, meta.relativePath || meta.name);
          const partPath = `${finalPath}.freesend-part`;
          const hasher = await hashFilePrefix(partPath, off);
          const stream = fs.createWriteStream(partPath, { flags: 'a' });
          writers.set(idx, { stream, partPath, finalPath, hasher });
          fileReceived.set(idx, off);
          receivedTotal += off;
        }

        startedAt = Date.now();
        manifestAccepted = true;
        await sendControl({ kind: 'accept', offsets: resumeOffsets });
      } else if (msg.kind === 'file-done') {
        if (!manifestAccepted) return;
        const meta = manifest[msg.fileIndex];
        const actualReceived = fileReceived.get(msg.fileIndex) || 0;
        if (meta && actualReceived !== meta.size) {
          cleanup();
          rejectDone(new Error(`Size mismatch for ${meta.relativePath || meta.name}: expected ${meta.size}, got ${actualReceived}`));
          return;
        }
        const entry = writers.get(msg.fileIndex);
        if (entry) {
          await new Promise((resolve, reject) => {
            entry.stream.end(resolve);
            entry.stream.once('error', reject);
          });
          writers.delete(msg.fileIndex);
          if (msg.sha256) {
            const actual = entry.hasher.digest('hex');
            if (actual !== msg.sha256) {
              cleanup();
              rejectDone(new Error(`SHA-256 verification failed for ${entry.finalPath}`));
              return;
            }
          }
          await fsp.rename(entry.partPath, entry.finalPath);
          savedPaths.push(entry.finalPath);
        } else {
          // Handle 0-byte empty file cleanly
          const meta = manifest[msg.fileIndex];
          if (meta && meta.size === 0) {
            const finalPath = sanitizeOutputPath(outDir, meta.relativePath || meta.name);
            await fsp.mkdir(path.dirname(finalPath), { recursive: true });
            await fsp.writeFile(finalPath, Buffer.alloc(0));
            savedPaths.push(finalPath);
          }
        }
        await sendAck(msg.fileIndex, fileReceived.get(msg.fileIndex) || 0);
      } else if (msg.kind === 'transfer-complete') {
        await sendControl({ kind: 'transfer-ack' });
        logger.log(`\nSaved ${savedPaths.length} file(s) (${formatBytes(receivedTotal)}) to ${path.resolve(outDir)} via ${transportMode} (SHA-256 verified ✓).`);
        cleanup();
        resolveDone({ joinCode, safetyCode, transportMode, savedPaths, receivedText, totalBytes: receivedTotal });
      }
      return;
    }

    if (decoded.frameType === FRAME_TYPE.CHUNK) {
      if (!manifestAccepted) return;
      const fileIndex = decoded.metaA;
      const meta = manifest[fileIndex];
      if (!meta) return;

      const expectedOffset = fileReceived.get(fileIndex) || 0;
      if (decoded.metaB !== expectedOffset || expectedOffset + decoded.plaintext.byteLength > meta.size) {
        cleanup();
        rejectDone(new Error(`Invalid chunk offset or size overflow on file ${fileIndex}`));
        return;
      }

      let entry = writers.get(fileIndex);
      if (!entry) {
        const finalPath = sanitizeOutputPath(outDir, meta.relativePath || meta.name);
        const partPath = `${finalPath}.freesend-part`;
        await fsp.mkdir(path.dirname(finalPath), { recursive: true });
        const stream = fs.createWriteStream(partPath);
        const hasher = crypto.createHash('sha256');
        entry = { stream, partPath, finalPath, hasher };
        writers.set(fileIndex, entry);
      }

      entry.hasher.update(decoded.plaintext);
      if (!entry.stream.write(decoded.plaintext)) {
        await once(entry.stream, 'drain');
      }

      const fileDone = (fileReceived.get(fileIndex) || 0) + decoded.plaintext.byteLength;
      fileReceived.set(fileIndex, fileDone);
      receivedTotal += decoded.plaintext.byteLength;

      const countSinceAck = (chunksSinceAck.get(fileIndex) || 0) + 1;
      if (countSinceAck >= ACK_INTERVAL_CHUNKS) {
        chunksSinceAck.set(fileIndex, 0);
        await sendAck(fileIndex, fileDone);
      } else {
        chunksSinceAck.set(fileIndex, countSinceAck);
      }

      if (onProgress) {
        const elapsed = Math.max((Date.now() - startedAt) / 1000, 0.05);
        onProgress({ receivedTotal, totalBytes, file: meta.relativePath || meta.name, speed: receivedTotal / elapsed });
      }
    }
  }

  ws = new WebSocket(serverUrl);
  ws.binaryType = 'arraybuffer';

  let sentKey = false;
  function sendKeyExchange(targetId) {
    if (sentKey) return;
    sentKey = true;
    ws.send(
      JSON.stringify({
        type: 'key-exchange',
        to: targetId,
        publicKeyBase64: localKeys.publicKeyBase64,
        capabilities: {
          deviceName,
          role: 'receiver',
          supportsWebRTC: false,
          isCli: true,
          forceRelay,
        },
      })
    );
  }

  ws.addEventListener('open', () => {
    logger.log(`Connecting to room ${joinCode} via ${serverUrl}...`);
    ws.send(
      JSON.stringify({
        type: 'join',
        roomId,
        clientInfo: { deviceName, role: 'receiver', supportsWebRTC: false, isCli: true },
      })
    );
  });

  let wsQueue = Promise.resolve();
  ws.addEventListener('message', (ev) => {
    wsQueue = wsQueue.then(async () => {
      try {
        if (typeof ev.data !== 'string') {
          const { frame } = unwrapRelayFrame(await toUint8Array(ev.data));
          await handleIncomingFrame(frame);
          return;
        }
        const msg = JSON.parse(ev.data);
        if (msg.type === 'room-full') {
          cleanup();
          rejectDone(new Error('Room is full'));
          return;
        }
        if (msg.type === 'joined') {
          localPeerId = msg.peerId;
          const sender = msg.peers?.find((p) => p.clientInfo?.role === 'sender');
          if (sender) {
            senderPeerId = sender.peerId;
            sendKeyExchange(senderPeerId);
          }
        } else if (msg.type === 'peer-joined' && !senderPeerId && msg.clientInfo?.role === 'sender') {
          senderPeerId = msg.peerId;
          sendKeyExchange(senderPeerId);
        } else if (msg.type === 'key-exchange' && msg.from && msg.capabilities?.role !== 'receiver') {
          senderPeerId = msg.from;
          sendKeyExchange(senderPeerId);
          if (!aesKey) {
            const derived = await deriveSessionKey({
              localKeyPair: localKeys.keyPair,
              localPublicKeyBase64: localKeys.publicKeyBase64,
              remotePublicKeyBase64: msg.publicKeyBase64,
              joinCode,
            });
            aesKey = derived.aesKey;
            safetyCode = derived.safetyCode;
            logger.log(`E2EE established! Safety Code: ${safetyCode}`);

            const endpoints = msg.capabilities?.tcpEndpoints;
            if (!forceRelay && Array.isArray(endpoints) && endpoints.length > 0 && localPeerId) {
              const conn = await probeTcpEndpointsParallel(endpoints, roomId, localPeerId);
              if (conn) {
                tcpSocket = conn.socket;
                transportMode = 'tcp-direct';
                attachTcpFrameReader(conn.socket, handleIncomingFrame, (err) => {
                  cleanup();
                  rejectDone(err);
                });
                if (conn.leftover.length > 0) conn.socket.emit('data', conn.leftover);
                ws.send(JSON.stringify({ type: 'transport-switch', to: senderPeerId, mode: 'tcp-direct' }));
              } else {
                transportMode = 'relay';
                ws.send(JSON.stringify({ type: 'transport-switch', to: senderPeerId, mode: 'relay' }));
              }
            } else {
              transportMode = 'relay';
              ws.send(JSON.stringify({ type: 'transport-switch', to: senderPeerId, mode: 'relay' }));
            }
          }
        } else if (msg.type === 'peer-left' && msg.peerId === senderPeerId && !closed) {
          cleanup();
          rejectDone(new Error('Sender disconnected'));
        }
      } catch (err) {
        cleanup();
        rejectDone(err);
      }
    });
  });

  ws.addEventListener('error', () => {
    cleanup();
    rejectDone(new Error(`Failed to connect to server at ${serverUrl}`));
  });

  ws.addEventListener('close', () => {
    if (!closed) {
      cleanup();
      rejectDone(new Error('Signaling connection closed before transfer completed'));
    }
  });

  return donePromise;
}
