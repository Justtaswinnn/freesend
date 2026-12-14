/**
 * FreeSend — Zero-Dependency HTTP + WebSocket Signaling & Unlimited Blind E2EE Relay Server.
 *
 * - Serves the web app (freesend/web) and shared ES modules (freesend/shared)
 * - Supports 1-to-1 private rooms (default) and optional multi-recipient broadcast rooms
 * - Routes binary E2EE relay packets via a 9-byte routing header with TCP backpressure
 * - Protects public hosting via per-IP connection/room caps and idle room TTL (never file size caps)
 */

import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import crypto from 'node:crypto';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const ROOT_DIR = path.resolve(__dirname, '..');
const WEB_DIR = path.join(ROOT_DIR, 'web');
const SHARED_DIR = path.join(ROOT_DIR, 'shared');

const MAX_WS_PAYLOAD = 8 * 1024 * 1024;
const MAX_SIGNAL_JSON = 64 * 1024;
const RELAY_HEADER_SIZE = 9;

const SECURITY_HEADERS = {
  'Content-Security-Policy':
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'none'",
  'X-Content-Type-Options': 'nosniff',
  'X-Frame-Options': 'DENY',
  'Referrer-Policy': 'no-referrer',
  'Permissions-Policy': 'geolocation=(), microphone=()',
};

const MIME_TYPES = {
  '.html': 'text/html; charset=utf-8',
  '.css': 'text/css; charset=utf-8',
  '.js': 'application/javascript; charset=utf-8',
  '.mjs': 'application/javascript; charset=utf-8',
  '.json': 'application/json; charset=utf-8',
  '.svg': 'image/svg+xml',
  '.png': 'image/png',
  '.ico': 'image/x-icon',
  '.webmanifest': 'application/manifest+json; charset=utf-8',
};

function buildWsHeader(opcode, len) {
  let header;
  if (len < 126) {
    header = Buffer.allocUnsafe(2);
    header[0] = 0x80 | opcode;
    header[1] = len;
  } else if (len < 65536) {
    header = Buffer.allocUnsafe(4);
    header[0] = 0x80 | opcode;
    header[1] = 126;
    header.writeUInt16BE(len, 2);
  } else {
    header = Buffer.allocUnsafe(10);
    header[0] = 0x80 | opcode;
    header[1] = 127;
    header.writeBigUInt64BE(BigInt(len), 2);
  }
  return header;
}

function resolveStaticFile(urlPath) {
  let cleanUrl;
  try {
    cleanUrl = decodeURIComponent(urlPath.split('?')[0]);
  } catch {
    return null;
  }
  const hasDotSegment = cleanUrl.split('/').some((seg) => seg.startsWith('.'));
  if (hasDotSegment) return null;

  if (cleanUrl === '/shared' || cleanUrl.startsWith('/shared/')) {
    if (cleanUrl === '/shared' || cleanUrl === '/shared/') return null;
    const rel = cleanUrl.slice('/shared/'.length);
    const full = path.resolve(SHARED_DIR, rel);
    if (!full.startsWith(SHARED_DIR + path.sep)) return null;
    return full;
  }
  const rel = cleanUrl === '/' ? 'index.html' : cleanUrl.replace(/^\/+/, '');
  const full = path.resolve(WEB_DIR, rel);
  if (full !== WEB_DIR && !full.startsWith(WEB_DIR + path.sep)) return null;
  return full;
}

function sanitizeClientInfo(raw) {
  if (!raw || typeof raw !== 'object') return {};
  const deviceName = typeof raw.deviceName === 'string' ? raw.deviceName.trim().slice(0, 64) : 'Peer';
  const role = raw.role === 'sender' || raw.role === 'receiver' ? raw.role : undefined;
  return {
    deviceName: deviceName || 'Peer',
    ...(role ? { role } : {}),
    supportsWebRTC: Boolean(raw.supportsWebRTC),
    forceRelay: Boolean(raw.forceRelay),
    isCli: Boolean(raw.isCli),
    isDesktop: Boolean(raw.isDesktop),
  };
}

function getClientIp(req, trustProxy) {
  if (trustProxy) {
    const xff = req.headers['x-forwarded-for'];
    if (typeof xff === 'string' && xff.trim()) {
      const parts = xff
        .split(',')
        .map((s) => s.trim())
        .filter(Boolean);
      if (parts.length > 0) return parts[parts.length - 1];
    }
  }
  return req.socket.remoteAddress || 'unknown';
}

export function createFreeSendServer({
  port = Number(process.env.PORT || 3000),
  host = process.env.HOST || '0.0.0.0',
  maxConnPerIp = Number(process.env.MAX_CONN_PER_IP || 30),
  maxRoomsPerIp = Number(process.env.MAX_ROOMS_PER_IP || 12),
  maxJoinsPerMinute = Number(process.env.MAX_JOINS_PER_MIN || 30),
  idleRoomTtlMs = Number(process.env.ROOM_IDLE_TTL_MS || 15 * 60 * 1000),
  trustProxy = process.env.TRUST_PROXY === 'true',
} = {}) {
  // roomId -> { peers: Map<peerId, client>, maxPeers: number, senderLocked: boolean, creatorIp: string, lastActivity: number }
  const rooms = new Map();
  const clients = new Set();
  const connCountByIp = new Map();
  const roomCountByIp = new Map();
  const joinTimestampsByIp = new Map();
  const startedAt = Date.now();
  let totalRelayedBytes = 0;

  function allowJoinForIp(ip) {
    const now = Date.now();
    const windowStart = now - 60_000;
    const prev = joinTimestampsByIp.get(ip) || [];
    const recent = prev.filter((ts) => ts > windowStart);
    if (recent.length >= maxJoinsPerMinute) {
      if (recent.length > 0) joinTimestampsByIp.set(ip, recent);
      else joinTimestampsByIp.delete(ip);
      return false;
    }
    recent.push(now);
    joinTimestampsByIp.set(ip, recent);
    return true;
  }

  const httpServer = http.createServer((req, res) => {
    const urlPath = (req.url || '/').split('?')[0];

    if (urlPath === '/health') {
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': 'application/json; charset=utf-8',
        'Cache-Control': 'no-store',
      });
      res.end(
        JSON.stringify({
          ok: true,
          service: 'freesend',
          maxFileSize: null,
          unlimited: true,
          activeRooms: rooms.size,
          connectedPeers: clients.size,
          totalRelayedBytes,
          uptimeSeconds: Math.floor((Date.now() - startedAt) / 1000),
        })
      );
      return;
    }

    const fullPath = resolveStaticFile(urlPath);
    if (!fullPath) {
      res.writeHead(403, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
      res.end('Forbidden');
      return;
    }

    fs.readFile(fullPath, (err, data) => {
      if (err) {
        const notFound = err.code === 'ENOENT' || err.code === 'EISDIR';
        if (notFound && !path.extname(fullPath) && urlPath !== '/shared' && !urlPath.startsWith('/shared/')) {
          fs.readFile(path.join(WEB_DIR, 'index.html'), (err2, html) => {
            if (err2) {
              res.writeHead(404, { ...SECURITY_HEADERS, 'Content-Type': 'text/plain; charset=utf-8' });
              res.end('Not found');
              return;
            }
            res.writeHead(200, {
              ...SECURITY_HEADERS,
              'Content-Type': 'text/html; charset=utf-8',
              'Cache-Control': 'no-cache',
            });
            res.end(html);
          });
          return;
        }
        res.writeHead(notFound ? 404 : 500, {
          ...SECURITY_HEADERS,
          'Content-Type': 'text/plain; charset=utf-8',
        });
        res.end(notFound ? 'Not found' : 'Internal server error');
        return;
      }
      const ext = path.extname(fullPath).toLowerCase();
      res.writeHead(200, {
        ...SECURITY_HEADERS,
        'Content-Type': MIME_TYPES[ext] || 'application/octet-stream',
        'Cache-Control': 'no-cache',
      });
      res.end(data);
    });
  });

  function sendWsFrame(client, opcode, buffer) {
    if (!client || client.closed || client.socket.destroyed) return true;
    const header = buildWsHeader(opcode, buffer.length);
    if (buffer.length === 0) return client.socket.write(header);
    client.socket.cork();
    client.socket.write(header);
    const ok = client.socket.write(buffer);
    client.socket.uncork();
    return ok;
  }

  function sendJson(client, obj) {
    return sendWsFrame(client, 0x01, Buffer.from(JSON.stringify(obj), 'utf8'));
  }

  function destroyRoom(roomId, reason = 'Room expired') {
    const room = rooms.get(roomId);
    if (!room) return;
    rooms.delete(roomId);
    const prevCount = roomCountByIp.get(room.creatorIp) || 0;
    if (prevCount <= 1) roomCountByIp.delete(room.creatorIp);
    else roomCountByIp.set(room.creatorIp, prevCount - 1);

    for (const peer of room.peers.values()) {
      peer.roomId = null;
      sendJson(peer, { type: 'room-closed', reason });
      closeClient(peer);
    }
  }

  function leaveRoom(client) {
    const { roomId, peerId } = client;
    if (!roomId) return;
    const room = rooms.get(roomId);
    client.roomId = null;
    if (!room) return;
    room.peers.delete(peerId);
    if (room.peers.size === 0) {
      rooms.delete(roomId);
      const prevCount = roomCountByIp.get(room.creatorIp) || 0;
      if (prevCount <= 1) roomCountByIp.delete(room.creatorIp);
      else roomCountByIp.set(room.creatorIp, prevCount - 1);
    } else {
      room.lastActivity = Date.now();
      for (const peer of room.peers.values()) {
        sendJson(peer, { type: 'peer-left', peerId });
      }
    }
  }

  function forwardBinaryRelay(client, packet) {
    if (!client.roomId || packet.length <= RELAY_HEADER_SIZE) return;
    const room = rooms.get(client.roomId);
    if (!room) return;
    room.lastActivity = Date.now();

    const mode = packet[0];
    const targetPeerId = mode === 0x01 ? packet.subarray(1, 9).toString('hex') : null;

    // Stamp sender's 8-byte peerId into bytes 1..8 in-place (packet is exclusively owned)
    client.peerIdBytes.copy(packet, 1);

    const deliver = (peer) => {
      totalRelayedBytes += packet.length;
      const ok = sendWsFrame(peer, 0x02, packet);
      if (!ok && !client.socket.destroyed) {
        if (!client.pausedForDrain) {
          client.pausedForDrain = true;
          client.socket.pause();
        }
        client.waitingPeers.add(peer);
        peer.waitingSenders.add(client);
      }
    };

    if (mode === 0x01 && targetPeerId) {
      const target = room.peers.get(targetPeerId);
      if (target && target !== client) {
        deliver(target);
      }
      return;
    }

    for (const [id, peer] of room.peers.entries()) {
      if (id !== client.peerId) {
        deliver(peer);
      }
    }
  }

  function handleTextMessage(client, rawText) {
    if (Buffer.byteLength(rawText, 'utf8') > MAX_SIGNAL_JSON) {
      sendJson(client, { type: 'error', message: 'Signaling message too large' });
      return;
    }
    let msg;
    try {
      msg = JSON.parse(rawText);
    } catch {
      return;
    }
    if (!msg || typeof msg.type !== 'string') return;

    if (msg.type === 'join' && typeof msg.roomId === 'string') {
      if (!allowJoinForIp(client.ip)) {
        sendJson(client, { type: 'error', message: 'Join rate limit exceeded; retry shortly' });
        return;
      }
      const cleanRoom = msg.roomId.trim().slice(0, 128);
      if (!/^[a-fA-F0-9]{16,128}$/.test(cleanRoom)) {
        sendJson(client, { type: 'error', message: 'Invalid roomId format' });
        return;
      }

      const safeInfo = sanitizeClientInfo(msg.clientInfo);
      const isSender = safeInfo.role === 'sender';
      const requestedMax = isSender && msg.multiRecipient
        ? Math.min(Math.max(Number(msg.maxPeers) || 25, 2), 50)
        : 2;

      let room = rooms.get(cleanRoom);
      if (!room) {
        const currentIpRooms = roomCountByIp.get(client.ip) || 0;
        if (currentIpRooms >= maxRoomsPerIp) {
          sendJson(client, { type: 'error', message: 'Too many active rooms from your IP' });
          return;
        }
      } else {
        const effectiveLimit = isSender || room.senderLocked ? room.maxPeers : Math.max(1, room.maxPeers - 1);
        let othersCount = 0;
        for (const id of room.peers.keys()) {
          if (id !== client.peerId) othersCount++;
        }
        if (othersCount >= effectiveLimit) {
          sendJson(client, { type: 'room-full', roomId: cleanRoom, maxPeers: room.maxPeers });
          return;
        }
      }

      leaveRoom(client);

      room = rooms.get(cleanRoom);
      if (!room) {
        const currentIpRooms = roomCountByIp.get(client.ip) || 0;
        if (currentIpRooms >= maxRoomsPerIp) {
          sendJson(client, { type: 'error', message: 'Too many active rooms from your IP' });
          return;
        }
        room = {
          peers: new Map(),
          maxPeers: requestedMax,
          senderLocked: isSender,
          creatorIp: client.ip,
          lastActivity: Date.now(),
        };
        rooms.set(cleanRoom, room);
        roomCountByIp.set(client.ip, currentIpRooms + 1);
      } else if (isSender && !room.senderLocked) {
        // Lock room capacity once the sender joins (handles multi-recipient when a receiver joined slightly earlier)
        room.senderLocked = true;
        if (msg.multiRecipient) {
          room.maxPeers = Math.max(room.maxPeers, requestedMax);
        }
      }

      const effectiveLimit = isSender || room.senderLocked ? room.maxPeers : Math.max(1, room.maxPeers - 1);
      if (room.peers.size >= effectiveLimit) {
        sendJson(client, { type: 'room-full', roomId: cleanRoom, maxPeers: room.maxPeers });
        return;
      }

      const existingPeers = [];
      for (const [id, peer] of room.peers.entries()) {
        existingPeers.push({ peerId: id, clientInfo: peer.clientInfo || {} });
      }

      room.peers.set(client.peerId, client);
      room.lastActivity = Date.now();
      client.roomId = cleanRoom;
      client.clientInfo = safeInfo;

      sendJson(client, {
        type: 'joined',
        roomId: cleanRoom,
        peerId: client.peerId,
        peerCount: room.peers.size,
        maxPeers: room.maxPeers,
        isInitiator: room.peers.size === 1,
        peers: existingPeers,
      });

      for (const [id, peer] of room.peers.entries()) {
        if (id !== client.peerId) {
          sendJson(peer, {
            type: 'peer-joined',
            peerId: client.peerId,
            clientInfo: client.clientInfo,
          });
        }
      }
      return;
    }

    if (msg.type === 'leave') {
      leaveRoom(client);
      return;
    }

    if (
      msg.type === 'key-exchange' ||
      msg.type === 'offer' ||
      msg.type === 'answer' ||
      msg.type === 'ice' ||
      msg.type === 'transport-switch'
    ) {
      if (!client.roomId) return;
      const room = rooms.get(client.roomId);
      if (!room) return;
      room.lastActivity = Date.now();
      const envelope = { ...msg, from: client.peerId };
      for (const [id, peer] of room.peers.entries()) {
        if (id === client.peerId) continue;
        if (msg.to && msg.to !== id) continue;
        sendJson(peer, envelope);
      }
    }
  }

  function closeClient(client) {
    if (client.closed) return;
    client.closed = true;
    clients.delete(client);

    const prevIpConn = connCountByIp.get(client.ip) || 0;
    if (prevIpConn <= 1) connCountByIp.delete(client.ip);
    else connCountByIp.set(client.ip, prevIpConn - 1);

    leaveRoom(client);
    for (const sender of client.waitingSenders) {
      sender.waitingPeers.delete(client);
      if (sender.waitingPeers.size === 0 && sender.pausedForDrain && !sender.closed && !sender.socket.destroyed) {
        sender.pausedForDrain = false;
        sender.socket.resume();
      }
    }
    client.waitingSenders.clear();
    for (const peer of client.waitingPeers) {
      peer.waitingSenders.delete(client);
    }
    client.waitingPeers.clear();
    if (!client.socket.destroyed) {
      try {
        client.socket.end(buildWsHeader(0x08, 0));
      } catch {
        client.socket.destroy();
      }
      const sock = client.socket;
      setTimeout(() => {
        if (!sock.destroyed) sock.destroy();
      }, 2000).unref();
    }
  }

  httpServer.on('upgrade', (req, socket) => {
    const urlPath = (req.url || '/').split('?')[0];
    if (urlPath !== '/ws') {
      socket.write('HTTP/1.1 404 Not Found\r\n\r\n');
      socket.destroy();
      return;
    }

    const ip = getClientIp(req, trustProxy);
    const activeFromIp = connCountByIp.get(ip) || 0;
    if (activeFromIp >= maxConnPerIp) {
      socket.write('HTTP/1.1 429 Too Many Requests\r\n\r\n');
      socket.destroy();
      return;
    }

    const key = req.headers['sec-websocket-key'];
    if (!key) {
      socket.write('HTTP/1.1 400 Bad Request\r\n\r\n');
      socket.destroy();
      return;
    }

    const accept = crypto
      .createHash('sha1')
      .update(key + '258EAFA5-E914-47DA-95CA-C5AB0DC85B11')
      .digest('base64');

    socket.write(
      [
        'HTTP/1.1 101 Switching Protocols',
        'Upgrade: websocket',
        'Connection: Upgrade',
        `Sec-WebSocket-Accept: ${accept}`,
        '\r\n',
      ].join('\r\n')
    );

    socket.setNoDelay(true);

    const peerIdBytes = crypto.randomBytes(8);
    const client = {
      peerId: peerIdBytes.toString('hex'),
      peerIdBytes,
      ip,
      socket,
      roomId: null,
      clientInfo: {},
      closed: false,
      pausedForDrain: false,
      waitingSenders: new Set(),
      waitingPeers: new Set(),
      rxChunks: [],
      rxOffset: 0,
      rxBytes: 0,
      fragOpcode: null,
      fragChunks: [],
      fragLength: 0,
      lastPong: Date.now(),
    };

    clients.add(client);
    connCountByIp.set(ip, activeFromIp + 1);

    socket.on('drain', () => {
      for (const sender of client.waitingSenders) {
        sender.waitingPeers.delete(client);
        if (sender.waitingPeers.size === 0 && sender.pausedForDrain && !sender.closed && !sender.socket.destroyed) {
          sender.pausedForDrain = false;
          sender.socket.resume();
        }
      }
      client.waitingSenders.clear();
    });

    const headerScratch = Buffer.allocUnsafe(10);

    function peekHeaderBytes(needed) {
      let copied = 0;
      let chunkIdx = 0;
      let chunkOff = client.rxOffset;
      while (copied < needed && chunkIdx < client.rxChunks.length) {
        const c = client.rxChunks[chunkIdx];
        const take = Math.min(needed - copied, c.length - chunkOff);
        c.copy(headerScratch, copied, chunkOff, chunkOff + take);
        copied += take;
        chunkIdx++;
        chunkOff = 0;
      }
      return headerScratch;
    }

    socket.on('data', (chunk) => {
      if (chunk.length > 0) {
        client.rxChunks.push(chunk);
        client.rxBytes += chunk.length;
      }

      while (client.rxBytes >= 2) {
        const first = client.rxChunks[0];
        const hdr =
          first.length - client.rxOffset >= 10 || first.length - client.rxOffset >= client.rxBytes
            ? first.subarray(client.rxOffset)
            : peekHeaderBytes(Math.min(10, client.rxBytes));

        const b0 = hdr[0];
        const b1 = hdr[1];
        const fin = (b0 & 0x80) !== 0;
        const opcode = b0 & 0x0f;
        const masked = (b1 & 0x80) !== 0;
        let payloadLen = b1 & 0x7f;
        let offset = 2;

        if (payloadLen === 126) {
          if (client.rxBytes < 4) return;
          payloadLen = hdr.readUInt16BE(2);
          offset = 4;
        } else if (payloadLen === 127) {
          if (client.rxBytes < 10) return;
          const bigLen = hdr.readBigUInt64BE(2);
          if (bigLen > BigInt(MAX_WS_PAYLOAD)) {
            closeClient(client);
            return;
          }
          payloadLen = Number(bigLen);
          offset = 10;
        }

        if (payloadLen > MAX_WS_PAYLOAD) {
          closeClient(client);
          return;
        }

        const maskSize = masked ? 4 : 0;
        const frameTotal = offset + maskSize + payloadLen;
        if (client.rxBytes < frameTotal) return;

        let frameBuf;
        let frameStart;
        if (first.length - client.rxOffset >= frameTotal) {
          frameBuf = first;
          frameStart = client.rxOffset;
          client.rxOffset += frameTotal;
          client.rxBytes -= frameTotal;
          if (client.rxOffset === first.length) {
            client.rxChunks.shift();
            client.rxOffset = 0;
          }
        } else {
          if (client.rxOffset > 0) {
            client.rxChunks[0] = client.rxChunks[0].subarray(client.rxOffset);
            client.rxOffset = 0;
          }
          const flat = Buffer.concat(client.rxChunks, client.rxBytes);
          frameBuf = flat;
          frameStart = 0;
          const rem = flat.subarray(frameTotal);
          client.rxChunks = rem.length > 0 ? [rem] : [];
          client.rxBytes = rem.length;
        }

        const payload = Buffer.allocUnsafe(payloadLen);
        if (masked) {
          const maskOff = frameStart + offset;
          const mask32 = frameBuf.readInt32LE(maskOff);
          const rawStart = maskOff + 4;
          let i = 0;
          const fastEnd = payloadLen & ~3;
          for (; i < fastEnd; i += 4) {
            payload.writeInt32LE(frameBuf.readInt32LE(rawStart + i) ^ mask32, i);
          }
          for (; i < payloadLen; i++) {
            payload[i] = frameBuf[rawStart + i] ^ frameBuf[maskOff + (i & 3)];
          }
        } else {
          frameBuf.copy(payload, 0, frameStart + offset, frameStart + offset + payloadLen);
        }

        if (opcode === 0x08) {
          closeClient(client);
          return;
        }
        if (opcode === 0x09) {
          client.lastPong = Date.now();
          sendWsFrame(client, 0x0a, payload);
          continue;
        }
        if (opcode === 0x0a) {
          client.lastPong = Date.now();
          continue;
        }
        client.lastPong = Date.now();

        if (opcode === 0x00) {
          if (client.fragOpcode === null) continue;
          client.fragLength += payload.length;
          if (client.fragLength > MAX_WS_PAYLOAD) {
            closeClient(client);
            return;
          }
          client.fragChunks.push(payload);
          if (fin) {
            const full = Buffer.concat(client.fragChunks, client.fragLength);
            const finalOp = client.fragOpcode;
            client.fragOpcode = null;
            client.fragChunks = [];
            client.fragLength = 0;
            if (finalOp === 0x01) handleTextMessage(client, full.toString('utf8'));
            else if (finalOp === 0x02) forwardBinaryRelay(client, full);
          }
        } else if (!fin) {
          client.fragOpcode = opcode;
          client.fragChunks = [payload];
          client.fragLength = payload.length;
        } else if (opcode === 0x01) {
          handleTextMessage(client, payload.toString('utf8'));
        } else if (opcode === 0x02) {
          forwardBinaryRelay(client, payload);
        }
      }
    });

    socket.on('error', () => closeClient(client));
    socket.on('close', () => closeClient(client));
  });

  const heartbeat = setInterval(() => {
    const now = Date.now();
    for (const client of clients) {
      if (client.closed || client.socket.destroyed || now - client.lastPong > 75_000) {
        closeClient(client);
        continue;
      }
      sendWsFrame(client, 0x09, Buffer.alloc(0));
    }
    const windowStart = now - 60_000;
    for (const [ip, timestamps] of joinTimestampsByIp.entries()) {
      const recent = timestamps.filter((ts) => ts > windowStart);
      if (recent.length === 0) joinTimestampsByIp.delete(ip);
      else if (recent.length !== timestamps.length) joinTimestampsByIp.set(ip, recent);
    }
    for (const [roomId, room] of rooms.entries()) {
      if (now - room.lastActivity > idleRoomTtlMs) {
        destroyRoom(roomId, 'Room closed due to inactivity');
      }
    }
  }, 25000);
  heartbeat.unref();

  return {
    httpServer,
    rooms,
    clients,
    listen() {
      return new Promise((resolve, reject) => {
        httpServer.once('error', reject);
        httpServer.listen(port, host, () => {
          httpServer.off('error', reject);
          resolve(httpServer.address());
        });
      });
    },
    close() {
      clearInterval(heartbeat);
      for (const client of [...clients]) {
        closeClient(client);
      }
      return new Promise((resolve) => httpServer.close(() => resolve()));
    },
  };
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === __filename;
if (isMain) {
  const port = Number(process.env.PORT || 3000);
  const host = process.env.HOST || '0.0.0.0';
  const server = createFreeSendServer({ port, host });
  server.listen().then((addr) => {
    const displayHost = addr.address === '0.0.0.0' ? '127.0.0.1' : addr.address;
    console.log(`FreeSend server running at http://${displayHost}:${addr.port}`);
    console.log(`WebSocket signaling & unlimited blind E2EE relay at ws://${displayHost}:${addr.port}/ws`);
  });
}
