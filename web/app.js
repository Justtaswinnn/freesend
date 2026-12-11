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
  formatDuration,
} from '/shared/protocol.js';
import {
  createEphemeralKeyPair,
  deriveSessionKey,
  encryptFrame,
  decryptFrame,
} from '/shared/crypto.js';
import { StreamingSha256 } from '/shared/sha256.js';
import { renderQrToCanvas } from '/shared/qr.js';

const ICE_SERVERS = [
  { urls: 'stun:stun.l.google.com:19302' },
  { urls: 'stun:stun.cloudflare.com:3478' },
];

const STORAGE_TRUSTED_KEY = 'freesend_trusted_devices_v1';
const STORAGE_HISTORY_KEY = 'freesend_transfer_history_v1';
const STORAGE_SETTINGS_KEY = 'freesend_settings_v1';
const STORAGE_THEME_KEY = 'freesend_theme_v1';

const $ = (id) => document.getElementById(id);

const els = {
  serverStatusPill: $('serverStatusPill'),
  serverStatusText: $('serverStatusText'),
  pcAppLink: $('pcAppLink'),
  checkUpdatesBtn: $('checkUpdatesBtn'),
  themeQuickBtn: $('themeQuickBtn'),
  settingsBtn: $('settingsBtn'),
  settingsDrawer: $('settingsDrawer'),
  signalUrlInput: $('signalUrlInput'),
  deviceNameInput: $('deviceNameInput'),
  saveSettingsBtn: $('saveSettingsBtn'),
  updateBanner: $('updateBanner'),
  updateVersionBadge: $('updateVersionBadge'),
  updateTitle: $('updateTitle'),
  updateSubtitle: $('updateSubtitle'),
  updateProgressWrap: $('updateProgressWrap'),
  updateProgressFill: $('updateProgressFill'),
  installUpdateBtn: $('installUpdateBtn'),
  updateReleaseLink: $('updateReleaseLink'),
  dismissUpdateBtn: $('dismissUpdateBtn'),

  tabs: document.querySelectorAll('.tab'),
  panels: {
    send: $('tab-send'),
    receive: $('tab-receive'),
    paired: $('tab-paired'),
    themes: $('tab-themes'),
  },

  // Send
  dropZone: $('dropZone'),
  pickFilesBtn: $('pickFilesBtn'),
  pickFolderBtn: $('pickFolderBtn'),
  fileInput: $('fileInput'),
  folderInput: $('folderInput'),
  selectedFilesWrap: $('selectedFilesWrap'),
  selectedSummary: $('selectedSummary'),
  selectedFilesList: $('selectedFilesList'),
  clearFilesBtn: $('clearFilesBtn'),
  sendTextInput: $('sendTextInput'),
  multiRecipientCheckbox: $('multiRecipientCheckbox'),
  forceRelayCheckbox: $('forceRelayCheckbox'),
  codeLengthSelect: $('codeLengthSelect'),
  startShareBtn: $('startShareBtn'),
  stopShareBtn: $('stopShareBtn'),
  sendRoomModeBadge: $('sendRoomModeBadge'),
  sendIdleState: $('sendIdleState'),
  sendActiveState: $('sendActiveState'),
  shareCodeDisplay: $('shareCodeDisplay'),
  copyCodeBtn: $('copyCodeBtn'),
  shareLinkInput: $('shareLinkInput'),
  copyLinkBtn: $('copyLinkBtn'),
  qrCanvas: $('qrCanvas'),
  sendPeerStatus: $('sendPeerStatus'),
  cliCmdHint: $('cliCmdHint'),
  sendPeersListWrap: $('sendPeersListWrap'),
  sendPeersList: $('sendPeersList'),

  // Receive
  diskCapabilityBadge: $('diskCapabilityBadge'),
  diskStreamHint: $('diskStreamHint'),
  joinCodeInput: $('joinCodeInput'),
  joinBtn: $('joinBtn'),
  scanQrBtn: $('scanQrBtn'),
  qrImageInput: $('qrImageInput'),
  disconnectRecvBtn: $('disconnectRecvBtn'),
  qrCameraWrap: $('qrCameraWrap'),
  qrVideo: $('qrVideo'),
  stopCameraBtn: $('stopCameraBtn'),
  recvSecurityBox: $('recvSecurityBox'),
  recvPeerName: $('recvPeerName'),
  recvTransportBadge: $('recvTransportBadge'),
  recvSafetyCode: $('recvSafetyCode'),
  trustPeerBtn: $('trustPeerBtn'),
  recvTextBox: $('recvTextBox'),
  recvTextContent: $('recvTextContent'),
  copyRecvTextBtn: $('copyRecvTextBtn'),
  recvStatusPill: $('recvStatusPill'),
  recvEmptyState: $('recvEmptyState'),
  recvManifestBox: $('recvManifestBox'),
  recvManifestSummary: $('recvManifestSummary'),
  recvManifestList: $('recvManifestList'),
  recvDecisionBar: $('recvDecisionBar'),
  acceptFilesBtn: $('acceptFilesBtn'),
  resumeFileBtn: $('resumeFileBtn'),
  declineFilesBtn: $('declineFilesBtn'),
  recvProgressBox: $('recvProgressBox'),
  recvProgressLabel: $('recvProgressLabel'),
  recvProgressPct: $('recvProgressPct'),
  recvProgressFill: $('recvProgressFill'),
  recvProgressBytes: $('recvProgressBytes'),
  recvProgressSpeed: $('recvProgressSpeed'),
  recvPauseBtn: $('recvPauseBtn'),
  recvCancelBtn: $('recvCancelBtn'),

  trustedDevicesList: $('trustedDevicesList'),
  clearTrustedBtn: $('clearTrustedBtn'),
  historyList: $('historyList'),
  clearHistoryBtn: $('clearHistoryBtn'),
  resetThemeBtn: $('resetThemeBtn'),
  activeThemePill: $('activeThemePill'),
  themePresetCards: document.querySelectorAll('[data-theme-preset]'),
  customAccentPicker: $('customAccentPicker'),
  accentChips: document.querySelectorAll('[data-accent-color]'),
  clearCustomAccentBtn: $('clearCustomAccentBtn'),
  themePatternSelect: $('themePatternSelect'),
  themeFontSelect: $('themeFontSelect'),
  themeReliefSelect: $('themeReliefSelect'),
  particleStyleSelect: $('particleStyleSelect'),
  particleDensitySelect: $('particleDensitySelect'),
  particlesEnabledCheckbox: $('particlesEnabledCheckbox'),
  toastContainer: $('toastContainer'),
};

const isTauriDesktop = Boolean(typeof window !== 'undefined' && window.__TAURI_INTERNALS__);
let desktopInfo = { downloadsDir: '', deviceName: '', lanIp: null, embeddedPort: null, wanInfo: null, appVersion: '1.0.0' };

function tauriInvoke(cmd, args = {}) {
  return window.__TAURI__.core.invoke(cmd, args);
}

function isLoopbackHost(hostname) {
  return hostname === '127.0.0.1' || hostname === 'localhost' || hostname === '::1' || hostname === '[::1]';
}

function getDefaultSignalUrl() {
  const params = new URLSearchParams(location.search);
  const override = params.get('signal');
  if (override) return override;
  if (isTauriDesktop) {
    const port = desktopInfo.embeddedPort || 3000;
    return `ws://127.0.0.1:${port}/ws`;
  }
  const proto = location.protocol === 'https:' ? 'wss:' : 'ws:';
  return `${proto}//${location.host}/ws`;
}

function getShareWebOrigin() {
  if (!isTauriDesktop) return `${location.origin}${location.pathname}`;
  try {
    const u = new URL(settings.signalUrl);
    const proto = u.protocol === 'wss:' ? 'https:' : 'http:';
    if (isLoopbackHost(u.hostname)) {
      const localPort = u.port || desktopInfo.embeddedPort || '3000';
      const wan = desktopInfo.wanInfo;
      if (wan?.status === 'open' && wan.externalIp && wan.externalPort) {
        const lanSuffix = desktopInfo.lanIp ? `?lan=${encodeURIComponent(`${desktopInfo.lanIp}:${localPort}`)}` : '';
        return `http://${wan.externalIp}:${wan.externalPort}/${lanSuffix}`;
      }
      if (desktopInfo.lanIp) {
        return `${proto}//${desktopInfo.lanIp}:${localPort}/`;
      }
    }
    return `${proto}//${u.host}/`;
  } catch {
    const host = desktopInfo.lanIp || '127.0.0.1';
    const port = desktopInfo.embeddedPort || 3000;
    return `http://${host}:${port}/`;
  }
}

function getShareSignalUrl() {
  if (!isTauriDesktop) return settings.signalUrl;
  try {
    const u = new URL(settings.signalUrl);
    if (isLoopbackHost(u.hostname)) {
      const wan = desktopInfo.wanInfo;
      if (wan?.status === 'open' && wan.externalIp && wan.externalPort) {
        return `ws://${wan.externalIp}:${wan.externalPort}/ws`;
      }
      if (desktopInfo.lanIp) {
        const port = u.port || desktopInfo.embeddedPort || '3000';
        return `${u.protocol}//${desktopInfo.lanIp}:${port}/ws`;
      }
    }
    return settings.signalUrl;
  } catch {
    return settings.signalUrl;
  }
}

function parseP2pLinkOrCode(rawInput, fallbackUrl) {
  const trimmed = String(rawInput || '').trim();
  const candidates = [];
  let primary = fallbackUrl;
  let p2pTicket = null;
  let explicitCode = null;

  if (/^(freesend|https?):\/\//i.test(trimmed)) {
    try {
      const normalizedForUrl = trimmed.startsWith('freesend://')
        ? `https://${trimmed.slice('freesend://'.length)}`
        : trimmed;
      const u = new URL(normalizedForUrl);
      const hashParams = new URLSearchParams(u.hash.replace(/^#/, ''));
      const ticketParam = u.searchParams.get('ticket') || u.searchParams.get('p2p') || hashParams.get('ticket') || hashParams.get('p2p');
      if (ticketParam && /^endpoint[a-z0-9]+$/i.test(ticketParam.trim())) {
        p2pTicket = ticketParam.trim().toLowerCase();
      }
      explicitCode = u.searchParams.get('code') || u.searchParams.get('join') || hashParams.get('code') || hashParams.get('join');

      if (/^https?:\/\//i.test(trimmed) && u.host && !u.username && !u.password) {
        const wsProto = u.protocol === 'https:' ? 'wss:' : 'ws:';
        const override = u.searchParams.get('signal');
        const lanParam = u.searchParams.get('lan');
        if (lanParam && /^[a-zA-Z0-9.:-]+:\d{1,5}$/.test(lanParam)) {
          candidates.push(`ws://${lanParam}/ws`);
        }
        if (override && /^wss?:\/\/[^\s/$.?#].[^\s]*$/i.test(override)) {
          candidates.push(override);
        }
        primary = `${wsProto}//${u.host}/ws`;
        candidates.push(primary);
      }
    } catch {
      // Fallback to raw code handling
    }
  }

  if (candidates.length === 0) candidates.push(primary);
  const cleanCode = normalizeJoinCode(explicitCode || trimmed);
  return { cleanCode, p2pTicket, primary, candidates };
}

function guessDeviceName() {
  const ua = navigator.userAgent;
  if (/Android/i.test(ua)) return 'Android Browser';
  if (/iPhone|iPad/i.test(ua)) return 'iOS Browser';
  if (/Mac/i.test(ua)) return 'Mac Browser';
  if (/Windows/i.test(ua)) return 'Windows Browser';
  if (/Linux/i.test(ua)) return 'Linux Browser';
  return 'Web Browser';
}

function loadSettings() {
  try {
    const saved = JSON.parse(localStorage.getItem(STORAGE_SETTINGS_KEY) || '{}');
    return {
      signalUrl: saved.signalUrl || getDefaultSignalUrl(),
      deviceName: saved.deviceName || guessDeviceName(),
    };
  } catch {
    return { signalUrl: getDefaultSignalUrl(), deviceName: guessDeviceName() };
  }
}

let settings = loadSettings();
els.signalUrlInput.value = settings.signalUrl;
els.deviceNameInput.value = settings.deviceName;

function readJsonList(key) {
  try {
    return JSON.parse(localStorage.getItem(key) || '[]');
  } catch {
    return [];
  }
}

function addHistoryEntry(entry) {
  const list = readJsonList(STORAGE_HISTORY_KEY);
  list.unshift({ ...entry, timestamp: new Date().toISOString() });
  localStorage.setItem(STORAGE_HISTORY_KEY, JSON.stringify(list.slice(0, 50)));
  renderPairedAndHistory();
}

function addTrustedPeer(peer) {
  const list = readJsonList(STORAGE_TRUSTED_KEY);
  const filtered = list.filter((p) => p.safetyCode !== peer.safetyCode);
  filtered.unshift({ ...peer, pairedAt: new Date().toISOString() });
  localStorage.setItem(STORAGE_TRUSTED_KEY, JSON.stringify(filtered.slice(0, 30)));
  renderPairedAndHistory();
}

function escapeHtml(str) {
  return String(str).replace(/[&<>"']/g, (c) => ({ '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]));
}

function renderPairedAndHistory() {
  const trusted = readJsonList(STORAGE_TRUSTED_KEY);
  els.trustedDevicesList.innerHTML = trusted.length
    ? trusted
        .map(
          (p) =>
            `<li class="file-item"><span class="file-item-name"><strong>${escapeHtml(p.name)}</strong> • SAS <code>${escapeHtml(p.safetyCode)}</code></span><span class="file-item-size">${new Date(p.pairedAt).toLocaleDateString()}</span></li>`
        )
        .join('')
    : '<li class="file-item"><span class="file-item-name">No trusted devices paired yet.</span></li>';

  const history = readJsonList(STORAGE_HISTORY_KEY);
  els.historyList.innerHTML = history.length
    ? history
        .map(
          (h) =>
            `<li class="file-item"><span class="file-item-name">${h.direction === 'send' ? '↑ Sent' : '↓ Received'}: ${escapeHtml(h.summary)}</span><span class="file-item-size">${formatBytes(h.bytes)} • ${escapeHtml(h.transport)}</span></li>`
        )
        .join('')
    : '<li class="file-item"><span class="file-item-name">No local transfers recorded yet.</span></li>';
}

function toast(msg) {
  const el = document.createElement('div');
  el.className = 'toast';
  el.textContent = msg;
  els.toastContainer.appendChild(el);
  setTimeout(() => el.remove(), 3400);
}

function setTransferPulse(active) {
  window.dispatchEvent(new CustomEvent('freesend:transfer-pulse', { detail: { active } }));
}

// ---------- Service Worker & Disk Capabilities ----------
let swReady = false;

async function initServiceWorker() {
  if ('serviceWorker' in navigator) {
    try {
      await navigator.serviceWorker.register('/sw.js');
      await navigator.serviceWorker.ready;
      swReady = Boolean(navigator.serviceWorker.controller);
      navigator.serviceWorker.addEventListener('controllerchange', () => {
        swReady = Boolean(navigator.serviceWorker.controller);
        updateDiskCapabilityBadge();
      });
    } catch {
      swReady = false;
    }
  }
  updateDiskCapabilityBadge();
}

function hasFileSystemAccess() {
  return typeof window.showSaveFilePicker === 'function';
}

function updateDiskCapabilityBadge() {
  if (isTauriDesktop) {
    els.diskCapabilityBadge.textContent = 'Native Rust Engine (Unlimited SSD Stream)';
    els.diskStreamHint.textContent = 'Running in FreeSend PC Desktop App: multi-GB files stream via native Rust + Tokio with SHA-256 verification and automatic .freesend-part resume.';
    return;
  }
  if (hasFileSystemAccess()) {
    els.diskCapabilityBadge.textContent = 'Direct-to-Disk Stream Ready (Unlimited)';
    els.diskStreamHint.textContent = 'File System Access API active: multi-GB files stream straight to disk with constant ~2 MB RAM and byte-offset resume.';
  } else if (swReady) {
    els.diskCapabilityBadge.textContent = 'SW Stream Download Ready (Unlimited)';
    els.diskStreamHint.textContent = 'Service Worker streaming active: incoming files stream straight to your download manager.';
  } else {
    els.diskCapabilityBadge.textContent = 'Memory Fallback Mode';
    els.diskStreamHint.textContent = 'Open over localhost or HTTPS to enable zero-RAM disk streaming for >1GB files.';
  }
}

async function checkServerHealth() {
  try {
    let healthUrl = '/health';
    if (isTauriDesktop) {
      try {
        const u = new URL(settings.signalUrl);
        const proto = u.protocol === 'wss:' ? 'https:' : 'http:';
        healthUrl = `${proto}//${u.host}/health`;
      } catch {
        healthUrl = `http://127.0.0.1:${desktopInfo.embeddedPort || 3000}/health`;
      }
    }
    const res = await fetch(healthUrl, { cache: 'no-store' });
    if (!res.ok) throw new Error('bad status');
    const data = await res.json();
    els.serverStatusPill.classList.add('ok');
    els.serverStatusPill.classList.remove('err');
    const wan = desktopInfo?.wanInfo;
    if (isTauriDesktop && wan?.status === 'open' && wan.externalIp && wan.externalPort) {
      els.serverStatusText.textContent = `Direct Ready • ${wan.externalIp}:${wan.externalPort}`;
    } else {
      els.serverStatusText.textContent = `Relay Online • ${data.activeRooms} active • Unlimited`;
    }
  } catch {
    els.serverStatusPill.classList.add('err');
    els.serverStatusPill.classList.remove('ok');
    els.serverStatusText.textContent = 'Custom / Remote Relay';
  }
}

function switchTab(name) {
  els.tabs.forEach((t) => {
    const active = t.dataset.tab === name;
    t.classList.toggle('active', active);
    t.setAttribute('aria-selected', String(active));
  });
  Object.entries(els.panels).forEach(([k, p]) => {
    p.classList.toggle('hidden', k !== name);
    p.classList.toggle('active', k === name);
  });
}

els.tabs.forEach((tab) => tab.addEventListener('click', () => switchTab(tab.dataset.tab)));
els.settingsBtn.addEventListener('click', () => els.settingsDrawer.classList.toggle('hidden'));
els.saveSettingsBtn.addEventListener('click', () => {
  const candidateUrl = els.signalUrlInput.value.trim() || getDefaultSignalUrl();
  if (!/^wss?:\/\/[^\s/$.?#].[^\s]*$/i.test(candidateUrl)) {
    toast('Relay URL must start with ws:// or wss://');
    return;
  }
  settings = {
    signalUrl: candidateUrl,
    deviceName: (els.deviceNameInput.value.trim() || guessDeviceName()).slice(0, 64),
  };
  localStorage.setItem(STORAGE_SETTINGS_KEY, JSON.stringify(settings));
  els.settingsDrawer.classList.add('hidden');
  toast('Relay settings saved');
});

els.clearTrustedBtn.addEventListener('click', () => {
  localStorage.removeItem(STORAGE_TRUSTED_KEY);
  renderPairedAndHistory();
});
els.clearHistoryBtn.addEventListener('click', () => {
  localStorage.removeItem(STORAGE_HISTORY_KEY);
  renderPairedAndHistory();
});

// ---------- Selected Files ----------
let selectedFiles = [];

function addFiles(fileList) {
  for (const f of Array.from(fileList || [])) {
    selectedFiles.push({ file: f, relativePath: f.webkitRelativePath || f.name });
  }
  renderSelectedFiles();
}

function renderSelectedFiles() {
  if (selectedFiles.length === 0) {
    els.selectedFilesWrap.classList.add('hidden');
    els.selectedFilesList.innerHTML = '';
    return;
  }
  els.selectedFilesWrap.classList.remove('hidden');
  const totalBytes = selectedFiles.reduce((sum, item) => sum + item.file.size, 0);
  els.selectedSummary.textContent = `${selectedFiles.length} file${selectedFiles.length === 1 ? '' : 's'} (${formatBytes(totalBytes)})`;
  els.selectedFilesList.innerHTML = selectedFiles
    .slice(0, 100)
    .map(
      (item, idx) =>
        `<li class="file-item"><span class="file-item-name" title="${escapeHtml(item.relativePath)}">${escapeHtml(item.relativePath)}</span><span class="file-item-size">${formatBytes(item.file.size)}</span><button class="btn btn-ghost btn-xs" data-remove="${idx}" type="button">✕</button></li>`
    )
    .join('');
}

els.selectedFilesList.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-remove]');
  if (!btn) return;
  selectedFiles.splice(Number(btn.dataset.remove), 1);
  renderSelectedFiles();
});

els.clearFilesBtn.addEventListener('click', () => {
  selectedFiles = [];
  renderSelectedFiles();
});

els.pickFilesBtn.addEventListener('click', async () => {
  if (isTauriDesktop && window.__TAURI__?.dialog?.open) {
    const picked = await window.__TAURI__.dialog.open({ multiple: true, directory: false });
    const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
    if (paths.length > 0) {
      const entries = await tauriInvoke('inspect_local_paths', { paths });
      for (const e of entries) {
        selectedFiles.push({
          file: { name: e.name, size: e.size, type: 'application/octet-stream' },
          relativePath: e.relativePath,
          nativePath: e.fullPath,
        });
      }
      renderSelectedFiles();
    }
    return;
  }
  els.fileInput.click();
});

els.pickFolderBtn.addEventListener('click', async () => {
  if (isTauriDesktop && window.__TAURI__?.dialog?.open) {
    const picked = await window.__TAURI__.dialog.open({ multiple: true, directory: true });
    const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
    if (paths.length > 0) {
      const entries = await tauriInvoke('inspect_local_paths', { paths });
      for (const e of entries) {
        selectedFiles.push({
          file: { name: e.name, size: e.size, type: 'application/octet-stream' },
          relativePath: e.relativePath,
          nativePath: e.fullPath,
        });
      }
      renderSelectedFiles();
    }
    return;
  }
  els.folderInput.click();
});
els.fileInput.addEventListener('change', () => {
  addFiles(els.fileInput.files);
  els.fileInput.value = '';
});
els.folderInput.addEventListener('change', () => {
  addFiles(els.folderInput.files);
  els.folderInput.value = '';
});
els.dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  els.dropZone.classList.add('drag-over');
});
els.dropZone.addEventListener('dragleave', () => els.dropZone.classList.remove('drag-over'));
els.dropZone.addEventListener('drop', (e) => {
  e.preventDefault();
  els.dropZone.classList.remove('drag-over');
  if (e.dataTransfer?.files?.length) addFiles(e.dataTransfer.files);
});

// ---------- Per-Peer E2EE Link (WebRTC DataChannel + Routed E2EE Relay Fallback) ----------
class PeerLink {
  constructor({
    ws,
    remotePeerId,
    remoteInfo,
    localRole,
    isOfferer,
    joinCode,
    forceRelay,
    localKeys,
    onReady,
    onControl,
    onChunk,
    onAck,
    onClose,
  }) {
    this.ws = ws;
    this.remotePeerId = remotePeerId;
    this.peerName = remoteInfo?.deviceName || 'Remote Peer';
    this.remoteCapabilities = remoteInfo || {};
    this.localRole = localRole;
    this.isOfferer = isOfferer;
    this.joinCode = joinCode;
    this.forceRelay = forceRelay;
    this.localKeys = localKeys;
    this.onReady = onReady;
    this.onControl = onControl;
    this.onChunk = onChunk;
    this.onAck = onAck;
    this.onClose = onClose;

    this.pc = null;
    this.dc = null;
    this.transportMode = null;
    this.aesKey = null;
    this.safetyCode = null;
    this.sendSeq = 1n;
    this.lastSeqByRole = new Map();
    this.webrtcTimer = null;
    this.readyFired = false;
    this.sentKeyExchange = false;
    this.closed = false;
    this.binaryQueue = Promise.resolve();
  }

  sendSignal(obj) {
    if (this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(JSON.stringify({ ...obj, to: this.remotePeerId }));
    }
  }

  sendKeyExchange() {
    if (this.sentKeyExchange) return;
    this.sentKeyExchange = true;
    this.sendSignal({
      type: 'key-exchange',
      publicKeyBase64: this.localKeys.publicKeyBase64,
      capabilities: {
        deviceName: settings.deviceName,
        role: this.localRole === SENDER_ROLE.INITIATOR ? 'sender' : 'receiver',
        supportsWebRTC: !this.forceRelay && typeof RTCPeerConnection === 'function',
        forceRelay: this.forceRelay,
      },
    });
  }

  async handleSignal(msg) {
    if (this.closed) return;

    if (msg.type === 'key-exchange') {
      this.remoteCapabilities = msg.capabilities || this.remoteCapabilities;
      this.peerName = this.remoteCapabilities.deviceName || this.peerName;
      if (!this.aesKey) {
        const derived = await deriveSessionKey({
          localKeyPair: this.localKeys.keyPair,
          localPublicKeyBase64: this.localKeys.publicKeyBase64,
          remotePublicKeyBase64: msg.publicKeyBase64,
          joinCode: this.joinCode,
        });
        this.aesKey = derived.aesKey;
        this.safetyCode = derived.safetyCode;
        this.sendKeyExchange();
        await this.negotiateTransport();
      }
      return;
    }

    if (msg.type === 'offer') {
      await this.ensurePeerConnection(false);
      await this.pc.setRemoteDescription(msg.sdp);
      const answer = await this.pc.createAnswer();
      await this.pc.setLocalDescription(answer);
      this.sendSignal({ type: 'answer', sdp: this.pc.localDescription });
      return;
    }

    if (msg.type === 'answer' && this.pc) {
      await this.pc.setRemoteDescription(msg.sdp);
      return;
    }

    if (msg.type === 'ice' && msg.candidate && this.pc) {
      try {
        await this.pc.addIceCandidate(msg.candidate);
      } catch {}
      return;
    }

    if (msg.type === 'transport-switch' && msg.mode === 'relay') {
      this.activateTransport('relay');
    }
  }

  async negotiateTransport() {
    const canWebRTC =
      !this.forceRelay &&
      !this.remoteCapabilities?.forceRelay &&
      this.remoteCapabilities?.supportsWebRTC !== false &&
      typeof RTCPeerConnection === 'function';

    if (!canWebRTC) {
      this.activateTransport('relay');
      return;
    }

    this.webrtcTimer = setTimeout(() => {
      if (!this.readyFired && !this.closed) {
        this.sendSignal({ type: 'transport-switch', mode: 'relay' });
        this.activateTransport('relay');
      }
    }, 6000);

    if (this.isOfferer) {
      await this.ensurePeerConnection(true);
      const offer = await this.pc.createOffer();
      await this.pc.setLocalDescription(offer);
      this.sendSignal({ type: 'offer', sdp: this.pc.localDescription });
    }
  }

  async ensurePeerConnection(isOfferer) {
    if (this.pc) return;
    this.pc = new RTCPeerConnection({ iceServers: ICE_SERVERS });
    this.pc.onicecandidate = (e) => {
      if (e.candidate) this.sendSignal({ type: 'ice', candidate: e.candidate });
    };
    this.pc.onconnectionstatechange = () => {
      if (this.pc?.connectionState === 'failed' && !this.readyFired) {
        this.sendSignal({ type: 'transport-switch', mode: 'relay' });
        this.activateTransport('relay');
      }
    };

    const setupChannel = (dc) => {
      this.dc = dc;
      dc.binaryType = 'arraybuffer';
      dc.bufferedAmountLowThreshold = 1024 * 1024;
      dc.onopen = () => {
        if (!this.closed) this.activateTransport('webrtc');
      };
      dc.onmessage = (event) => {
        if (this.closed) return;
        this.enqueueIncomingBinary(event.data);
      };
    };

    if (isOfferer) setupChannel(this.pc.createDataChannel('freesend', { ordered: true }));
    else this.pc.ondatachannel = (e) => setupChannel(e.channel);
  }

  activateTransport(mode) {
    if (this.readyFired && this.transportMode === mode) return;
    if (this.webrtcTimer) {
      clearTimeout(this.webrtcTimer);
      this.webrtcTimer = null;
    }
    if (mode === 'relay' && this.pc) {
      try { this.pc.close(); } catch {}
      this.pc = null;
      this.dc = null;
    }
    this.transportMode = mode;
    if (!this.readyFired) {
      this.readyFired = true;
      this.onReady({
        transportMode: mode,
        safetyCode: this.safetyCode,
        peerName: this.peerName,
      });
    }
  }

  async sendEncrypted(frameType, plaintext, metaA = 0, metaB = 0) {
    if (this.closed || !this.aesKey) throw new Error('Peer link not ready');
    const seq = this.sendSeq++;
    const frame = await encryptFrame({
      aesKey: this.aesKey,
      frameType,
      senderRole: this.localRole,
      seq,
      metaA,
      metaB,
      plaintext,
    });
    await this.waitForDrain();
    if (this.transportMode === 'webrtc' && this.dc?.readyState === 'open') {
      this.dc.send(frame);
    } else if (this.ws.readyState === WebSocket.OPEN) {
      this.ws.send(wrapRelayFrame(this.remotePeerId, frame));
    } else {
      throw new Error('Transport disconnected');
    }
  }

  async waitForDrain() {
    if (this.transportMode === 'webrtc' && this.dc) {
      if (this.dc.bufferedAmount <= 4 * 1024 * 1024) return;
      await new Promise((resolve) => {
        const done = () => {
          this.dc?.removeEventListener('bufferedamountlow', done);
          clearInterval(poll);
          resolve();
        };
        const poll = setInterval(() => {
          if (!this.dc || this.closed || this.dc.bufferedAmount <= 1024 * 1024) done();
        }, 25);
        this.dc.addEventListener('bufferedamountlow', done);
      });
      return;
    }
    while (!this.closed && this.ws.readyState === WebSocket.OPEN && this.ws.bufferedAmount > 4 * 1024 * 1024) {
      await new Promise((r) => setTimeout(r, 15));
    }
  }

  async sendControl(obj) {
    await this.sendEncrypted(FRAME_TYPE.CONTROL, encodeJson(obj), 0, 0);
  }

  async sendAck(fileIndex, ackedBytes) {
    await this.sendEncrypted(FRAME_TYPE.ACK, new Uint8Array(0), fileIndex, ackedBytes);
  }

  enqueueIncomingBinary(data) {
    this.binaryQueue = this.binaryQueue.then(async () => {
      if (this.closed) return;
      const buf = data instanceof ArrayBuffer
        ? new Uint8Array(data)
        : data instanceof Uint8Array
          ? data
          : new Uint8Array(await data.arrayBuffer());
      await this.handleIncomingBinary(buf);
    });
  }

  async handleIncomingBinary(rawFrame) {
    if (!this.aesKey || this.closed) return;
    let decoded;
    try {
      decoded = await decryptFrame({
        aesKey: this.aesKey,
        frame: rawFrame,
        lastSeqByRole: this.lastSeqByRole,
      });
    } catch (err) {
      toast(`Security check failed: ${err.message}`);
      this.destroy('Decryption failure');
      return;
    }

    if (decoded.frameType === FRAME_TYPE.CONTROL) {
      await this.onControl(decodeJson(decoded.plaintext));
    } else if (decoded.frameType === FRAME_TYPE.CHUNK) {
      await this.onChunk({ fileIndex: decoded.metaA, offset: decoded.metaB, data: decoded.plaintext });
    } else if (decoded.frameType === FRAME_TYPE.ACK) {
      this.onAck?.({ fileIndex: decoded.metaA, ackedBytes: decoded.metaB });
    }
  }

  destroy(reason = 'Closed') {
    if (this.closed) return;
    this.closed = true;
    if (this.webrtcTimer) clearTimeout(this.webrtcTimer);
    try { this.dc?.close(); } catch {}
    try { this.pc?.close(); } catch {}
    this.onClose?.(reason);
  }
}

// ---------- SEND ROOM CONTROLLER (Supports 1-to-1 & Multi-Recipient) ----------
let activeSendRoom = null;

function renderSendPeers(room) {
  if (!room) return;
  const entries = [...room.peers.values()];
  if (entries.length === 0) {
    els.sendPeersListWrap.classList.add('hidden');
    els.sendPeerStatus.textContent = 'Waiting for recipient...';
    return;
  }
  els.sendPeersListWrap.classList.remove('hidden');
  els.sendPeerStatus.textContent = `${entries.length} recipient${entries.length === 1 ? '' : 's'} connected`;

  els.sendPeersList.innerHTML = entries
    .map((p) => {
      const pct = room.totalBytes > 0 ? Math.min(100, (p.sentBytes / room.totalBytes) * 100).toFixed(1) : '100';
      return `<li class="file-item">
        <span class="file-item-name">
          <strong>${escapeHtml(p.link.peerName)}</strong>
          <span class="sas-code">${escapeHtml(p.link.safetyCode || 'Handshake...')}</span>
          <span class="pill">${escapeHtml(p.link.transportMode || 'Connecting')}</span>
          <span>${escapeHtml(p.statusText)}</span>
        </span>
        <span class="file-item-size">${pct}% (${formatBytes(p.sentBytes)})</span>
        ${p.transferring ? `<button class="btn btn-secondary btn-xs" data-peer-pause="${escapeHtml(p.id)}" type="button">${p.paused ? 'Resume' : 'Pause'}</button>` : ''}
      </li>`;
    })
    .join('');
}

els.sendPeersList.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-peer-pause]');
  if (!btn || !activeSendRoom) return;
  const peerState = activeSendRoom.peers.get(btn.dataset.peerPause);
  if (!peerState) return;
  peerState.paused = !peerState.paused;
  await peerState.link.sendControl({ kind: peerState.paused ? 'pause' : 'resume' }).catch(() => {});
  renderSendPeers(activeSendRoom);
});

els.startShareBtn.addEventListener('click', async () => {
  const text = els.sendTextInput.value.trim();
  if (selectedFiles.length === 0 && !text) {
    toast('Select at least one file/folder or enter text to share.');
    return;
  }

  const codeLen = Number(els.codeLengthSelect.value) || 8;
  const multiRecipient = els.multiRecipientCheckbox.checked;
  const forceRelay = els.forceRelayCheckbox.checked;

  if (isTauriDesktop) {
    const nativePaths = [...new Set(selectedFiles.map((x) => x.nativePath).filter(Boolean))];
    try {
      try {
        const cur = new URL(settings.signalUrl);
        if (isLoopbackHost(cur.hostname)) {
          desktopInfo.wanInfo = await tauriInvoke('ensure_wan_port');
        }
      } catch {}

      const joinCode = await tauriInvoke('start_desktop_send', {
        serverUrl: settings.signalUrl,
        codeLength: codeLen,
        deviceName: settings.deviceName,
        paths: nativePaths,
        text: text || null,
        multiRecipient,
      });
      const shareUrl = `${getShareWebOrigin()}#code=${joinCode}`;
      els.sendIdleState.classList.add('hidden');
      els.sendActiveState.classList.remove('hidden');
      els.startShareBtn.classList.add('hidden');
      els.stopShareBtn.classList.remove('hidden');
      els.sendRoomModeBadge.classList.remove('hidden');
      els.sendRoomModeBadge.textContent = multiRecipient ? 'Multi-Recipient (up to 25)' : 'PC-to-PC Private P2P';
      els.sendRoomModeBadge.className = multiRecipient ? 'pill pill-accent' : 'pill pill-success';
      els.shareCodeDisplay.textContent = joinCode;
      els.shareLinkInput.value = shareUrl;
      els.cliCmdHint.textContent = `freesend receive ${joinCode} --server ${getShareSignalUrl()}`;
      els.sendPeerStatus.textContent = 'Binding P2P QUIC NAT hole-punching + LAN relay...';
      activeSendRoom = { native: true, joinCode, peers: new Map(), totalBytes: selectedFiles.reduce((s, x) => s + x.file.size, 0) };
    } catch (err) {
      toast(`Desktop send failed: ${err}`);
    }
    return;
  }

  const joinCode = generateJoinCode(codeLen);
  const shareUrl = `${getShareWebOrigin()}#code=${joinCode}`;
  const roomId = await deriveRoomId(joinCode);
  const localKeys = await createEphemeralKeyPair();

  els.sendIdleState.classList.add('hidden');
  els.sendActiveState.classList.remove('hidden');
  els.startShareBtn.classList.add('hidden');
  els.stopShareBtn.classList.remove('hidden');
  els.sendRoomModeBadge.classList.remove('hidden');
  els.sendRoomModeBadge.textContent = multiRecipient ? 'Multi-Recipient (up to 25)' : '1-to-1 Private';
  els.sendRoomModeBadge.className = multiRecipient ? 'pill pill-accent' : 'pill pill-success';

  els.shareCodeDisplay.textContent = joinCode;
  els.shareLinkInput.value = shareUrl;
  els.cliCmdHint.textContent = `freesend receive ${joinCode} --server ${settings.signalUrl}`;
  renderQrToCanvas(els.qrCanvas, shareUrl, { scale: 5, margin: 3, darkColor: '#1c1917', lightColor: '#fcfaf5' });

  const totalBytes = selectedFiles.reduce((s, x) => s + x.file.size, 0);
  const room = {
    joinCode,
    roomId,
    localKeys,
    totalBytes,
    text: text || null,
    filesSnapshot: [...selectedFiles],
    peers: new Map(),
    ws: null,
    closed: false,
  };
  activeSendRoom = room;
  renderSendPeers(room);

  const ws = new WebSocket(settings.signalUrl);
  ws.binaryType = 'arraybuffer';
  room.ws = ws;

  const createPeerEntry = (remotePeerId, remoteInfo) => {
    if (room.peers.has(remotePeerId)) return room.peers.get(remotePeerId);
    const peerState = {
      id: remotePeerId,
      paused: false,
      cancelled: false,
      transferring: false,
      sentBytes: 0,
      statusText: 'Handshaking...',
      ackedByFile: new Map(),
      ackResolvers: [],
      link: null,
    };

    const link = new PeerLink({
      ws,
      remotePeerId,
      remoteInfo,
      localRole: SENDER_ROLE.INITIATOR,
      isOfferer: true,
      joinCode,
      forceRelay,
      localKeys,
      onReady: async ({ transportMode }) => {
        peerState.statusText = room.filesSnapshot.length > 0 ? 'Waiting for accept' : 'Delivered text';
        renderSendPeers(room);
        await link.sendControl({
          kind: 'manifest',
          files: room.filesSnapshot.map((item) => ({
            name: item.file.name,
            relativePath: item.relativePath,
            size: item.file.size,
            type: item.file.type || 'application/octet-stream',
          })),
          text: room.text,
        });
      },
      onControl: async (msg) => {
        if (msg.kind === 'accept') {
          void streamFilesToPeer(room, peerState, msg.offsets || {});
        } else if (msg.kind === 'decline') {
          peerState.statusText = 'Declined';
          renderSendPeers(room);
        } else if (msg.kind === 'pause') {
          peerState.paused = true;
          peerState.statusText = 'Paused';
          renderSendPeers(room);
        } else if (msg.kind === 'resume') {
          peerState.paused = false;
          peerState.statusText = 'Streaming';
          renderSendPeers(room);
        } else if (msg.kind === 'cancel') {
          peerState.cancelled = true;
          peerState.statusText = 'Cancelled';
          renderSendPeers(room);
        }
      },
      onAck: ({ fileIndex, ackedBytes }) => {
        peerState.ackedByFile.set(fileIndex, ackedBytes);
        peerState.ackResolvers.splice(0).forEach((fn) => fn());
      },
      onClose: () => {
        peerState.cancelled = true;
        room.peers.delete(remotePeerId);
        renderSendPeers(room);
      },
    });

    peerState.link = link;
    room.peers.set(remotePeerId, peerState);
    renderSendPeers(room);
    return peerState;
  };

  ws.onopen = () => {
    ws.send(
      JSON.stringify({
        type: 'join',
        roomId,
        multiRecipient,
        maxPeers: multiRecipient ? 25 : 2,
        clientInfo: {
          deviceName: settings.deviceName,
          role: 'sender',
          supportsWebRTC: !forceRelay && typeof RTCPeerConnection === 'function',
          forceRelay,
        },
      })
    );
  };

  ws.onmessage = async (event) => {
    if (room.closed) return;
    if (event.data instanceof ArrayBuffer) {
      const { peerIdHex, frame } = unwrapRelayFrame(new Uint8Array(event.data));
      const peerState = room.peers.get(peerIdHex);
      if (peerState) peerState.link.enqueueIncomingBinary(frame);
      return;
    }
    let msg;
    try { msg = JSON.parse(event.data); } catch { return; }

    if (msg.type === 'joined' && msg.peers) {
      for (const p of msg.peers) {
        const entry = createPeerEntry(p.peerId, p.clientInfo);
        entry.link.sendKeyExchange();
      }
    } else if (msg.type === 'peer-joined') {
      const entry = createPeerEntry(msg.peerId, msg.clientInfo);
      entry.link.sendKeyExchange();
    } else if (msg.type === 'peer-left') {
      const entry = room.peers.get(msg.peerId);
      entry?.link.destroy('Peer left');
      room.peers.delete(msg.peerId);
      renderSendPeers(room);
    } else if (msg.from) {
      const entry = createPeerEntry(msg.from, msg.capabilities);
      await entry.link.handleSignal(msg);
    }
  };

  ws.onclose = () => {
    if (!room.closed) stopSendingRoom('Relay disconnected');
  };
});

async function streamFilesToPeer(room, peerState, offsets = {}) {
  if (peerState.transferring) return;
  peerState.transferring = true;
  peerState.statusText = 'Streaming...';
  setTransferPulse(true);
  let lastRender = 0;

  try {
    for (let fileIndex = 0; fileIndex < room.filesSnapshot.length; fileIndex++) {
      const { file } = room.filesSnapshot[fileIndex];
      const resumeOffset = Math.min(Math.max(Number(offsets[fileIndex] || 0), 0), file.size);
      const hasher = new StreamingSha256();

      // Hash prefix [0..resumeOffset] in 1 MiB slices when resuming so final SHA-256 covers the full file
      if (resumeOffset > 0) {
        let hOff = 0;
        while (hOff < resumeOffset) {
          if (peerState.cancelled || room.closed) return;
          const end = Math.min(hOff + 1024 * 1024, resumeOffset);
          hasher.update(new Uint8Array(await file.slice(hOff, end).arrayBuffer()));
          hOff = end;
        }
        peerState.sentBytes += resumeOffset;
        peerState.ackedByFile.set(fileIndex, resumeOffset);
      }

      let offset = resumeOffset;
      while (offset < file.size) {
        if (peerState.cancelled || room.closed || peerState.link.closed) return;
        while (peerState.paused && !peerState.cancelled && !room.closed) {
          await new Promise((r) => setTimeout(r, 80));
        }

        while (!peerState.cancelled && !room.closed) {
          const acked = peerState.ackedByFile.get(fileIndex) ?? 0;
          if (offset - acked < WINDOW_BYTES) break;
          await new Promise((resolve) => {
            const t = setTimeout(resolve, 50);
            peerState.ackResolvers.push(() => {
              clearTimeout(t);
              resolve();
            });
          });
        }

        const end = Math.min(offset + CHUNK_SIZE, file.size);
        const chunkBytes = new Uint8Array(await file.slice(offset, end).arrayBuffer());
        hasher.update(chunkBytes);
        await peerState.link.sendEncrypted(FRAME_TYPE.CHUNK, chunkBytes, fileIndex, offset);

        offset = end;
        peerState.sentBytes += chunkBytes.byteLength;

        const now = performance.now();
        if (now - lastRender > 150) {
          lastRender = now;
          renderSendPeers(room);
        }
      }

      const sha256 = hasher.digestHex();
      await peerState.link.sendControl({ kind: 'file-done', fileIndex, sha256 });
    }

    await peerState.link.sendControl({ kind: 'transfer-complete' });
    peerState.statusText = 'Completed ✓';
    peerState.transferring = false;
    setTransferPulse(false);
    renderSendPeers(room);
    toast(`Sent ${room.filesSnapshot.length} file(s) to ${peerState.link.peerName}`);
    addHistoryEntry({
      direction: 'send',
      summary: `${room.filesSnapshot.length} file(s) → ${peerState.link.peerName}`,
      bytes: room.totalBytes,
      transport: peerState.link.transportMode || 'relay',
    });
  } catch (err) {
    peerState.statusText = `Error: ${err.message}`;
    peerState.transferring = false;
    setTransferPulse(false);
    renderSendPeers(room);
  }
}

function stopSendingRoom(reason = 'Stopped') {
  setTransferPulse(false);
  if (activeSendRoom) {
    if (activeSendRoom.native && isTauriDesktop) {
      tauriInvoke('stop_desktop_session').catch(() => {});
    }
    activeSendRoom.closed = true;
    for (const p of activeSendRoom.peers.values()) p.link?.destroy?.(reason);
    activeSendRoom.peers.clear();
    try { activeSendRoom.ws?.close(); } catch {}
    activeSendRoom = null;
  }
  els.startShareBtn.classList.remove('hidden');
  els.stopShareBtn.classList.add('hidden');
}

els.stopShareBtn.addEventListener('click', () => {
  stopSendingRoom('Stopped by sender');
  els.sendIdleState.classList.remove('hidden');
  els.sendActiveState.classList.add('hidden');
  els.sendRoomModeBadge.classList.add('hidden');
});

els.copyCodeBtn.addEventListener('click', async () => {
  await navigator.clipboard.writeText(els.shareCodeDisplay.textContent);
  toast('Join code copied');
});
els.copyLinkBtn.addEventListener('click', async () => {
  await navigator.clipboard.writeText(els.shareLinkInput.value);
  toast('Share link copied');
});

// ---------- RECEIVE CONTROLLER (Direct Disk Stream + Resume + SHA-256 Verification) ----------
let activeRecv = null;
let cameraStream = null;
let qrScanTimer = null;

async function createStreamWriter(fileMeta, { dirHandle, resumeFileHandle, resumeOffset }) {
  if (resumeFileHandle) {
    const writable = await resumeFileHandle.createWritable({ keepExistingData: true });
    await writable.seek(resumeOffset);
    return {
      write: (u8) => writable.write(u8),
      close: () => writable.close(),
      abort: () => writable.abort(),
    };
  }

  if (dirHandle) {
    const winReserved = /^(con|prn|aux|nul|com[1-9]|lpt[1-9])(\..*)?$/i;
    const parts = String(fileMeta.relativePath || fileMeta.name || 'download.bin')
      .replace(/\\/g, '/')
      .split('/')
      .map((s) => s.replace(/[\x00-\x1f<>:"|?*]/g, '_').trim())
      .filter((s) => s && s !== '.' && s !== '..')
      .map((s) => (winReserved.test(s) ? `_${s}` : s));
    if (parts.length === 0) parts.push('download.bin');
    let cur = dirHandle;
    for (let i = 0; i < parts.length - 1; i++) {
      cur = await cur.getDirectoryHandle(parts[i], { create: true });
    }
    const fh = await cur.getFileHandle(parts[parts.length - 1], { create: true });
    const writable = await fh.createWritable();
    return {
      write: (u8) => writable.write(u8),
      close: () => writable.close(),
      abort: () => writable.abort(),
    };
  }

  if (hasFileSystemAccess()) {
    const fh = await window.showSaveFilePicker({ suggestedName: fileMeta.name });
    const writable = await fh.createWritable();
    return {
      write: (u8) => writable.write(u8),
      close: () => writable.close(),
      abort: () => writable.abort(),
    };
  }

  if (swReady && navigator.serviceWorker.controller) {
    const id = `${Date.now()}-${Math.random().toString(36).slice(2)}`;
    const channel = new MessageChannel();
    await new Promise((resolve) => {
      const onMsg = (ev) => {
        if (ev.data?.type === 'stream-ready' && ev.data.id === id) {
          navigator.serviceWorker.removeEventListener('message', onMsg);
          resolve();
        }
      };
      navigator.serviceWorker.addEventListener('message', onMsg);
      navigator.serviceWorker.controller.postMessage(
        { type: 'register-stream', id, filename: fileMeta.name, size: fileMeta.size, mimeType: fileMeta.type || 'application/octet-stream' },
        [channel.port2]
      );
      setTimeout(resolve, 150);
    });

    const a = document.createElement('a');
    a.href = `/__stream__/${id}`;
    a.download = fileMeta.name;
    a.style.display = 'none';
    document.body.appendChild(a);
    a.click();
    setTimeout(() => a.remove(), 1000);

    return {
      write: async (u8) => {
        const copy = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
        channel.port1.postMessage({ type: 'chunk', buffer: copy }, [copy]);
      },
      close: async () => channel.port1.postMessage({ type: 'end' }),
      abort: async () => channel.port1.postMessage({ type: 'abort' }),
    };
  }

  const chunks = [];
  return {
    write: async (u8) => chunks.push(u8),
    close: async () => {
      const blob = new Blob(chunks, { type: fileMeta.type || 'application/octet-stream' });
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = fileMeta.name;
      document.body.appendChild(a);
      a.click();
      setTimeout(() => {
        a.remove();
        URL.revokeObjectURL(url);
      }, 2000);
    },
    abort: async () => { chunks.length = 0; },
  };
}

async function connectReceiver(rawInput) {
  const parsed = parseP2pLinkOrCode(rawInput, settings.signalUrl);
  const normalized = parsed.cleanCode;
  if (!normalized) {
    toast('Enter a valid P2P share link or join code.');
    return;
  }

  stopReceiving('Reconnecting...');
  const joinCode = formatJoinCode(normalized);
  els.joinCodeInput.value = parsed.p2pTicket ? `freesend://p2p?code=${joinCode}&ticket=${parsed.p2pTicket}` : joinCode;
  els.joinBtn.disabled = true;
  els.disconnectRecvBtn.classList.remove('hidden');
  els.recvStatusPill.textContent = parsed.p2pTicket ? 'Hole-punching P2P...' : 'Connecting...';
  els.recvSecurityBox.classList.add('hidden');
  els.recvManifestBox.classList.add('hidden');
  els.recvEmptyState.classList.remove('hidden');
  els.recvTextBox.classList.add('hidden');

  const targetSignalUrl = parsed.primary;

  if (isTauriDesktop) {
    activeRecv = { native: true, manifest: [], totalBytes: 0, link: { peerName: 'Sender', safetyCode: null } };
    try {
      await tauriInvoke('start_desktop_receive', {
        serverUrl: targetSignalUrl,
        candidateUrls: parsed.candidates,
        p2pTicket: parsed.p2pTicket,
        codeOrUrl: joinCode,
        outDir: desktopInfo.downloadsDir || '.',
        deviceName: settings.deviceName,
      });
    } catch (err) {
      toast(`Desktop receive failed: ${err}`);
      stopReceiving('Failed');
    }
    return;
  }

  const roomId = await deriveRoomId(joinCode);
  const localKeys = await createEphemeralKeyPair();
  const ws = new WebSocket(targetSignalUrl);
  ws.binaryType = 'arraybuffer';

  const state = {
    ws,
    link: null,
    senderPeerId: null,
    manifest: [],
    accepted: false,
    totalBytes: 0,
    receivedTotal: 0,
    fileReceived: new Map(),
    chunksSinceAck: new Map(),
    writers: new Map(),
    hashers: new Map(),
    dirHandle: null,
    singleWriter: null,
    startedAt: 0,
    paused: false,
    cancelled: false,
  };
  activeRecv = state;

  const setupSenderLink = (senderPeerId, info) => {
    if (state.link) return state.link;
    state.senderPeerId = senderPeerId;
    const link = new PeerLink({
      ws,
      remotePeerId: senderPeerId,
      remoteInfo: info,
      localRole: SENDER_ROLE.RESPONDER,
      isOfferer: false,
      joinCode,
      forceRelay: false,
      localKeys,
      onReady: ({ transportMode, safetyCode, peerName }) => {
        els.recvSecurityBox.classList.remove('hidden');
        els.recvPeerName.textContent = peerName;
        els.recvSafetyCode.textContent = safetyCode;
        els.recvTransportBadge.textContent = transportMode === 'webrtc' ? 'Direct P2P (WebRTC)' : 'E2EE Unlimited Relay';
        els.recvTransportBadge.className = transportMode === 'webrtc' ? 'pill pill-success' : 'pill pill-accent';
        els.recvStatusPill.textContent = 'Waiting for manifest...';
      },
      onControl: async (msg) => {
        if (msg.kind === 'manifest') {
          const rawFiles = Array.isArray(msg.files) ? msg.files : [];
          state.manifest = rawFiles.filter(
            (f) => f && typeof f.name === 'string' && Number.isFinite(f.size) && f.size >= 0
          );
          state.accepted = false;
          state.totalBytes = state.manifest.reduce((s, f) => s + f.size, 0);

          if (msg.text) {
            els.recvTextBox.classList.remove('hidden');
            els.recvTextContent.textContent = msg.text;
          }
          if (state.manifest.length > 0) {
            els.recvEmptyState.classList.add('hidden');
            els.recvManifestBox.classList.remove('hidden');
            els.recvDecisionBar.classList.remove('hidden');
            els.recvProgressBox.classList.add('hidden');
            els.recvStatusPill.textContent = 'Ready to accept';
            els.recvManifestSummary.textContent = `${state.manifest.length} file${state.manifest.length === 1 ? '' : 's'} (${formatBytes(state.totalBytes)})`;
            els.recvManifestList.innerHTML = state.manifest
              .map(
                (f) =>
                  `<li class="file-item"><span class="file-item-name">${escapeHtml(f.relativePath || f.name)}</span><span class="file-item-size">${formatBytes(f.size)}</span></li>`
              )
              .join('');
            els.resumeFileBtn.classList.toggle('hidden', !(state.manifest.length === 1 && typeof window.showOpenFilePicker === 'function'));
          } else {
            els.recvStatusPill.textContent = 'Text received';
          }
        } else if (msg.kind === 'file-done') {
          if (!state.accepted) return;
          const meta = state.manifest[msg.fileIndex];
          const actualBytes = state.fileReceived.get(msg.fileIndex) || 0;
          if (meta && actualBytes !== meta.size) {
            toast(`Size mismatch on ${meta.name}: expected ${meta.size}, got ${actualBytes}`);
            stopReceiving('Size mismatch');
            return;
          }
          const writer = state.writers.get(msg.fileIndex);
          if (writer) {
            await writer.close();
            state.writers.delete(msg.fileIndex);
          }
          const hasher = state.hashers.get(msg.fileIndex);
          if (msg.sha256 && hasher) {
            const actual = hasher.digestHex();
            if (actual !== msg.sha256) {
              toast('WARNING: SHA-256 integrity mismatch detected!');
              els.recvStatusPill.textContent = 'Checksum mismatch';
              return;
            }
          }
          await link.sendAck(msg.fileIndex, state.fileReceived.get(msg.fileIndex) || 0);
        } else if (msg.kind === 'transfer-complete') {
          setTransferPulse(false);
          await link.sendControl({ kind: 'transfer-ack' }).catch(() => {});
          els.recvStatusPill.textContent = 'SHA-256 Verified ✓';
          els.recvProgressLabel.textContent = 'Saved & SHA-256 verified!';
          els.recvProgressPct.textContent = '100%';
          els.recvProgressFill.style.width = '100%';
          toast('Transfer complete & SHA-256 verified!');
          addHistoryEntry({
            direction: 'receive',
            summary: `${state.manifest.length} file(s) from ${link.peerName}`,
            bytes: state.totalBytes,
            transport: link.transportMode || 'relay',
          });
        } else if (msg.kind === 'pause') {
          state.paused = true;
          els.recvPauseBtn.textContent = 'Resume';
        } else if (msg.kind === 'resume') {
          state.paused = false;
          els.recvPauseBtn.textContent = 'Pause';
        } else if (msg.kind === 'cancel') {
          toast('Transfer cancelled by sender');
          stopReceiving('Cancelled');
        }
      },
      onChunk: async ({ fileIndex, offset, data }) => {
        if (state.cancelled || !state.accepted) return;
        const meta = state.manifest[fileIndex];
        if (!meta) return;
        const expectedOffset = state.fileReceived.get(fileIndex) || 0;
        if (offset !== expectedOffset || expectedOffset + data.byteLength > meta.size) {
          toast('Security check: invalid chunk offset or size overflow');
          stopReceiving('Blocked malformed chunk');
          return;
        }

        let writer = state.writers.get(fileIndex);
        if (!writer) {
          writer = state.singleWriter && fileIndex === 0
            ? state.singleWriter
            : await createStreamWriter(meta, { dirHandle: state.dirHandle });
          state.writers.set(fileIndex, writer);
        }

        let hasher = state.hashers.get(fileIndex);
        if (!hasher) {
          hasher = new StreamingSha256();
          state.hashers.set(fileIndex, hasher);
        }

        hasher.update(data);
        await writer.write(data);

        const fileDone = (state.fileReceived.get(fileIndex) || 0) + data.byteLength;
        state.fileReceived.set(fileIndex, fileDone);
        state.receivedTotal += data.byteLength;

        const countSinceAck = (state.chunksSinceAck.get(fileIndex) || 0) + 1;
        if (countSinceAck >= ACK_INTERVAL_CHUNKS) {
          state.chunksSinceAck.set(fileIndex, 0);
          await link.sendAck(fileIndex, fileDone);
        } else {
          state.chunksSinceAck.set(fileIndex, countSinceAck);
        }

        const elapsed = Math.max((performance.now() - state.startedAt) / 1000, 0.05);
        const speed = state.receivedTotal / elapsed;
        const remaining = state.totalBytes - state.receivedTotal;
        const pct = state.totalBytes > 0 ? Math.min(100, (state.receivedTotal / state.totalBytes) * 100) : 100;

        els.recvProgressLabel.textContent = `Receiving ${meta.relativePath || meta.name}`;
        els.recvProgressPct.textContent = `${pct.toFixed(1)}%`;
        els.recvProgressFill.style.width = `${pct}%`;
        els.recvProgressBytes.textContent = `${formatBytes(state.receivedTotal)} / ${formatBytes(state.totalBytes)}`;
        els.recvProgressSpeed.textContent = `${formatBytes(speed)}/s • ETA ${formatDuration(remaining / Math.max(speed, 1))}`;
      },
      onClose: (reason) => {
        if (activeRecv === state) {
          els.recvStatusPill.textContent = reason;
          els.joinBtn.disabled = false;
        }
      },
    });
    state.link = link;
    return link;
  };

  ws.onopen = () => {
    ws.send(
      JSON.stringify({
        type: 'join',
        roomId,
        clientInfo: {
          deviceName: settings.deviceName,
          role: 'receiver',
          supportsWebRTC: typeof RTCPeerConnection === 'function',
          forceRelay: false,
        },
      })
    );
  };

  ws.onmessage = async (event) => {
    if (state.cancelled) return;
    if (event.data instanceof ArrayBuffer) {
      const { frame } = unwrapRelayFrame(new Uint8Array(event.data));
      if (state.link) state.link.enqueueIncomingBinary(frame);
      return;
    }
    let msg;
    try { msg = JSON.parse(event.data); } catch { return; }

    if (msg.type === 'room-full') {
      toast('Room is full.');
      stopReceiving('Room full');
    } else if (msg.type === 'joined' && msg.peers?.length > 0) {
      const sender = msg.peers.find((p) => p.clientInfo?.role === 'sender');
      if (sender) setupSenderLink(sender.peerId, sender.clientInfo).sendKeyExchange();
    } else if (msg.type === 'peer-joined' && msg.clientInfo?.role === 'sender') {
      setupSenderLink(msg.peerId, msg.clientInfo).sendKeyExchange();
    } else if (msg.type === 'peer-left' && msg.peerId === state.senderPeerId) {
      stopReceiving('Sender disconnected');
    } else if (msg.from && msg.capabilities?.role !== 'receiver') {
      await setupSenderLink(msg.from, msg.capabilities).handleSignal(msg);
    }
  };

  ws.onerror = () => {
    toast(`WebSocket error connecting to ${targetSignalUrl}`);
    stopReceiving('Connection failed');
  };
}

els.joinBtn.addEventListener('click', () => connectReceiver(els.joinCodeInput.value));
els.joinCodeInput.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') connectReceiver(els.joinCodeInput.value);
});

els.acceptFilesBtn.addEventListener('click', async () => {
  if (!activeRecv || activeRecv.manifest.length === 0) return;

  if (activeRecv.native && isTauriDesktop) {
    let outDir = desktopInfo.downloadsDir || '.';
    if (window.__TAURI__?.dialog?.open) {
      const picked = await window.__TAURI__.dialog.open({
        directory: true,
        multiple: false,
        defaultPath: outDir,
      });
      if (!picked) {
        toast('Save folder selection cancelled');
        return;
      }
      outDir = Array.isArray(picked) ? picked[0] : picked;
    }
    els.recvDecisionBar.classList.add('hidden');
    els.recvProgressBox.classList.remove('hidden');
    els.recvPauseBtn.classList.add('hidden');
    els.recvProgressFill.style.width = '0%';
    els.recvProgressPct.textContent = '0%';
    els.recvProgressLabel.textContent = 'Connecting stream...';
    els.recvProgressBytes.textContent = `0 B / ${formatBytes(activeRecv.totalBytes || 0)}`;
    els.recvProgressSpeed.textContent = 'Starting transfer...';
    els.recvStatusPill.textContent = 'Streaming to SSD via Rust...';
    setTransferPulse(true);
    await tauriInvoke('accept_desktop_receive', { outDir });
    return;
  }

  try {
    if (activeRecv.manifest.length === 1 && hasFileSystemAccess()) {
      activeRecv.singleWriter = await createStreamWriter(activeRecv.manifest[0], {});
    } else if (activeRecv.manifest.length > 1 && typeof window.showDirectoryPicker === 'function') {
      activeRecv.dirHandle = await window.showDirectoryPicker({ mode: 'readwrite' });
    }
  } catch (err) {
    if (err.name === 'AbortError') {
      toast('Save location selection cancelled');
      return;
    }
  }

  activeRecv.startedAt = performance.now();
  activeRecv.accepted = true;
  setTransferPulse(true);
  els.recvDecisionBar.classList.add('hidden');
  els.recvProgressBox.classList.remove('hidden');
  els.recvPauseBtn.classList.remove('hidden');
  els.recvStatusPill.textContent = 'Streaming to disk...';
  await activeRecv.link.sendControl({ kind: 'accept', offsets: {} });
});

els.resumeFileBtn.addEventListener('click', async () => {
  if (!activeRecv || activeRecv.manifest.length !== 1 || typeof window.showOpenFilePicker !== 'function') return;
  try {
    const [fileHandle] = await window.showOpenFilePicker({ multiple: false });
    const existing = await fileHandle.getFile();
    const meta = activeRecv.manifest[0];
    if (existing.size >= meta.size) {
      toast('Selected file is already >= target size.');
      return;
    }

    els.recvStatusPill.textContent = `Hashing ${formatBytes(existing.size)} prefix...`;
    const hasher = new StreamingSha256();
    let pos = 0;
    while (pos < existing.size) {
      const end = Math.min(pos + 1024 * 1024, existing.size);
      hasher.update(new Uint8Array(await existing.slice(pos, end).arrayBuffer()));
      pos = end;
    }

    activeRecv.hashers.set(0, hasher);
    activeRecv.fileReceived.set(0, existing.size);
    activeRecv.receivedTotal = existing.size;
    activeRecv.singleWriter = await createStreamWriter(meta, {
      resumeFileHandle: fileHandle,
      resumeOffset: existing.size,
    });
    activeRecv.startedAt = performance.now();
    activeRecv.accepted = true;
    els.recvDecisionBar.classList.add('hidden');
    els.recvProgressBox.classList.remove('hidden');
    els.recvPauseBtn.classList.remove('hidden');
    els.recvStatusPill.textContent = `Resuming from ${formatBytes(existing.size)}...`;
    await activeRecv.link.sendControl({ kind: 'accept', offsets: { 0: existing.size } });
  } catch (err) {
    if (err.name !== 'AbortError') toast(`Resume failed: ${err.message}`);
  }
});

els.declineFilesBtn.addEventListener('click', async () => {
  await activeRecv?.link?.sendControl?.({ kind: 'decline' })?.catch(() => {});
  stopReceiving('Declined');
});

els.recvPauseBtn.addEventListener('click', async () => {
  if (!activeRecv || activeRecv.native) return;
  activeRecv.paused = !activeRecv.paused;
  els.recvPauseBtn.textContent = activeRecv.paused ? 'Resume' : 'Pause';
  await activeRecv.link?.sendControl?.({ kind: activeRecv.paused ? 'pause' : 'resume' })?.catch(() => {});
});

els.recvCancelBtn.addEventListener('click', async () => {
  await activeRecv?.link?.sendControl?.({ kind: 'cancel' })?.catch(() => {});
  stopReceiving('Cancelled');
});

els.disconnectRecvBtn.addEventListener('click', () => stopReceiving('Disconnected'));

function stopReceiving(reason = 'Idle', { notifyNative = true, keepUi = false } = {}) {
  setTransferPulse(false);
  if (activeRecv) {
    if (notifyNative && activeRecv.native && isTauriDesktop) {
      tauriInvoke('stop_desktop_session').catch(() => {});
    }
    activeRecv.cancelled = true;
    if (activeRecv.writers) {
      for (const w of activeRecv.writers.values()) w.abort?.().catch(() => {});
    }
    activeRecv.link?.destroy?.(reason);
    try { activeRecv.ws?.close(); } catch {}
    activeRecv = null;
  }
  if (!keepUi) {
    els.recvProgressBox.classList.add('hidden');
    els.recvDecisionBar.classList.add('hidden');
    els.recvManifestBox.classList.add('hidden');
    els.recvSecurityBox.classList.add('hidden');
    els.recvEmptyState.classList.remove('hidden');
    els.recvProgressFill.style.width = '0%';
  }
  els.joinBtn.disabled = false;
  els.disconnectRecvBtn.classList.add('hidden');
  els.recvStatusPill.textContent = reason;
}

els.trustPeerBtn.addEventListener('click', () => {
  if (!activeRecv?.link?.safetyCode) return;
  addTrustedPeer({ name: activeRecv.link.peerName, safetyCode: activeRecv.link.safetyCode });
  toast(`Paired with ${activeRecv.link.peerName}`);
});

els.copyRecvTextBtn.addEventListener('click', async () => {
  await navigator.clipboard.writeText(els.recvTextContent.textContent);
  toast('Copied encrypted text');
});

// ---------- QR Scanning ----------
function stopCameraScan() {
  if (qrScanTimer) { clearInterval(qrScanTimer); qrScanTimer = null; }
  if (cameraStream) { cameraStream.getTracks().forEach((t) => t.stop()); cameraStream = null; }
  els.qrCameraWrap.classList.add('hidden');
}
els.stopCameraBtn.addEventListener('click', stopCameraScan);

els.scanQrBtn.addEventListener('click', async () => {
  if (!('BarcodeDetector' in window)) {
    toast('Camera QR scanning requires a browser with BarcodeDetector. Paste the code or link instead.');
    return;
  }
  try {
    cameraStream = await navigator.mediaDevices.getUserMedia({ video: { facingMode: 'environment' } });
    els.qrVideo.srcObject = cameraStream;
    await els.qrVideo.play();
    els.qrCameraWrap.classList.remove('hidden');
    const detector = new window.BarcodeDetector({ formats: ['qr_code'] });
    qrScanTimer = setInterval(async () => {
      try {
        const codes = await detector.detect(els.qrVideo);
        if (codes.length > 0 && codes[0].rawValue) {
          stopCameraScan();
          connectReceiver(codes[0].rawValue);
        }
      } catch {}
    }, 300);
  } catch {
    toast('Camera permission denied or unavailable.');
  }
});

els.qrImageInput.addEventListener('change', async () => {
  const file = els.qrImageInput.files?.[0];
  els.qrImageInput.value = '';
  if (!file || !('BarcodeDetector' in window)) return;
  try {
    const bmp = await createImageBitmap(file);
    const codes = await new window.BarcodeDetector({ formats: ['qr_code'] }).detect(bmp);
    if (codes.length > 0 && codes[0].rawValue) connectReceiver(codes[0].rawValue);
    else toast('No QR code detected in image.');
  } catch {
    toast('Could not decode QR image.');
  }
});

function isSafeGitHubReleaseUrl(rawUrl) {
  try {
    const u = new URL(String(rawUrl || ''));
    return u.protocol === 'https:' && u.hostname === 'github.com' && u.pathname.startsWith('/Justtaswinnn/freesend');
  } catch {
    return false;
  }
}

let updateCheckInFlight = false;
let updateInstallInFlight = false;

async function checkForDesktopUpdates({ silent = false } = {}) {
  if (!isTauriDesktop || updateCheckInFlight || updateInstallInFlight) return;
  updateCheckInFlight = true;
  if (els.checkUpdatesBtn) {
    els.checkUpdatesBtn.disabled = true;
    els.checkUpdatesBtn.textContent = 'Checking...';
  }
  try {
    const res = await tauriInvoke('check_for_updates');
    if (res.updateAvailable) {
      els.updateVersionBadge.textContent = `v${res.currentVersion} → v${res.latestVersion}`;
      els.updateTitle.textContent = `FreeSend v${res.latestVersion} is ready on GitHub`;
      if (isSafeGitHubReleaseUrl(res.releaseUrl)) {
        els.updateReleaseLink.href = res.releaseUrl;
      }
      if (res.canApplyAutomatically) {
        const sizeLabel = res.assetSize ? ` (${formatBytes(res.assetSize)})` : '';
        els.updateSubtitle.textContent = `SHA-256 verified release asset${sizeLabel}. Safe atomic update & restart.`;
        els.installUpdateBtn.classList.remove('hidden');
        els.installUpdateBtn.disabled = false;
        els.installUpdateBtn.textContent = 'Update & Restart';
      } else {
        els.updateSubtitle.textContent = res.unavailableReason || 'Download the installer manually from GitHub Releases.';
        els.installUpdateBtn.classList.add('hidden');
      }
      els.updateProgressWrap.classList.add('hidden');
      els.updateProgressFill.style.width = '0%';
      els.updateBanner.classList.remove('hidden');
      if (!silent) toast(`Update v${res.latestVersion} available!`);
    } else if (!silent) {
      toast(`FreeSend v${res.currentVersion} is up to date ✓`);
    }
  } catch (err) {
    if (!silent) toast(`Update check failed: ${err?.message || err}`);
  } finally {
    updateCheckInFlight = false;
    if (els.checkUpdatesBtn) {
      els.checkUpdatesBtn.disabled = false;
      const ver = desktopInfo?.appVersion || '1.0.0';
      els.checkUpdatesBtn.textContent = `v${ver} • Check Updates`;
    }
  }
}

async function startDesktopUpdateInstall() {
  if (!isTauriDesktop || updateInstallInFlight) return;
  updateInstallInFlight = true;
  els.installUpdateBtn.disabled = true;
  els.installUpdateBtn.textContent = 'Updating...';
  els.dismissUpdateBtn.classList.add('hidden');
  els.updateProgressWrap.classList.remove('hidden');
  els.updateProgressFill.style.width = '4%';
  els.updateSubtitle.textContent = 'Connecting securely to GitHub Releases...';
  try {
    await tauriInvoke('install_update');
  } catch (err) {
    toast(`Update failed: ${err?.message || err}`);
    els.installUpdateBtn.disabled = false;
    els.installUpdateBtn.textContent = 'Retry Update';
    els.dismissUpdateBtn.classList.remove('hidden');
    els.updateSubtitle.textContent = String(err?.message || err);
  } finally {
    updateInstallInFlight = false;
  }
}

els.checkUpdatesBtn?.addEventListener('click', () => checkForDesktopUpdates({ silent: false }));
els.installUpdateBtn?.addEventListener('click', () => startDesktopUpdateInstall());
els.dismissUpdateBtn?.addEventListener('click', () => els.updateBanner?.classList.add('hidden'));

async function initDesktopBridge() {
  if (!isTauriDesktop) return;
  try {
    desktopInfo = await tauriInvoke('get_platform_info');
    if (desktopInfo.embeddedPort) {
      try {
        const cur = new URL(settings.signalUrl);
        if (isLoopbackHost(cur.hostname)) {
          settings.signalUrl = `ws://127.0.0.1:${desktopInfo.embeddedPort}/ws`;
          els.signalUrlInput.value = settings.signalUrl;
          checkServerHealth();
        }
      } catch {
        settings.signalUrl = `ws://127.0.0.1:${desktopInfo.embeddedPort}/ws`;
        els.signalUrlInput.value = settings.signalUrl;
        checkServerHealth();
      }
    }
    if (els.pcAppLink) els.pcAppLink.classList.add('hidden');
    if (els.qrCanvas) els.qrCanvas.classList.add('hidden');
    if (els.scanQrBtn) els.scanQrBtn.classList.add('hidden');
    if (els.qrImageInput?.parentElement) els.qrImageInput.parentElement.classList.add('hidden');
    if (els.checkUpdatesBtn) {
      els.checkUpdatesBtn.classList.remove('hidden');
      els.checkUpdatesBtn.textContent = `v${desktopInfo.appVersion || '1.0.0'} • Check Updates`;
    }
    if (!localStorage.getItem(STORAGE_SETTINGS_KEY) && desktopInfo.deviceName) {
      settings.deviceName = desktopInfo.deviceName;
      els.deviceNameInput.value = settings.deviceName;
    }
    if (window.__TAURI__?.event?.listen) {
      await window.__TAURI__.event.listen('freesend://wan-status', ({ payload }) => {
        if (!payload) return;
        desktopInfo.wanInfo = payload;
        if (payload.status === 'open' && payload.externalIp && payload.externalPort && els.serverStatusText) {
          els.serverStatusText.textContent = `Direct Ready • ${payload.externalIp}:${payload.externalPort}`;
        }
      });

      await window.__TAURI__.event.listen('freesend://update-event', ({ payload }) => {
        if (!payload) return;
        if (payload.kind === 'status' && payload.message) {
          els.updateSubtitle.textContent = payload.message;
        } else if (payload.kind === 'progress' && payload.totalBytes > 0) {
          const pct = Math.min(100, (payload.downloadedBytes / payload.totalBytes) * 100);
          els.updateProgressWrap.classList.remove('hidden');
          els.updateProgressFill.style.width = `${pct.toFixed(1)}%`;
          els.updateSubtitle.textContent = `Downloading & hashing (${pct.toFixed(1)}% • ${formatBytes(payload.downloadedBytes)} / ${formatBytes(payload.totalBytes)})`;
        }
      });

      await window.__TAURI__.event.listen('freesend://send-event', ({ payload }) => {
        if (!activeSendRoom || !activeSendRoom.native || !payload) return;
        if (payload.kind === 'p2p-ticket' && payload.ticket) {
          const code = activeSendRoom.joinCode || els.shareCodeDisplay.textContent;
          els.shareLinkInput.value = `freesend://p2p?code=${code}&ticket=${payload.ticket}`;
          els.sendPeerStatus.textContent = 'Direct P2P NAT Hole-Punching Ready (Wi-Fi + Internet) — share link above';
        } else if (payload.kind === 'p2p-status' && payload.message) {
          els.sendPeerStatus.textContent = `LAN Ready (P2P notice: ${payload.message})`;
        } else if (payload.kind === 'transport-update') {
          const p = activeSendRoom.peers.get(payload.peerId);
          if (p && payload.transport) {
            p.link.transportMode = payload.transport;
            renderSendPeers(activeSendRoom);
          }
        } else if (payload.kind === 'peer-ready') {
          activeSendRoom.peers.set(payload.peerId, {
            id: payload.peerId,
            sentBytes: 0,
            paused: false,
            transferring: false,
            statusText: 'Waiting for accept',
            link: { peerName: payload.peerName, safetyCode: payload.safetyCode, transportMode: payload.transport },
          });
          renderSendPeers(activeSendRoom);
        } else if (payload.kind === 'progress') {
          const p = activeSendRoom.peers.get(payload.peerId);
          if (p) {
            p.sentBytes = payload.sentBytes;
            p.transferring = true;
            p.statusText = `${formatBytes(payload.speed)}/s • ${payload.file}`;
            renderSendPeers(activeSendRoom);
          }
        } else if (payload.kind === 'peer-complete') {
          const p = activeSendRoom.peers.get(payload.peerId);
          if (p) {
            p.sentBytes = payload.totalBytes;
            p.transferring = false;
            p.statusText = 'Completed & SHA-256 Verified ✓';
            renderSendPeers(activeSendRoom);
          }
          toast(`Delivered to ${payload.peerName}!`);
        } else if (payload.kind === 'peer-left') {
          activeSendRoom.peers.delete(payload.peerId);
          renderSendPeers(activeSendRoom);
        } else if (payload.kind === 'error') {
          toast(payload.message);
        }
      });

      await window.__TAURI__.event.listen('freesend://recv-event', ({ payload }) => {
        if (!activeRecv || !activeRecv.native || !payload) return;
        if (payload.kind === 'ready') {
          activeRecv.link = { peerName: payload.peerName, safetyCode: payload.safetyCode };
          els.recvSecurityBox.classList.remove('hidden');
          els.recvPeerName.textContent = payload.peerName;
          els.recvSafetyCode.textContent = payload.safetyCode;
          els.recvTransportBadge.textContent = payload.transport || 'Rust E2EE Engine';
          els.recvTransportBadge.className = 'pill pill-success';
          els.recvStatusPill.textContent = 'Waiting for manifest...';
        } else if (payload.kind === 'transport-update' && payload.transport) {
          els.recvTransportBadge.textContent = payload.transport;
          els.recvTransportBadge.className = 'pill pill-success';
        } else if (payload.kind === 'manifest') {
          activeRecv.manifest = payload.files || [];
          activeRecv.totalBytes = payload.totalBytes || 0;
          if (payload.text) {
            els.recvTextBox.classList.remove('hidden');
            els.recvTextContent.textContent = payload.text;
          }
          if (activeRecv.manifest.length > 0) {
            els.recvEmptyState.classList.add('hidden');
            els.recvManifestBox.classList.remove('hidden');
            els.recvDecisionBar.classList.remove('hidden');
            els.recvProgressBox.classList.add('hidden');
            els.resumeFileBtn.classList.add('hidden');
            els.recvStatusPill.textContent = 'Ready to accept';
            els.recvManifestSummary.textContent = `${activeRecv.manifest.length} file(s) (${formatBytes(activeRecv.totalBytes)})`;
            els.recvManifestList.innerHTML = activeRecv.manifest
              .map((f) => `<li class="file-item"><span class="file-item-name">${escapeHtml(f.relativePath || f.name)}</span><span class="file-item-size">${formatBytes(f.size)}</span></li>`)
              .join('');
          } else if (payload.text) {
            els.recvStatusPill.textContent = 'Encrypted Text Received ✓';
            els.joinBtn.disabled = false;
            els.disconnectRecvBtn.classList.add('hidden');
            toast('Encrypted text delivered & verified!');
          }
        } else if (payload.kind === 'progress') {
          const pct = payload.totalBytes > 0 ? Math.min(100, (payload.receivedBytes / payload.totalBytes) * 100) : 100;
          const rem = payload.totalBytes - payload.receivedBytes;
          els.recvProgressLabel.textContent = `Receiving ${payload.file}`;
          els.recvProgressPct.textContent = `${pct.toFixed(1)}%`;
          els.recvProgressFill.style.width = `${pct}%`;
          els.recvProgressBytes.textContent = `${formatBytes(payload.receivedBytes)} / ${formatBytes(payload.totalBytes)}`;
          els.recvProgressSpeed.textContent = `${formatBytes(payload.speed)}/s • ETA ${formatDuration(rem / Math.max(payload.speed, 1))}`;
        } else if (payload.kind === 'complete') {
          setTransferPulse(false);
          els.recvStatusPill.textContent = 'SHA-256 Verified ✓';
          els.recvProgressLabel.textContent = `Saved to ${payload.outDir}!`;
          els.recvProgressPct.textContent = '100%';
          els.recvProgressFill.style.width = '100%';
          els.joinBtn.disabled = false;
          els.disconnectRecvBtn.classList.add('hidden');
          addHistoryEntry({
            direction: 'receive',
            summary: `${activeRecv.manifest.length} file(s) from ${activeRecv.link?.peerName || 'Sender'}`,
            bytes: payload.totalBytes ?? activeRecv.totalBytes ?? 0,
            transport: els.recvTransportBadge.textContent || 'P2P QUIC',
          });
          activeRecv = null;
          toast('Transfer complete & SHA-256 verified!');
        } else if (payload.kind === 'cancelled') {
          const msg = payload.message || 'Transfer cancelled';
          stopReceiving(msg, { notifyNative: false });
          toast(msg);
        } else if (payload.kind === 'error') {
          toast(payload.message);
          stopReceiving('Error', { notifyNative: false });
        }
      });
    }
  } catch {}
}

initDesktopBridge().then(() => {
  if (isTauriDesktop) {
    setTimeout(() => checkForDesktopUpdates({ silent: true }), 1800);
  }
});

// ---------- Themes & Customization Studio ----------
const THEME_PRESETS = Object.freeze({
  paper: {
    label: 'Warm Paper',
    pattern: 'dots',
    font: 'editorial',
    relief: 'paper',
    vars: {
      '--bg': '#f3ede2',
      '--bg-dot': 'rgba(28, 25, 23, 0.085)',
      '--bg-glow': 'rgba(255, 253, 248, 0.72)',
      '--surface': '#fcfaf5',
      '--card-bg': 'rgba(252, 250, 245, 0.92)',
      '--surface-2': '#f4efe4',
      '--input-bg': '#fffefb',
      '--border': '#d6cfc0',
      '--ink': '#1c1917',
      '--ink-hover': '#292524',
      '--ink-inverse': '#fcfaf5',
      '--muted': '#57534e',
      '--accent': '#1d4ed8',
      '--accent-soft': '#e8effd',
      '--success': '#15803d',
      '--success-soft': '#e9f7ee',
      '--warn': '#b45309',
      '--danger': '#b91c1c',
      '--danger-soft': '#fdecec',
      '--danger-hover': '#fbd5d5',
    },
    particles: [
      'rgba(29, 78, 216, 0.42)',
      'rgba(21, 128, 61, 0.36)',
      'rgba(180, 83, 9, 0.34)',
      'rgba(87, 83, 78, 0.28)',
      'rgba(28, 25, 23, 0.24)',
    ],
  },
  obsidian: {
    label: 'Midnight Obsidian',
    pattern: 'dots',
    font: 'modern',
    relief: 'soft',
    vars: {
      '--bg': '#0b0f17',
      '--bg-dot': 'rgba(148, 163, 184, 0.14)',
      '--bg-glow': 'rgba(56, 189, 248, 0.14)',
      '--surface': '#131a29',
      '--card-bg': 'rgba(19, 26, 41, 0.9)',
      '--surface-2': '#1a2336',
      '--input-bg': '#0f1623',
      '--border': '#2b3854',
      '--ink': '#f1f5f9',
      '--ink-hover': '#ffffff',
      '--ink-inverse': '#0b0f17',
      '--muted': '#94a3b8',
      '--accent': '#38bdf8',
      '--accent-soft': 'rgba(56, 189, 248, 0.15)',
      '--success': '#34d399',
      '--success-soft': 'rgba(52, 211, 153, 0.16)',
      '--warn': '#fbbf24',
      '--danger': '#fb7185',
      '--danger-soft': 'rgba(251, 113, 133, 0.16)',
      '--danger-hover': 'rgba(251, 113, 133, 0.28)',
    },
    particles: [
      'rgba(56, 189, 248, 0.5)',
      'rgba(52, 211, 153, 0.4)',
      'rgba(129, 140, 248, 0.38)',
      'rgba(241, 245, 249, 0.25)',
    ],
  },
  blueprint: {
    label: 'Blueprint Studio',
    pattern: 'grid',
    font: 'mono',
    relief: 'paper',
    vars: {
      '--bg': '#0a2540',
      '--bg-dot': 'rgba(56, 189, 248, 0.15)',
      '--bg-glow': 'rgba(34, 211, 238, 0.16)',
      '--surface': '#0f3052',
      '--card-bg': 'rgba(15, 48, 82, 0.9)',
      '--surface-2': '#153b63',
      '--input-bg': '#0b2947',
      '--border': '#255685',
      '--ink': '#e0f2fe',
      '--ink-hover': '#ffffff',
      '--ink-inverse': '#082036',
      '--muted': '#93c5fd',
      '--accent': '#22d3ee',
      '--accent-soft': 'rgba(34, 211, 238, 0.16)',
      '--success': '#4ade80',
      '--success-soft': 'rgba(74, 222, 128, 0.16)',
      '--warn': '#facc15',
      '--danger': '#fda4af',
      '--danger-soft': 'rgba(253, 164, 175, 0.18)',
      '--danger-hover': 'rgba(253, 164, 175, 0.3)',
    },
    particles: [
      'rgba(34, 211, 238, 0.52)',
      'rgba(147, 197, 253, 0.42)',
      'rgba(224, 242, 254, 0.3)',
    ],
  },
  sage: {
    label: 'Forest Sage',
    pattern: 'dots',
    font: 'editorial',
    relief: 'paper',
    vars: {
      '--bg': '#e9efe9',
      '--bg-dot': 'rgba(19, 42, 30, 0.09)',
      '--bg-glow': 'rgba(247, 252, 247, 0.72)',
      '--surface': '#f7faf7',
      '--card-bg': 'rgba(247, 250, 247, 0.92)',
      '--surface-2': '#edf4ed',
      '--input-bg': '#ffffff',
      '--border': '#c2d4c2',
      '--ink': '#132a1e',
      '--ink-hover': '#1c3e2c',
      '--ink-inverse': '#f7faf7',
      '--muted': '#476252',
      '--accent': '#059669',
      '--accent-soft': '#dff5ec',
      '--success': '#15803d',
      '--success-soft': '#dcfce7',
      '--warn': '#b45309',
      '--danger': '#b91c1c',
      '--danger-soft': '#fdecec',
      '--danger-hover': '#fbd5d5',
    },
    particles: [
      'rgba(5, 150, 105, 0.45)',
      'rgba(21, 128, 61, 0.35)',
      'rgba(71, 98, 82, 0.3)',
      'rgba(19, 42, 30, 0.24)',
    ],
  },
  sunset: {
    label: 'Sunset Ember',
    pattern: 'clean',
    font: 'modern',
    relief: 'soft',
    vars: {
      '--bg': '#161015',
      '--bg-dot': 'rgba(251, 191, 36, 0.12)',
      '--bg-glow': 'rgba(251, 113, 133, 0.16)',
      '--surface': '#211820',
      '--card-bg': 'rgba(33, 24, 32, 0.91)',
      '--surface-2': '#2b1f29',
      '--input-bg': '#1a1319',
      '--border': '#463342',
      '--ink': '#fef3c7',
      '--ink-hover': '#ffffff',
      '--ink-inverse': '#161015',
      '--muted': '#d6b49d',
      '--accent': '#fb7185',
      '--accent-soft': 'rgba(251, 113, 133, 0.18)',
      '--success': '#34d399',
      '--success-soft': 'rgba(52, 211, 153, 0.16)',
      '--warn': '#f59e0b',
      '--danger': '#f87171',
      '--danger-soft': 'rgba(248, 113, 113, 0.18)',
      '--danger-hover': 'rgba(248, 113, 113, 0.3)',
    },
    particles: [
      'rgba(251, 113, 133, 0.5)',
      'rgba(245, 158, 11, 0.42)',
      'rgba(254, 243, 199, 0.28)',
    ],
  },
  mono: {
    label: 'Monochrome Ink',
    pattern: 'grid',
    font: 'mono',
    relief: 'flat',
    vars: {
      '--bg': '#fafafa',
      '--bg-dot': 'rgba(9, 9, 11, 0.08)',
      '--bg-glow': 'rgba(255, 255, 255, 0.85)',
      '--surface': '#ffffff',
      '--card-bg': 'rgba(255, 255, 255, 0.94)',
      '--surface-2': '#f4f4f5',
      '--input-bg': '#ffffff',
      '--border': '#d4d4d8',
      '--ink': '#09090b',
      '--ink-hover': '#27272a',
      '--ink-inverse': '#ffffff',
      '--muted': '#52525b',
      '--accent': '#18181b',
      '--accent-soft': '#e4e4e7',
      '--success': '#15803d',
      '--success-soft': '#dcfce7',
      '--warn': '#b45309',
      '--danger': '#dc2626',
      '--danger-soft': '#fee2e2',
      '--danger-hover': '#fecaca',
    },
    particles: [
      'rgba(9, 9, 11, 0.35)',
      'rgba(82, 82, 91, 0.3)',
      'rgba(161, 161, 170, 0.32)',
    ],
  },
});

const DEFAULT_THEME_STATE = Object.freeze({
  preset: 'paper',
  customAccent: null,
  pattern: 'dots',
  font: 'editorial',
  relief: 'paper',
  particleStyle: 'dashes',
  particleDensity: 'balanced',
  particlesEnabled: true,
});

function isValidHexColor(val) {
  return typeof val === 'string' && /^#[0-9a-fA-F]{6}$/.test(val.trim());
}

function hexToRgba(hex, alpha) {
  if (!isValidHexColor(hex)) return null;
  const clean = hex.trim().slice(1);
  const r = parseInt(clean.slice(0, 2), 16);
  const g = parseInt(clean.slice(2, 4), 16);
  const b = parseInt(clean.slice(4, 6), 16);
  return `rgba(${r}, ${g}, ${b}, ${alpha})`;
}

function sanitizeThemeState(raw) {
  const src = raw && typeof raw === 'object' ? raw : {};
  const preset = Object.prototype.hasOwnProperty.call(THEME_PRESETS, src.preset) ? src.preset : 'paper';
  const presetDef = THEME_PRESETS[preset];
  const pattern = ['dots', 'grid', 'clean'].includes(src.pattern) ? src.pattern : presetDef.pattern;
  const font = ['editorial', 'modern', 'mono'].includes(src.font) ? src.font : presetDef.font;
  const relief = ['paper', 'soft', 'flat'].includes(src.relief) ? src.relief : presetDef.relief;
  const particleStyle = ['dashes', 'orbs', 'sparks'].includes(src.particleStyle) ? src.particleStyle : 'dashes';
  const particleDensity = ['low', 'balanced', 'rich'].includes(src.particleDensity) ? src.particleDensity : 'balanced';
  const customAccent = isValidHexColor(src.customAccent) ? src.customAccent.trim().toLowerCase() : null;
  const particlesEnabled = typeof src.particlesEnabled === 'boolean' ? src.particlesEnabled : true;
  return { preset, customAccent, pattern, font, relief, particleStyle, particleDensity, particlesEnabled };
}

function loadThemeState() {
  try {
    return sanitizeThemeState(JSON.parse(localStorage.getItem(STORAGE_THEME_KEY) || '{}'));
  } catch {
    return { ...DEFAULT_THEME_STATE };
  }
}

let currentTheme = loadThemeState();

function applyThemeState(nextState, { persist = true } = {}) {
  currentTheme = sanitizeThemeState(nextState);
  const presetDef = THEME_PRESETS[currentTheme.preset];
  const root = document.documentElement;

  for (const [k, v] of Object.entries(presetDef.vars)) {
    root.style.setProperty(k, v);
  }

  let effectiveAccent = presetDef.vars['--accent'];
  let palette = [...presetDef.particles];
  if (currentTheme.customAccent) {
    effectiveAccent = currentTheme.customAccent;
    root.style.setProperty('--accent', effectiveAccent);
    const soft = hexToRgba(effectiveAccent, 0.16);
    if (soft) root.style.setProperty('--accent-soft', soft);
    const pCol = hexToRgba(effectiveAccent, 0.48);
    if (pCol) palette = [pCol, ...palette.slice(0, 3)];
  }

  root.dataset.pattern = currentTheme.pattern;
  root.dataset.font = currentTheme.font;
  root.dataset.relief = currentTheme.relief;

  if (els.themePresetCards) {
    els.themePresetCards.forEach((card) => {
      const isActive = card.dataset.themePreset === currentTheme.preset;
      card.classList.toggle('active', isActive);
      card.setAttribute('aria-checked', String(isActive));
    });
  }
  if (els.activeThemePill) {
    els.activeThemePill.textContent = currentTheme.customAccent ? `${presetDef.label} • Custom` : presetDef.label;
  }
  if (els.customAccentPicker) els.customAccentPicker.value = effectiveAccent;
  if (els.themePatternSelect) els.themePatternSelect.value = currentTheme.pattern;
  if (els.themeFontSelect) els.themeFontSelect.value = currentTheme.font;
  if (els.themeReliefSelect) els.themeReliefSelect.value = currentTheme.relief;
  if (els.particleStyleSelect) els.particleStyleSelect.value = currentTheme.particleStyle;
  if (els.particleDensitySelect) els.particleDensitySelect.value = currentTheme.particleDensity;
  if (els.particlesEnabledCheckbox) els.particlesEnabledCheckbox.checked = currentTheme.particlesEnabled;

  if (persist) {
    localStorage.setItem(STORAGE_THEME_KEY, JSON.stringify(currentTheme));
  }

  window.dispatchEvent(new CustomEvent('freesend:theme-change', {
    detail: {
      palette,
      style: currentTheme.particleStyle,
      density: currentTheme.particleDensity,
      enabled: currentTheme.particlesEnabled,
    },
  }));
}

els.themeQuickBtn?.addEventListener('click', () => switchTab('themes'));

els.themePresetCards?.forEach((card) => {
  card.addEventListener('click', () => {
    const id = card.dataset.themePreset;
    const def = THEME_PRESETS[id];
    if (!def) return;
    applyThemeState({
      ...currentTheme,
      preset: id,
      customAccent: null,
      pattern: def.pattern,
      font: def.font,
      relief: def.relief,
    });
    toast(`Theme switched to ${def.label}`);
  });
});

els.customAccentPicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) {
    applyThemeState({ ...currentTheme, customAccent: e.target.value });
  }
});

els.accentChips?.forEach((chip) => {
  chip.addEventListener('click', () => {
    const hex = chip.dataset.accentColor;
    if (isValidHexColor(hex)) {
      applyThemeState({ ...currentTheme, customAccent: hex });
    }
  });
});

els.clearCustomAccentBtn?.addEventListener('click', () => {
  applyThemeState({ ...currentTheme, customAccent: null });
});

els.themePatternSelect?.addEventListener('change', (e) => {
  applyThemeState({ ...currentTheme, pattern: e.target.value });
});

els.themeFontSelect?.addEventListener('change', (e) => {
  applyThemeState({ ...currentTheme, font: e.target.value });
});

els.themeReliefSelect?.addEventListener('change', (e) => {
  applyThemeState({ ...currentTheme, relief: e.target.value });
});

els.particleStyleSelect?.addEventListener('change', (e) => {
  applyThemeState({ ...currentTheme, particleStyle: e.target.value });
});

els.particleDensitySelect?.addEventListener('change', (e) => {
  applyThemeState({ ...currentTheme, particleDensity: e.target.value });
});

els.particlesEnabledCheckbox?.addEventListener('change', (e) => {
  applyThemeState({ ...currentTheme, particlesEnabled: e.target.checked });
});

els.resetThemeBtn?.addEventListener('click', () => {
  applyThemeState({ ...DEFAULT_THEME_STATE });
  toast('Theme restored to Warm Paper');
});

applyThemeState(currentTheme, { persist: false });

initServiceWorker();
checkServerHealth();
renderPairedAndHistory();

const initialCode = normalizeJoinCode(location.href);
if (initialCode) {
  switchTab('receive');
  connectReceiver(initialCode);
}
