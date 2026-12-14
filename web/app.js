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
  pickBrowseBtn: $('pickBrowseBtn'),
  pickFilesBtn: $('pickFilesBtn'),
  pickFolderBtn: $('pickFolderBtn'),
  dropMicroHint: $('dropMicroHint'),
  fileInput: $('fileInput'),
  folderInput: $('folderInput'),
  pickerModal: $('pickerModal'),
  pickerCloseBtn: $('pickerCloseBtn'),
  pickerUpBtn: $('pickerUpBtn'),
  pickerPathInput: $('pickerPathInput'),
  pickerGoPathBtn: $('pickerGoPathBtn'),
  pickerSearchInput: $('pickerSearchInput'),
  pickerQuickPlaces: $('pickerQuickPlaces'),
  pickerOsFilesBtn: $('pickerOsFilesBtn'),
  pickerOsFoldersBtn: $('pickerOsFoldersBtn'),
  pickerDirStatus: $('pickerDirStatus'),
  pickerSelectAllBtn: $('pickerSelectAllBtn'),
  pickerClearSelBtn: $('pickerClearSelBtn'),
  pickerEntriesList: $('pickerEntriesList'),
  pickerSelectionSummary: $('pickerSelectionSummary'),
  pickerCancelBtn: $('pickerCancelBtn'),
  pickerConfirmBtn: $('pickerConfirmBtn'),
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
  contrastHealthPill: $('contrastHealthPill'),
  activeThemePill: $('activeThemePill'),
  themePresetCards: document.querySelectorAll('[data-theme-preset]'),
  saveThemeNameInput: $('saveThemeNameInput'),
  saveThemeBtn: $('saveThemeBtn'),
  savedThemesList: $('savedThemesList'),
  exportThemeBtn: $('exportThemeBtn'),
  toggleImportThemeBtn: $('toggleImportThemeBtn'),
  themeImportDrawer: $('themeImportDrawer'),
  themeImportInput: $('themeImportInput'),
  applyImportThemeBtn: $('applyImportThemeBtn'),
  cancelImportThemeBtn: $('cancelImportThemeBtn'),
  customAccentPicker: $('customAccentPicker'),
  customSuccessPicker: $('customSuccessPicker'),
  customBgPicker: $('customBgPicker'),
  customSurfacePicker: $('customSurfacePicker'),
  customInkPicker: $('customInkPicker'),
  accentChips: document.querySelectorAll('[data-accent-color]'),
  clearCustomAccentBtn: $('clearCustomAccentBtn'),
  themePatternSelect: $('themePatternSelect'),
  themeReliefSelect: $('themeReliefSelect'),
  themeFontSelect: $('themeFontSelect'),
  themeBodyFontSelect: $('themeBodyFontSelect'),
  themeBorderSelect: $('themeBorderSelect'),
  themeWidthSelect: $('themeWidthSelect'),
  themeRadiusRange: $('themeRadiusRange'),
  themeRadiusVal: $('themeRadiusVal'),
  themeGlassOpacityRange: $('themeGlassOpacityRange'),
  themeGlassOpacityVal: $('themeGlassOpacityVal'),
  themeBlurRange: $('themeBlurRange'),
  themeBlurVal: $('themeBlurVal'),
  themePatternOpacityRange: $('themePatternOpacityRange'),
  themePatternOpacityVal: $('themePatternOpacityVal'),
  particleStyleSelect: $('particleStyleSelect'),
  particleModeSelect: $('particleModeSelect'),
  particleDensitySelect: $('particleDensitySelect'),
  customParticleColorCheckbox: $('customParticleColorCheckbox'),
  customParticleColorPicker: $('customParticleColorPicker'),
  particleSpeedRange: $('particleSpeedRange'),
  particleSpeedVal: $('particleSpeedVal'),
  particleScaleRange: $('particleScaleRange'),
  particleScaleVal: $('particleScaleVal'),
  particleRadiusRange: $('particleRadiusRange'),
  particleRadiusVal: $('particleRadiusVal'),
  reducedMotionCheckbox: $('reducedMotionCheckbox'),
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
    const signalParam = u.pathname && u.pathname !== '/' && u.pathname !== '/ws'
      ? `?signal=${encodeURIComponent(settings.signalUrl)}`
      : '';
    return `${proto}//${u.host}/${signalParam}`;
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
      const isCustomScheme = /^freesend:\/\//i.test(trimmed);
      const normalizedForUrl = isCustomScheme
        ? `https://${trimmed.slice('freesend://'.length)}`
        : trimmed;
      const u = new URL(normalizedForUrl);
      const hashQuery = u.hash.includes('?') ? u.hash.slice(u.hash.indexOf('?') + 1) : u.hash.replace(/^#/, '');
      const hashParams = new URLSearchParams(hashQuery);
      const ticketParam = u.searchParams.get('ticket') || u.searchParams.get('p2p') || hashParams.get('ticket') || hashParams.get('p2p');
      if (ticketParam && /^endpoint[a-z0-9]+$/i.test(ticketParam.trim())) {
        p2pTicket = ticketParam.trim().toLowerCase();
      }
      explicitCode = u.searchParams.get('code') || u.searchParams.get('join') || hashParams.get('code') || hashParams.get('join');

      const override = u.searchParams.get('signal') || hashParams.get('signal');
      const lanParam = u.searchParams.get('lan') || hashParams.get('lan');
      if (lanParam && /^[a-zA-Z0-9.:-]+:\d{1,5}$/.test(lanParam)) {
        candidates.push(`ws://${lanParam}/ws`);
      }
      if (override && /^wss?:\/\/[^\s/$.?#].[^\s]*$/i.test(override)) {
        primary = override;
        candidates.push(override);
      }
      if (!isCustomScheme && u.host && !u.username && !u.password) {
        const wsProto = u.protocol === 'https:' ? 'wss:' : 'ws:';
        const originWs = `${wsProto}//${u.host}/ws`;
        if (!override) {
          primary = originWs;
        }
        if (!candidates.includes(originWs)) {
          candidates.push(originWs);
        }
      }
    } catch {
      // Fallback to raw code handling
    }
  }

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
      await navigator.serviceWorker.register('/sw.js', { updateViaCache: 'none' });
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
  checkServerHealth();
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

function normalizeNativePathKey(p) {
  return String(p || '').replace(/\//g, '\\').toLowerCase();
}

function addFiles(fileList) {
  const seen = new Set(
    selectedFiles.map((item) => item.nativePath ? normalizeNativePathKey(item.nativePath) : item.relativePath)
  );
  for (const item of Array.from(fileList || [])) {
    const file = item?.file || item;
    const rel = item?.relativePath || file.webkitRelativePath || file.name;
    if (!file || !rel) continue;
    if (seen.has(rel)) continue;
    seen.add(rel);
    selectedFiles.push({ file, relativePath: rel });
  }
  renderSelectedFiles();
}

function addDesktopFileEntries(entries) {
  const list = Array.isArray(entries) ? entries : [];
  if (list.length === 0) return 0;
  const seen = new Set(
    selectedFiles.map((item) => item.nativePath ? normalizeNativePathKey(item.nativePath) : item.relativePath)
  );
  let added = 0;
  for (const e of list) {
    if (!e?.fullPath) continue;
    const key = normalizeNativePathKey(e.fullPath);
    if (seen.has(key)) continue;
    seen.add(key);
    selectedFiles.push({
      file: { name: e.name, size: Number(e.size) || 0, type: 'application/octet-stream' },
      relativePath: e.relativePath || e.name,
      nativePath: e.fullPath,
    });
    added++;
  }
  if (added > 0) renderSelectedFiles();
  return added;
}

function renderSelectedFiles() {
  if (selectedFiles.length === 0) {
    els.selectedFilesWrap.classList.add('hidden');
    els.selectedFilesList.innerHTML = '';
    return;
  }
  els.selectedFilesWrap.classList.remove('hidden');
  const totalBytes = selectedFiles.reduce((sum, item) => sum + item.file.size, 0);
  const topFolders = new Set();
  for (const item of selectedFiles) {
    const rel = String(item.relativePath || '');
    const slash = rel.indexOf('/');
    if (slash > 0) topFolders.add(rel.slice(0, slash));
  }
  const folderHint = topFolders.size > 0 ? ` across ${topFolders.size} folder${topFolders.size === 1 ? '' : 's'}` : '';
  els.selectedSummary.textContent = `${selectedFiles.length} file${selectedFiles.length === 1 ? '' : 's'}${folderHint} (${formatBytes(totalBytes)})`;

  const visibleItems = selectedFiles.slice(0, 100);
  let html = visibleItems
    .map(
      (item, idx) =>
        `<li class="file-item"><span class="file-item-name" title="${escapeHtml(item.relativePath)}">${escapeHtml(item.relativePath)}</span><span class="file-item-size">${formatBytes(item.file.size)}</span><button class="btn btn-ghost btn-xs" data-remove="${idx}" type="button">✕</button></li>`
    )
    .join('');
  if (selectedFiles.length > visibleItems.length) {
    const remaining = selectedFiles.length - visibleItems.length;
    html += `<li class="file-item"><span class="file-item-name">+ ${remaining} more file${remaining === 1 ? '' : 's'} queued</span><span class="file-item-size">Ready</span></li>`;
  }
  els.selectedFilesList.innerHTML = html;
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

async function pickNativeDialog({ directory }) {
  if (!isTauriDesktop || !window.__TAURI__?.dialog?.open) return;
  const picked = await window.__TAURI__.dialog.open({
    multiple: true,
    directory: Boolean(directory),
    title: directory
      ? 'Select Whole Folder(s) — highlight folder & press Select Folder'
      : 'Select Files to Send',
  });
  const paths = Array.isArray(picked) ? picked : picked ? [picked] : [];
  if (paths.length === 0) return;
  const entries = await tauriInvoke('inspect_local_paths', { paths });
  const added = addDesktopFileEntries(entries);
  if (added === 0 && directory) {
    toast('Selected folder(s) contain no files to transfer.');
  }
}

// Unified mixed Files & Folders Picker (Desktop)
const pickerState = {
  currentPath: '',
  parentPath: null,
  items: [],
  quickPlaces: [],
  searchQuery: '',
  selectedMap: new Map(), // normalizedKey -> { path, name, isDir, size }
  isOpen: false,
  loading: false,
};

function renderPickerSelectionSummary() {
  let folderCount = 0;
  let fileCount = 0;
  for (const item of pickerState.selectedMap.values()) {
    if (item.isDir) folderCount++;
    else fileCount++;
  }
  const parts = [];
  if (folderCount > 0) parts.push(`${folderCount} folder${folderCount === 1 ? '' : 's'}`);
  if (fileCount > 0) parts.push(`${fileCount} file${fileCount === 1 ? '' : 's'}`);
  els.pickerSelectionSummary.textContent =
    parts.length > 0 ? `${parts.join(', ')} selected` : '0 folders, 0 files selected';
  els.pickerConfirmBtn.disabled = pickerState.selectedMap.size === 0 || pickerState.loading;
}

function getFilteredPickerItems() {
  const q = pickerState.searchQuery.trim().toLowerCase();
  if (!q) return pickerState.items;
  return pickerState.items.filter((item) => item.name.toLowerCase().includes(q));
}

function renderPickerQuickPlaces() {
  if (!els.pickerQuickPlaces) return;
  const curKey = normalizeNativePathKey(pickerState.currentPath);
  els.pickerQuickPlaces.innerHTML = pickerState.quickPlaces
    .map((p) => {
      const active = curKey && curKey === normalizeNativePathKey(p.path);
      const prefix = p.kind === 'drive' ? 'DRV' : 'DIR';
      return `<button type="button" class="picker-place-btn${active ? ' active' : ''}" data-place-path="${escapeHtml(p.path)}" title="${escapeHtml(p.path)}">[${prefix}] ${escapeHtml(p.label)}</button>`;
    })
    .join('');
}

function renderPickerEntries() {
  if (!els.pickerEntriesList) return;
  const filtered = getFilteredPickerItems();
  if (filtered.length === 0) {
    els.pickerEntriesList.innerHTML = `<li class="empty-state">${pickerState.items.length === 0 ? 'This folder is empty.' : 'No items match your filter.'}</li>`;
  } else {
    els.pickerEntriesList.innerHTML = filtered
      .map((item) => {
        const key = normalizeNativePathKey(item.path);
        const selected = pickerState.selectedMap.has(key);
        return `<li class="picker-entry-row${selected ? ' selected' : ''}" data-entry-path="${escapeHtml(item.path)}">
          <input class="picker-entry-check" type="checkbox" ${selected ? 'checked' : ''} aria-label="Select ${escapeHtml(item.name)}" />
          <span class="picker-entry-kind${item.isDir ? ' dir' : ''}">${item.isDir ? 'FOLDER' : 'FILE'}</span>
          <span class="picker-entry-name" title="${escapeHtml(item.name)}">${escapeHtml(item.name)}</span>
          <span class="picker-entry-size">${item.isDir ? 'Whole folder' : formatBytes(item.size)}</span>
          ${item.isDir ? `<button type="button" class="btn btn-ghost btn-xs picker-entry-open-btn" data-open-dir="${escapeHtml(item.path)}">Open →</button>` : ''}
        </li>`;
      })
      .join('');
  }
  renderPickerSelectionSummary();
}

async function loadPickerDirectory(targetPath = null) {
  pickerState.loading = true;
  els.pickerDirStatus.textContent = 'Reading folder...';
  renderPickerSelectionSummary();
  try {
    const listing = await tauriInvoke('list_directory_entries', { dirPath: targetPath || null });
    pickerState.currentPath = listing.currentPath || '';
    pickerState.parentPath = listing.parentPath || null;
    pickerState.items = Array.isArray(listing.items) ? listing.items : [];
    els.pickerPathInput.value = pickerState.currentPath;
    els.pickerUpBtn.disabled = !pickerState.parentPath;
    const suffix = listing.truncated ? ' (first 2,500 items shown)' : '';
    els.pickerDirStatus.textContent = `${pickerState.items.length} item${pickerState.items.length === 1 ? '' : 's'}${suffix}`;
    renderPickerQuickPlaces();
    renderPickerEntries();
  } catch (err) {
    toast(err?.message || String(err));
    els.pickerDirStatus.textContent = 'Could not read folder';
  } finally {
    pickerState.loading = false;
    renderPickerSelectionSummary();
  }
}

async function openUnifiedPicker() {
  if (!isTauriDesktop) {
    els.fileInput.click();
    return;
  }
  pickerState.isOpen = true;
  pickerState.searchQuery = '';
  els.pickerSearchInput.value = '';
  els.pickerModal.classList.remove('hidden');
  try {
    if (pickerState.quickPlaces.length === 0) {
      pickerState.quickPlaces = await tauriInvoke('get_quick_places');
    }
  } catch { }
  await loadPickerDirectory(pickerState.currentPath || desktopInfo.downloadsDir || null);
}

function closeUnifiedPicker() {
  pickerState.isOpen = false;
  els.pickerModal?.classList.add('hidden');
}

function togglePickerEntry(pathStr) {
  const item = pickerState.items.find((x) => x.path === pathStr);
  if (!item) return;
  const key = normalizeNativePathKey(item.path);
  if (pickerState.selectedMap.has(key)) {
    pickerState.selectedMap.delete(key);
  } else {
    pickerState.selectedMap.set(key, item);
  }
  renderPickerEntries();
}

els.pickBrowseBtn?.addEventListener('click', openUnifiedPicker);
els.pickerCloseBtn?.addEventListener('click', closeUnifiedPicker);
els.pickerCancelBtn?.addEventListener('click', closeUnifiedPicker);
els.pickerModal?.addEventListener('click', (e) => {
  if (e.target === els.pickerModal) closeUnifiedPicker();
});
window.addEventListener('keydown', (e) => {
  if (e.key === 'Escape' && pickerState.isOpen) closeUnifiedPicker();
});
els.pickerUpBtn?.addEventListener('click', () => {
  if (pickerState.parentPath) loadPickerDirectory(pickerState.parentPath);
});
els.pickerGoPathBtn?.addEventListener('click', () => {
  loadPickerDirectory(els.pickerPathInput.value.trim());
});
els.pickerPathInput?.addEventListener('keydown', (e) => {
  if (e.key === 'Enter') loadPickerDirectory(els.pickerPathInput.value.trim());
});
els.pickerSearchInput?.addEventListener('input', (e) => {
  pickerState.searchQuery = e.target.value;
  renderPickerEntries();
});
els.pickerQuickPlaces?.addEventListener('click', (e) => {
  const btn = e.target.closest('[data-place-path]');
  if (btn) loadPickerDirectory(btn.dataset.placePath);
});
els.pickerEntriesList?.addEventListener('click', (e) => {
  const openBtn = e.target.closest('[data-open-dir]');
  if (openBtn) {
    loadPickerDirectory(openBtn.dataset.openDir);
    return;
  }
  const row = e.target.closest('[data-entry-path]');
  if (row) togglePickerEntry(row.dataset.entryPath);
});
els.pickerEntriesList?.addEventListener('dblclick', (e) => {
  const row = e.target.closest('[data-entry-path]');
  if (!row || e.target.closest('.picker-entry-check')) return;
  const item = pickerState.items.find((x) => x.path === row.dataset.entryPath);
  if (item?.isDir) {
    loadPickerDirectory(item.path);
  }
});
els.pickerSelectAllBtn?.addEventListener('click', () => {
  for (const item of getFilteredPickerItems()) {
    pickerState.selectedMap.set(normalizeNativePathKey(item.path), item);
  }
  renderPickerEntries();
});
els.pickerClearSelBtn?.addEventListener('click', () => {
  pickerState.selectedMap.clear();
  renderPickerEntries();
});
els.pickerConfirmBtn?.addEventListener('click', async () => {
  const paths = Array.from(pickerState.selectedMap.values()).map((x) => x.path);
  if (paths.length === 0) return;
  els.pickerConfirmBtn.disabled = true;
  els.pickerConfirmBtn.textContent = 'Scanning folders...';
  try {
    const entries = await tauriInvoke('inspect_local_paths', { paths });
    const added = addDesktopFileEntries(entries);
    pickerState.selectedMap.clear();
    closeUnifiedPicker();
    if (added > 0) {
      toast(`Added ${added} file${added === 1 ? '' : 's'} to queue`);
    } else {
      toast('Selected folders contained no files to queue.');
    }
  } catch (err) {
    toast(err?.message || String(err));
  } finally {
    els.pickerConfirmBtn.textContent = 'Add Selected';
    renderPickerSelectionSummary();
  }
});
els.pickerOsFilesBtn?.addEventListener('click', async () => {
  closeUnifiedPicker();
  await pickNativeDialog({ directory: false });
});
els.pickerOsFoldersBtn?.addEventListener('click', async () => {
  closeUnifiedPicker();
  await pickNativeDialog({ directory: true });
});

els.pickFilesBtn.addEventListener('click', async () => {
  if (isTauriDesktop && window.__TAURI__?.dialog?.open) {
    await pickNativeDialog({ directory: false });
    return;
  }
  els.fileInput.click();
});

els.pickFolderBtn.addEventListener('click', async () => {
  if (isTauriDesktop && window.__TAURI__?.dialog?.open) {
    await pickNativeDialog({ directory: true });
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

async function readBrowserEntryRecursive(entry, prefix = '') {
  if (!entry) return [];
  if (entry.isFile) {
    const file = await new Promise((resolve, reject) => entry.file(resolve, reject));
    const rel = prefix ? `${prefix}/${file.name}` : file.name;
    return [{ file, relativePath: rel }];
  }
  if (entry.isDirectory) {
    const dirReader = entry.createReader();
    const collected = [];
    const nextPrefix = prefix ? `${prefix}/${entry.name}` : entry.name;
    while (true) {
      const batch = await new Promise((resolve, reject) => dirReader.readEntries(resolve, reject));
      if (!batch || batch.length === 0) break;
      for (const child of batch) {
        const sub = await readBrowserEntryRecursive(child, nextPrefix);
        for (const item of sub) collected.push(item);
      }
    }
    return collected;
  }
  return [];
}

els.dropZone.addEventListener('dragover', (e) => {
  e.preventDefault();
  els.dropZone.classList.add('drag-over');
});
els.dropZone.addEventListener('dragleave', () => els.dropZone.classList.remove('drag-over'));
els.dropZone.addEventListener('drop', async (e) => {
  e.preventDefault();
  els.dropZone.classList.remove('drag-over');
  if (isTauriDesktop) return;
  const items = Array.from(e.dataTransfer?.items || []);
  const entries = items.map((it) => it.webkitGetAsEntry?.()).filter(Boolean);
  if (entries.length > 0) {
    const resolved = [];
    for (const entry of entries) {
      const nested = await readBrowserEntryRecursive(entry, '');
      for (const item of nested) resolved.push(item);
    }
    addFiles(resolved);
    return;
  }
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
    this.sendChain = Promise.resolve();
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
      } catch { }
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
      if (this.closed) return;
      const st = this.pc?.connectionState;
      if (!this.readyFired && (st === 'failed' || st === 'closed')) {
        this.sendSignal({ type: 'transport-switch', mode: 'relay' });
        this.activateTransport('relay');
      } else if (this.readyFired && this.transportMode === 'webrtc' && st === 'failed') {
        this.destroy('P2P connection lost');
      }
    };

    const setupChannel = (dc) => {
      this.dc = dc;
      dc.binaryType = 'arraybuffer';
      dc.bufferedAmountLowThreshold = 1024 * 1024;
      dc.onopen = () => {
        if (!this.closed && this.transportMode !== 'relay') {
          this.activateTransport('webrtc');
        }
      };
      dc.onmessage = (event) => {
        if (this.closed) return;
        this.enqueueIncomingBinary(event.data);
      };
      dc.onclose = () => {
        if (this.closed) return;
        if (!this.readyFired) {
          this.sendSignal({ type: 'transport-switch', mode: 'relay' });
          this.activateTransport('relay');
        } else if (this.transportMode === 'webrtc') {
          this.destroy('Direct P2P channel closed');
        }
      };
      dc.onerror = () => {
        if (this.closed) return;
        if (!this.readyFired) {
          this.sendSignal({ type: 'transport-switch', mode: 'relay' });
          this.activateTransport('relay');
        } else if (this.transportMode === 'webrtc') {
          this.destroy('Direct P2P channel error');
        }
      };
    };

    if (isOfferer) setupChannel(this.pc.createDataChannel('freesend', { ordered: true }));
    else this.pc.ondatachannel = (e) => setupChannel(e.channel);
  }

  activateTransport(mode) {
    if (this.readyFired && this.transportMode === mode) return;
    if (this.transportMode === 'relay' && mode === 'webrtc') return;
    if (this.webrtcTimer) {
      clearTimeout(this.webrtcTimer);
      this.webrtcTimer = null;
    }
    const prevMode = this.transportMode;
    if (mode === 'relay' && this.pc) {
      try { this.pc.close(); } catch { }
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
    } else if (prevMode === 'webrtc' && mode === 'relay') {
      this.onRelayFallback?.();
    }
  }

  async sendEncrypted(frameType, plaintext, metaA = 0, metaB = 0) {
    if (this.closed || !this.aesKey) throw new Error('Peer link not ready');
    const seq = this.sendSeq++;
    const encryptPromise = encryptFrame({
      aesKey: this.aesKey,
      frameType,
      senderRole: this.localRole,
      seq,
      metaA,
      metaB,
      plaintext,
    });
    const prev = this.sendChain;
    let releaseChain;
    this.sendChain = new Promise((resolve) => {
      releaseChain = resolve;
    });
    try {
      const [frame] = await Promise.all([encryptPromise, prev]);
      if (this.closed || !this.aesKey) throw new Error('Peer link not ready');
      await this.waitForDrain();
      if (this.closed) throw new Error('Transport closed');
      if (this.transportMode === 'webrtc') {
        if (this.dc?.readyState !== 'open') {
          throw new Error('WebRTC DataChannel closed');
        }
        this.dc.send(frame);
      } else if (this.ws.readyState === WebSocket.OPEN) {
        this.ws.send(wrapRelayFrame(this.remotePeerId, frame));
      } else {
        throw new Error('Transport disconnected');
      }
    } finally {
      releaseChain();
    }
  }

  async waitForDrain() {
    if (this.transportMode === 'webrtc' && this.dc) {
      if (this.dc.bufferedAmount <= 4 * 1024 * 1024 || this.dc.readyState !== 'open') return;
      await new Promise((resolve) => {
        const done = () => {
          this.dc?.removeEventListener('bufferedamountlow', done);
          clearInterval(poll);
          resolve();
        };
        const poll = setInterval(() => {
          if (!this.dc || this.closed || this.dc.readyState !== 'open' || this.dc.bufferedAmount <= 1024 * 1024) done();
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
        excludeSenderRole: this.localRole,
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
    try { this.dc?.close(); } catch { }
    try { this.pc?.close(); } catch { }
    this.onClose?.(reason);
  }
}

// ---------- SEND ROOM CONTROLLER (Supports 1-to-1 & Multi-Recipient) ----------
let activeSendRoom = null;
let sendSessionSeq = 0;

function resetSendRoomUi() {
  els.sendIdleState.classList.remove('hidden');
  els.sendActiveState.classList.add('hidden');
  els.sendRoomModeBadge.classList.add('hidden');
}

function createSpeedEstimator() {
  let winStart = performance.now();
  let winBytes = 0;
  let emaBps = 0;
  return {
    reset() {
      winStart = performance.now();
      winBytes = 0;
      emaBps = 0;
    },
    record(bytes) {
      winBytes += bytes;
      const now = performance.now();
      const secs = (now - winStart) / 1000;
      if (secs >= 0.4 && winBytes > 0) {
        const inst = winBytes / secs;
        emaBps = emaBps <= 0 ? inst : 0.45 * inst + 0.55 * emaBps;
        winStart = now;
        winBytes = 0;
        return emaBps;
      }
      if (emaBps > 0) return emaBps;
      if (secs >= 0.05 && winBytes > 0) return winBytes / secs;
      return 0;
    },
  };
}

function renderSendPeers(room) {
  if (!room) return;
  const entries = [...room.peers.values()];
  if (entries.length === 0) {
    els.sendPeersListWrap.classList.add('hidden');
    els.sendPeersList.innerHTML = '';
    els.sendPeerStatus.textContent = 'Waiting for recipient...';
    return;
  }
  els.sendPeersListWrap.classList.remove('hidden');
  els.sendPeerStatus.textContent = `${entries.length} recipient${entries.length === 1 ? '' : 's'} connected`;

  const existingById = new Map();
  for (const child of [...els.sendPeersList.children]) {
    const pid = child.dataset?.peerId;
    if (pid && room.peers.has(pid)) {
      existingById.set(pid, child);
    } else {
      child.remove();
    }
  }

  for (const p of entries) {
    const pct = room.totalBytes > 0 ? Math.min(100, (p.sentBytes / room.totalBytes) * 100).toFixed(1) : '100';
    let li = existingById.get(p.id);
    if (!li) {
      li = document.createElement('li');
      li.className = 'file-item';
      li.dataset.peerId = p.id;
      li.innerHTML = `
        <span class="file-item-name">
          <strong data-field="name"></strong>
          <span class="sas-code" data-field="sas"></span>
          <span class="pill" data-field="transport"></span>
          <span data-field="status"></span>
        </span>
        <span class="file-item-size" data-field="size"></span>
        <button class="btn btn-secondary btn-xs hidden" data-peer-pause="${escapeHtml(p.id)}" type="button">Pause</button>
      `;
      els.sendPeersList.appendChild(li);
    }
    li.querySelector('[data-field="name"]').textContent = p.link.peerName;
    li.querySelector('[data-field="sas"]').textContent = p.link.safetyCode || 'Handshake...';
    li.querySelector('[data-field="transport"]').textContent = p.link.transportMode || 'Connecting';
    li.querySelector('[data-field="status"]').textContent = p.statusText;
    li.querySelector('[data-field="size"]').textContent = `${pct}% (${formatBytes(p.sentBytes)})`;
    const pauseBtn = li.querySelector('[data-peer-pause]');
    pauseBtn.dataset.peerPause = p.id;
    pauseBtn.classList.toggle('hidden', !p.transferring);
    pauseBtn.textContent = p.paused ? 'Resume' : 'Pause';
  }
}

els.sendPeersList.addEventListener('click', async (e) => {
  const btn = e.target.closest('[data-peer-pause]');
  if (!btn || !activeSendRoom) return;
  const peerState = activeSendRoom.peers.get(btn.dataset.peerPause);
  if (!peerState) return;
  const nextPaused = !peerState.paused;
  peerState.paused = nextPaused;
  peerState.statusText = nextPaused ? 'Paused' : 'Streaming...';
  renderSendPeers(activeSendRoom);
  if (activeSendRoom.native && isTauriDesktop) {
    await tauriInvoke('set_desktop_paused', { paused: nextPaused, peerId: peerState.id }).catch(() => { });
  } else {
    await peerState.link.sendControl({ kind: nextPaused ? 'pause' : 'resume' }).catch(() => { });
  }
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
    const seq = ++sendSessionSeq;
    const nativePaths = [...new Set(selectedFiles.map((x) => x.nativePath).filter(Boolean))];
    const nativeItems = selectedFiles
      .filter((x) => x.nativePath)
      .map((x) => ({ fullPath: x.nativePath, relativePath: x.relativePath }));
    try {
      stopSendingRoom('Restarting');
      await tauriInvoke('stop_desktop_session').catch(() => { });
      if (seq !== sendSessionSeq) return;
      if (!forceRelay) {
        try {
          const cur = new URL(settings.signalUrl);
          if (isLoopbackHost(cur.hostname)) {
            desktopInfo.wanInfo = await tauriInvoke('ensure_wan_port');
          }
        } catch { }
      }
      if (seq !== sendSessionSeq) return;

      const joinCode = await tauriInvoke('start_desktop_send', {
        serverUrl: settings.signalUrl,
        codeLength: codeLen,
        deviceName: settings.deviceName,
        paths: nativePaths,
        items: nativeItems,
        text: text || null,
        multiRecipient,
        forceRelay,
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
      els.sendPeerStatus.textContent = forceRelay
        ? 'Connecting via E2EE Unlimited Relay...'
        : 'Binding P2P QUIC NAT hole-punching + LAN relay...';
      activeSendRoom = {
        native: true,
        joinCode,
        peers: new Map(),
        fileCount: selectedFiles.length,
        totalBytes: selectedFiles.reduce((s, x) => s + x.file.size, 0),
      };
      renderSendPeers(activeSendRoom);
    } catch (err) {
      toast(`Desktop send failed: ${err}`);
    }
    return;
  }

  const seq = ++sendSessionSeq;
  stopSendingRoom('Restarting');
  let joinCode;
  let shareUrl;
  let roomId;
  let localKeys;
  try {
    joinCode = generateJoinCode(codeLen);
    shareUrl = `${getShareWebOrigin()}#code=${joinCode}`;
    roomId = await deriveRoomId(joinCode);
    localKeys = await createEphemeralKeyPair();
  } catch (err) {
    toast(err?.message || 'Encryption requires HTTPS or localhost.');
    return;
  }
  if (seq !== sendSessionSeq) return;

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
  try {
    renderQrToCanvas(els.qrCanvas, shareUrl, { scale: 5, margin: 3, darkColor: '#1c1917', lightColor: '#fcfaf5' });
  } catch { }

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

  let wsQueue = Promise.resolve();
  ws.onmessage = (event) => {
    wsQueue = wsQueue.then(async () => {
      if (room.closed) return;
      try {
        if (event.data instanceof ArrayBuffer) {
          const { peerIdHex, frame } = unwrapRelayFrame(new Uint8Array(event.data));
          const peerState = room.peers.get(peerIdHex);
          if (peerState) peerState.link.enqueueIncomingBinary(frame);
          return;
        }
        let msg;
        try { msg = JSON.parse(event.data); } catch { return; }

        if (msg.type === 'error' || msg.type === 'room-closed' || msg.type === 'room-full') {
          toast(msg.message || msg.reason || 'Room error');
          stopSendingRoom(msg.message || msg.reason || 'Room closed');
          resetSendRoomUi();
          return;
        }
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
      } catch (err) {
        toast(`Signaling error: ${err.message}`);
      }
    });
  };

  ws.onerror = () => {
    if (!room.closed) {
      toast(`Failed connecting to relay at ${settings.signalUrl}`);
    }
  };

  ws.onclose = () => {
    if (!room.closed) {
      stopSendingRoom('Relay disconnected');
      resetSendRoomUi();
      toast('Relay connection closed');
    }
  };
});

async function streamFilesToPeer(room, peerState, offsets = {}) {
  if (peerState.transferring) return;
  peerState.transferring = true;
  peerState.statusText = 'Streaming...';
  setTransferPulse(true);
  let lastRender = 0;
  const speedEst = createSpeedEstimator();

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

      speedEst.reset();
      const chunkSize = peerState.link.transportMode === 'relay' ? 512 * 1024 : CHUNK_SIZE;
      const maxWindow = peerState.link.transportMode === 'relay' ? 16 * 1024 * 1024 : WINDOW_BYTES;
      let offset = resumeOffset;
      const pendingSends = [];
      let wasPaused = false;
      while (offset < file.size) {
        if (peerState.cancelled || room.closed || peerState.link.closed) return;
        while (peerState.paused && !peerState.cancelled && !room.closed && !peerState.link.closed) {
          wasPaused = true;
          await new Promise((r) => setTimeout(r, 80));
        }
        if (peerState.cancelled || room.closed || peerState.link.closed) return;
        if (wasPaused) {
          wasPaused = false;
          speedEst.reset();
        }

        while (!peerState.cancelled && !room.closed && !peerState.link.closed) {
          const acked = peerState.ackedByFile.get(fileIndex) ?? 0;
          if (offset - acked < maxWindow) break;
          await new Promise((resolve) => {
            const t = setTimeout(resolve, 50);
            peerState.ackResolvers.push(() => {
              clearTimeout(t);
              resolve();
            });
          });
        }
        if (peerState.cancelled || room.closed || peerState.link.closed) return;

        const end = Math.min(offset + chunkSize, file.size);
        const chunkBytes = new Uint8Array(await file.slice(offset, end).arrayBuffer());
        hasher.update(chunkBytes);
        const p = peerState.link.sendEncrypted(FRAME_TYPE.CHUNK, chunkBytes, fileIndex, offset);
        pendingSends.push(p);
        if (pendingSends.length >= 4) {
          await pendingSends.shift();
        }

        offset = end;
        peerState.sentBytes += chunkBytes.byteLength;
        const speed = speedEst.record(chunkBytes.byteLength);

        const now = performance.now();
        if (now - lastRender > 150) {
          lastRender = now;
          if (!peerState.paused) {
            peerState.statusText = speed > 0 ? `${formatBytes(speed)}/s • ${file.name}` : `Streaming ${file.name}`;
          }
          renderSendPeers(room);
        }
      }
      if (pendingSends.length > 0) {
        await Promise.all(pendingSends);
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
    renderSendPeers(room);
  } finally {
    peerState.transferring = false;
    setTransferPulse(false);
  }
}

function stopSendingRoom(reason = 'Stopped') {
  setTransferPulse(false);
  if (activeSendRoom) {
    if (activeSendRoom.native && isTauriDesktop) {
      tauriInvoke('stop_desktop_session').catch(() => { });
    }
    activeSendRoom.closed = true;
    for (const p of activeSendRoom.peers.values()) p.link?.destroy?.(reason);
    activeSendRoom.peers.clear();
    try { activeSendRoom.ws?.close(); } catch { }
    activeSendRoom = null;
  }
  els.sendPeersList.innerHTML = '';
  els.sendPeersListWrap.classList.add('hidden');
  els.startShareBtn.classList.remove('hidden');
  els.stopShareBtn.classList.add('hidden');
}

els.stopShareBtn.addEventListener('click', () => {
  sendSessionSeq++;
  stopSendingRoom('Stopped by sender');
  resetSendRoomUi();
});

els.copyCodeBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(els.shareCodeDisplay.textContent);
    toast('Join code copied');
  } catch {
    toast('Copy failed — copy the join code manually');
  }
});
els.copyLinkBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(els.shareLinkInput.value);
    toast('Share link copied');
  } catch {
    toast('Copy failed — copy the link manually');
  }
});

// ---------- RECEIVE CONTROLLER (Direct Disk Stream + Resume + SHA-256 Verification) ----------
let activeRecv = null;
let lastRecvSecurity = null;
let recvSessionSeq = 0;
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
    let inFlight = 0;
    let swCancelled = false;
    const ackWaiters = [];

    channel.port1.onmessage = (ev) => {
      if (ev.data?.type === 'ack') {
        if (inFlight > 0) inFlight--;
        if (inFlight < 16 && ackWaiters.length > 0) {
          ackWaiters.shift()();
        }
      } else if (ev.data?.type === 'cancelled') {
        swCancelled = true;
        ackWaiters.splice(0).forEach((fn) => fn(new Error('Download cancelled in browser')));
      }
    };

    await new Promise((resolve) => {
      let settled = false;
      const finish = () => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        navigator.serviceWorker.removeEventListener('message', onMsg);
        resolve();
      };
      const onMsg = (ev) => {
        if (ev.data?.type === 'stream-ready' && ev.data.id === id) {
          finish();
        }
      };
      navigator.serviceWorker.addEventListener('message', onMsg);
      navigator.serviceWorker.controller.postMessage(
        { type: 'register-stream', id, filename: fileMeta.name, size: fileMeta.size, mimeType: fileMeta.type || 'application/octet-stream' },
        [channel.port2]
      );
      const timer = setTimeout(finish, 5000);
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
        if (swCancelled) throw new Error('Download cancelled in browser');
        if (inFlight >= 16) {
          await new Promise((resolve, reject) => {
            ackWaiters.push((err) => (err ? reject(err) : resolve()));
          });
        }
        if (swCancelled) throw new Error('Download cancelled in browser');
        inFlight++;
        const copy = u8.buffer.slice(u8.byteOffset, u8.byteOffset + u8.byteLength);
        channel.port1.postMessage({ type: 'chunk', buffer: copy }, [copy]);
      },
      close: async () => {
        channel.port1.postMessage({ type: 'end' });
        channel.port1.close();
      },
      abort: async () => {
        swCancelled = true;
        ackWaiters.splice(0).forEach((fn) => fn(new Error('Transfer aborted')));
        channel.port1.postMessage({ type: 'abort' });
        channel.port1.close();
      },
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

  const reqSeq = ++recvSessionSeq;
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
    await tauriInvoke('stop_desktop_session').catch(() => { });
    if (reqSeq !== recvSessionSeq) return;
    activeRecv = {
      native: true,
      manifest: [],
      totalBytes: 0,
      paused: false,
      accepted: false,
      link: { peerName: 'Sender', safetyCode: null },
    };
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

  let roomId;
  let localKeys;
  try {
    roomId = await deriveRoomId(joinCode);
    localKeys = await createEphemeralKeyPair();
  } catch (err) {
    toast(err?.message || 'Encryption requires HTTPS or localhost.');
    stopReceiving('Unavailable');
    return;
  }
  if (reqSeq !== recvSessionSeq) return;

  const ws = new WebSocket(targetSignalUrl);
  ws.binaryType = 'arraybuffer';

  const state = {
    ws,
    link: null,
    senderPeerId: null,
    manifest: [],
    accepted: false,
    completed: false,
    totalBytes: 0,
    receivedTotal: 0,
    fileReceived: new Map(),
    chunksSinceAck: new Map(),
    writers: new Map(),
    hashers: new Map(),
    dirHandle: null,
    singleWriter: null,
    startedAt: 0,
    speedEst: createSpeedEstimator(),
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
        if (activeRecv !== state) return;
        lastRecvSecurity = { name: peerName, safetyCode };
        els.recvSecurityBox.classList.remove('hidden');
        els.recvPeerName.textContent = peerName;
        els.recvSafetyCode.textContent = safetyCode;
        els.recvTransportBadge.textContent = transportMode === 'webrtc' ? 'Direct P2P (WebRTC)' : 'E2EE Unlimited Relay';
        els.recvTransportBadge.className = transportMode === 'webrtc' ? 'pill pill-success' : 'pill pill-accent';
        els.recvStatusPill.textContent = 'Waiting for manifest...';
      },
      onRelayFallback: () => {
        if (activeRecv !== state) return;
        els.recvTransportBadge.textContent = 'E2EE Unlimited Relay';
        els.recvTransportBadge.className = 'pill pill-accent';
        if (state.accepted && state.receivedTotal === 0) {
          void link.sendControl({ kind: 'accept', offsets: {} }).catch(() => { });
        }
      },
      onControl: async (msg) => {
        if (activeRecv !== state || state.cancelled) return;
        if (msg.kind === 'manifest') {
          const rawFiles = Array.isArray(msg.files) ? msg.files : [];
          state.manifest = rawFiles.filter(
            (f) => f && typeof f.name === 'string' && Number.isFinite(f.size) && f.size >= 0
          );
          state.accepted = false;
          state.completed = false;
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
            state.completed = true;
            await link.sendControl({ kind: 'transfer-ack' }).catch(() => { });
            els.recvStatusPill.textContent = 'Text received';
            els.joinBtn.disabled = false;
            els.disconnectRecvBtn.classList.add('hidden');
            activeRecv = null;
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
          let writer = state.writers.get(msg.fileIndex);
          if (!writer && meta && meta.size === 0) {
            writer = state.singleWriter && msg.fileIndex === 0
              ? state.singleWriter
              : await createStreamWriter(meta, { dirHandle: state.dirHandle });
            if (state.singleWriter && msg.fileIndex === 0) state.singleWriter = null;
            state.writers.set(msg.fileIndex, writer);
          }
          if (writer) {
            await writer.close();
            state.writers.delete(msg.fileIndex);
          }
          const hasher = state.hashers.get(msg.fileIndex) || (meta && meta.size === 0 ? new StreamingSha256() : null);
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
          state.completed = true;
          setTransferPulse(false);
          await link.sendControl({ kind: 'transfer-ack' }).catch(() => { });
          els.recvPauseBtn.classList.add('hidden');
          els.recvCancelBtn.classList.add('hidden');
          els.recvStatusPill.textContent = 'SHA-256 Verified ✓';
          els.recvProgressLabel.textContent = 'Saved & SHA-256 verified!';
          els.recvProgressPct.textContent = '100%';
          els.recvProgressFill.style.width = '100%';
          els.joinBtn.disabled = false;
          els.disconnectRecvBtn.classList.add('hidden');
          toast('Transfer complete & SHA-256 verified!');
          addHistoryEntry({
            direction: 'receive',
            summary: `${state.manifest.length} file(s) from ${link.peerName}`,
            bytes: state.totalBytes,
            transport: link.transportMode || 'relay',
          });
          activeRecv = null;
        } else if (msg.kind === 'pause') {
          state.paused = true;
          els.recvPauseBtn.textContent = 'Resume';
          els.recvStatusPill.textContent = 'Paused';
          els.recvProgressSpeed.textContent = 'Paused';
        } else if (msg.kind === 'resume') {
          state.paused = false;
          state.speedEst.reset();
          els.recvPauseBtn.textContent = 'Pause';
          els.recvStatusPill.textContent = 'Streaming to disk...';
          els.recvProgressSpeed.textContent = 'Resuming...';
        } else if (msg.kind === 'cancel') {
          toast('Transfer cancelled by sender');
          stopReceiving('Cancelled');
        }
      },
      onChunk: async ({ fileIndex, offset, data }) => {
        if (state.cancelled || !state.accepted || activeRecv !== state) return;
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
          if (state.singleWriter && fileIndex === 0) state.singleWriter = null;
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

        const speed = state.speedEst.record(data.byteLength);
        const remaining = Math.max(0, state.totalBytes - state.receivedTotal);
        const pct = state.totalBytes > 0 ? Math.min(100, (state.receivedTotal / state.totalBytes) * 100) : 100;

        els.recvProgressLabel.textContent = `Receiving ${meta.relativePath || meta.name}`;
        els.recvProgressPct.textContent = `${pct.toFixed(1)}%`;
        els.recvProgressFill.style.width = `${pct}%`;
        els.recvProgressBytes.textContent = `${formatBytes(state.receivedTotal)} / ${formatBytes(state.totalBytes)}`;
        if (state.paused) {
          els.recvProgressSpeed.textContent = 'Paused';
        } else if (speed > 0) {
          els.recvProgressSpeed.textContent = `${formatBytes(speed)}/s • ETA ${formatDuration(remaining / speed)}`;
        } else {
          els.recvProgressSpeed.textContent = 'Calculating...';
        }
      },
      onClose: (reason) => {
        if (activeRecv === state && !state.completed) {
          els.recvStatusPill.textContent = reason;
          els.joinBtn.disabled = false;
        }
      },
    });
    state.link = link;
    return link;
  };

  ws.onopen = () => {
    if (activeRecv !== state) return;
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

  let wsQueue = Promise.resolve();
  ws.onmessage = (event) => {
    wsQueue = wsQueue.then(async () => {
      if (state.cancelled || activeRecv !== state) return;
      try {
        if (event.data instanceof ArrayBuffer) {
          const { frame } = unwrapRelayFrame(new Uint8Array(event.data));
          if (state.link) state.link.enqueueIncomingBinary(frame);
          return;
        }
        let msg;
        try { msg = JSON.parse(event.data); } catch { return; }

        if (msg.type === 'room-full' || msg.type === 'error' || msg.type === 'room-closed') {
          const errMsg = msg.message || msg.reason || (msg.type === 'room-full' ? 'Room is full.' : 'Room closed.');
          toast(errMsg);
          stopReceiving(msg.type === 'room-full' ? 'Room full' : 'Room closed');
        } else if (msg.type === 'joined' && msg.peers?.length > 0) {
          const sender = msg.peers.find((p) => p.clientInfo?.role === 'sender');
          if (sender) setupSenderLink(sender.peerId, sender.clientInfo).sendKeyExchange();
        } else if (msg.type === 'peer-joined' && msg.clientInfo?.role === 'sender') {
          setupSenderLink(msg.peerId, msg.clientInfo).sendKeyExchange();
        } else if (msg.type === 'peer-left' && msg.peerId === state.senderPeerId) {
          if (!state.completed) {
            stopReceiving('Sender disconnected');
          }
        } else if (msg.from && msg.capabilities?.role !== 'receiver') {
          await setupSenderLink(msg.from, msg.capabilities).handleSignal(msg);
        }
      } catch (err) {
        toast(`Signaling error: ${err.message}`);
      }
    });
  };

  ws.onerror = () => {
    if (activeRecv === state && !state.completed) {
      toast(`WebSocket error connecting to ${targetSignalUrl}`);
      stopReceiving('Connection failed');
    }
  };

  ws.onclose = () => {
    if (activeRecv === state && !state.cancelled && !state.completed) {
      toast('Relay connection closed');
      stopReceiving('Disconnected');
    }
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
    activeRecv.accepted = true;
    activeRecv.paused = false;
    els.recvDecisionBar.classList.add('hidden');
    els.recvProgressBox.classList.remove('hidden');
    els.recvPauseBtn.classList.remove('hidden');
    els.recvPauseBtn.textContent = 'Pause';
    els.recvCancelBtn.classList.remove('hidden');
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
  activeRecv.speedEst?.reset?.();
  activeRecv.accepted = true;
  activeRecv.paused = false;
  setTransferPulse(true);
  els.recvDecisionBar.classList.add('hidden');
  els.recvProgressBox.classList.remove('hidden');
  els.recvPauseBtn.classList.remove('hidden');
  els.recvPauseBtn.textContent = 'Pause';
  els.recvCancelBtn.classList.remove('hidden');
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
    activeRecv.speedEst?.reset?.();
    activeRecv.accepted = true;
    activeRecv.paused = false;
    els.recvDecisionBar.classList.add('hidden');
    els.recvProgressBox.classList.remove('hidden');
    els.recvPauseBtn.classList.remove('hidden');
    els.recvPauseBtn.textContent = 'Pause';
    els.recvCancelBtn.classList.remove('hidden');
    els.recvStatusPill.textContent = `Resuming from ${formatBytes(existing.size)}...`;
    await activeRecv.link.sendControl({ kind: 'accept', offsets: { 0: existing.size } });
  } catch (err) {
    if (err.name !== 'AbortError') toast(`Resume failed: ${err.message}`);
  }
});

els.declineFilesBtn.addEventListener('click', async () => {
  if (activeRecv?.native && isTauriDesktop) {
    await tauriInvoke('decline_desktop_receive').catch(() => { });
    stopReceiving('Declined', { notifyNative: false });
    return;
  }
  await activeRecv?.link?.sendControl?.({ kind: 'decline' })?.catch(() => { });
  stopReceiving('Declined');
});

els.recvPauseBtn.addEventListener('click', async () => {
  if (!activeRecv) return;
  const nextPaused = !activeRecv.paused;
  activeRecv.paused = nextPaused;
  els.recvPauseBtn.textContent = nextPaused ? 'Resume' : 'Pause';
  if (nextPaused) {
    els.recvStatusPill.textContent = 'Paused';
    els.recvProgressSpeed.textContent = 'Paused';
  } else {
    activeRecv.speedEst?.reset?.();
    els.recvStatusPill.textContent = activeRecv.native ? 'Streaming to SSD via Rust...' : 'Streaming to disk...';
    els.recvProgressSpeed.textContent = 'Resuming...';
  }
  if (activeRecv.native && isTauriDesktop) {
    await tauriInvoke('set_desktop_paused', { paused: nextPaused }).catch(() => { });
    return;
  }
  await activeRecv.link?.sendControl?.({ kind: nextPaused ? 'pause' : 'resume' })?.catch(() => { });
});

els.recvCancelBtn.addEventListener('click', async () => {
  await activeRecv?.link?.sendControl?.({ kind: 'cancel' })?.catch(() => { });
  stopReceiving('Cancelled');
});

els.disconnectRecvBtn.addEventListener('click', () => stopReceiving('Disconnected'));

function stopReceiving(reason = 'Idle', { notifyNative = true, keepUi = false } = {}) {
  setTransferPulse(false);
  if (activeRecv) {
    if (notifyNative && activeRecv.native && isTauriDesktop) {
      tauriInvoke('stop_desktop_session').catch(() => { });
    }
    activeRecv.cancelled = true;
    if (activeRecv.singleWriter) {
      activeRecv.singleWriter.abort?.().catch(() => { });
      activeRecv.singleWriter = null;
    }
    if (activeRecv.writers) {
      for (const w of activeRecv.writers.values()) w.abort?.().catch(() => { });
      activeRecv.writers.clear();
    }
    activeRecv.link?.destroy?.(reason);
    try { activeRecv.ws?.close(); } catch { }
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
  const peerInfo = activeRecv?.link?.safetyCode ? activeRecv.link : lastRecvSecurity;
  if (!peerInfo?.safetyCode) return;
  addTrustedPeer({ name: peerInfo.peerName || peerInfo.name || 'Sender', safetyCode: peerInfo.safetyCode });
  toast(`Paired with ${peerInfo.peerName || peerInfo.name || 'Sender'}`);
});

els.copyRecvTextBtn.addEventListener('click', async () => {
  try {
    await navigator.clipboard.writeText(els.recvTextContent.textContent);
    toast('Copied encrypted text');
  } catch {
    toast('Copy failed — copy text manually');
  }
});

// ---------- QR Scanning ----------
function stopCameraScan() {
  if (qrScanTimer) { clearInterval(qrScanTimer); qrScanTimer = null; }
  if (cameraStream) { cameraStream.getTracks().forEach((t) => t.stop()); cameraStream = null; }
  els.qrCameraWrap.classList.add('hidden');
}
els.stopCameraBtn.addEventListener('click', stopCameraScan);

els.scanQrBtn.addEventListener('click', async () => {
  if (cameraStream) {
    stopCameraScan();
    return;
  }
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
      } catch { }
    }, 300);
  } catch {
    stopCameraScan();
    toast('Camera permission denied or unavailable.');
  }
});

els.qrImageInput.addEventListener('change', async () => {
  const file = els.qrImageInput.files?.[0];
  els.qrImageInput.value = '';
  if (!file) return;
  if (!('BarcodeDetector' in window)) {
    toast('Image QR scanning requires a browser with BarcodeDetector. Paste the code or link instead.');
    return;
  }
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
    if (els.pickBrowseBtn) {
      els.pickBrowseBtn.classList.remove('hidden');
      els.pickFilesBtn?.classList.remove('btn-primary');
      els.pickFilesBtn?.classList.add('btn-secondary');
      if (els.pickFilesBtn) els.pickFilesBtn.textContent = 'Windows Files';
      if (els.pickFolderBtn) els.pickFolderBtn.textContent = 'Windows Folders';
      if (els.dropMicroHint) {
        els.dropMicroHint.innerHTML = 'Tip: Use <strong>Select Files &amp; Folders</strong> to pick whole folders &amp; files together, or drag &amp; drop them directly from Explorer.';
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
      await window.__TAURI__.event.listen('freesend://drag-hover', ({ payload }) => {
        els.dropZone?.classList.toggle('drag-over', Boolean(payload?.active));
      });

      await window.__TAURI__.event.listen('freesend://dropped-paths', ({ payload }) => {
        els.dropZone?.classList.remove('drag-over');
        if (!payload) return;
        if (payload.error) {
          toast(payload.error);
          return;
        }
        const added = addDesktopFileEntries(payload.entries || []);
        if (added > 0) {
          const fc = Number(payload.folderCount) || 0;
          const folderNote = fc > 0 ? ` (from ${fc} folder${fc === 1 ? '' : 's'})` : '';
          toast(`Added ${added} file${added === 1 ? '' : 's'}${folderNote}`);
          switchTab('send');
        } else {
          toast('Dropped folder(s) contain no files.');
        }
      });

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
          const baseShare = getShareWebOrigin();
          let shareUrl = `freesend://p2p?code=${code}&ticket=${payload.ticket}`;
          try {
            const bu = new URL(baseShare);
            if (!isLoopbackHost(bu.hostname)) {
              shareUrl = `${baseShare}#code=${code}&ticket=${payload.ticket}`;
            }
          } catch { }
          els.shareLinkInput.value = shareUrl;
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
            if (!p.paused) {
              const speedNote = payload.speed > 0 ? `${formatBytes(payload.speed)}/s • ` : '';
              p.statusText = `${speedNote}${payload.file}`;
            }
            renderSendPeers(activeSendRoom);
          }
        } else if (payload.kind === 'peer-paused') {
          const p = activeSendRoom.peers.get(payload.peerId);
          if (p) {
            p.paused = Boolean(payload.paused);
            p.statusText = p.paused ? 'Paused' : 'Streaming...';
            renderSendPeers(activeSendRoom);
          }
        } else if (payload.kind === 'peer-complete') {
          const p = activeSendRoom.peers.get(payload.peerId);
          if (p) {
            p.sentBytes = payload.totalBytes;
            p.transferring = false;
            const speedNote = payload.avgSpeed ? ` • ${formatBytes(payload.avgSpeed)}/s avg` : '';
            p.statusText = `Completed & SHA-256 Verified ✓${speedNote}`;
            renderSendPeers(activeSendRoom);
          }
          addHistoryEntry({
            direction: 'send',
            summary: `${activeSendRoom.fileCount || 1} file(s) → ${payload.peerName}`,
            bytes: payload.totalBytes ?? activeSendRoom.totalBytes ?? 0,
            transport: p?.link?.transportMode || 'P2P',
          });
          toast(`Delivered to ${payload.peerName}!`);
        } else if (payload.kind === 'peer-left') {
          activeSendRoom.peers.delete(payload.peerId);
          renderSendPeers(activeSendRoom);
        } else if (payload.kind === 'error') {
          toast(payload.message);
          if (activeSendRoom.peers.size === 0 && els.sendPeerStatus) {
            els.sendPeerStatus.textContent = payload.message || 'Send error';
          }
        }
      });

      await window.__TAURI__.event.listen('freesend://recv-event', ({ payload }) => {
        if (!activeRecv || !activeRecv.native || !payload) return;
        if (payload.kind === 'ready') {
          activeRecv.link = { peerName: payload.peerName, safetyCode: payload.safetyCode };
          lastRecvSecurity = { name: payload.peerName, safetyCode: payload.safetyCode };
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
          activeRecv.paused = false;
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
            activeRecv = null;
            toast('Encrypted text delivered & verified!');
          }
        } else if (payload.kind === 'paused') {
          activeRecv.paused = Boolean(payload.paused);
          els.recvPauseBtn.textContent = activeRecv.paused ? 'Resume' : 'Pause';
          if (activeRecv.paused) {
            els.recvStatusPill.textContent = 'Paused';
            els.recvProgressSpeed.textContent = 'Paused';
          } else {
            els.recvStatusPill.textContent = 'Streaming to SSD via Rust...';
            els.recvProgressSpeed.textContent = 'Resuming...';
          }
        } else if (payload.kind === 'progress') {
          const pct = payload.totalBytes > 0 ? Math.min(100, (payload.receivedBytes / payload.totalBytes) * 100) : 100;
          const rem = Math.max(0, payload.totalBytes - payload.receivedBytes);
          els.recvProgressLabel.textContent = `Receiving ${payload.file}`;
          els.recvProgressPct.textContent = `${pct.toFixed(1)}%`;
          els.recvProgressFill.style.width = `${pct}%`;
          els.recvProgressBytes.textContent = `${formatBytes(payload.receivedBytes)} / ${formatBytes(payload.totalBytes)}`;
          if (activeRecv.paused) {
            els.recvProgressSpeed.textContent = 'Paused';
          } else if (payload.speed > 0) {
            els.recvProgressSpeed.textContent = `${formatBytes(payload.speed)}/s • ETA ${formatDuration(rem / payload.speed)}`;
          } else {
            els.recvProgressSpeed.textContent = 'Calculating...';
          }
        } else if (payload.kind === 'complete') {
          setTransferPulse(false);
          els.recvPauseBtn.classList.add('hidden');
          els.recvCancelBtn.classList.add('hidden');
          els.recvStatusPill.textContent = 'SHA-256 Verified ✓';
          const speedNote = payload.avgSpeed ? ` (${formatBytes(payload.avgSpeed)}/s avg)` : '';
          els.recvProgressLabel.textContent = `Saved to ${payload.outDir}!`;
          els.recvProgressPct.textContent = '100%';
          els.recvProgressFill.style.width = '100%';
          if (speedNote) {
            els.recvProgressSpeed.textContent = `${formatBytes(payload.avgSpeed)}/s avg • Verified ✓`;
          }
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
  } catch { }
}

const hasUrlTarget = /(?:[?&#])(code|join|ticket|p2p)=/i.test(location.href);
const startTarget = hasUrlTarget ? parseP2pLinkOrCode(location.href, settings.signalUrl) : null;
const hasInitialTarget = Boolean(startTarget && (startTarget.cleanCode || startTarget.p2pTicket));

initDesktopBridge().then(() => {
  if (hasInitialTarget) {
    switchTab('receive');
    connectReceiver(location.href);
  }
  if (isTauriDesktop) {
    setTimeout(() => checkForDesktopUpdates({ silent: true }), 1800);
  }
});

// ---------- Themes & Customization Studio ----------
const STORAGE_SAVED_THEMES_KEY = 'freesend_saved_themes_v1';

const THEME_PRESETS = Object.freeze({
  paper: {
    label: 'Warm Paper',
    pattern: 'dots',
    font: 'editorial',
    bodyFont: 'sans',
    relief: 'paper',
    border: 'medium',
    width: 'standard',
    radius: 10,
    glassOpacity: 92,
    blur: 4,
    patternOpacity: 100,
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
    bodyFont: 'sans',
    relief: 'soft',
    border: 'thin',
    width: 'standard',
    radius: 14,
    glassOpacity: 90,
    blur: 10,
    patternOpacity: 100,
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
    bodyFont: 'sans',
    relief: 'paper',
    border: 'medium',
    width: 'standard',
    radius: 8,
    glassOpacity: 90,
    blur: 6,
    patternOpacity: 110,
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
    bodyFont: 'sans',
    relief: 'paper',
    border: 'medium',
    width: 'standard',
    radius: 10,
    glassOpacity: 92,
    blur: 4,
    patternOpacity: 100,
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
    pattern: 'aura',
    font: 'modern',
    bodyFont: 'sans',
    relief: 'soft',
    border: 'thin',
    width: 'standard',
    radius: 14,
    glassOpacity: 91,
    blur: 10,
    patternOpacity: 100,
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
    bodyFont: 'sans',
    relief: 'flat',
    border: 'medium',
    width: 'standard',
    radius: 4,
    glassOpacity: 96,
    blur: 2,
    patternOpacity: 100,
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
  cyber: {
    label: 'Cyber Neon',
    pattern: 'crosshatch',
    font: 'mono',
    bodyFont: 'sans',
    relief: 'glass',
    border: 'medium',
    width: 'wide',
    radius: 8,
    glassOpacity: 82,
    blur: 14,
    patternOpacity: 120,
    vars: {
      '--bg': '#07090f',
      '--bg-dot': 'rgba(16, 245, 140, 0.12)',
      '--bg-glow': 'rgba(219, 39, 119, 0.16)',
      '--surface': '#0e1422',
      '--card-bg': 'rgba(14, 20, 34, 0.82)',
      '--surface-2': '#141d31',
      '--input-bg': '#090e18',
      '--border': '#25425c',
      '--ink': '#e2fbe8',
      '--ink-hover': '#ffffff',
      '--ink-inverse': '#05080f',
      '--muted': '#86a89c',
      '--accent': '#10f58c',
      '--accent-soft': 'rgba(16, 245, 140, 0.15)',
      '--success': '#22d3ee',
      '--success-soft': 'rgba(34, 211, 238, 0.16)',
      '--warn': '#facc15',
      '--danger': '#fb7185',
      '--danger-soft': 'rgba(251, 113, 133, 0.18)',
      '--danger-hover': 'rgba(251, 113, 133, 0.3)',
    },
    particles: [
      'rgba(16, 245, 140, 0.56)',
      'rgba(244, 63, 94, 0.44)',
      'rgba(34, 211, 238, 0.44)',
    ],
  },
  frost: {
    label: 'Frosted Glass',
    pattern: 'aura',
    font: 'rounded',
    bodyFont: 'sans',
    relief: 'glass',
    border: 'thin',
    width: 'standard',
    radius: 18,
    glassOpacity: 74,
    blur: 16,
    patternOpacity: 120,
    vars: {
      '--bg': '#dbeafe',
      '--bg-dot': 'rgba(37, 99, 235, 0.1)',
      '--bg-glow': 'rgba(255, 255, 255, 0.85)',
      '--surface': '#f8fafc',
      '--card-bg': 'rgba(248, 250, 252, 0.74)',
      '--surface-2': 'rgba(241, 245, 249, 0.78)',
      '--input-bg': '#ffffff',
      '--border': '#93c5fd',
      '--ink': '#0f172a',
      '--ink-hover': '#1e293b',
      '--ink-inverse': '#f8fafc',
      '--muted': '#475569',
      '--accent': '#2563eb',
      '--accent-soft': 'rgba(37, 99, 235, 0.14)',
      '--success': '#059669',
      '--success-soft': '#d1fae5',
      '--warn': '#d97706',
      '--danger': '#dc2626',
      '--danger-soft': '#fee2e2',
      '--danger-hover': '#fecaca',
    },
    particles: [
      'rgba(37, 99, 235, 0.42)',
      'rgba(14, 165, 233, 0.4)',
      'rgba(255, 255, 255, 0.55)',
    ],
  },
  nord: {
    label: 'Nordic Slate',
    pattern: 'clean',
    font: 'modern',
    bodyFont: 'sans',
    relief: 'soft',
    border: 'thin',
    width: 'standard',
    radius: 12,
    glassOpacity: 92,
    blur: 8,
    patternOpacity: 100,
    vars: {
      '--bg': '#2e3440',
      '--bg-dot': 'rgba(216, 222, 233, 0.1)',
      '--bg-glow': 'rgba(136, 192, 208, 0.14)',
      '--surface': '#3b4252',
      '--card-bg': 'rgba(59, 66, 82, 0.92)',
      '--surface-2': '#434c5e',
      '--input-bg': '#2e3440',
      '--border': '#4c566a',
      '--ink': '#eceff4',
      '--ink-hover': '#ffffff',
      '--ink-inverse': '#2e3440',
      '--muted': '#d8dee9',
      '--accent': '#88c0d0',
      '--accent-soft': 'rgba(136, 192, 208, 0.18)',
      '--success': '#a3be8c',
      '--success-soft': 'rgba(163, 190, 140, 0.18)',
      '--warn': '#ebcb8b',
      '--danger': '#bf616a',
      '--danger-soft': 'rgba(191, 97, 106, 0.2)',
      '--danger-hover': 'rgba(191, 97, 106, 0.34)',
    },
    particles: [
      'rgba(136, 192, 208, 0.48)',
      'rgba(163, 190, 140, 0.42)',
      'rgba(236, 239, 244, 0.28)',
    ],
  },
  retro: {
    label: 'Amber Terminal',
    pattern: 'grid',
    font: 'mono',
    bodyFont: 'mono',
    relief: 'paper',
    border: 'bold',
    width: 'compact',
    radius: 2,
    glassOpacity: 95,
    blur: 0,
    patternOpacity: 115,
    vars: {
      '--bg': '#17120a',
      '--bg-dot': 'rgba(245, 158, 11, 0.13)',
      '--bg-glow': 'rgba(245, 158, 11, 0.12)',
      '--surface': '#21190d',
      '--card-bg': 'rgba(33, 25, 13, 0.95)',
      '--surface-2': '#2b2111',
      '--input-bg': '#140f08',
      '--border': '#6e4e1b',
      '--ink': '#fde68a',
      '--ink-hover': '#fef3c7',
      '--ink-inverse': '#17120a',
      '--muted': '#d9a441',
      '--accent': '#f59e0b',
      '--accent-soft': 'rgba(245, 158, 11, 0.18)',
      '--success': '#84cc16',
      '--success-soft': 'rgba(132, 204, 22, 0.18)',
      '--warn': '#fbbf24',
      '--danger': '#f87171',
      '--danger-soft': 'rgba(248, 113, 113, 0.18)',
      '--danger-hover': 'rgba(248, 113, 113, 0.32)',
    },
    particles: [
      'rgba(245, 158, 11, 0.48)',
      'rgba(253, 230, 138, 0.34)',
      'rgba(132, 204, 22, 0.32)',
    ],
  },
});

const DEFAULT_THEME_STATE = Object.freeze({
  preset: 'paper',
  customAccent: null,
  customSuccess: null,
  customBg: null,
  customSurface: null,
  customInk: null,
  pattern: 'dots',
  font: 'editorial',
  bodyFont: 'sans',
  relief: 'paper',
  border: 'medium',
  width: 'standard',
  radius: 10,
  glassOpacity: 92,
  blur: 4,
  patternOpacity: 100,
  calmMotion: false,
  particleStyle: 'dashes',
  particleMode: 'repel',
  particleDensity: 'balanced',
  particleSpeed: 100,
  particleScale: 100,
  particleRadius: 155,
  customParticleColor: null,
  particlesEnabled: true,
});

function isValidHexColor(val) {
  return typeof val === 'string' && /^#[0-9a-fA-F]{6}$/.test(val.trim());
}

function parseHexRgb(hex) {
  if (!isValidHexColor(hex)) return null;
  const clean = hex.trim().slice(1);
  return [
    parseInt(clean.slice(0, 2), 16),
    parseInt(clean.slice(2, 4), 16),
    parseInt(clean.slice(4, 6), 16),
  ];
}

function rgbToHex(r, g, b) {
  const toHex = (n) => Math.max(0, Math.min(255, Math.round(n))).toString(16).padStart(2, '0');
  return `#${toHex(r)}${toHex(g)}${toHex(b)}`;
}

function mixHex(hexA, hexB, t) {
  const a = parseHexRgb(hexA);
  const b = parseHexRgb(hexB);
  if (!a || !b) return hexA;
  const w = Math.max(0, Math.min(1, t));
  return rgbToHex(
    a[0] + (b[0] - a[0]) * w,
    a[1] + (b[1] - a[1]) * w,
    a[2] + (b[2] - a[2]) * w
  );
}

function relativeLuminance(hex) {
  const rgb = parseHexRgb(hex);
  if (!rgb) return 0.5;
  const lin = rgb.map((v) => {
    const s = v / 255;
    return s <= 0.03928 ? s / 12.92 : Math.pow((s + 0.055) / 1.055, 2.4);
  });
  return 0.2126 * lin[0] + 0.7152 * lin[1] + 0.0722 * lin[2];
}

function contrastRatio(hexA, hexB) {
  const l1 = relativeLuminance(hexA);
  const l2 = relativeLuminance(hexB);
  const bright = Math.max(l1, l2);
  const dark = Math.min(l1, l2);
  return (bright + 0.05) / (dark + 0.05);
}

function hexToRgba(hex, alpha) {
  const rgb = parseHexRgb(hex);
  if (!rgb) return null;
  return `rgba(${rgb[0]}, ${rgb[1]}, ${rgb[2]}, ${alpha})`;
}

function scaleRgbaAlpha(colorStr, factor) {
  const match = /^rgba?\(\s*(\d+)\s*,\s*(\d+)\s*,\s*(\d+)(?:\s*,\s*([\d.]+))?\s*\)$/i.exec(
    String(colorStr || '')
  );
  if (!match) return colorStr;
  const baseA = match[4] !== undefined ? Number(match[4]) : 1;
  const nextA = Math.max(0.01, Math.min(0.95, baseA * factor));
  return `rgba(${match[1]}, ${match[2]}, ${match[3]}, ${nextA.toFixed(3)})`;
}

function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.max(min, Math.min(max, Math.round(n)));
}

function sanitizeOptionalHex(val) {
  return isValidHexColor(val) ? val.trim().toLowerCase() : null;
}

function sanitizeThemeState(raw) {
  const src = raw && typeof raw === 'object' && !Array.isArray(raw) ? raw : {};
  const preset = Object.prototype.hasOwnProperty.call(THEME_PRESETS, src.preset) ? src.preset : 'paper';
  const def = THEME_PRESETS[preset];
  return {
    preset,
    customAccent: sanitizeOptionalHex(src.customAccent),
    customSuccess: sanitizeOptionalHex(src.customSuccess),
    customBg: sanitizeOptionalHex(src.customBg),
    customSurface: sanitizeOptionalHex(src.customSurface),
    customInk: sanitizeOptionalHex(src.customInk),
    pattern: ['dots', 'grid', 'crosshatch', 'aura', 'clean'].includes(src.pattern) ? src.pattern : def.pattern,
    font: ['editorial', 'modern', 'rounded', 'mono'].includes(src.font) ? src.font : def.font,
    bodyFont: ['sans', 'serif', 'mono'].includes(src.bodyFont) ? src.bodyFont : (def.bodyFont || 'sans'),
    relief: ['paper', 'soft', 'glass', 'flat'].includes(src.relief) ? src.relief : def.relief,
    border: ['thin', 'medium', 'bold'].includes(src.border) ? src.border : (def.border || 'medium'),
    width: ['compact', 'standard', 'wide'].includes(src.width) ? src.width : (def.width || 'standard'),
    radius: clampInt(src.radius, 0, 22, def.radius ?? 10),
    glassOpacity: clampInt(src.glassOpacity, 55, 100, def.glassOpacity ?? 92),
    blur: clampInt(src.blur, 0, 22, def.blur ?? 4),
    patternOpacity: clampInt(src.patternOpacity, 20, 180, def.patternOpacity ?? 100),
    calmMotion: typeof src.calmMotion === 'boolean' ? src.calmMotion : false,
    particleStyle: ['dashes', 'orbs', 'sparks', 'constellation', 'confetti', 'snow'].includes(src.particleStyle)
      ? src.particleStyle
      : 'dashes',
    particleMode: ['repel', 'attract', 'ambient'].includes(src.particleMode) ? src.particleMode : 'repel',
    particleDensity: ['low', 'balanced', 'rich', 'dense'].includes(src.particleDensity)
      ? src.particleDensity
      : 'balanced',
    particleSpeed: clampInt(src.particleSpeed, 20, 250, 100),
    particleScale: clampInt(src.particleScale, 60, 200, 100),
    particleRadius: clampInt(src.particleRadius, 60, 260, 155),
    customParticleColor: sanitizeOptionalHex(src.customParticleColor),
    particlesEnabled: typeof src.particlesEnabled === 'boolean' ? src.particlesEnabled : true,
  };
}

function loadThemeState() {
  try {
    return sanitizeThemeState(JSON.parse(localStorage.getItem(STORAGE_THEME_KEY) || '{}'));
  } catch {
    return { ...DEFAULT_THEME_STATE };
  }
}

function loadSavedThemes() {
  try {
    const raw = JSON.parse(localStorage.getItem(STORAGE_SAVED_THEMES_KEY) || '[]');
    if (!Array.isArray(raw)) return [];
    return raw
      .filter((x) => x && typeof x.name === 'string' && x.state && typeof x.state === 'object')
      .slice(0, 20)
      .map((x, idx) => ({
        id: String(x.id || `theme_${idx}`).slice(0, 48),
        name: x.name.trim().slice(0, 40) || 'Custom Theme',
        state: sanitizeThemeState(x.state),
      }));
  } catch {
    return [];
  }
}

let savedThemes = loadSavedThemes();
let currentTheme = loadThemeState();

function persistSavedThemes() {
  localStorage.setItem(STORAGE_SAVED_THEMES_KEY, JSON.stringify(savedThemes.slice(0, 20)));
}

function renderSavedThemes() {
  if (!els.savedThemesList) return;
  if (savedThemes.length === 0) {
    els.savedThemesList.innerHTML = '<p class="hint">No saved custom themes yet.</p>';
    return;
  }
  els.savedThemesList.innerHTML = savedThemes
    .map((item) => {
      const def = THEME_PRESETS[item.state.preset];
      const dotColor = item.state.customAccent || def?.vars['--accent'] || '#1d4ed8';
      return `<span class="saved-theme-chip">
        <button type="button" class="saved-theme-apply" data-load-saved-theme="${escapeHtml(item.id)}">
          <span class="saved-theme-dot" data-dot-hex="${escapeHtml(dotColor)}"></span>
          <span>${escapeHtml(item.name)}</span>
        </button>
        <button type="button" class="btn btn-ghost btn-xs" data-del-saved-theme="${escapeHtml(item.id)}" aria-label="Delete ${escapeHtml(item.name)}">✕</button>
      </span>`;
    })
    .join('');

  els.savedThemesList.querySelectorAll('[data-dot-hex]').forEach((dot) => {
    if (isValidHexColor(dot.dataset.dotHex)) dot.style.backgroundColor = dot.dataset.dotHex;
  });
}

function applyThemeState(nextState, { persist = true } = {}) {
  currentTheme = sanitizeThemeState(nextState);
  const presetDef = THEME_PRESETS[currentTheme.preset];
  const root = document.documentElement;

  for (const [k, v] of Object.entries(presetDef.vars)) {
    root.style.setProperty(k, v);
  }

  const effectiveBg = currentTheme.customBg || presetDef.vars['--bg'];
  const effectiveSurface = currentTheme.customSurface || presetDef.vars['--surface'];
  const effectiveInk = currentTheme.customInk || presetDef.vars['--ink'];
  const effectiveInkInverse = currentTheme.customInk
    ? (relativeLuminance(effectiveInk) > 0.48 ? '#09090b' : '#fcfaf5')
    : presetDef.vars['--ink-inverse'];
  const effectiveAccent = currentTheme.customAccent || presetDef.vars['--accent'];
  const effectiveSuccess = currentTheme.customSuccess || presetDef.vars['--success'];

  if (currentTheme.customBg) {
    root.style.setProperty('--bg', effectiveBg);
    const darkBg = relativeLuminance(effectiveBg) < 0.35;
    const baseDot = darkBg ? 'rgba(241, 245, 249, 0.14)' : 'rgba(28, 25, 23, 0.095)';
    root.style.setProperty('--bg-dot', scaleRgbaAlpha(baseDot, currentTheme.patternOpacity / 100));
    root.style.setProperty(
      '--bg-glow',
      scaleRgbaAlpha(hexToRgba(effectiveAccent, darkBg ? 0.22 : 0.14) || presetDef.vars['--bg-glow'], 1)
    );
  } else {
    root.style.setProperty('--bg-dot', scaleRgbaAlpha(presetDef.vars['--bg-dot'], currentTheme.patternOpacity / 100));
  }

  root.style.setProperty('--ink', effectiveInk);
  root.style.setProperty('--ink-inverse', effectiveInkInverse);
  if (currentTheme.customInk) {
    root.style.setProperty('--ink-hover', mixHex(effectiveInk, effectiveInkInverse, 0.14));
  }

  if (currentTheme.customSurface || currentTheme.glassOpacity !== (presetDef.glassOpacity ?? 92)) {
    root.style.setProperty('--surface', effectiveSurface);
    const cardBg = hexToRgba(effectiveSurface, currentTheme.glassOpacity / 100);
    if (cardBg) root.style.setProperty('--card-bg', cardBg);
  }

  if (currentTheme.customSurface || currentTheme.customInk) {
    const isDarkSurface = relativeLuminance(effectiveSurface) < 0.35;
    root.style.setProperty('--surface-2', mixHex(effectiveSurface, effectiveInk, isDarkSurface ? 0.08 : 0.045));
    root.style.setProperty('--input-bg', mixHex(effectiveSurface, effectiveInkInverse, isDarkSurface ? 0.22 : 0.35));
    root.style.setProperty('--border', mixHex(effectiveSurface, effectiveInk, 0.22));
    root.style.setProperty('--muted', mixHex(effectiveInk, effectiveSurface, 0.38));
  }

  let palette = [...presetDef.particles];
  if (currentTheme.customAccent) {
    root.style.setProperty('--accent', effectiveAccent);
    const soft = hexToRgba(effectiveAccent, 0.16);
    if (soft) root.style.setProperty('--accent-soft', soft);
    const pCol = hexToRgba(effectiveAccent, 0.48);
    if (pCol) palette = [pCol, ...palette.slice(0, 3)];
  }
  if (currentTheme.customSuccess) {
    root.style.setProperty('--success', effectiveSuccess);
    const sSoft = hexToRgba(effectiveSuccess, 0.16);
    if (sSoft) root.style.setProperty('--success-soft', sSoft);
  }

  if (currentTheme.customParticleColor) {
    const c1 = hexToRgba(currentTheme.customParticleColor, 0.56);
    const c2 = hexToRgba(mixHex(currentTheme.customParticleColor, effectiveInkInverse, 0.35), 0.4);
    const c3 = hexToRgba(effectiveInk, 0.28);
    palette = [c1, c2, c3].filter(Boolean);
  }

  root.style.setProperty('--radius', `${currentTheme.radius}px`);
  root.style.setProperty('--card-blur', `${currentTheme.blur}px`);

  root.dataset.pattern = currentTheme.pattern;
  root.dataset.font = currentTheme.font;
  root.dataset.bodyFont = currentTheme.bodyFont;
  root.dataset.relief = currentTheme.relief;
  root.dataset.border = currentTheme.border;
  root.dataset.width = currentTheme.width;
  root.dataset.calm = currentTheme.calmMotion ? 'true' : 'false';

  const ratio = contrastRatio(effectiveSurface, effectiveInk);
  if (els.contrastHealthPill) {
    if (ratio >= 4.5) {
      els.contrastHealthPill.textContent = `Contrast ${ratio.toFixed(1)}:1 • ${ratio >= 7 ? 'AAA' : 'AA'}`;
      els.contrastHealthPill.className = 'pill pill-success';
    } else {
      els.contrastHealthPill.textContent = `Low Contrast (${ratio.toFixed(1)}:1)`;
      els.contrastHealthPill.className = 'pill';
    }
  }

  if (els.themePresetCards) {
    els.themePresetCards.forEach((card) => {
      const isActive = card.dataset.themePreset === currentTheme.preset;
      card.classList.toggle('active', isActive);
      card.setAttribute('aria-checked', String(isActive));
    });
  }
  const hasAnyCustomColor = Boolean(
    currentTheme.customAccent ||
    currentTheme.customSuccess ||
    currentTheme.customBg ||
    currentTheme.customSurface ||
    currentTheme.customInk
  );
  if (els.activeThemePill) {
    els.activeThemePill.textContent = hasAnyCustomColor ? `${presetDef.label} • Custom` : presetDef.label;
  }

  if (els.customAccentPicker) els.customAccentPicker.value = effectiveAccent;
  if (els.customSuccessPicker) els.customSuccessPicker.value = effectiveSuccess;
  if (els.customBgPicker) els.customBgPicker.value = effectiveBg;
  if (els.customSurfacePicker) els.customSurfacePicker.value = effectiveSurface;
  if (els.customInkPicker) els.customInkPicker.value = effectiveInk;
  if (els.themePatternSelect) els.themePatternSelect.value = currentTheme.pattern;
  if (els.themeReliefSelect) els.themeReliefSelect.value = currentTheme.relief;
  if (els.themeFontSelect) els.themeFontSelect.value = currentTheme.font;
  if (els.themeBodyFontSelect) els.themeBodyFontSelect.value = currentTheme.bodyFont;
  if (els.themeBorderSelect) els.themeBorderSelect.value = currentTheme.border;
  if (els.themeWidthSelect) els.themeWidthSelect.value = currentTheme.width;

  if (els.themeRadiusRange) els.themeRadiusRange.value = String(currentTheme.radius);
  if (els.themeRadiusVal) els.themeRadiusVal.textContent = `${currentTheme.radius}px`;
  if (els.themeGlassOpacityRange) els.themeGlassOpacityRange.value = String(currentTheme.glassOpacity);
  if (els.themeGlassOpacityVal) els.themeGlassOpacityVal.textContent = `${currentTheme.glassOpacity}%`;
  if (els.themeBlurRange) els.themeBlurRange.value = String(currentTheme.blur);
  if (els.themeBlurVal) els.themeBlurVal.textContent = `${currentTheme.blur}px`;
  if (els.themePatternOpacityRange) els.themePatternOpacityRange.value = String(currentTheme.patternOpacity);
  if (els.themePatternOpacityVal) els.themePatternOpacityVal.textContent = `${currentTheme.patternOpacity}%`;

  if (els.particleStyleSelect) els.particleStyleSelect.value = currentTheme.particleStyle;
  if (els.particleModeSelect) els.particleModeSelect.value = currentTheme.particleMode;
  if (els.particleDensitySelect) els.particleDensitySelect.value = currentTheme.particleDensity;
  if (els.customParticleColorCheckbox) {
    els.customParticleColorCheckbox.checked = Boolean(currentTheme.customParticleColor);
  }
  if (els.customParticleColorPicker) {
    els.customParticleColorPicker.value = currentTheme.customParticleColor || effectiveAccent;
  }
  if (els.particleSpeedRange) els.particleSpeedRange.value = String(currentTheme.particleSpeed);
  if (els.particleSpeedVal) els.particleSpeedVal.textContent = `${(currentTheme.particleSpeed / 100).toFixed(1)}x`;
  if (els.particleScaleRange) els.particleScaleRange.value = String(currentTheme.particleScale);
  if (els.particleScaleVal) els.particleScaleVal.textContent = `${(currentTheme.particleScale / 100).toFixed(1)}x`;
  if (els.particleRadiusRange) els.particleRadiusRange.value = String(currentTheme.particleRadius);
  if (els.particleRadiusVal) els.particleRadiusVal.textContent = `${currentTheme.particleRadius}px`;
  if (els.reducedMotionCheckbox) els.reducedMotionCheckbox.checked = currentTheme.calmMotion;
  if (els.particlesEnabledCheckbox) els.particlesEnabledCheckbox.checked = currentTheme.particlesEnabled;

  if (persist) {
    localStorage.setItem(STORAGE_THEME_KEY, JSON.stringify(currentTheme));
  }

  window.dispatchEvent(new CustomEvent('freesend:theme-change', {
    detail: {
      palette,
      style: currentTheme.particleStyle,
      mode: currentTheme.particleMode,
      density: currentTheme.particleDensity,
      speed: currentTheme.particleSpeed / 100,
      scale: currentTheme.particleScale / 100,
      radius: currentTheme.particleRadius,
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
      customSuccess: null,
      customBg: null,
      customSurface: null,
      customInk: null,
      pattern: def.pattern,
      font: def.font,
      bodyFont: def.bodyFont || 'sans',
      relief: def.relief,
      border: def.border || 'medium',
      width: def.width || 'standard',
      radius: def.radius ?? 10,
      glassOpacity: def.glassOpacity ?? 92,
      blur: def.blur ?? 4,
      patternOpacity: def.patternOpacity ?? 100,
    });
    toast(`Theme switched to ${def.label}`);
  });
});

els.customAccentPicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) applyThemeState({ ...currentTheme, customAccent: e.target.value });
});
els.customSuccessPicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) applyThemeState({ ...currentTheme, customSuccess: e.target.value });
});
els.customBgPicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) applyThemeState({ ...currentTheme, customBg: e.target.value });
});
els.customSurfacePicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) applyThemeState({ ...currentTheme, customSurface: e.target.value });
});
els.customInkPicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) applyThemeState({ ...currentTheme, customInk: e.target.value });
});

els.accentChips?.forEach((chip) => {
  chip.addEventListener('click', () => {
    const hex = chip.dataset.accentColor;
    if (isValidHexColor(hex)) applyThemeState({ ...currentTheme, customAccent: hex });
  });
});

els.clearCustomAccentBtn?.addEventListener('click', () => {
  applyThemeState({
    ...currentTheme,
    customAccent: null,
    customSuccess: null,
    customBg: null,
    customSurface: null,
    customInk: null,
  });
  toast('Colors restored to active preset');
});

els.themePatternSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, pattern: e.target.value }));
els.themeReliefSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, relief: e.target.value }));
els.themeFontSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, font: e.target.value }));
els.themeBodyFontSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, bodyFont: e.target.value }));
els.themeBorderSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, border: e.target.value }));
els.themeWidthSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, width: e.target.value }));

els.themeRadiusRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, radius: Number(e.target.value) }));
els.themeGlassOpacityRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, glassOpacity: Number(e.target.value) }));
els.themeBlurRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, blur: Number(e.target.value) }));
els.themePatternOpacityRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, patternOpacity: Number(e.target.value) }));

els.particleStyleSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, particleStyle: e.target.value }));
els.particleModeSelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, particleMode: e.target.value }));
els.particleDensitySelect?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, particleDensity: e.target.value }));
els.customParticleColorCheckbox?.addEventListener('change', (e) => {
  applyThemeState({
    ...currentTheme,
    customParticleColor: e.target.checked ? (els.customParticleColorPicker?.value || '#1d4ed8') : null,
  });
});
els.customParticleColorPicker?.addEventListener('input', (e) => {
  if (isValidHexColor(e.target.value)) {
    applyThemeState({ ...currentTheme, customParticleColor: e.target.value });
  }
});
els.particleSpeedRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, particleSpeed: Number(e.target.value) }));
els.particleScaleRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, particleScale: Number(e.target.value) }));
els.particleRadiusRange?.addEventListener('input', (e) => applyThemeState({ ...currentTheme, particleRadius: Number(e.target.value) }));
els.reducedMotionCheckbox?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, calmMotion: e.target.checked }));
els.particlesEnabledCheckbox?.addEventListener('change', (e) => applyThemeState({ ...currentTheme, particlesEnabled: e.target.checked }));

els.saveThemeBtn?.addEventListener('click', () => {
  const name = String(els.saveThemeNameInput?.value || '').trim().slice(0, 40);
  if (!name) {
    toast('Enter a name for your custom theme.');
    return;
  }
  const existingIdx = savedThemes.findIndex((t) => t.name.toLowerCase() === name.toLowerCase());
  const entry = {
    id: existingIdx >= 0 ? savedThemes[existingIdx].id : `t_${Date.now().toString(36)}`,
    name,
    state: sanitizeThemeState(currentTheme),
  };
  if (existingIdx >= 0) savedThemes[existingIdx] = entry;
  else savedThemes.unshift(entry);
  savedThemes = savedThemes.slice(0, 20);
  persistSavedThemes();
  renderSavedThemes();
  if (els.saveThemeNameInput) els.saveThemeNameInput.value = '';
  toast(`Saved theme "${name}"`);
});

els.savedThemesList?.addEventListener('click', (e) => {
  const loadBtn = e.target.closest('[data-load-saved-theme]');
  if (loadBtn) {
    const found = savedThemes.find((t) => t.id === loadBtn.dataset.loadSavedTheme);
    if (found) {
      applyThemeState(found.state);
      toast(`Loaded "${found.name}"`);
    }
    return;
  }
  const delBtn = e.target.closest('[data-del-saved-theme]');
  if (delBtn) {
    savedThemes = savedThemes.filter((t) => t.id !== delBtn.dataset.delSavedTheme);
    persistSavedThemes();
    renderSavedThemes();
  }
});

els.exportThemeBtn?.addEventListener('click', async () => {
  const payload = JSON.stringify({ app: 'FreeSend', version: 2, theme: currentTheme }, null, 2);
  try {
    await navigator.clipboard.writeText(payload);
    toast('Theme JSON copied to clipboard');
  } catch {
    if (els.themeImportDrawer && els.themeImportInput) {
      els.themeImportDrawer.classList.remove('hidden');
      els.themeImportInput.value = payload;
      els.themeImportInput.select();
      toast('Theme JSON ready below — copy to share');
    }
  }
});

els.toggleImportThemeBtn?.addEventListener('click', () => {
  els.themeImportDrawer?.classList.toggle('hidden');
});
els.cancelImportThemeBtn?.addEventListener('click', () => {
  els.themeImportDrawer?.classList.add('hidden');
});
els.applyImportThemeBtn?.addEventListener('click', () => {
  try {
    const parsed = JSON.parse(els.themeImportInput?.value || '');
    const candidate = parsed && typeof parsed === 'object' && !Array.isArray(parsed)
      ? (parsed.theme && typeof parsed.theme === 'object' ? parsed.theme : parsed)
      : null;
    if (!candidate || typeof candidate !== 'object' || Array.isArray(candidate)) {
      toast('Invalid theme JSON object.');
      return;
    }
    applyThemeState(candidate);
    els.themeImportDrawer?.classList.add('hidden');
    if (els.themeImportInput) els.themeImportInput.value = '';
    toast('Imported & applied custom theme!');
  } catch {
    toast('Could not parse theme JSON.');
  }
});

els.resetThemeBtn?.addEventListener('click', () => {
  applyThemeState({ ...DEFAULT_THEME_STATE });
  toast('Theme restored to Warm Paper');
});

renderSavedThemes();
applyThemeState(currentTheme, { persist: false });

initServiceWorker();
checkServerHealth();
renderPairedAndHistory();
