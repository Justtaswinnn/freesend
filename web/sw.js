/**
 * Service Worker for FreeSend.
 * Enables zero-RAM streaming downloads for arbitrarily large (>1GB) files
 * on browsers without File System Access API (e.g., Firefox / Safari).
 */

const activeDownloads = new Map();

self.addEventListener('install', () => {
  self.skipWaiting();
});

self.addEventListener('activate', (event) => {
  event.waitUntil(self.clients.claim());
});

self.addEventListener('message', (event) => {
  const data = event.data;
  if (!data || data.type !== 'register-stream') return;
  const { id, filename, size, mimeType } = data;
  const port = event.ports[0];
  if (!id || !port) return;

  const stream = new ReadableStream({
    start(controller) {
      port.onmessage = (msgEvent) => {
        const msg = msgEvent.data;
        if (!msg) return;
        if (msg.type === 'chunk') {
          controller.enqueue(new Uint8Array(msg.buffer));
          port.postMessage({ type: 'ack' });
        } else if (msg.type === 'end') {
          controller.close();
          activeDownloads.delete(id);
        } else if (msg.type === 'abort') {
          controller.error(new Error(msg.reason || 'Transfer aborted'));
          activeDownloads.delete(id);
        }
      };
    },
    cancel() {
      port.postMessage({ type: 'cancelled' });
      activeDownloads.delete(id);
    },
  });

  activeDownloads.set(id, {
    stream,
    filename: filename || 'download.bin',
    size: Number.isFinite(size) ? size : null,
    mimeType: mimeType || 'application/octet-stream',
  });

  if (event.source && typeof event.source.postMessage === 'function') {
    event.source.postMessage({ type: 'stream-ready', id });
  }
});

self.addEventListener('fetch', (event) => {
  const url = new URL(event.request.url);
  if (!url.pathname.startsWith('/__stream__/')) return;

  const id = url.pathname.slice('/__stream__/'.length);
  const entry = activeDownloads.get(id);
  if (!entry) {
    event.respondWith(new Response('Download stream expired or not found', { status: 404 }));
    return;
  }
  const safeName = entry.filename.replace(/["\\\r\n]/g, '_');
  const headers = new Headers({
    'Content-Type': entry.mimeType,
    'Content-Disposition': `attachment; filename*=UTF-8''${encodeURIComponent(safeName)}`,
    'Cache-Control': 'no-store',
  });
  if (entry.size !== null && entry.size >= 0) {
    headers.set('Content-Length', String(entry.size));
  }

  if (event.request.method === 'HEAD') {
    event.respondWith(new Response(null, { status: 200, headers }));
    return;
  }
  if (entry.stream.locked) {
    event.respondWith(new Response('Download stream already consumed', { status: 410 }));
    return;
  }

  event.respondWith(new Response(entry.stream, { status: 200, headers }));
});
