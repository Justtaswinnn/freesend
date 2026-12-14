use std::collections::{BTreeMap, HashMap, HashSet};
use std::io::{BufWriter, Read, Seek, SeekFrom, Write};
use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Condvar, Mutex as StdMutex};
use std::time::{Duration, Instant};

use rand::RngCore;
use ring::digest::{Context as RingSha256, SHA256};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, watch, Notify};

use crate::crypto::{
    decrypt_frame_in_place_excluding_role, seal_frame_in_place, sign_tcp_auth, verify_tcp_auth,
    SessionCipher,
};
use crate::protocol::{
    AEAD_TAG_SIZE, DISK_IO_BUFFER_BYTES, FRAME_CHUNK, HEADER_SIZE, NATIVE_CHUNK_SIZE,
    ROLE_DATA_STREAM_BASE, ROLE_RESPONDER,
};
use crate::transfer::{sanitize_output_path, LocalFileEntry, ManifestFile};
use crate::upnp::WanPortInfo;

pub const TCP_V2_MAGIC: &[u8; 6] = b"FSEND2";
pub const TCP_V2_STREAMS: usize = 4;
pub const PAYLOAD_PREFIX_LEN: usize = 4 + HEADER_SIZE; // 4-byte frame length + 26-byte FreeSend header
const TCP_SOCKET_BUFFER_BYTES: usize = 8 * 1024 * 1024;
const MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;

/// Shared map routing incoming `FSEND2` connections on the embedded server port
/// to the active transfer session by its 16-byte ECDH-derived `session_id`.
#[derive(Clone, Default)]
pub struct TcpV2Router {
    routes: Arc<StdMutex<HashMap<[u8; 16], mpsc::UnboundedSender<(u32, TcpStream)>>>>,
}

impl TcpV2Router {
    pub fn register(
        &self,
        session_id: [u8; 16],
        tx: mpsc::UnboundedSender<(u32, TcpStream)>,
    ) -> TcpV2RouteGuard {
        self.routes.lock().unwrap().insert(session_id, tx);
        TcpV2RouteGuard {
            router: self.clone(),
            session_id,
        }
    }

    pub fn dispatch(&self, session_id: &[u8; 16], stream_idx: u32, stream: TcpStream) -> bool {
        let tx_opt = self.routes.lock().unwrap().get(session_id).cloned();
        if let Some(tx) = tx_opt {
            tx.send((stream_idx, stream)).is_ok()
        } else {
            false
        }
    }
}

pub struct TcpV2RouteGuard {
    router: TcpV2Router,
    session_id: [u8; 16],
}

impl Drop for TcpV2RouteGuard {
    fn drop(&mut self) {
        self.router.routes.lock().unwrap().remove(&self.session_id);
    }
}

/// Configure high-throughput TCP socket options (`TCP_NODELAY` + 8 MiB send/recv buffers).
pub fn tune_tcp_stream(stream: &TcpStream) {
    let _ = stream.set_nodelay(true);
    let sock_ref = socket2::SockRef::from(stream);
    let _ = sock_ref.set_recv_buffer_size(TCP_SOCKET_BUFFER_BYTES);
    let _ = sock_ref.set_send_buffer_size(TCP_SOCKET_BUFFER_BYTES);
}

/// Collect reachable local IPv4 addresses for LAN/loopback TCP endpoint advertisement.
pub fn collect_local_ipv4s() -> Vec<Ipv4Addr> {
    let mut ips = Vec::new();
    for target in [
        "8.8.8.8:80",
        "1.1.1.1:80",
        "192.168.1.1:80",
        "192.168.0.1:80",
        "192.168.137.1:80",
        "172.20.10.1:80",
        "172.16.0.1:80",
        "10.0.0.1:80",
    ] {
        if let Ok(sock) = StdUdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(SocketAddr::V4(addr)) = sock.local_addr() {
                    let ip = *addr.ip();
                    if !ip.is_loopback() && !ip.is_unspecified() && !ips.contains(&ip) {
                        ips.push(ip);
                    }
                }
            }
        }
    }
    if !ips.contains(&Ipv4Addr::LOCALHOST) {
        ips.push(Ipv4Addr::LOCALHOST);
    }
    ips
}

/// Build ordered list of `ip:port` candidate endpoints for `FSEND2` direct TCP probing.
pub fn build_tcp_candidates(
    ephemeral_port: Option<u16>,
    embedded_port: Option<u16>,
    wan_info: Option<&WanPortInfo>,
) -> Vec<String> {
    build_tcp_candidates_with_ips(ephemeral_port, embedded_port, wan_info, &[])
}

pub fn build_tcp_candidates_with_ips(
    ephemeral_port: Option<u16>,
    embedded_port: Option<u16>,
    wan_info: Option<&WanPortInfo>,
    extra_ips: &[IpAddr],
) -> Vec<String> {
    let mut out = Vec::new();
    let mut ips: Vec<IpAddr> = Vec::new();
    for &ip in extra_ips {
        if let IpAddr::V4(v4) = ip {
            if !v4.is_loopback() && !v4.is_unspecified() && !ips.contains(&IpAddr::V4(v4)) {
                ips.push(IpAddr::V4(v4));
            }
        }
    }
    for v4 in collect_local_ipv4s() {
        let ip = IpAddr::V4(v4);
        if !ips.contains(&ip) {
            ips.push(ip);
        }
    }

    for port in [ephemeral_port, embedded_port].into_iter().flatten() {
        for ip in &ips {
            let s = format!("{ip}:{port}");
            if !out.contains(&s) {
                out.push(s);
            }
        }
    }
    if let Some(wan) = wan_info {
        if wan.status == "open" {
            if let (Some(ip), Some(port)) = (&wan.external_ip, wan.external_port) {
                let s = format!("{ip}:{port}");
                if !out.contains(&s) {
                    out.push(s);
                }
            }
        }
    }
    out
}

async fn read_fsend2_header(stream: &mut TcpStream) -> Option<([u8; 16], u32)> {
    let mut hdr = [0u8; 26];
    tokio::time::timeout(Duration::from_secs(3), AsyncReadExt::read_exact(stream, &mut hdr))
        .await
        .ok()?
        .ok()?;
    if &hdr[0..6] != TCP_V2_MAGIC {
        return None;
    }
    let session_id: [u8; 16] = hdr[6..22].try_into().unwrap();
    let stream_idx = u32::from_be_bytes(hdr[22..26].try_into().unwrap());
    Some((session_id, stream_idx))
}

/// Handle an incoming `FSEND2` stream already peeked on `embedded_server`.
pub async fn handle_embedded_fsend2_stream(mut stream: TcpStream, router: &TcpV2Router) {
    tune_tcp_stream(&stream);
    if let Some((session_id, stream_idx)) = read_fsend2_header(&mut stream).await {
        let _ = router.dispatch(&session_id, stream_idx, stream);
    }
}

/// Accept incoming `FSEND2` streams on an ephemeral listener for one sender session.
#[allow(dead_code)]
pub async fn spawn_tcp_v2_accept_loop(
    listener: TcpListener,
    expected_session_id: [u8; 16],
    stream_tx: mpsc::UnboundedSender<(u32, TcpStream)>,
    mut stop_rx: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            _ = stop_rx.changed() => break,
            res = listener.accept() => {
                let Ok((mut sock, _)) = res else { break; };
                tune_tcp_stream(&sock);
                let tx = stream_tx.clone();
                tokio::spawn(async move {
                    if let Some((sid, stream_idx)) = read_fsend2_header(&mut sock).await {
                        if sid == expected_session_id {
                            let _ = tx.send((stream_idx, sock));
                        }
                    }
                });
            }
        }
    }
}

/// Authenticate incoming `FSEND2` TCP streams via HMAC-SHA256 challenge-response.
pub async fn accept_authenticated_tcp_v2_streams(
    rx: &mut mpsc::UnboundedReceiver<(u32, TcpStream)>,
    auth_key: [u8; 32],
    session_id: [u8; 16],
    expected_count: usize,
    timeout_dur: Duration,
    stop_rx: &mut watch::Receiver<bool>,
) -> Result<Vec<(u32, TcpStream)>, String> {
    let mut ready = Vec::with_capacity(expected_count);
    let mut seen_idx = HashSet::new();
    let deadline = tokio::time::Instant::now() + timeout_dur;

    while ready.len() < expected_count {
        if *stop_rx.borrow() {
            return Err("Transfer cancelled".to_string());
        }
        let rem = deadline.saturating_duration_since(tokio::time::Instant::now());
        if rem.is_zero() {
            return Err("Timed out waiting for direct TCP streams".to_string());
        }
        tokio::select! {
            _ = stop_rx.changed() => return Err("Transfer cancelled".to_string()),
            res = tokio::time::timeout(rem, rx.recv()) => {
                let Ok(Some((stream_idx, mut sock))) = res else {
                    return Err("TCP stream acceptor closed".to_string());
                };
                if stream_idx as usize >= expected_count || seen_idx.contains(&stream_idx) {
                    continue;
                }
                let mut challenge = [0u8; 16];
                rand::thread_rng().fill_bytes(&mut challenge);
                if AsyncWriteExt::write_all(&mut sock, &challenge).await.is_err() {
                    continue;
                }
                let mut tag = [0u8; 32];
                if tokio::time::timeout(Duration::from_secs(2), AsyncReadExt::read_exact(&mut sock, &mut tag))
                    .await
                    .ok()
                    .and_then(Result::ok)
                    .is_none()
                {
                    continue;
                }
                if !verify_tcp_auth(&auth_key, &session_id, stream_idx, &challenge, &tag) {
                    continue;
                }
                if AsyncWriteExt::write_all(&mut sock, b"OK").await.is_err() {
                    continue;
                }
                seen_idx.insert(stream_idx);
                ready.push((stream_idx, sock));
            }
        }
    }
    ready.sort_by_key(|(idx, _)| *idx);
    Ok(ready)
}

/// Probe candidate `ip:port` addresses in parallel and open `count` authenticated `FSEND2` TCP streams.
pub async fn connect_tcp_v2_streams(
    candidates: &[String],
    auth_key: [u8; 32],
    session_id: [u8; 16],
    count: usize,
) -> Option<Vec<(u32, TcpStream)>> {
    if candidates.is_empty() || count == 0 {
        return None;
    }
    let (addr, first_sock) =
        probe_fastest_tcp_endpoint(candidates, session_id, auth_key, 0).await?;

    let mut streams = Vec::with_capacity(count);
    streams.push((0u32, first_sock));

    let mut handles = Vec::with_capacity(count.saturating_sub(1));
    for idx in 1..count {
        handles.push(tokio::spawn(async move {
            tokio::time::timeout(
                Duration::from_secs(4),
                connect_and_auth_single_tcp_v2(addr, session_id, auth_key, idx as u32),
            )
            .await
            .map_err(|_| "TCP secondary stream timeout".to_string())?
            .map(|s| (idx as u32, s))
        }));
    }
    for h in handles {
        match h.await {
            Ok(Ok(pair)) => streams.push(pair),
            _ => return None,
        }
    }
    streams.sort_by_key(|(idx, _)| *idx);
    Some(streams)
}

async fn probe_fastest_tcp_endpoint(
    candidates: &[String],
    session_id: [u8; 16],
    auth_key: [u8; 32],
    stream_idx: u32,
) -> Option<(SocketAddr, TcpStream)> {
    let (tx, mut rx) = mpsc::channel::<(SocketAddr, TcpStream)>(candidates.len().max(1));
    for raw in candidates {
        let Ok(addr) = raw.parse::<SocketAddr>() else {
            continue;
        };
        let tx_c = tx.clone();
        tokio::spawn(async move {
            if let Ok(Ok(sock)) = tokio::time::timeout(
                Duration::from_millis(1500),
                connect_and_auth_single_tcp_v2(addr, session_id, auth_key, stream_idx),
            )
            .await
            {
                let _ = tx_c.send((addr, sock)).await;
            }
        });
    }
    drop(tx);
    rx.recv().await
}

async fn connect_and_auth_single_tcp_v2(
    addr: SocketAddr,
    session_id: [u8; 16],
    auth_key: [u8; 32],
    stream_idx: u32,
) -> Result<TcpStream, String> {
    let mut sock = TcpStream::connect(addr)
        .await
        .map_err(|e| format!("TCP connect failed: {e}"))?;
    tune_tcp_stream(&sock);

    let mut hello = [0u8; 26];
    hello[0..6].copy_from_slice(TCP_V2_MAGIC);
    hello[6..22].copy_from_slice(&session_id);
    hello[22..26].copy_from_slice(&stream_idx.to_be_bytes());
    AsyncWriteExt::write_all(&mut sock, &hello)
        .await
        .map_err(|e| format!("TCP hello write failed: {e}"))?;

    let mut challenge = [0u8; 16];
    AsyncReadExt::read_exact(&mut sock, &mut challenge)
        .await
        .map_err(|e| format!("TCP challenge read failed: {e}"))?;

    let tag = sign_tcp_auth(&auth_key, &session_id, stream_idx, &challenge);
    AsyncWriteExt::write_all(&mut sock, &tag)
        .await
        .map_err(|e| format!("TCP auth write failed: {e}"))?;

    let mut ok_buf = [0u8; 2];
    AsyncReadExt::read_exact(&mut sock, &mut ok_buf)
        .await
        .map_err(|e| format!("TCP auth ack failed: {e}"))?;
    if &ok_buf != b"OK" {
        return Err("TCP stream rejected".to_string());
    }
    Ok(sock)
}

/// Extract observed remote peer IP candidates from active `iroh` paths.
pub fn extract_iroh_peer_tcp_candidates(
    conn: &iroh::endpoint::Connection,
    advertised_endpoints: &[String],
) -> Vec<String> {
    let mut out = advertised_endpoints.to_vec();
    let mut ports = Vec::new();
    for ep in advertised_endpoints {
        if let Ok(addr) = ep.parse::<SocketAddr>() {
            if !ports.contains(&addr.port()) {
                ports.push(addr.port());
            }
        }
    }
    for path in conn.paths().iter() {
        if let iroh::TransportAddr::Ip(sock_addr) = path.remote_addr() {
            let ip: IpAddr = sock_addr.ip();
            for &p in &ports {
                let cand = SocketAddr::new(ip, p).to_string();
                if !out.contains(&cand) {
                    out.push(cand);
                }
            }
        }
    }
    out
}

/// Lock-minimal lazy buffer pool that eliminates OS `VirtualAlloc` / demand-zero page faults
/// during multi-GB streaming transfers.
pub struct BufferPool {
    free: StdMutex<Vec<Vec<u8>>>,
    created: AtomicUsize,
    max_buffers: usize,
    buf_capacity: usize,
    cond: Condvar,
    notify: Notify,
    aborted: Arc<AtomicBool>,
}

impl BufferPool {
    pub fn new(buf_capacity: usize, max_buffers: usize, aborted: Arc<AtomicBool>) -> Arc<Self> {
        Arc::new(Self {
            free: StdMutex::new(Vec::with_capacity(max_buffers)),
            created: AtomicUsize::new(0),
            max_buffers,
            buf_capacity,
            cond: Condvar::new(),
            notify: Notify::new(),
            aborted,
        })
    }

    pub fn take_blocking(&self) -> Option<Vec<u8>> {
        let mut guard = self.free.lock().unwrap();
        loop {
            if self.aborted.load(Ordering::Acquire) {
                return None;
            }
            if let Some(buf) = guard.pop() {
                return Some(buf);
            }
            let cur = self.created.load(Ordering::Acquire);
            if cur < self.max_buffers
                && self
                    .created
                    .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                    .is_ok()
            {
                drop(guard);
                return Some(vec![0u8; self.buf_capacity]);
            }
            let (next_guard, _) = self.cond.wait_timeout(guard, Duration::from_millis(50)).unwrap();
            guard = next_guard;
        }
    }

    pub async fn take_async(&self) -> Option<Vec<u8>> {
        loop {
            if self.aborted.load(Ordering::Acquire) {
                return None;
            }
            let notified = self.notify.notified();
            {
                let mut guard = self.free.lock().unwrap();
                if let Some(buf) = guard.pop() {
                    return Some(buf);
                }
                let cur = self.created.load(Ordering::Acquire);
                if cur < self.max_buffers
                    && self
                        .created
                        .compare_exchange(cur, cur + 1, Ordering::AcqRel, Ordering::Acquire)
                        .is_ok()
                {
                    drop(guard);
                    return Some(vec![0u8; self.buf_capacity]);
                }
            }
            tokio::select! {
                _ = notified => {}
                _ = tokio::time::sleep(Duration::from_millis(50)) => {}
            }
        }
    }

    pub fn give(&self, mut buf: Vec<u8>) {
        if buf.len() < self.buf_capacity {
            buf.resize(self.buf_capacity, 0);
        }
        if let Ok(mut guard) = self.free.lock() {
            guard.push(buf);
        }
        self.cond.notify_one();
        self.notify.notify_one();
    }

    pub fn wake_all(&self) {
        self.cond.notify_all();
        self.notify.notify_waiters();
    }
}

/// Fast synchronous `ring` SHA-256 prefix hasher for `.freesend-part` resume offsets.
pub fn hash_file_prefix_ring_sync(
    path: &Path,
    byte_count: u64,
    abort_flag: Option<&AtomicBool>,
) -> Result<RingSha256, String> {
    let mut ctx = RingSha256::new(&SHA256);
    if byte_count == 0 {
        return Ok(ctx);
    }
    let mut file =
        std::fs::File::open(path).map_err(|e| format!("Failed opening partial file: {e}"))?;
    let mut buf = vec![0u8; 4 * 1024 * 1024];
    let mut remaining = byte_count;
    while remaining > 0 {
        if abort_flag.is_some_and(|f| f.load(Ordering::Acquire)) {
            return Err("Transfer aborted".to_string());
        }
        let to_read = (remaining as usize).min(buf.len());
        let n = file
            .read(&mut buf[..to_read])
            .map_err(|e| format!("Failed hashing prefix: {e}"))?;
        if n == 0 {
            break;
        }
        ctx.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(ctx)
}

#[derive(Debug, Clone)]
pub struct FileDoneDigest {
    pub file_index: u32,
    pub sha256: String,
}

enum ReaderToHasherMsg {
    FileStart {
        prefix_hasher: RingSha256,
    },
    Chunk {
        file_index: u32,
        offset: u64,
        len: usize,
        buf: Vec<u8>,
        rel_path: String,
    },
    FileEof {
        file_index: u32,
    },
}

pub struct SendChunkWork {
    pub file_index: u32,
    pub offset: u64,
    pub len: usize,
    pub buf: Vec<u8>,
    pub rel_path: String,
}

/// Exponential moving-average speed estimator that resets cleanly on pause or long setup delays.
pub struct SpeedTracker {
    window_start: Instant,
    window_bytes: u64,
    ema_bps: f64,
    last_emit: Instant,
}

impl SpeedTracker {
    pub fn new() -> Self {
        let now = Instant::now();
        Self {
            window_start: now,
            window_bytes: 0,
            ema_bps: 0.0,
            last_emit: now,
        }
    }

    pub fn reset_window(&mut self) {
        let now = Instant::now();
        self.window_start = now;
        self.window_bytes = 0;
        self.ema_bps = 0.0;
        self.last_emit = now;
    }

    pub fn record(&mut self, bytes: u64, force_emit: bool) -> Option<f64> {
        self.window_bytes += bytes;
        if self.last_emit.elapsed().as_millis() < 150 && !force_emit {
            return None;
        }
        let now = Instant::now();
        self.last_emit = now;
        let win_secs = self.window_start.elapsed().as_secs_f64();
        if win_secs >= 0.4 && self.window_bytes > 0 {
            let inst = (self.window_bytes as f64) / win_secs;
            self.ema_bps = if self.ema_bps <= 0.0 {
                inst
            } else {
                0.45 * inst + 0.55 * self.ema_bps
            };
            self.window_start = now;
            self.window_bytes = 0;
            Some(self.ema_bps)
        } else if self.ema_bps > 0.0 {
            Some(self.ema_bps)
        } else if win_secs > 0.01 && self.window_bytes > 0 {
            Some((self.window_bytes as f64) / win_secs.max(0.05))
        } else {
            None
        }
    }
}

pub async fn wait_if_paused_async(pause_flag: &AtomicBool, abort_flag: &AtomicBool) {
    while pause_flag.load(Ordering::Acquire) && !abort_flag.load(Ordering::Acquire) {
        tokio::time::sleep(Duration::from_millis(30)).await;
    }
}

/// High-speed pipelined sender: sequential `std::fs` Reader thread -> `ring` SHA-256 Hasher thread
/// -> `num_workers` parallel encrypt+transmit async tasks.
#[allow(clippy::too_many_arguments)]
pub async fn run_pipelined_send<W, F, P>(
    files: &[LocalFileEntry],
    offsets: HashMap<u32, u64>,
    chunk_size: usize,
    num_workers: usize,
    payload_prefix_bytes: usize,
    pool_size: usize,
    abort_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    mut stop_rx: watch::Receiver<bool>,
    file_done_tx: mpsc::UnboundedSender<FileDoneDigest>,
    progress_cb: P,
    worker_fn: W,
) -> Result<(), String>
where
    P: Fn(u64, u64, f64, &str) + Send + Sync + 'static,
    W: Fn(
            usize,
            Arc<tokio::sync::Mutex<mpsc::UnboundedReceiver<SendChunkWork>>>,
            Arc<BufferPool>,
            Arc<dyn Fn(u32, u64, &str) + Send + Sync>,
        ) -> F
        + Send
        + Sync
        + 'static,
    F: std::future::Future<Output = Result<(), String>> + Send + 'static,
{
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();
    let resumed_bytes: u64 = files
        .iter()
        .enumerate()
        .map(|(i, f)| offsets.get(&(i as u32)).copied().unwrap_or(0).min(f.size))
        .sum();
    let remaining_by_file: Arc<Vec<AtomicU64>> = Arc::new(
        files
            .iter()
            .enumerate()
            .map(|(i, f)| {
                let off = offsets.get(&(i as u32)).copied().unwrap_or(0).min(f.size);
                AtomicU64::new(f.size.saturating_sub(off))
            })
            .collect(),
    );
    struct PendingFileDones {
        digests: HashMap<u32, String>,
        next_to_emit: usize,
    }
    let pending_dones = Arc::new(StdMutex::new(PendingFileDones {
        digests: HashMap::new(),
        next_to_emit: 0,
    }));
    let try_flush_dones: Arc<dyn Fn() + Send + Sync> = Arc::new({
        let pending_dones = pending_dones.clone();
        let remaining_by_file = remaining_by_file.clone();
        let file_done_tx = file_done_tx;
        move || {
            let mut p = pending_dones.lock().unwrap();
            while p.next_to_emit < remaining_by_file.len() {
                if remaining_by_file[p.next_to_emit].load(Ordering::Acquire) > 0 {
                    break;
                }
                let idx = p.next_to_emit as u32;
                let Some(sha256) = p.digests.remove(&idx) else {
                    break;
                };
                let _ = file_done_tx.send(FileDoneDigest {
                    file_index: idx,
                    sha256,
                });
                p.next_to_emit += 1;
            }
        }
    });

    let sent_counter = Arc::new(AtomicU64::new(resumed_bytes));
    let speed_tracker = Arc::new(StdMutex::new(SpeedTracker::new()));
    let was_paused = Arc::new(AtomicBool::new(false));
    let progress_cb = Arc::new(progress_cb);

    let on_chunk_sent: Arc<dyn Fn(u32, u64, &str) + Send + Sync> = {
        let sent_c = sent_counter.clone();
        let tracker_c = speed_tracker.clone();
        let pause_c = pause_flag.clone();
        let was_p_c = was_paused.clone();
        let cb = progress_cb.clone();
        let rem_c = remaining_by_file.clone();
        let flush_c = try_flush_dones.clone();
        Arc::new(move |file_index: u32, bytes: u64, rel_path: &str| {
            if let Some(rem) = rem_c.get(file_index as usize) {
                let prev = rem.fetch_sub(bytes, Ordering::AcqRel);
                if prev <= bytes {
                    flush_c();
                }
            }
            let total_sent = sent_c.fetch_add(bytes, Ordering::Relaxed) + bytes;
            if pause_c.load(Ordering::Acquire) {
                was_p_c.store(true, Ordering::Release);
                return;
            }
            let mut st = tracker_c.lock().unwrap();
            if was_p_c.swap(false, Ordering::AcqRel) {
                st.reset_window();
            }
            if let Some(bps) = st.record(bytes, total_sent == total_bytes) {
                drop(st);
                cb(total_sent, total_bytes, bps, rel_path);
            }
        })
    };

    let buf_cap = payload_prefix_bytes + chunk_size + AEAD_TAG_SIZE;
    let pool = BufferPool::new(buf_cap, pool_size, abort_flag.clone());

    let (r2h_tx, r2h_rx) = std::sync::mpsc::channel::<ReaderToHasherMsg>();
    let (work_tx, work_rx) = mpsc::unbounded_channel::<SendChunkWork>();
    let shared_work_rx = Arc::new(tokio::sync::Mutex::new(work_rx));

    let mut worker_set = tokio::task::JoinSet::new();
    for wid in 0..num_workers {
        let fut = worker_fn(wid, shared_work_rx.clone(), pool.clone(), on_chunk_sent.clone());
        worker_set.spawn(fut);
    }

    let files_owned = files.to_vec();
    let offsets_owned = offsets;
    let pool_reader = pool.clone();
    let abort_reader = abort_flag.clone();
    let pause_reader = pause_flag.clone();
    let tracker_reader = speed_tracker.clone();
    let reader_handle = std::thread::spawn(move || -> Result<(), String> {
        for (idx, f) in files_owned.iter().enumerate() {
            if abort_reader.load(Ordering::Acquire) {
                return Ok(());
            }
            let file_index = idx as u32;
            let resume_off = offsets_owned.get(&file_index).copied().unwrap_or(0).min(f.size);
            let path = Path::new(&f.full_path);

            let prefix_hasher = match hash_file_prefix_ring_sync(path, resume_off, Some(&abort_reader)) {
                Ok(h) => h,
                Err(_) if abort_reader.load(Ordering::Acquire) => return Ok(()),
                Err(e) => return Err(e),
            };
            if idx == 0 || resume_off > 0 {
                tracker_reader.lock().unwrap().reset_window();
            }
            if r2h_tx
                .send(ReaderToHasherMsg::FileStart { prefix_hasher })
                .is_err()
            {
                return Ok(());
            }

            if resume_off < f.size {
                let mut file = std::fs::File::open(path)
                    .map_err(|e| format!("Cannot open {}: {e}", f.full_path))?;
                if resume_off > 0 {
                    file.seek(SeekFrom::Start(resume_off))
                        .map_err(|e| format!("Seek failed on {}: {e}", f.full_path))?;
                }
                let mut offset = resume_off;
                while offset < f.size {
                    while pause_reader.load(Ordering::Acquire) && !abort_reader.load(Ordering::Acquire) {
                        std::thread::sleep(Duration::from_millis(30));
                    }
                    if abort_reader.load(Ordering::Acquire) {
                        return Ok(());
                    }
                    let Some(mut buf) = pool_reader.take_blocking() else {
                        return Ok(());
                    };
                    let want = ((f.size - offset) as usize).min(chunk_size);
                    let mut filled = 0usize;
                    while filled < want {
                        let n = file
                            .read(&mut buf[payload_prefix_bytes + filled..payload_prefix_bytes + want])
                            .map_err(|e| format!("Read failed on {}: {e}", f.full_path))?;
                        if n == 0 {
                            break;
                        }
                        filled += n;
                    }
                    if filled == 0 {
                        pool_reader.give(buf);
                        return Err(format!(
                            "Unexpected EOF reading {} at offset {offset}/{}",
                            f.full_path, f.size
                        ));
                    }
                    let chunk_off = offset;
                    offset += filled as u64;
                    if r2h_tx
                        .send(ReaderToHasherMsg::Chunk {
                            file_index,
                            offset: chunk_off,
                            len: filled,
                            buf,
                            rel_path: f.relative_path.clone(),
                        })
                        .is_err()
                    {
                        return Ok(());
                    }
                }
            }

            if r2h_tx
                .send(ReaderToHasherMsg::FileEof { file_index })
                .is_err()
            {
                return Ok(());
            }
        }
        Ok(())
    });

    let abort_hasher = abort_flag.clone();
    let pending_for_hasher = pending_dones.clone();
    let flush_for_hasher = try_flush_dones.clone();
    let hasher_handle = std::thread::spawn(move || {
        let mut cur_hasher: Option<RingSha256> = None;
        while let Ok(msg) = r2h_rx.recv() {
            if abort_hasher.load(Ordering::Acquire) {
                break;
            }
            match msg {
                ReaderToHasherMsg::FileStart { prefix_hasher } => {
                    cur_hasher = Some(prefix_hasher);
                }
                ReaderToHasherMsg::Chunk {
                    file_index,
                    offset,
                    len,
                    buf,
                    rel_path,
                } => {
                    if let Some(ref mut h) = cur_hasher {
                        h.update(&buf[payload_prefix_bytes..payload_prefix_bytes + len]);
                    }
                    if work_tx
                        .send(SendChunkWork {
                            file_index,
                            offset,
                            len,
                            buf,
                            rel_path,
                        })
                        .is_err()
                    {
                        break;
                    }
                }
                ReaderToHasherMsg::FileEof { file_index } => {
                    let h = cur_hasher.take().unwrap_or_else(|| RingSha256::new(&SHA256));
                    let sha256 = hex::encode(h.finish().as_ref());
                    pending_for_hasher
                        .lock()
                        .unwrap()
                        .digests
                        .insert(file_index, sha256);
                    flush_for_hasher();
                }
            }
        }
    });

    drop(on_chunk_sent);
    drop(try_flush_dones);

    let mut reader_join = tokio::task::spawn_blocking(move || {
        let r = reader_handle.join().map_err(|_| "Reader thread panicked".to_string())?;
        let _ = hasher_handle.join();
        r
    });
    let mut reader_done = false;
    let mut reader_res: Result<(), String> = Ok(());
    let mut worker_err: Option<String> = None;

    if *stop_rx.borrow() {
        abort_flag.store(true, Ordering::Release);
        pool.wake_all();
        worker_set.abort_all();
    } else {
        while !worker_set.is_empty() || !reader_done {
            tokio::select! {
                _ = stop_rx.changed() => {
                    abort_flag.store(true, Ordering::Release);
                    pool.wake_all();
                    worker_set.abort_all();
                    break;
                }
                res = &mut reader_join, if !reader_done => {
                    reader_done = true;
                    reader_res = match res {
                        Ok(r) => r,
                        Err(e) => Err(format!("Reader join error: {e}")),
                    };
                    if reader_res.is_err() {
                        abort_flag.store(true, Ordering::Release);
                        pool.wake_all();
                    }
                }
                Some(wres) = worker_set.join_next(), if !worker_set.is_empty() => {
                    match wres {
                        Ok(Ok(())) => {}
                        Ok(Err(e)) => {
                            if worker_err.is_none() && !abort_flag.load(Ordering::Acquire) {
                                worker_err = Some(e);
                            }
                            abort_flag.store(true, Ordering::Release);
                            pool.wake_all();
                        }
                        Err(e) => {
                            if worker_err.is_none() && !abort_flag.load(Ordering::Acquire) {
                                worker_err = Some(format!("Worker panicked: {e}"));
                            }
                            abort_flag.store(true, Ordering::Release);
                            pool.wake_all();
                        }
                    }
                }
            }
        }
    }

    if !reader_done {
        let _ = reader_join.await;
    }
    if let Some(err) = worker_err {
        return Err(err);
    }
    reader_res
}

/// Inspect `out_dir` for existing `.freesend-part` files and compute resume byte offsets.
pub fn scan_resume_offsets(
    out_dir: &Path,
    manifest: &[ManifestFile],
) -> Result<(HashMap<u32, u64>, HashMap<String, u64>, u64), String> {
    let mut offsets_u32 = HashMap::new();
    let mut offsets_str = HashMap::new();
    let mut resumed_bytes = 0u64;
    for (i, f) in manifest.iter().enumerate() {
        let final_path = sanitize_output_path(out_dir, &f.relative_path)?;
        let part_path = PathBuf::from(format!("{}.freesend-part", final_path.display()));
        if let Ok(meta) = std::fs::metadata(&part_path) {
            if meta.is_file() && meta.len() > 0 && meta.len() < f.size {
                let off = meta.len();
                offsets_u32.insert(i as u32, off);
                offsets_str.insert(i.to_string(), off);
                resumed_bytes += off;
            }
        }
    }
    Ok((offsets_u32, offsets_str, resumed_bytes))
}

#[derive(Clone, Default)]
pub struct EventSink {
    app: Option<tauri::AppHandle>,
    #[cfg(test)]
    test_tx: Option<mpsc::UnboundedSender<(String, serde_json::Value)>>,
}

impl EventSink {
    pub fn from_app(app: tauri::AppHandle) -> Self {
        Self {
            app: Some(app),
            #[cfg(test)]
            test_tx: None,
        }
    }

    #[allow(dead_code)]
    pub fn noop() -> Self {
        Self {
            app: None,
            #[cfg(test)]
            test_tx: None,
        }
    }

    #[cfg(test)]
    pub fn channel() -> (Self, mpsc::UnboundedReceiver<(String, serde_json::Value)>) {
        let (tx, rx) = mpsc::unbounded_channel();
        (
            Self {
                app: None,
                test_tx: Some(tx),
            },
            rx,
        )
    }

    pub fn emit(&self, event: &str, payload: serde_json::Value) {
        if let Some(ref app) = self.app {
            let _ = tauri::Emitter::emit(app, event, payload.clone());
        }
        #[cfg(test)]
        if let Some(ref tx) = self.test_tx {
            let _ = tx.send((event.to_string(), payload));
        }
    }
}

pub struct RecvChunkWork {
    pub stream_idx: usize,
    pub file_index: u32,
    pub offset: u64,
    pub plain_start: usize,
    pub plain_end: usize,
    pub buf: Vec<u8>,
}

enum WriterCmd {
    OpenAppend {
        part_path: PathBuf,
    },
    OpenCreate {
        part_path: PathBuf,
    },
    Write {
        stream_idx: usize,
        start: usize,
        end: usize,
        buf: Vec<u8>,
    },
    Finalize {
        part_path: PathBuf,
        final_path: PathBuf,
    },
    CreateEmpty {
        final_path: PathBuf,
    },
}

/// Ordered Reassembler + `ring` SHA-256 Verifier + Sequential `std::fs::BufWriter` Pipeline for receivers.
pub struct ReceivePipelineHandle {
    pub stream_pools: Vec<Arc<BufferPool>>,
    pub chunk_tx: std::sync::mpsc::Sender<RecvChunkWork>,
    pub file_done_tx: std::sync::mpsc::Sender<FileDoneDigest>,
    reassembler_handle: Option<std::thread::JoinHandle<Result<u64, String>>>,
    writer_handle: Option<std::thread::JoinHandle<Result<(), String>>>,
    abort_flag: Arc<AtomicBool>,
}

impl ReceivePipelineHandle {
    pub fn start(
        out_dir: PathBuf,
        manifest: Vec<ManifestFile>,
        resume_offsets: HashMap<u32, u64>,
        num_streams: usize,
        buf_capacity: usize,
        abort_flag: Arc<AtomicBool>,
        pause_flag: Arc<AtomicBool>,
        progress_cb: impl Fn(u64, u64, f64, &str) + Send + Sync + 'static,
    ) -> Self {
        let mut stream_pools = Vec::with_capacity(num_streams);
        for _ in 0..num_streams {
            stream_pools.push(BufferPool::new(buf_capacity, 8, abort_flag.clone()));
        }

        let (chunk_tx, chunk_rx) = std::sync::mpsc::channel::<RecvChunkWork>();
        let (file_done_tx, file_done_rx) = std::sync::mpsc::channel::<FileDoneDigest>();
        let (writer_tx, writer_rx) = std::sync::mpsc::sync_channel::<WriterCmd>(32);

        let pools_for_writer = stream_pools.clone();
        let abort_writer = abort_flag.clone();
        let writer_handle = std::thread::spawn(move || -> Result<(), String> {
            let mut active_writer: Option<BufWriter<std::fs::File>> = None;

            while !abort_writer.load(Ordering::Acquire) {
                let Ok(cmd) = writer_rx.recv() else {
                    break;
                };
                match cmd {
                    WriterCmd::OpenAppend { part_path } => {
                        if let Some(parent) = part_path.parent() {
                            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        let file = std::fs::OpenOptions::new()
                            .append(true)
                            .open(&part_path)
                            .map_err(|e| e.to_string())?;
                        active_writer = Some(BufWriter::with_capacity(DISK_IO_BUFFER_BYTES, file));
                    }
                    WriterCmd::OpenCreate { part_path } => {
                        if let Some(parent) = part_path.parent() {
                            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        let file = std::fs::File::create(&part_path).map_err(|e| e.to_string())?;
                        active_writer = Some(BufWriter::with_capacity(DISK_IO_BUFFER_BYTES, file));
                    }
                    WriterCmd::Write {
                        stream_idx,
                        start,
                        end,
                        buf,
                    } => {
                        if let Some(ref mut w) = active_writer {
                            w.write_all(&buf[start..end]).map_err(|e| e.to_string())?;
                        }
                        if let Some(p) = pools_for_writer.get(stream_idx) {
                            p.give(buf);
                        }
                    }
                    WriterCmd::Finalize {
                        part_path,
                        final_path,
                    } => {
                        if let Some(mut w) = active_writer.take() {
                            w.flush().map_err(|e| e.to_string())?;
                            drop(w);
                        }
                        std::fs::rename(&part_path, &final_path).map_err(|e| e.to_string())?;
                    }
                    WriterCmd::CreateEmpty { final_path } => {
                        if let Some(parent) = final_path.parent() {
                            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                        }
                        std::fs::File::create(&final_path).map_err(|e| e.to_string())?;
                    }
                }
            }

            if let Some(mut w) = active_writer.take() {
                let _ = w.flush();
            }
            Ok(())
        });

        let pools_abort = stream_pools.clone();
        let abort_reasm = abort_flag.clone();
        let pause_reasm = pause_flag.clone();
        let reassembler_handle = std::thread::spawn(move || -> Result<u64, String> {
            let total_bytes: u64 = manifest.iter().map(|f| f.size).sum();
            let mut received_total: u64 = manifest
                .iter()
                .enumerate()
                .map(|(i, f)| resume_offsets.get(&(i as u32)).copied().unwrap_or(0).min(f.size))
                .sum();
            let mut speed_tracker = SpeedTracker::new();
            let mut was_paused = false;

            let mut cur_file_idx: usize = 0;
            let mut cur_offset: u64 = 0;
            let mut cur_hasher: Option<RingSha256> = None;
            let mut cur_opened = false;
            let mut cur_paths: Option<(PathBuf, PathBuf)> = None;

            let mut pending: BTreeMap<(u32, u64), RecvChunkWork> = BTreeMap::new();
            let mut expected_hashes: HashMap<u32, String> = HashMap::new();

            fn wait_expected_hash(
                expected_hashes: &mut HashMap<u32, String>,
                file_done_rx: &std::sync::mpsc::Receiver<FileDoneDigest>,
                abort_reasm: &AtomicBool,
                file_index: u32,
            ) -> Result<String, String> {
                if let Some(h) = expected_hashes.remove(&file_index) {
                    return Ok(h);
                }
                loop {
                    if abort_reasm.load(Ordering::Acquire) {
                        return Err("Transfer cancelled".to_string());
                    }
                    match file_done_rx.recv_timeout(Duration::from_millis(50)) {
                        Ok(d) => {
                            if d.file_index == file_index {
                                return Ok(d.sha256);
                            }
                            expected_hashes.insert(d.file_index, d.sha256);
                        }
                        Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                        Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                            return Err("Disconnected before file-done checksum arrived".to_string());
                        }
                    }
                }
            }

            let prepare_file = |idx: usize,
                                cur_offset: &mut u64,
                                cur_hasher: &mut Option<RingSha256>,
                                cur_opened: &mut bool,
                                cur_paths: &mut Option<(PathBuf, PathBuf)>|
             -> Result<(), String> {
                let meta = &manifest[idx];
                let final_path = sanitize_output_path(&out_dir, &meta.relative_path)?;
                let part_path = PathBuf::from(format!("{}.freesend-part", final_path.display()));
                let resume_off = resume_offsets.get(&(idx as u32)).copied().unwrap_or(0).min(meta.size);
                *cur_offset = resume_off;
                *cur_opened = false;
                if meta.size > 0 {
                    let h = if resume_off > 0 {
                        let ctx = hash_file_prefix_ring_sync(
                            &part_path,
                            resume_off,
                            Some(&abort_reasm),
                        )?;
                        writer_tx
                            .send(WriterCmd::OpenAppend {
                                part_path: part_path.clone(),
                            })
                            .map_err(|_| "Writer closed".to_string())?;
                        *cur_opened = true;
                        ctx
                    } else {
                        RingSha256::new(&SHA256)
                    };
                    *cur_hasher = Some(h);
                } else {
                    *cur_hasher = None;
                }
                *cur_paths = Some((part_path, final_path));
                Ok(())
            };

            if !manifest.is_empty() {
                prepare_file(
                    0,
                    &mut cur_offset,
                    &mut cur_hasher,
                    &mut cur_opened,
                    &mut cur_paths,
                )?;
            }

            macro_rules! advance_finished_files {
                () => {
                    while cur_file_idx < manifest.len()
                        && cur_offset == manifest[cur_file_idx].size
                    {
                        let meta = &manifest[cur_file_idx];
                        let (part_path, final_path) = cur_paths.take().unwrap();
                        if meta.size == 0 {
                            let expected = wait_expected_hash(
                                &mut expected_hashes,
                                &file_done_rx,
                                &abort_reasm,
                                cur_file_idx as u32,
                            )?;
                            let empty_digest =
                                hex::encode(RingSha256::new(&SHA256).finish().as_ref());
                            actual_vs_expected(&empty_digest, &expected, &meta.relative_path)?;
                            writer_tx
                                .send(WriterCmd::CreateEmpty { final_path })
                                .map_err(|_| "Writer closed".to_string())?;
                        } else {
                            let expected = wait_expected_hash(
                                &mut expected_hashes,
                                &file_done_rx,
                                &abort_reasm,
                                cur_file_idx as u32,
                            )?;
                            let h = cur_hasher.take().unwrap_or_else(|| RingSha256::new(&SHA256));
                            let actual = hex::encode(h.finish().as_ref());
                            actual_vs_expected(&actual, &expected, &meta.relative_path)?;
                            writer_tx
                                .send(WriterCmd::Finalize {
                                    part_path,
                                    final_path,
                                })
                                .map_err(|_| "Writer closed".to_string())?;
                        }
                        cur_file_idx += 1;
                        if cur_file_idx < manifest.len() {
                            prepare_file(
                                cur_file_idx,
                                &mut cur_offset,
                                &mut cur_hasher,
                                &mut cur_opened,
                                &mut cur_paths,
                            )?;
                        }
                    }
                };
            }

            advance_finished_files!();
            // Exclude prefix resume hashing duration from initial live download speed
            speed_tracker.reset_window();

            while cur_file_idx < manifest.len() {
                if abort_reasm.load(Ordering::Acquire) {
                    return Err("Transfer cancelled".to_string());
                }
                if pause_reasm.load(Ordering::Acquire) {
                    was_paused = true;
                }
                while let Ok(d) = file_done_rx.try_recv() {
                    expected_hashes.insert(d.file_index, d.sha256);
                }

                let item = match chunk_rx.recv_timeout(Duration::from_millis(50)) {
                    Ok(c) => c,
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => continue,
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        return Err("Stream closed before transfer completed".to_string());
                    }
                };

                let key = (item.file_index, item.offset);
                if item.file_index < cur_file_idx as u32
                    || (item.file_index == cur_file_idx as u32 && item.offset < cur_offset)
                    || pending.contains_key(&key)
                {
                    if let Some(p) = pools_abort.get(item.stream_idx) {
                        p.give(item.buf);
                    }
                    return Err("Duplicate or invalid chunk offset received".to_string());
                }
                pending.insert(key, item);

                while cur_file_idx < manifest.len() {
                    let expected_key = (cur_file_idx as u32, cur_offset);
                    let Some(chunk) = pending.remove(&expected_key) else {
                        break;
                    };
                    let meta = &manifest[cur_file_idx];
                    let data_len = chunk.plain_end - chunk.plain_start;
                    if cur_offset.saturating_add(data_len as u64) > meta.size {
                        if let Some(p) = pools_abort.get(chunk.stream_idx) {
                            p.give(chunk.buf);
                        }
                        return Err("Invalid chunk offset or declared size exceeded".to_string());
                    }

                    if !cur_opened {
                        let (part_path, _) = cur_paths.as_ref().unwrap();
                        writer_tx
                            .send(WriterCmd::OpenCreate {
                                part_path: part_path.clone(),
                            })
                            .map_err(|_| "Writer closed".to_string())?;
                        cur_opened = true;
                    }

                    if let Some(ref mut h) = cur_hasher {
                        h.update(&chunk.buf[chunk.plain_start..chunk.plain_end]);
                    }
                    writer_tx
                        .send(WriterCmd::Write {
                            stream_idx: chunk.stream_idx,
                            start: chunk.plain_start,
                            end: chunk.plain_end,
                            buf: chunk.buf,
                        })
                        .map_err(|_| "Writer closed".to_string())?;

                    cur_offset += data_len as u64;
                    received_total += data_len as u64;

                    if pause_reasm.load(Ordering::Acquire) {
                        was_paused = true;
                    } else {
                        if was_paused {
                            was_paused = false;
                            speed_tracker.reset_window();
                        }
                        if let Some(bps) = speed_tracker.record(data_len as u64, received_total == total_bytes) {
                            progress_cb(received_total, total_bytes, bps, &meta.relative_path);
                        }
                    }

                    advance_finished_files!();
                }
            }

            drop(writer_tx);
            Ok(received_total)
        });

        Self {
            stream_pools,
            chunk_tx,
            file_done_tx,
            reassembler_handle: Some(reassembler_handle),
            writer_handle: Some(writer_handle),
            abort_flag,
        }
    }

    pub fn abort(&self) {
        self.abort_flag.store(true, Ordering::Release);
        for p in &self.stream_pools {
            p.wake_all();
        }
    }

    pub async fn finish(mut self) -> Result<u64, String> {
        let reasm = self.reassembler_handle.take().unwrap();
        let writer = self.writer_handle.take().unwrap();
        drop(self.chunk_tx);
        drop(self.file_done_tx);
        tokio::task::spawn_blocking(move || {
            let total = reasm
                .join()
                .map_err(|_| "Reassembler thread panicked".to_string())??;
            writer
                .join()
                .map_err(|_| "Writer thread panicked".to_string())??;
            Ok(total)
        })
        .await
        .map_err(|e| format!("Receive pipeline join error: {e}"))?
    }
}

fn actual_vs_expected(actual: &str, expected: &str, label: &str) -> Result<(), String> {
    if !actual.eq_ignore_ascii_case(expected) {
        return Err(format!("SHA-256 mismatch on {label}"));
    }
    Ok(())
}

/// Shared trait-generic sender over N parallel framed byte streams (TCP v2 or QUIC).
#[allow(clippy::too_many_arguments)]
pub async fn send_over_framed_streams<S, Fut, Fin>(
    streams: Vec<S>,
    cipher: Arc<SessionCipher>,
    files: &[LocalFileEntry],
    offsets: HashMap<u32, u64>,
    abort_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    stop_rx: watch::Receiver<bool>,
    file_done_tx: mpsc::UnboundedSender<FileDoneDigest>,
    progress_cb: impl Fn(u64, u64, f64, &str) + Send + Sync + 'static,
    finish_stream: Fin,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
    Fin: Fn(S) -> Fut + Send + Sync + Clone + 'static,
{
    send_over_framed_streams_with_chunk_size(
        streams,
        cipher,
        files,
        offsets,
        NATIVE_CHUNK_SIZE,
        36,
        abort_flag,
        pause_flag,
        stop_rx,
        file_done_tx,
        progress_cb,
        finish_stream,
    )
    .await
}

/// Shared trait-generic sender over N parallel framed byte streams with explicit chunk size and pool depth.
#[allow(clippy::too_many_arguments)]
pub async fn send_over_framed_streams_with_chunk_size<S, Fut, Fin>(
    streams: Vec<S>,
    cipher: Arc<SessionCipher>,
    files: &[LocalFileEntry],
    offsets: HashMap<u32, u64>,
    chunk_size: usize,
    pool_size: usize,
    abort_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    stop_rx: watch::Receiver<bool>,
    file_done_tx: mpsc::UnboundedSender<FileDoneDigest>,
    progress_cb: impl Fn(u64, u64, f64, &str) + Send + Sync + 'static,
    finish_stream: Fin,
) -> Result<(), String>
where
    S: AsyncWrite + Unpin + Send + 'static,
    Fut: std::future::Future<Output = ()> + Send + 'static,
    Fin: Fn(S) -> Fut + Send + Sync + Clone + 'static,
{
    let num_workers = streams.len().max(1);
    let streams_arc = Arc::new(StdMutex::new(
        streams.into_iter().map(Some).collect::<Vec<_>>(),
    ));

    run_pipelined_send(
        files,
        offsets,
        chunk_size,
        num_workers,
        PAYLOAD_PREFIX_LEN,
        pool_size,
        abort_flag.clone(),
        pause_flag.clone(),
        stop_rx,
        file_done_tx,
        progress_cb,
        move |wid, work_rx, pool, on_sent| {
            let stream_opt = streams_arc
                .lock()
                .unwrap()
                .get_mut(wid)
                .and_then(Option::take);
            let cipher_c = cipher.clone();
            let abort_c = abort_flag.clone();
            let pause_c = pause_flag.clone();
            let fin_fn = finish_stream.clone();
            async move {
                let mut stream =
                    stream_opt.ok_or_else(|| "Missing worker transmit stream".to_string())?;
                let sender_role = ROLE_DATA_STREAM_BASE + wid as u32;
                let mut seq: u64 = 1;
                loop {
                    wait_if_paused_async(&pause_c, &abort_c).await;
                    if abort_c.load(Ordering::Acquire) {
                        break;
                    }
                    let work = {
                        let mut rx = work_rx.lock().await;
                        rx.recv().await
                    };
                    let Some(mut item) = work else {
                        break;
                    };
                    wait_if_paused_async(&pause_c, &abort_c).await;
                    if abort_c.load(Ordering::Acquire) {
                        pool.give(item.buf);
                        break;
                    }
                    let fidx = item.file_index;
                    let (start, total) = seal_frame_in_place(
                        &cipher_c,
                        FRAME_CHUNK,
                        sender_role,
                        seq,
                        fidx,
                        item.offset,
                        &mut item.buf,
                        PAYLOAD_PREFIX_LEN,
                        item.len,
                        true,
                    )?;
                    seq += 1;
                    let write_res =
                        AsyncWriteExt::write_all(&mut stream, &item.buf[start..start + total]).await;
                    let rel = item.rel_path;
                    let len = item.len as u64;
                    pool.give(item.buf);
                    write_res.map_err(|e| format!("Stream write failed: {e}"))?;
                    on_sent(fidx, len, &rel);
                }
                let _ = AsyncWriteExt::write_all(&mut stream, &0u32.to_be_bytes()).await;
                fin_fn(stream).await;
                Ok(())
            }
        },
    )
    .await
}

/// Shared trait-generic receiver over N parallel framed byte streams (TCP v2 or QUIC).
pub fn spawn_framed_receivers<R>(
    streams: Vec<R>,
    cipher: Arc<SessionCipher>,
    handle: &ReceivePipelineHandle,
    stop_rx: watch::Receiver<bool>,
) -> Vec<tokio::task::JoinHandle<Result<(), String>>>
where
    R: AsyncRead + Unpin + Send + 'static,
{
    let mut joins = Vec::with_capacity(streams.len());
    for (stream_idx, mut reader) in streams.into_iter().enumerate() {
        let pool = handle.stream_pools[stream_idx].clone();
        let chunk_tx = handle.chunk_tx.clone();
        let cipher_c = cipher.clone();
        let mut stop_c = stop_rx.clone();
        joins.push(tokio::spawn(async move {
            let mut last_seq_by_role: HashMap<u32, u64> = HashMap::new();
            loop {
                if *stop_c.borrow() {
                    break;
                }
                let mut len_buf = [0u8; 4];
                tokio::select! {
                    _ = stop_c.changed() => break,
                    res = AsyncReadExt::read_exact(&mut reader, &mut len_buf) => {
                        if res.is_err() { break; }
                    }
                }
                let frame_len = u32::from_be_bytes(len_buf) as usize;
                if frame_len == 0 {
                    break;
                }
                if frame_len > MAX_FRAME_BYTES || frame_len < HEADER_SIZE + AEAD_TAG_SIZE {
                    return Err(format!("Invalid stream frame length: {frame_len}"));
                }
                let Some(mut buf) = pool.take_async().await else {
                    break;
                };
                if buf.len() < frame_len {
                    buf.resize(frame_len, 0);
                }
                tokio::select! {
                    _ = stop_c.changed() => {
                        pool.give(buf);
                        break;
                    }
                    res = AsyncReadExt::read_exact(&mut reader, &mut buf[..frame_len]) => {
                        if let Err(e) = res {
                            pool.give(buf);
                            return Err(format!("Stream payload read failed: {e}"));
                        }
                    }
                }
                let dec = match decrypt_frame_in_place_excluding_role(
                    &cipher_c,
                    &mut buf[..frame_len],
                    Some(&mut last_seq_by_role),
                    Some(ROLE_RESPONDER),
                ) {
                    Ok(d) => d,
                    Err(e) => {
                        pool.give(buf);
                        return Err(e);
                    }
                };
                if dec.frame_type != FRAME_CHUNK {
                    pool.give(buf);
                    continue;
                }
                if chunk_tx
                    .send(RecvChunkWork {
                        stream_idx,
                        file_index: dec.meta_a,
                        offset: dec.meta_b,
                        plain_start: dec.plain_start,
                        plain_end: dec.plain_end,
                        buf,
                    })
                    .is_err()
                {
                    break;
                }
            }
            Ok(())
        }));
    }
    joins
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::{create_ephemeral_keypair, derive_session_key};

    #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
    async fn tcp_v2_pipelined_transfer_handles_multi_file_zero_byte_and_resume() {
        let unique = format!(
            "freesend_fast_pipe_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let src_dir = root.join("src");
        let out_dir = root.join("out");
        std::fs::create_dir_all(&src_dir).unwrap();
        std::fs::create_dir_all(&out_dir).unwrap();

        let empty_path = src_dir.join("empty.txt");
        let bin_path = src_dir.join("payload.bin");
        let mut data = vec![0u8; 9 * 1024 * 1024 + 137];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(17).wrapping_add(3)) as u8;
        }
        std::fs::write(&empty_path, b"").unwrap();
        std::fs::write(&bin_path, &data).unwrap();

        // Pre-seed partial file for resume check on file index 1
        let resume_off = 3 * 1024 * 1024 + 77;
        std::fs::write(
            out_dir.join("payload.bin.freesend-part"),
            &data[..resume_off],
        )
        .unwrap();

        let files = vec![
            LocalFileEntry {
                full_path: empty_path.to_string_lossy().to_string(),
                name: "empty.txt".to_string(),
                relative_path: "empty.txt".to_string(),
                size: 0,
            },
            LocalFileEntry {
                full_path: bin_path.to_string_lossy().to_string(),
                name: "payload.bin".to_string(),
                relative_path: "payload.bin".to_string(),
                size: data.len() as u64,
            },
        ];
        let manifest: Vec<ManifestFile> = files
            .iter()
            .map(|f| ManifestFile {
                name: f.name.clone(),
                relative_path: f.relative_path.clone(),
                size: f.size,
                mime_type: "application/octet-stream".to_string(),
            })
            .collect();

        let a = create_ephemeral_keypair().unwrap();
        let b = create_ephemeral_keypair().unwrap();
        let sa = derive_session_key(a.secret, &a.public_key_b64, &b.public_key_b64, "FAST-1234").unwrap();
        let sb = derive_session_key(b.secret, &b.public_key_b64, &a.public_key_b64, "FAST-1234").unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let (stop_tx, stop_rx) = watch::channel(false);
        let (acc_tx, mut acc_rx) = mpsc::unbounded_channel();
        tokio::spawn(spawn_tcp_v2_accept_loop(
            listener,
            sa.session_id,
            acc_tx,
            stop_rx.clone(),
        ));

        let cands = vec![format!("127.0.0.1:{port}")];
        let mut stop_acc = stop_rx.clone();
        let (srv_res, cli_opt) = tokio::join!(
            accept_authenticated_tcp_v2_streams(
                &mut acc_rx,
                sa.tcp_auth_key,
                sa.session_id,
                TCP_V2_STREAMS,
                Duration::from_secs(3),
                &mut stop_acc,
            ),
            connect_tcp_v2_streams(&cands, sb.tcp_auth_key, sb.session_id, TCP_V2_STREAMS)
        );
        let srv_streams: Vec<TcpStream> = srv_res.unwrap().into_iter().map(|(_, s)| s).collect();
        let cli_streams: Vec<TcpStream> = cli_opt.unwrap().into_iter().map(|(_, s)| s).collect();

        let mut offsets = HashMap::new();
        offsets.insert(1u32, resume_off as u64);

        let abort_recv = Arc::new(AtomicBool::new(false));
        let pause_recv = Arc::new(AtomicBool::new(false));
        let recv_pipe = ReceivePipelineHandle::start(
            out_dir.clone(),
            manifest,
            offsets.clone(),
            TCP_V2_STREAMS,
            NATIVE_CHUNK_SIZE + HEADER_SIZE + AEAD_TAG_SIZE,
            abort_recv,
            pause_recv,
            |_, _, _, _| {},
        );
        let recv_joins = spawn_framed_receivers(cli_streams, sb.cipher, &recv_pipe, stop_rx.clone());

        let (done_tx, mut done_rx) = mpsc::unbounded_channel();
        let recv_done_tx = recv_pipe.file_done_tx.clone();
        let fwd_done = tokio::spawn(async move {
            while let Some(d) = done_rx.recv().await {
                let _ = recv_done_tx.send(d);
            }
        });

        let abort_send = Arc::new(AtomicBool::new(false));
        let pause_send = Arc::new(AtomicBool::new(false));
        send_over_framed_streams(
            srv_streams,
            sa.cipher,
            &files,
            offsets,
            abort_send,
            pause_send,
            stop_rx,
            done_tx,
            |_, _, _, _| {},
            |mut s| async move {
                let _ = AsyncWriteExt::shutdown(&mut s).await;
            },
        )
        .await
        .unwrap();
        fwd_done.await.unwrap();
        for j in recv_joins {
            j.await.unwrap().unwrap();
        }
        let got_total = recv_pipe.finish().await.unwrap();
        assert_eq!(got_total, data.len() as u64);
        assert_eq!(std::fs::read(out_dir.join("empty.txt")).unwrap(), b"");
        assert_eq!(std::fs::read(out_dir.join("payload.bin")).unwrap(), data);

        let _ = stop_tx.send(true);
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test]
    async fn speed_tracker_resets_after_delay_and_wait_if_paused_resumes() {
        let mut tracker = SpeedTracker::new();
        std::thread::sleep(Duration::from_millis(80));
        // Simulating prefix-hash/pause reset before real streaming resumes
        tracker.reset_window();
        std::thread::sleep(Duration::from_millis(60));
        let spd = tracker.record(1024 * 1024, true).unwrap_or(0.0);
        assert!(spd > 1_000_000.0, "expected >1 MB/s after reset, got {spd}");

        let pause = Arc::new(AtomicBool::new(true));
        let abort = Arc::new(AtomicBool::new(false));
        let p_c = pause.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(40)).await;
            p_c.store(false, Ordering::Release);
        });
        wait_if_paused_async(&pause, &abort).await;
        assert!(!pause.load(Ordering::Acquire));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn run_pipelined_send_does_not_deadlock_when_worker_errors() {
        let unique = format!(
            "freesend_worker_err_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        std::fs::create_dir_all(&root).unwrap();
        let file_path = root.join("big.bin");
        std::fs::write(&file_path, vec![0xABu8; 4 * 1024 * 1024]).unwrap();

        let files = vec![LocalFileEntry {
            full_path: file_path.to_string_lossy().to_string(),
            name: "big.bin".to_string(),
            relative_path: "big.bin".to_string(),
            size: 4 * 1024 * 1024,
        }];
        let abort = Arc::new(AtomicBool::new(false));
        let pause = Arc::new(AtomicBool::new(false));
        let (_stop_tx, stop_rx) = watch::channel(false);
        let (done_tx, _done_rx) = mpsc::unbounded_channel();

        let res = tokio::time::timeout(
            Duration::from_secs(3),
            run_pipelined_send(
                &files,
                HashMap::new(),
                256 * 1024,
                2,
                PAYLOAD_PREFIX_LEN,
                2, // small pool smaller than file chunks so reader would block if pool isn't woken
                abort,
                pause,
                stop_rx,
                done_tx,
                |_, _, _, _| {},
                |_, _, _, _| async { Err("simulated transport failure".to_string()) },
            ),
        )
        .await;

        let _ = std::fs::remove_dir_all(&root);
        let inner = res.expect("run_pipelined_send timed out / deadlocked on worker failure");
        assert!(inner.is_err());
    }
}
