use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use tauri::AppHandle;
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Mutex};
use tokio_tungstenite::{connect_async_with_config, tungstenite::Message};
use walkdir::WalkDir;

use crate::crypto::{
    create_ephemeral_keypair, decrypt_frame_excluding_role, derive_session_key, encrypt_frame,
    seal_frame_in_place, EphemeralIdentity, SessionCipher,
};
use crate::fast_pipeline::{
    accept_authenticated_tcp_v2_streams, build_tcp_candidates, connect_tcp_v2_streams,
    handle_embedded_fsend2_stream, run_pipelined_send, scan_resume_offsets,
    send_over_framed_streams, spawn_framed_receivers, wait_if_paused_async, EventSink,
    FileDoneDigest, ReceivePipelineHandle, RecvChunkWork, TcpV2RouteGuard, TcpV2Router,
    TCP_V2_STREAMS,
};
use crate::protocol::{
    derive_room_id, format_join_code, unwrap_relay_frame, wrap_relay_frame, AEAD_TAG_SIZE,
    FRAME_ACK, FRAME_CHUNK, FRAME_CONTROL, HEADER_SIZE, NATIVE_ACK_INTERVAL_CHUNKS,
    NATIVE_CHUNK_SIZE, ROLE_DATA_STREAM_BASE, ROLE_INITIATOR, ROLE_RESPONDER, WS_CHUNK_SIZE,
};
use crate::upnp::WanPortInfo;

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFileEntry {
    pub full_path: String,
    pub name: String,
    pub relative_path: String,
    pub size: u64,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct DesktopSendItem {
    pub full_path: String,
    pub relative_path: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct QuickPlace {
    pub label: String,
    pub path: String,
    pub kind: String,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryItem {
    pub name: String,
    pub path: String,
    pub is_dir: bool,
    pub size: u64,
}

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct DirectoryListing {
    pub current_path: String,
    pub parent_path: Option<String>,
    pub items: Vec<DirectoryItem>,
    pub truncated: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct ManifestFile {
    pub name: String,
    pub relative_path: String,
    pub size: u64,
    #[serde(rename = "type")]
    pub mime_type: String,
}

/// Convert an OS path into a readable string without Windows verbatim `\\?\` prefixes.
pub fn display_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    #[cfg(windows)]
    {
        if let Some(unc) = raw.strip_prefix(r"\\?\UNC\") {
            return format!(r"\\{unc}");
        }
        if let Some(stripped) = raw.strip_prefix(r"\\?\") {
            return stripped.to_string();
        }
    }
    raw.to_string()
}

fn path_dedup_key(path_str: &str) -> String {
    #[cfg(windows)]
    {
        path_str.replace('/', "\\").to_ascii_lowercase()
    }
    #[cfg(not(windows))]
    {
        path_str.to_string()
    }
}

/// Collect readable OS quick-access folders and local drive roots for the unified picker.
pub fn list_quick_places() -> Vec<QuickPlace> {
    let candidates = [
        ("Desktop", dirs::desktop_dir(), "folder"),
        ("Downloads", dirs::download_dir(), "folder"),
        ("Documents", dirs::document_dir(), "folder"),
        ("Pictures", dirs::picture_dir(), "folder"),
        ("Videos", dirs::video_dir(), "folder"),
        ("Home", dirs::home_dir(), "folder"),
    ];

    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for (label, opt_path, kind) in candidates {
        if let Some(path) = opt_path {
            if path.is_dir() {
                let path_str = display_path_string(&path);
                if seen.insert(path_dedup_key(&path_str)) {
                    out.push(QuickPlace {
                        label: label.to_string(),
                        path: path_str,
                        kind: kind.to_string(),
                    });
                }
            }
        }
    }

    #[cfg(windows)]
    {
        for letter in b'C'..=b'Z' {
            let root = format!("{}:\\", letter as char);
            let root_path = Path::new(&root);
            if std::fs::symlink_metadata(root_path)
                .map(|m| m.is_dir())
                .unwrap_or(false)
            {
                if seen.insert(path_dedup_key(&root)) {
                    out.push(QuickPlace {
                        label: format!("Drive ({}:)", letter as char),
                        path: root,
                        kind: "drive".to_string(),
                    });
                }
            }
        }
    }

    #[cfg(not(windows))]
    {
        if seen.insert("/".to_string()) {
            out.push(QuickPlace {
                label: "Computer (/)".to_string(),
                path: "/".to_string(),
                kind: "drive".to_string(),
            });
        }
    }

    out
}

/// List one directory's immediate subfolders and files (directories sorted first).
pub fn read_directory_listing(dir_path: Option<String>) -> Result<DirectoryListing, String> {
    const MAX_LISTING_ITEMS: usize = 2500;

    let target = match dir_path.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(raw) => PathBuf::from(raw),
        None => dirs::desktop_dir()
            .or_else(dirs::home_dir)
            .or_else(|| std::env::current_dir().ok())
            .ok_or_else(|| "Unable to determine a starting directory".to_string())?,
    };

    if !target.exists() {
        return Err(format!("Folder does not exist: {}", target.display()));
    }
    if !target.is_dir() {
        return Err(format!("Path is not a folder: {}", target.display()));
    }

    let resolved = std::fs::canonicalize(&target).unwrap_or(target);
    let current_path = display_path_string(&resolved);
    let parent_path = resolved.parent().map(display_path_string);

    let read_dir = std::fs::read_dir(&resolved)
        .map_err(|e| format!("Cannot open {}: {e}", current_path))?;

    let mut items = Vec::new();
    let mut truncated = false;

    for entry_res in read_dir {
        let Ok(entry) = entry_res else {
            continue;
        };
        let entry_path = entry.path();
        let name = entry.file_name().to_string_lossy().to_string();
        let Ok(ft) = entry.file_type() else {
            continue;
        };

        let (is_dir, size) = if ft.is_dir() {
            (true, 0)
        } else if ft.is_file() {
            let sz = entry.metadata().map(|m| m.len()).unwrap_or(0);
            (false, sz)
        } else if ft.is_symlink() {
            match std::fs::metadata(&entry_path) {
                Ok(m) if m.is_dir() => (true, 0),
                Ok(m) if m.is_file() => (false, m.len()),
                _ => continue,
            }
        } else {
            continue;
        };

        items.push(DirectoryItem {
            name,
            path: display_path_string(&entry_path),
            is_dir,
            size,
        });
    }

    items.sort_by(|a, b| {
        b.is_dir
            .cmp(&a.is_dir)
            .then_with(|| a.name.to_ascii_lowercase().cmp(&b.name.to_ascii_lowercase()))
            .then_with(|| a.name.cmp(&b.name))
    });

    if items.len() > MAX_LISTING_ITEMS {
        items.truncate(MAX_LISTING_ITEMS);
        truncated = true;
    }

    Ok(DirectoryListing {
        current_path,
        parent_path,
        items,
        truncated,
    })
}

pub fn collect_local_files(paths: &[String]) -> Result<Vec<LocalFileEntry>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for raw in paths {
        let path = Path::new(raw);
        let meta = std::fs::metadata(path).map_err(|e| format!("Cannot read {raw}: {e}"))?;
        if meta.is_file() {
            let full_path = display_path_string(path);
            if !seen.insert(path_dedup_key(&full_path)) {
                continue;
            }
            let name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| "file.bin".to_string());
            out.push(LocalFileEntry {
                full_path,
                name: name.clone(),
                relative_path: name,
                size: meta.len(),
            });
        } else if meta.is_dir() {
            let root_name = path
                .file_name()
                .map(|s| s.to_string_lossy().to_string())
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| "folder".to_string());
            for entry in WalkDir::new(path).into_iter().filter_map(Result::ok) {
                if entry.file_type().is_file() {
                    let full_path = display_path_string(entry.path());
                    if !seen.insert(path_dedup_key(&full_path)) {
                        continue;
                    }
                    let rel = entry
                        .path()
                        .strip_prefix(path)
                        .map_err(|e| e.to_string())?;
                    let rel_posix = rel
                        .components()
                        .filter_map(|c| match c {
                            Component::Normal(s) => Some(s.to_string_lossy().to_string()),
                            _ => None,
                        })
                        .collect::<Vec<_>>()
                        .join("/");
                    let relative_path = if rel_posix.is_empty() {
                        root_name.clone()
                    } else {
                        format!("{root_name}/{rel_posix}")
                    };
                    let size = entry.metadata().map(|m| m.len()).unwrap_or(0);
                    out.push(LocalFileEntry {
                        full_path,
                        name: entry.file_name().to_string_lossy().to_string(),
                        relative_path,
                        size,
                    });
                }
            }
        }
    }
    Ok(out)
}

fn parse_safe_rel_segments(raw: &str) -> Vec<String> {
    raw.replace('\\', "/")
        .split('/')
        .map(str::trim)
        .filter(|seg| {
            !seg.is_empty()
                && *seg != "."
                && *seg != ".."
                && !seg.chars().any(|c| c.is_control())
        })
        .map(str::to_string)
        .collect()
}

pub fn collect_local_items(items: &[DesktopSendItem]) -> Result<Vec<LocalFileEntry>, String> {
    let mut out = Vec::new();
    let mut seen = HashSet::new();
    for item in items {
        let path = Path::new(&item.full_path);
        let meta =
            std::fs::metadata(path).map_err(|e| format!("Cannot read {}: {e}", item.full_path))?;
        if !meta.is_file() {
            continue;
        }
        let full_path = display_path_string(path);
        if !seen.insert(path_dedup_key(&full_path)) {
            continue;
        }
        let name = path
            .file_name()
            .map(|s| s.to_string_lossy().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "file.bin".to_string());
        let segments = parse_safe_rel_segments(&item.relative_path);
        let relative_path = if segments.is_empty() {
            name.clone()
        } else {
            segments.join("/")
        };
        out.push(LocalFileEntry {
            full_path,
            name,
            relative_path,
            size: meta.len(),
        });
    }
    Ok(out)
}

fn is_win_reserved(seg: &str) -> bool {
    let lower = seg.to_ascii_lowercase();
    let stem = lower.split('.').next().unwrap_or("");
    matches!(
        stem,
        "con" | "prn" | "aux" | "nul"
            | "com1" | "com2" | "com3" | "com4" | "com5" | "com6" | "com7" | "com8" | "com9"
            | "lpt1" | "lpt2" | "lpt3" | "lpt4" | "lpt5" | "lpt6" | "lpt7" | "lpt8" | "lpt9"
    )
}

pub(crate) fn sanitize_output_path(out_dir: &Path, relative_path: &str) -> Result<PathBuf, String> {
    let mut rel = PathBuf::new();
    for seg in parse_safe_rel_segments(relative_path) {
        let cleaned: String = seg
            .chars()
            .map(|c| if "<>:\"|?*".contains(c) { '_' } else { c })
            .collect();
        if !cleaned.is_empty() && cleaned != "." && cleaned != ".." {
            let safe_seg = if is_win_reserved(&cleaned) {
                format!("_{cleaned}")
            } else {
                cleaned
            };
            rel.push(safe_seg);
        }
    }
    if rel.as_os_str().is_empty() {
        rel.push("download.bin");
    }
    let mut joined = out_dir.join(rel);
    if joined
        .file_name()
        .and_then(|s| s.to_str())
        .map(|s| s.ends_with(".freesend-part"))
        .unwrap_or(false)
    {
        joined.set_file_name(format!("{}.bin", joined.file_name().unwrap().to_string_lossy()));
    }
    if !joined.starts_with(out_dir) {
        return Err(format!("Blocked unsafe path: {relative_path}"));
    }
    Ok(joined)
}

fn validate_ws_url(url_str: &str) -> Result<(), String> {
    let parsed = url::Url::parse(url_str).map_err(|_| "Invalid Server URL".to_string())?;
    let scheme = parsed.scheme();
    if scheme != "ws" && scheme != "wss" {
        return Err("Server URL must start with ws:// or wss://".to_string());
    }
    if parsed.host_str().is_none() || !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Invalid WebSocket host or embedded credentials".to_string());
    }
    Ok(())
}

pub struct DesktopSessionManager {
    pub active_cancels: Mutex<Vec<oneshot::Sender<()>>>,
    pub pending_accept: Mutex<Option<oneshot::Sender<String>>>,
    pause_tx: watch::Sender<bool>,
    peer_pause_flags: Mutex<HashMap<String, (Arc<AtomicBool>, mpsc::UnboundedSender<bool>)>>,
    active_tasks: AtomicUsize,
}

impl Default for DesktopSessionManager {
    fn default() -> Self {
        let (pause_tx, _) = watch::channel(false);
        Self {
            active_cancels: Mutex::new(Vec::new()),
            pending_accept: Mutex::new(None),
            pause_tx,
            peer_pause_flags: Mutex::new(HashMap::new()),
            active_tasks: AtomicUsize::new(0),
        }
    }
}

pub struct ActiveSessionGuard {
    manager: Arc<DesktopSessionManager>,
}

impl Drop for ActiveSessionGuard {
    fn drop(&mut self) {
        self.manager.active_tasks.fetch_sub(1, Ordering::SeqCst);
    }
}

impl DesktopSessionManager {
    pub async fn register_task(self: &Arc<Self>) -> (oneshot::Receiver<()>, ActiveSessionGuard) {
        if self.active_tasks.fetch_add(1, Ordering::SeqCst) == 0 {
            let _ = self.pause_tx.send(false);
        }
        let (tx, rx) = oneshot::channel::<()>();
        self.active_cancels.lock().await.push(tx);
        (rx, ActiveSessionGuard { manager: self.clone() })
    }

    pub fn subscribe_pause(&self) -> watch::Receiver<bool> {
        self.pause_tx.subscribe()
    }

    pub async fn register_peer_pause(
        &self,
        peer_id: &str,
    ) -> (Arc<AtomicBool>, mpsc::UnboundedReceiver<bool>) {
        let flag = Arc::new(AtomicBool::new(*self.pause_tx.borrow()));
        let (tx, rx) = mpsc::unbounded_channel();
        self.peer_pause_flags
            .lock()
            .await
            .insert(peer_id.to_string(), (flag.clone(), tx));
        (flag, rx)
    }

    pub async fn remove_peer_pause(&self, peer_id: &str) {
        self.peer_pause_flags.lock().await.remove(peer_id);
    }

    pub async fn set_paused(&self, paused: bool, peer_id: Option<&str>) {
        if let Some(pid) = peer_id {
            let map = self.peer_pause_flags.lock().await;
            if let Some((flag, cmd_tx)) = map.get(pid) {
                flag.store(paused, Ordering::Release);
                let _ = cmd_tx.send(paused);
            }
            return;
        }
        let _ = self.pause_tx.send(paused);
        let map = self.peer_pause_flags.lock().await;
        for (flag, cmd_tx) in map.values() {
            flag.store(paused, Ordering::Release);
            let _ = cmd_tx.send(paused);
        }
    }

    pub async fn decline_pending(&self) {
        if let Some(tx) = self.pending_accept.lock().await.take() {
            drop(tx);
        }
    }

    pub async fn has_active_session(&self) -> bool {
        self.active_tasks.load(Ordering::SeqCst) > 0
    }

    pub async fn cancel_active(&self) {
        let _ = self.pause_tx.send(false);
        {
            let mut map = self.peer_pause_flags.lock().await;
            for (_, (flag, cmd_tx)) in map.drain() {
                flag.store(false, Ordering::Release);
                let _ = cmd_tx.send(false);
            }
        }
        let senders = {
            let mut guard = self.active_cancels.lock().await;
            std::mem::take(&mut *guard)
        };
        for tx in senders {
            let _ = tx.send(());
        }
        if let Some(tx) = self.pending_accept.lock().await.take() {
            drop(tx);
        }
    }
}

struct SendPeerState {
    id: String,
    name: String,
    identity: Option<EphemeralIdentity>,
    ident_pub_b64: String,
    cipher: Option<Arc<SessionCipher>>,
    safety_code: Option<String>,
    send_seq: Arc<Mutex<u64>>,
    last_seq_by_role: HashMap<u32, u64>,
    manifest_sent: bool,
    transferring: bool,
    route_guard: Option<TcpV2RouteGuard>,
    tcp_cancel_tx: Option<watch::Sender<bool>>,
    tcp_auth_task: Option<tokio::task::JoinHandle<Result<Vec<(u32, tokio::net::TcpStream)>, String>>>,
    stream_abort: Arc<AtomicBool>,
    stream_stop_tx: watch::Sender<bool>,
    avg_speed: Arc<std::sync::Mutex<f64>>,
    pause_flag: Arc<AtomicBool>,
    paused_ms: Arc<AtomicU64>,
    pause_started: Option<Instant>,
}

async fn cleanup_send_peer(manager: &Arc<DesktopSessionManager>, peer: &mut SendPeerState) {
    peer.pause_flag.store(false, Ordering::Release);
    peer.stream_abort.store(true, Ordering::Release);
    let _ = peer.stream_stop_tx.send(true);
    manager.remove_peer_pause(&peer.id).await;
    if let Some(ref tx) = peer.tcp_cancel_tx {
        let _ = tx.send(true);
    }
    if let Some(h) = peer.tcp_auth_task.take() {
        h.abort();
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_desktop_send(
    app: AppHandle,
    manager: Arc<DesktopSessionManager>,
    server_url: String,
    join_code: String,
    device_name: String,
    files: Vec<LocalFileEntry>,
    text: Option<String>,
    multi_recipient: bool,
    force_relay: bool,
    embedded_port: Option<u16>,
    wan_info: Option<WanPortInfo>,
    tcp_router: TcpV2Router,
    iroh_ticket_rx: watch::Receiver<Option<String>>,
) -> Result<(), String> {
    run_desktop_send_with_sink(
        EventSink::from_app(app),
        manager,
        server_url,
        join_code,
        device_name,
        files,
        text,
        multi_recipient,
        force_relay,
        embedded_port,
        wan_info,
        tcp_router,
        iroh_ticket_rx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_desktop_send_with_sink(
    sink: EventSink,
    manager: Arc<DesktopSessionManager>,
    server_url: String,
    join_code: String,
    device_name: String,
    files: Vec<LocalFileEntry>,
    text: Option<String>,
    multi_recipient: bool,
    force_relay: bool,
    embedded_port: Option<u16>,
    wan_info: Option<WanPortInfo>,
    tcp_router: TcpV2Router,
    mut iroh_ticket_rx: watch::Receiver<Option<String>>,
) -> Result<(), String> {
    validate_ws_url(&server_url)?;
    let (mut cancel_rx, _session_guard) = manager.register_task().await;

    let room_id = derive_room_id(&join_code)?;
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();

    let (ws_stream, _) = connect_async_with_config(&server_url, None, true)
        .await
        .map_err(|e| {
            format!(
                "WebSocket connect failed ({server_url}): {e}. Ensure the FreeSend server/app is running and reachable on the network."
            )
        })?;
    let (ws_write_raw, mut ws_read) = ws_stream.split();
    let (ws_tx, mut ws_rx) = mpsc::channel::<Message>(64);

    let writer_task = tokio::spawn(async move {
        let mut ws_write = ws_write_raw;
        while let Some(msg) = ws_rx.recv().await {
            if ws_write.send(msg).await.is_err() {
                break;
            }
        }
    });

    let (stop_tx, stop_rx) = watch::channel(false);

    // Ephemeral TCP v2 listener sharing the embedded port's FSEND2 router
    let tcp_v2_endpoints = if force_relay {
        Vec::new()
    } else {
        let eph_listener = TcpListener::bind("0.0.0.0:0").await.ok();
        let eph_port = eph_listener
            .as_ref()
            .and_then(|l| l.local_addr().ok())
            .map(|a| a.port());
        if let Some(listener) = eph_listener {
            let router_c = tcp_router.clone();
            let mut eph_stop_rx = stop_rx.clone();
            tokio::spawn(async move {
                loop {
                    tokio::select! {
                        _ = eph_stop_rx.changed() => break,
                        res = listener.accept() => {
                            let Ok((sock, _)) = res else { break; };
                            let r = router_c.clone();
                            tokio::spawn(async move {
                                handle_embedded_fsend2_stream(sock, &r).await;
                            });
                        }
                    }
                }
            });
        }
        build_tcp_candidates(eph_port, embedded_port, wan_info.as_ref())
    };

    let join_msg = serde_json::json!({
        "type": "join",
        "roomId": room_id,
        "multiRecipient": multi_recipient,
        "maxPeers": if multi_recipient { 25 } else { 2 },
        "clientInfo": {
            "deviceName": device_name,
            "role": "sender",
            "supportsWebRTC": false,
            "isDesktop": true
        }
    });
    let _ = ws_tx.send(Message::Text(join_msg.to_string().into())).await;

    let mut peers: HashMap<String, SendPeerState> = HashMap::new();
    let files_arc = Arc::new(files);
    let abort_flag = Arc::new(AtomicBool::new(false));
    let (local_pause_tx, mut local_pause_rx) = mpsc::unbounded_channel::<(String, bool)>();
    let mut watch_iroh_ticket = !force_relay && iroh_ticket_rx.borrow().is_none();

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                abort_flag.store(true, Ordering::Release);
                let _ = stop_tx.send(true);
                for peer in peers.values_mut() {
                    cleanup_send_peer(&manager, peer).await;
                    if let Some(cipher) = &peer.cipher {
                        let mut seq_guard = peer.send_seq.lock().await;
                        let seq = *seq_guard;
                        *seq_guard += 1;
                        drop(seq_guard);
                        if let Ok(enc) = encrypt_frame(
                            cipher,
                            FRAME_CONTROL,
                            ROLE_INITIATOR,
                            seq,
                            0,
                            0,
                            br#"{"kind":"cancel"}"#,
                        ) {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_tx.send(Message::Binary(wrap_relay_frame(Some(&peer.id), &enc))),
                            )
                            .await;
                        }
                    }
                }
                break;
            }
            changed = iroh_ticket_rx.changed(), if watch_iroh_ticket => {
                match changed {
                    Ok(()) => {
                        let maybe_ticket = iroh_ticket_rx.borrow().clone();
                        if let Some(ticket) = maybe_ticket {
                            watch_iroh_ticket = false;
                            for peer in peers.values() {
                                if !peer.transferring {
                                    let ke = serde_json::json!({
                                        "type": "key-exchange",
                                        "to": peer.id,
                                        "publicKeyBase64": peer.ident_pub_b64,
                                        "capabilities": {
                                            "deviceName": device_name,
                                            "role": "sender",
                                            "supportsWebRTC": false,
                                            "isDesktop": true,
                                            "tcpV2Endpoints": tcp_v2_endpoints,
                                            "irohTicket": ticket,
                                        },
                                    });
                                    let _ = tokio::time::timeout(
                                        Duration::from_secs(2),
                                        ws_tx.send(Message::Text(ke.to_string().into())),
                                    )
                                    .await;
                                }
                            }
                        }
                    }
                    Err(_) => {
                        watch_iroh_ticket = false;
                    }
                }
            }
            Some((pid, paused)) = local_pause_rx.recv() => {
                if let Some(peer) = peers.get_mut(&pid) {
                    peer.pause_flag.store(paused, Ordering::Release);
                    if peer.transferring {
                        if paused {
                            if peer.pause_started.is_none() {
                                peer.pause_started = Some(Instant::now());
                            }
                        } else if let Some(ps) = peer.pause_started.take() {
                            peer.paused_ms.fetch_add(ps.elapsed().as_millis() as u64, Ordering::Relaxed);
                        }
                    }
                    if let Some(cipher) = &peer.cipher {
                        let seq = {
                            let mut sg = peer.send_seq.lock().await;
                            let v = *sg;
                            *sg += 1;
                            v
                        };
                        let ctrl_msg = if paused {
                            br#"{"kind":"pause"}"#.as_slice()
                        } else {
                            br#"{"kind":"resume"}"#.as_slice()
                        };
                        if let Ok(enc) = encrypt_frame(cipher, FRAME_CONTROL, ROLE_INITIATOR, seq, 0, 0, ctrl_msg) {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                ws_tx.send(Message::Binary(wrap_relay_frame(Some(&peer.id), &enc))),
                            )
                            .await;
                        }
                    }
                    sink.emit("freesend://send-event", serde_json::json!({
                        "kind": "peer-paused",
                        "peerId": peer.id,
                        "paused": paused,
                    }));
                }
            }
            maybe_msg = ws_read.next() => {
                let Some(Ok(msg)) = maybe_msg else { break; };
                match msg {
                    Message::Text(txt) => {
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else { continue; };
                        let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if msg_type == "joined" {
                            if let Some(arr) = val.get("peers").and_then(|v| v.as_array()) {
                                let iroh_ticket = iroh_ticket_rx.borrow().clone();
                                for p in arr {
                                    if let Some(pid) = p.get("peerId").and_then(|v| v.as_str()) {
                                        let role = p.pointer("/clientInfo/role").and_then(|v| v.as_str()).unwrap_or("");
                                        if role != "sender" {
                                            init_send_peer(
                                                &mut peers,
                                                pid,
                                                "Remote Peer",
                                                &ws_tx,
                                                &device_name,
                                                &tcp_v2_endpoints,
                                                iroh_ticket.as_deref(),
                                                &manager,
                                                &local_pause_tx,
                                            )
                                            .await;
                                        }
                                    }
                                }
                            }
                        } else if msg_type == "peer-joined" {
                            if let Some(pid) = val.get("peerId").and_then(|v| v.as_str()) {
                                let role = val.pointer("/clientInfo/role").and_then(|v| v.as_str()).unwrap_or("");
                                if role != "sender" {
                                    let pname = val.pointer("/clientInfo/deviceName").and_then(|v| v.as_str()).unwrap_or("Remote Peer");
                                    let iroh_ticket = iroh_ticket_rx.borrow().clone();
                                    init_send_peer(
                                        &mut peers,
                                        pid,
                                        pname,
                                        &ws_tx,
                                        &device_name,
                                        &tcp_v2_endpoints,
                                        iroh_ticket.as_deref(),
                                        &manager,
                                        &local_pause_tx,
                                    )
                                    .await;
                                }
                            }
                        } else if msg_type == "key-exchange" {
                            let Some(from_id) = val.get("from").and_then(|v| v.as_str()) else { continue; };
                            let role = val.pointer("/capabilities/role").and_then(|v| v.as_str()).unwrap_or("");
                            if role == "sender" { continue; }
                            let pname = val.pointer("/capabilities/deviceName").and_then(|v| v.as_str()).unwrap_or("Remote Peer");
                            let iroh_ticket = iroh_ticket_rx.borrow().clone();
                            init_send_peer(
                                &mut peers,
                                from_id,
                                pname,
                                &ws_tx,
                                &device_name,
                                &tcp_v2_endpoints,
                                iroh_ticket.as_deref(),
                                &manager,
                                &local_pause_tx,
                            )
                            .await;
                            let Some(remote_pub) = val.get("publicKeyBase64").and_then(|v| v.as_str()) else { continue; };

                            if let Some(peer) = peers.get_mut(from_id) {
                                peer.name = pname.to_string();
                                if peer.cipher.is_none() {
                                    if let Some(ident) = peer.identity.take() {
                                        let derived = derive_session_key(
                                            ident.secret,
                                            &ident.public_key_b64,
                                            remote_pub,
                                            &join_code,
                                        )?;
                                        let auth_key = derived.tcp_auth_key;
                                        let sid = derived.session_id;
                                        let (tcp_tx, mut tcp_rx) = mpsc::unbounded_channel();
                                        let guard = tcp_router.register(sid, tcp_tx);
                                        let (tcp_cancel_tx, mut tcp_cancel_rx) = watch::channel(false);
                                        let auth_task = tokio::spawn(async move {
                                            accept_authenticated_tcp_v2_streams(
                                                &mut tcp_rx,
                                                auth_key,
                                                sid,
                                                TCP_V2_STREAMS,
                                                Duration::from_secs(3600),
                                                &mut tcp_cancel_rx,
                                            )
                                            .await
                                        });
                                        peer.route_guard = Some(guard);
                                        peer.tcp_cancel_tx = Some(tcp_cancel_tx);
                                        peer.tcp_auth_task = Some(auth_task);
                                        peer.cipher = Some(derived.cipher);
                                        peer.safety_code = Some(derived.safety_code.clone());
                                        sink.emit("freesend://send-event", serde_json::json!({
                                            "kind": "peer-ready",
                                            "peerId": peer.id,
                                            "peerName": peer.name,
                                            "safetyCode": derived.safety_code,
                                            "transport": "relay"
                                        }));
                                    }
                                }
                                if !peer.manifest_sent {
                                    if let Some(cipher) = &peer.cipher {
                                        peer.manifest_sent = true;
                                        let manifest: Vec<ManifestFile> = files_arc.iter().map(|f| ManifestFile {
                                            name: f.name.clone(),
                                            relative_path: f.relative_path.clone(),
                                            size: f.size,
                                            mime_type: "application/octet-stream".to_string(),
                                        }).collect();
                                        let ctrl = serde_json::json!({
                                            "kind": "manifest",
                                            "files": manifest,
                                            "text": text,
                                        });
                                        let mut seq_guard = peer.send_seq.lock().await;
                                        let seq = *seq_guard;
                                        *seq_guard += 1;
                                        drop(seq_guard);
                                        let enc = encrypt_frame(cipher, FRAME_CONTROL, ROLE_INITIATOR, seq, 0, 0, ctrl.to_string().as_bytes())?;
                                        let _ = ws_tx.send(Message::Binary(wrap_relay_frame(Some(&peer.id), &enc))).await;
                                    }
                                }
                            }
                        } else if msg_type == "error" || msg_type == "room-closed" {
                            let err_msg = val
                                .get("message")
                                .or_else(|| val.get("reason"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("Signaling room closed");
                            sink.emit("freesend://send-event", serde_json::json!({
                                "kind": "error",
                                "message": err_msg
                            }));
                            break;
                        } else if msg_type == "peer-left" {
                            if let Some(pid) = val.get("peerId").and_then(|v| v.as_str()) {
                                if let Some(mut peer) = peers.remove(pid) {
                                    cleanup_send_peer(&manager, &mut peer).await;
                                } else {
                                    manager.remove_peer_pause(pid).await;
                                }
                                sink.emit("freesend://send-event", serde_json::json!({
                                    "kind": "peer-left",
                                    "peerId": pid
                                }));
                            }
                        }
                    }
                    Message::Binary(bin) => {
                        let Ok((_, peer_id, frame)) = unwrap_relay_frame(&bin) else { continue; };
                        let Some(peer) = peers.get_mut(&peer_id) else { continue; };
                        let Some(cipher) = peer.cipher.clone() else { continue; };
                        let Ok(dec) = decrypt_frame_excluding_role(
                            &cipher,
                            frame,
                            Some(&mut peer.last_seq_by_role),
                            Some(ROLE_INITIATOR),
                        ) else { continue; };
                        if dec.frame_type == FRAME_ACK {
                            // Keep-alive compatibility for Web/CLI ACK frames
                            continue;
                        } else if dec.frame_type == FRAME_CONTROL {
                            let Ok(ctrl) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else { continue; };
                            let kind = ctrl.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                            if kind == "pause" || kind == "resume" {
                                let paused = kind == "pause";
                                peer.pause_flag.store(paused, Ordering::Release);
                                if peer.transferring {
                                    if paused {
                                        if peer.pause_started.is_none() {
                                            peer.pause_started = Some(Instant::now());
                                        }
                                    } else if let Some(ps) = peer.pause_started.take() {
                                        peer.paused_ms.fetch_add(ps.elapsed().as_millis() as u64, Ordering::Relaxed);
                                    }
                                }
                                sink.emit("freesend://send-event", serde_json::json!({
                                    "kind": "peer-paused",
                                    "peerId": peer.id,
                                    "paused": paused,
                                }));
                            } else if kind == "accept" && !peer.transferring {
                                peer.transferring = true;
                                peer.paused_ms.store(0, Ordering::Release);
                                peer.pause_started = if peer.pause_flag.load(Ordering::Acquire) {
                                    Some(Instant::now())
                                } else {
                                    None
                                };
                                let offsets: HashMap<u32, u64> = ctrl
                                    .get("offsets")
                                    .and_then(|v| v.as_object())
                                    .map(|obj| {
                                        obj.iter()
                                            .filter_map(|(k, v)| Some((k.parse::<u32>().ok()?, v.as_u64()?)))
                                            .collect()
                                    })
                                    .unwrap_or_default();
                                let transport_req = ctrl
                                    .get("transport")
                                    .and_then(|v| v.as_str())
                                    .unwrap_or("relay")
                                    .to_string();

                                let task_sink = sink.clone();
                                let task_files = files_arc.clone();
                                let task_ws = ws_tx.clone();
                                let task_peer_id = peer.id.clone();
                                let task_peer_name = peer.name.clone();
                                let task_seq = peer.send_seq.clone();
                                let task_stop = peer.stream_stop_tx.subscribe();
                                let task_abort = peer.stream_abort.clone();
                                let task_pause = peer.pause_flag.clone();
                                let task_paused_ms = peer.paused_ms.clone();
                                let task_avg_speed = peer.avg_speed.clone();
                                let tcp_task_opt = peer.tcp_auth_task.take();
                                let tcp_cancel_opt = peer.tcp_cancel_tx.take();
                                let route_guard_opt = peer.route_guard.take();

                                tokio::spawn(async move {
                                    let _guard_keep = route_guard_opt;
                                    let resumed_bytes: u64 = task_files
                                        .iter()
                                        .enumerate()
                                        .map(|(i, f)| offsets.get(&(i as u32)).copied().unwrap_or(0).min(f.size))
                                        .sum();
                                    let expected_newly_sent = total_bytes.saturating_sub(resumed_bytes);

                                    let (done_tx, mut done_rx) = mpsc::unbounded_channel::<FileDoneDigest>();
                                    let fwd_ws = task_ws.clone();
                                    let fwd_pid = task_peer_id.clone();
                                    let fwd_cipher = cipher.clone();
                                    let fwd_seq = task_seq.clone();
                                    let fwd_handle = tokio::spawn(async move {
                                        while let Some(d) = done_rx.recv().await {
                                            let done_ctrl = serde_json::json!({
                                                "kind": "file-done",
                                                "fileIndex": d.file_index,
                                                "sha256": d.sha256
                                            });
                                            let seq = {
                                                let mut sg = fwd_seq.lock().await;
                                                let v = *sg;
                                                *sg += 1;
                                                v
                                            };
                                            if let Ok(enc) = encrypt_frame(
                                                &fwd_cipher,
                                                FRAME_CONTROL,
                                                ROLE_INITIATOR,
                                                seq,
                                                0,
                                                0,
                                                done_ctrl.to_string().as_bytes(),
                                            ) {
                                                let _ = fwd_ws
                                                    .send(Message::Binary(wrap_relay_frame(Some(&fwd_pid), &enc)))
                                                    .await;
                                            }
                                        }
                                    });

                                    let prog_sink = task_sink.clone();
                                    let prog_pid = task_peer_id.clone();
                                    let prog_pname = task_peer_name.clone();
                                    let prog_cb = move |sent: u64, total: u64, speed: f64, rel_path: &str| {
                                        prog_sink.emit(
                                            "freesend://send-event",
                                            serde_json::json!({
                                                "kind": "progress",
                                                "peerId": prog_pid,
                                                "peerName": prog_pname,
                                                "sentBytes": sent,
                                                "totalBytes": total,
                                                "speed": speed,
                                                "file": rel_path,
                                            }),
                                        );
                                    };

                                    let xfer_started = Instant::now();
                                    let send_res = if transport_req == "tcp-v2" {
                                        task_sink.emit(
                                            "freesend://send-event",
                                            serde_json::json!({
                                                "kind": "transport-update",
                                                "peerId": task_peer_id,
                                                "transport": "Direct 4x TCP P2P",
                                            }),
                                        );
                                        match tcp_task_opt {
                                            Some(h) => match tokio::time::timeout(Duration::from_secs(6), h).await {
                                                Ok(Ok(Ok(pairs))) => {
                                                    let write_halves: Vec<_> =
                                                        pairs.into_iter().map(|(_, s)| s.into_split().1).collect();
                                                    send_over_framed_streams(
                                                        write_halves,
                                                        cipher.clone(),
                                                        &task_files,
                                                        offsets,
                                                        task_abort.clone(),
                                                        task_pause.clone(),
                                                        task_stop.clone(),
                                                        done_tx,
                                                        prog_cb,
                                                        |mut w| async move {
                                                            let _ = tokio::io::AsyncWriteExt::shutdown(&mut w).await;
                                                        },
                                                    )
                                                    .await
                                                }
                                                Ok(Ok(Err(e))) => Err(e),
                                                Ok(Err(e)) => Err(format!("TCP accept panicked: {e}")),
                                                Err(_) => Err("Timed out awaiting direct TCP streams".to_string()),
                                            },
                                            None => Err("Missing direct TCP acceptor".to_string()),
                                        }
                                    } else {
                                        if let Some(ref tx) = tcp_cancel_opt {
                                            let _ = tx.send(true);
                                        }
                                        if let Some(h) = tcp_task_opt {
                                            h.abort();
                                        }
                                        stream_files_ws_pipelined(
                                            &task_ws,
                                            &task_peer_id,
                                            cipher.clone(),
                                            &task_files,
                                            offsets,
                                            task_abort.clone(),
                                            task_pause.clone(),
                                            task_stop.clone(),
                                            done_tx,
                                            prog_cb,
                                        )
                                        .await
                                    };

                                    let _ = fwd_handle.await;
                                    let paused_dur = Duration::from_millis(task_paused_ms.load(Ordering::Relaxed));
                                    let elapsed = xfer_started
                                        .elapsed()
                                        .saturating_sub(paused_dur)
                                        .as_secs_f64()
                                        .max(0.01);
                                    *task_avg_speed.lock().unwrap() = (expected_newly_sent as f64) / elapsed;

                                    if send_res.is_ok() && !*task_stop.borrow() && !task_abort.load(Ordering::Acquire) {
                                        let seq = {
                                            let mut sg = task_seq.lock().await;
                                            let v = *sg;
                                            *sg += 1;
                                            v
                                        };
                                        let end_ctrl = serde_json::json!({ "kind": "transfer-complete" });
                                        if let Ok(enc) = encrypt_frame(
                                            &cipher,
                                            FRAME_CONTROL,
                                            ROLE_INITIATOR,
                                            seq,
                                            0,
                                            0,
                                            end_ctrl.to_string().as_bytes(),
                                        ) {
                                            let _ = task_ws
                                                .send(Message::Binary(wrap_relay_frame(Some(&task_peer_id), &enc)))
                                                .await;
                                        }
                                    }
                                });
                            } else if kind == "cancel" || kind == "decline" {
                                if let Some(mut removed) = peers.remove(&peer_id) {
                                    cleanup_send_peer(&manager, &mut removed).await;
                                } else {
                                    manager.remove_peer_pause(&peer_id).await;
                                }
                                sink.emit("freesend://send-event", serde_json::json!({
                                    "kind": "peer-left",
                                    "peerId": peer_id
                                }));
                            } else if kind == "transfer-ack" {
                                let avg_speed = *peer.avg_speed.lock().unwrap();
                                sink.emit("freesend://send-event", serde_json::json!({
                                    "kind": "peer-complete",
                                    "peerId": peer.id,
                                    "peerName": peer.name,
                                    "totalBytes": total_bytes,
                                    "avgSpeed": avg_speed,
                                }));
                            }
                        }
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    abort_flag.store(true, Ordering::Release);
    let _ = stop_tx.send(true);
    for (_pid, mut peer) in peers.drain() {
        cleanup_send_peer(&manager, &mut peer).await;
    }
    let _ = tokio::time::sleep(Duration::from_millis(60)).await;
    drop(ws_tx);
    writer_task.abort();
    Ok(())
}

async fn init_send_peer(
    peers: &mut HashMap<String, SendPeerState>,
    peer_id: &str,
    peer_name: &str,
    ws_tx: &mpsc::Sender<Message>,
    device_name: &str,
    tcp_v2_endpoints: &[String],
    iroh_ticket: Option<&str>,
    manager: &Arc<DesktopSessionManager>,
    local_pause_tx: &mpsc::UnboundedSender<(String, bool)>,
) {
    if peers.contains_key(peer_id) {
        return;
    }
    let Ok(ident) = create_ephemeral_keypair() else { return; };
    let (pause_flag, mut pause_cmd_rx) = manager.register_peer_pause(peer_id).await;
    let fwd_tx = local_pause_tx.clone();
    let pid_owned = peer_id.to_string();
    tokio::spawn(async move {
        while let Some(paused) = pause_cmd_rx.recv().await {
            if fwd_tx.send((pid_owned.clone(), paused)).is_err() {
                break;
            }
        }
    });
    let mut caps = serde_json::json!({
        "deviceName": device_name,
        "role": "sender",
        "supportsWebRTC": false,
        "isDesktop": true,
        "tcpV2Endpoints": tcp_v2_endpoints,
    });
    if let Some(t) = iroh_ticket {
        caps["irohTicket"] = serde_json::Value::String(t.to_string());
    }
    let pub_b64 = ident.public_key_b64.clone();
    let (stream_stop_tx, _) = watch::channel(false);
    let msg = serde_json::json!({
        "type": "key-exchange",
        "to": peer_id,
        "publicKeyBase64": pub_b64,
        "capabilities": caps,
    });
    let _ = ws_tx.send(Message::Text(msg.to_string().into())).await;
    peers.insert(
        peer_id.to_string(),
        SendPeerState {
            id: peer_id.to_string(),
            name: peer_name.to_string(),
            identity: Some(ident),
            ident_pub_b64: pub_b64,
            cipher: None,
            safety_code: None,
            send_seq: Arc::new(Mutex::new(1)),
            last_seq_by_role: HashMap::new(),
            manifest_sent: false,
            transferring: false,
            route_guard: None,
            tcp_cancel_tx: None,
            tcp_auth_task: None,
            stream_abort: Arc::new(AtomicBool::new(false)),
            stream_stop_tx,
            avg_speed: Arc::new(std::sync::Mutex::new(0.0)),
            pause_flag,
            paused_ms: Arc::new(AtomicU64::new(0)),
            pause_started: None,
        },
    );
}

#[allow(clippy::too_many_arguments)]
async fn stream_files_ws_pipelined(
    ws_tx: &mpsc::Sender<Message>,
    peer_id: &str,
    cipher: Arc<SessionCipher>,
    files: &[LocalFileEntry],
    offsets: HashMap<u32, u64>,
    abort_flag: Arc<AtomicBool>,
    pause_flag: Arc<AtomicBool>,
    stop_rx: watch::Receiver<bool>,
    file_done_tx: mpsc::UnboundedSender<FileDoneDigest>,
    progress_cb: impl Fn(u64, u64, f64, &str) + Send + Sync + 'static,
) -> Result<(), String> {
    let mut relay_hdr = [0u8; 9];
    if let Ok(raw_id) = hex::decode(peer_id) {
        if raw_id.len() == 8 {
            relay_hdr[0] = 0x01;
            relay_hdr[1..9].copy_from_slice(&raw_id);
        }
    }
    let prefix_bytes = 9 + HEADER_SIZE;
    let ws_tx_c = ws_tx.clone();
    let cipher_c = cipher;
    let abort_c = abort_flag.clone();
    let pause_c = pause_flag.clone();

    run_pipelined_send(
        files,
        offsets,
        WS_CHUNK_SIZE,
        1,
        prefix_bytes,
        12,
        abort_flag,
        pause_flag,
        stop_rx,
        file_done_tx,
        progress_cb,
        move |_wid, work_rx, pool, on_sent| {
            let tx = ws_tx_c.clone();
            let c = cipher_c.clone();
            let ab = abort_c.clone();
            let pf = pause_c.clone();
            async move {
                let mut seq: u64 = 1;
                loop {
                    let work = {
                        let mut rx = work_rx.lock().await;
                        rx.recv().await
                    };
                    let Some(mut item) = work else {
                        break;
                    };
                    wait_if_paused_async(&pf, &ab).await;
                    if ab.load(Ordering::Acquire) {
                        pool.give(item.buf);
                        break;
                    }
                    let fidx = item.file_index;
                    let (_start, frame_len) = seal_frame_in_place(
                        &c,
                        FRAME_CHUNK,
                        ROLE_DATA_STREAM_BASE,
                        seq,
                        fidx,
                        item.offset,
                        &mut item.buf,
                        prefix_bytes,
                        item.len,
                        false,
                    )?;
                    seq += 1;
                    item.buf[0..9].copy_from_slice(&relay_hdr);
                    let pkt = item.buf[0..9 + frame_len].to_vec();
                    let rel = item.rel_path;
                    let len = item.len as u64;
                    pool.give(item.buf);
                    tokio::time::timeout(Duration::from_secs(30), tx.send(Message::Binary(pkt)))
                        .await
                        .map_err(|_| "Relay timed out".to_string())?
                        .map_err(|_| "Relay closed".to_string())?;
                    on_sent(fidx, len, &rel);
                }
                Ok(())
            }
        },
    )
    .await
}

fn is_loopback_ws_url(url_str: &str) -> bool {
    url::Url::parse(url_str)
        .ok()
        .and_then(|u| {
            u.host_str()
                .map(|h| matches!(h, "127.0.0.1" | "localhost" | "::1" | "[::1]"))
        })
        .unwrap_or(false)
}

async fn discover_lan_sender_ws_url(room_id: &str) -> Option<String> {
    let sock = UdpSocket::bind("0.0.0.0:0").await.ok()?;
    sock.set_broadcast(true).ok()?;
    let query = format!("FREESEND_FIND:{room_id}");
    let target = ("255.255.255.255", crate::embedded_server::LAN_DISCOVERY_PORT);
    let _ = sock.send_to(query.as_bytes(), target).await;

    let mut buf = [0u8; 128];
    let deadline = tokio::time::Instant::now() + Duration::from_millis(400);
    loop {
        let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
        if remaining.is_zero() {
            return None;
        }
        let Ok(Ok((n, peer_addr))) = tokio::time::timeout(remaining, sock.recv_from(&mut buf)).await else {
            return None;
        };
        let Ok(msg) = std::str::from_utf8(&buf[..n]) else {
            continue;
        };
        if let Some(port_str) = msg.trim().strip_prefix("FREESEND_HERE:") {
            if let Ok(port) = port_str.parse::<u16>() {
                if port > 0 {
                    return Some(format!("ws://{}:{port}/ws", peer_addr.ip()));
                }
            }
        }
    }
}

pub async fn run_desktop_receive(
    app: AppHandle,
    manager: Arc<DesktopSessionManager>,
    server_url: String,
    candidate_urls: Vec<String>,
    code_or_url: String,
    default_out_dir: String,
    device_name: String,
) -> Result<(), String> {
    run_desktop_receive_with_sink(
        EventSink::from_app(app),
        manager,
        server_url,
        candidate_urls,
        code_or_url,
        default_out_dir,
        device_name,
    )
    .await
}

pub(crate) async fn run_desktop_receive_with_sink(
    sink: EventSink,
    manager: Arc<DesktopSessionManager>,
    server_url: String,
    candidate_urls: Vec<String>,
    code_or_url: String,
    default_out_dir: String,
    device_name: String,
) -> Result<(), String> {
    validate_ws_url(&server_url)?;
    for extra in &candidate_urls {
        validate_ws_url(extra)?;
    }
    let (mut cancel_rx, _session_guard) = manager.register_task().await;

    let join_code = format_join_code(&code_or_url);
    let room_id = derive_room_id(&join_code)?;

    let mut urls_to_try: Vec<String> = Vec::new();
    for u in candidate_urls {
        if !urls_to_try.contains(&u) {
            urls_to_try.push(u);
        }
    }
    if urls_to_try.is_empty() && is_loopback_ws_url(&server_url) {
        if let Some(found) = discover_lan_sender_ws_url(&room_id).await {
            urls_to_try.push(found);
        }
    }
    if !urls_to_try.contains(&server_url) {
        urls_to_try.push(server_url.clone());
    }

    let mut connected_ws = None;
    let mut connected_url = String::new();
    let mut last_err = String::new();
    for (idx, candidate) in urls_to_try.iter().enumerate() {
        let timeout_ms = if idx + 1 < urls_to_try.len() { 1800 } else { 8000 };
        match tokio::time::timeout(
            Duration::from_millis(timeout_ms),
            connect_async_with_config(candidate.as_str(), None, true),
        )
        .await
        {
            Ok(Ok((ws_stream, _))) => {
                connected_ws = Some(ws_stream);
                connected_url = candidate.clone();
                break;
            }
            Ok(Err(e)) => {
                last_err = format!("WebSocket connect failed ({candidate}): {e}");
            }
            Err(_) => {
                last_err = format!("Timed out connecting to {candidate}");
            }
        }
    }

    let ws_stream = connected_ws.ok_or_else(|| {
        format!(
            "{last_err}. Check that the sender's FreeSend app is open, port forwarding/UPnP & Windows Firewall allow inbound traffic, or use a shared relay URL."
        )
    })?;
    let (mut ws_write, mut ws_read) = ws_stream.split();

    let join_msg = serde_json::json!({
        "type": "join",
        "roomId": room_id,
        "clientInfo": {
            "deviceName": device_name,
            "role": "receiver",
            "supportsWebRTC": false,
            "isDesktop": true
        }
    });
    ws_write
        .send(Message::Text(join_msg.to_string().into()))
        .await
        .map_err(|e| e.to_string())?;

    let mut identity = Some(create_ephemeral_keypair()?);
    let mut sent_key = false;
    let mut sender_peer_id: Option<String> = None;
    let mut cipher: Option<Arc<SessionCipher>> = None;
    let mut tcp_auth_key: Option<[u8; 32]> = None;
    let mut tcp_session_id: Option<[u8; 16]> = None;
    let mut peer_tcp_v2_endpoints: Vec<String> = Vec::new();
    let mut peer_iroh_ticket: Option<String> = None;

    let mut send_seq: u64 = 1;
    let mut last_seq_by_role: HashMap<u32, u64> = HashMap::new();

    let mut out_dir = PathBuf::from(&default_out_dir);
    let mut recv_pipe_opt: Option<ReceivePipelineHandle> = None;
    let mut tcp_recv_joins: Vec<tokio::task::JoinHandle<Result<(), String>>> = Vec::new();
    let (recv_stop_tx, recv_stop_rx) = watch::channel(false);
    let recv_abort_flag = Arc::new(AtomicBool::new(false));
    let mut pause_rx = manager.subscribe_pause();
    let recv_pause_flag = Arc::new(AtomicBool::new(*pause_rx.borrow_and_update()));
    let mut pause_started: Option<Instant> = None;
    let mut paused_duration = Duration::ZERO;
    let mut file_received_ws: HashMap<u32, u64> = HashMap::new();
    let mut chunks_since_ack: HashMap<u32, usize> = HashMap::new();
    let mut transfer_started = Instant::now();
    let mut resumed_bytes_total: u64 = 0;

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                let _ = recv_stop_tx.send(true);
                if let Some(ref rp) = recv_pipe_opt {
                    rp.abort();
                }
                if let Some(ref c) = cipher {
                    if let Ok(enc) = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                        let _ = tokio::time::timeout(
                            Duration::from_millis(250),
                            ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))),
                        ).await;
                    }
                }
                sink.emit("freesend://recv-event", serde_json::json!({
                    "kind": "cancelled",
                    "message": "Transfer cancelled"
                }));
                break;
            }
            Ok(()) = pause_rx.changed() => {
                let paused = *pause_rx.borrow_and_update();
                recv_pause_flag.store(paused, Ordering::Release);
                if paused {
                    if pause_started.is_none() {
                        pause_started = Some(Instant::now());
                    }
                } else if let Some(ps) = pause_started.take() {
                    paused_duration += ps.elapsed();
                }
                if let Some(ref c) = cipher {
                    let ctrl_msg = if paused {
                        br#"{"kind":"pause"}"#.as_slice()
                    } else {
                        br#"{"kind":"resume"}"#.as_slice()
                    };
                    if let Ok(enc) = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ctrl_msg) {
                        send_seq += 1;
                        let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                    }
                }
                sink.emit("freesend://recv-event", serde_json::json!({
                    "kind": "paused",
                    "paused": paused,
                }));
            }
            maybe_msg = ws_read.next() => {
                let Some(Ok(msg)) = maybe_msg else {
                    let _ = recv_stop_tx.send(true);
                    if let Some(ref rp) = recv_pipe_opt {
                        rp.abort();
                    }
                    sink.emit("freesend://recv-event", serde_json::json!({
                        "kind": "cancelled",
                        "message": "Sender disconnected"
                    }));
                    break;
                };
                match msg {
                    Message::Text(txt) => {
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else { continue; };
                        let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if msg_type == "room-full" {
                            sink.emit("freesend://recv-event", serde_json::json!({ "kind": "error", "message": "Room is full" }));
                            break;
                        } else if msg_type == "error" || msg_type == "room-closed" {
                            let err_msg = val
                                .get("message")
                                .or_else(|| val.get("reason"))
                                .and_then(|v| v.as_str())
                                .unwrap_or("Room closed");
                            sink.emit("freesend://recv-event", serde_json::json!({ "kind": "error", "message": err_msg }));
                            break;
                        } else if msg_type == "peer-left" {
                            let left_id = val.get("peerId").and_then(|v| v.as_str()).unwrap_or("");
                            if sender_peer_id.as_deref() == Some(left_id) {
                                let _ = recv_stop_tx.send(true);
                                if let Some(ref rp) = recv_pipe_opt {
                                    rp.abort();
                                }
                                sink.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "cancelled",
                                    "message": "Transfer cancelled by sender"
                                }));
                                break;
                            }
                        } else if msg_type == "joined" {
                            if let Some(arr) = val.get("peers").and_then(|v| v.as_array()) {
                                for p in arr {
                                    if p.pointer("/clientInfo/role").and_then(|v| v.as_str()) == Some("sender") {
                                        if let Some(pid) = p.get("peerId").and_then(|v| v.as_str()) {
                                            sender_peer_id = Some(pid.to_string());
                                        }
                                    }
                                }
                            }
                            if let (Some(pid), Some(ref ident)) = (&sender_peer_id, &identity) {
                                if !sent_key {
                                    sent_key = true;
                                    let ke = serde_json::json!({
                                        "type": "key-exchange",
                                        "to": pid,
                                        "publicKeyBase64": ident.public_key_b64,
                                        "capabilities": { "deviceName": device_name, "role": "receiver", "supportsWebRTC": false, "isDesktop": true }
                                    });
                                    let _ = ws_write.send(Message::Text(ke.to_string().into())).await;
                                }
                            }
                        } else if msg_type == "peer-joined" {
                            if val.pointer("/clientInfo/role").and_then(|v| v.as_str()) == Some("sender") {
                                if let Some(pid) = val.get("peerId").and_then(|v| v.as_str()) {
                                    sender_peer_id = Some(pid.to_string());
                                    if let Some(ref ident) = identity {
                                        if !sent_key {
                                            sent_key = true;
                                            let ke = serde_json::json!({
                                                "type": "key-exchange",
                                                "to": pid,
                                                "publicKeyBase64": ident.public_key_b64,
                                                "capabilities": { "deviceName": device_name, "role": "receiver", "supportsWebRTC": false, "isDesktop": true }
                                            });
                                            let _ = ws_write.send(Message::Text(ke.to_string().into())).await;
                                        }
                                    }
                                }
                            }
                        } else if msg_type == "key-exchange" {
                            let role = val.pointer("/capabilities/role").and_then(|v| v.as_str()).unwrap_or("");
                            if role == "receiver" { continue; }
                            let Some(from_id) = val.get("from").and_then(|v| v.as_str()) else { continue; };
                            let Some(remote_pub) = val.get("publicKeyBase64").and_then(|v| v.as_str()) else { continue; };
                            let pname = val.pointer("/capabilities/deviceName").and_then(|v| v.as_str()).unwrap_or("Sender");
                            sender_peer_id = Some(from_id.to_string());

                            if let Some(eps) = val.pointer("/capabilities/tcpV2Endpoints").and_then(|v| v.as_array()) {
                                peer_tcp_v2_endpoints = eps
                                    .iter()
                                    .filter_map(|v| v.as_str().map(|s| s.to_string()))
                                    .collect();
                            }
                            if let Some(t) = val.pointer("/capabilities/irohTicket").and_then(|v| v.as_str()) {
                                peer_iroh_ticket = Some(t.to_string());
                            }

                            if let Some(ident) = identity.take() {
                                if !sent_key {
                                    sent_key = true;
                                    let ke = serde_json::json!({
                                        "type": "key-exchange",
                                        "to": from_id,
                                        "publicKeyBase64": ident.public_key_b64,
                                        "capabilities": { "deviceName": device_name, "role": "receiver", "supportsWebRTC": false, "isDesktop": true }
                                    });
                                    let _ = ws_write.send(Message::Text(ke.to_string().into())).await;
                                }
                                let derived = derive_session_key(ident.secret, &ident.public_key_b64, remote_pub, &join_code)?;
                                tcp_auth_key = Some(derived.tcp_auth_key);
                                tcp_session_id = Some(derived.session_id);
                                cipher = Some(derived.cipher);
                                sink.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "ready",
                                    "peerName": pname,
                                    "safetyCode": derived.safety_code,
                                    "transport": "relay"
                                }));
                            }
                        }
                    }
                    Message::Binary(bin) => {
                        let Some(ref c) = cipher else { continue; };
                        let Ok((_, _, frame)) = unwrap_relay_frame(&bin) else { continue; };
                        let dec = decrypt_frame_excluding_role(
                            c,
                            frame,
                            Some(&mut last_seq_by_role),
                            Some(ROLE_RESPONDER),
                        )?;

                        if dec.frame_type == FRAME_CONTROL {
                            let Ok(ctrl) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else { continue; };
                            let kind = ctrl.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                            if kind == "manifest" && recv_pipe_opt.is_none() {
                                let manifest = ctrl.get("files")
                                    .and_then(|v| serde_json::from_value::<Vec<ManifestFile>>(v.clone()).ok())
                                    .unwrap_or_default();
                                let total_bytes: u64 = manifest.iter().map(|f| f.size).sum();
                                let text = ctrl.get("text").and_then(|v| v.as_str());

                                let (acc_tx, acc_rx) = oneshot::channel::<String>();
                                *manager.pending_accept.lock().await = Some(acc_tx);

                                sink.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "manifest",
                                    "files": manifest,
                                    "text": text,
                                    "totalBytes": total_bytes
                                }));

                                if manifest.is_empty() {
                                    let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                                    let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                                    let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                                    break;
                                }

                                let chosen_dir = tokio::select! {
                                    _ = &mut cancel_rx => {
                                        if let Ok(enc) = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                                            let _ = tokio::time::timeout(
                                                Duration::from_millis(250),
                                                ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))),
                                            )
                                            .await;
                                        }
                                        sink.emit("freesend://recv-event", serde_json::json!({
                                            "kind": "cancelled",
                                            "message": "Transfer cancelled"
                                        }));
                                        break;
                                    }
                                    res = acc_rx => match res {
                                        Ok(dir) => dir,
                                        Err(_) => {
                                            let dec_msg = serde_json::json!({ "kind": "decline" });
                                            let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, dec_msg.to_string().as_bytes())?;
                                            let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                                            break;
                                        }
                                    }
                                };

                                out_dir = PathBuf::from(chosen_dir);
                                let out_dir_c = out_dir.clone();
                                let manifest_c = manifest.clone();
                                let (resume_u32, offsets_json, resumed) = tokio::task::spawn_blocking(move || {
                                    std::fs::create_dir_all(&out_dir_c).map_err(|e| e.to_string())?;
                                    scan_resume_offsets(&out_dir_c, &manifest_c)
                                })
                                .await
                                .map_err(|e| format!("Resume scan panicked: {e}"))??;
                                resumed_bytes_total = resumed;

                                let direct_tcp = match (tcp_auth_key, tcp_session_id) {
                                    (Some(ak), Some(sid)) if !peer_tcp_v2_endpoints.is_empty() => {
                                        connect_tcp_v2_streams(&peer_tcp_v2_endpoints, ak, sid, TCP_V2_STREAMS).await
                                    }
                                    _ => None,
                                };

                                // If direct TCP cannot reach the remote sender over WAN relay, hand off to iroh hole-punched QUIC
                                if direct_tcp.is_none() && !is_loopback_ws_url(&connected_url) {
                                    if let Some(ticket) = peer_iroh_ticket.take() {
                                        let dec_msg = serde_json::json!({ "kind": "decline" });
                                        let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, dec_msg.to_string().as_bytes())?;
                                        let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                                        drop(ws_write);
                                        drop(ws_read);
                                        return crate::p2p_iroh::run_iroh_receive_with_task(
                                            sink,
                                            manager,
                                            ticket,
                                            join_code,
                                            default_out_dir,
                                            device_name,
                                            cancel_rx,
                                            Some(out_dir),
                                            false,
                                        )
                                        .await;
                                    }
                                }

                                transfer_started = Instant::now();
                                paused_duration = Duration::ZERO;
                                pause_started = if recv_pause_flag.load(Ordering::Acquire) {
                                    Some(transfer_started)
                                } else {
                                    None
                                };
                                let sink_prog = sink.clone();
                                let prog_cb = move |received: u64, total: u64, speed: f64, rel_path: &str| {
                                    sink_prog.emit(
                                        "freesend://recv-event",
                                        serde_json::json!({
                                            "kind": "progress",
                                            "receivedBytes": received,
                                            "totalBytes": total,
                                            "speed": speed,
                                            "file": rel_path,
                                        }),
                                    );
                                };

                                if let Some(tcp_pairs) = direct_tcp {
                                    sink.emit("freesend://recv-event", serde_json::json!({
                                        "kind": "transport-update",
                                        "transport": "Direct 4x TCP P2P",
                                    }));
                                    let pipe = ReceivePipelineHandle::start(
                                        out_dir.clone(),
                                        manifest.clone(),
                                        resume_u32,
                                        TCP_V2_STREAMS,
                                        NATIVE_CHUNK_SIZE + HEADER_SIZE + AEAD_TAG_SIZE,
                                        recv_abort_flag.clone(),
                                        recv_pause_flag.clone(),
                                        prog_cb,
                                    );
                                    let tcp_reads: Vec<_> =
                                        tcp_pairs.into_iter().map(|(_, s)| s.into_split().0).collect();
                                    tcp_recv_joins = spawn_framed_receivers(
                                        tcp_reads,
                                        c.clone(),
                                        &pipe,
                                        recv_stop_rx.clone(),
                                    );
                                    recv_pipe_opt = Some(pipe);

                                    let acc_msg = serde_json::json!({
                                        "kind": "accept",
                                        "offsets": offsets_json,
                                        "transport": "tcp-v2",
                                        "streams": TCP_V2_STREAMS,
                                    });
                                    let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, acc_msg.to_string().as_bytes())?;
                                    send_seq += 1;
                                    ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await.map_err(|e| e.to_string())?;
                                } else {
                                    for (&idx, &off) in &resume_u32 {
                                        file_received_ws.insert(idx, off);
                                    }
                                    let pipe = ReceivePipelineHandle::start(
                                        out_dir.clone(),
                                        manifest.clone(),
                                        resume_u32,
                                        1,
                                        NATIVE_CHUNK_SIZE + HEADER_SIZE + AEAD_TAG_SIZE,
                                        recv_abort_flag.clone(),
                                        recv_pause_flag.clone(),
                                        prog_cb,
                                    );
                                    recv_pipe_opt = Some(pipe);

                                    let acc_msg = serde_json::json!({ "kind": "accept", "offsets": offsets_json });
                                    let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, acc_msg.to_string().as_bytes())?;
                                    send_seq += 1;
                                    ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await.map_err(|e| e.to_string())?;
                                }
                            } else if kind == "file-done" {
                                if let Some(ref pipe) = recv_pipe_opt {
                                    let idx = ctrl.get("fileIndex").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                    if let Some(sha) = ctrl.get("sha256").and_then(|v| v.as_str()) {
                                        let _ = pipe.file_done_tx.send(FileDoneDigest {
                                            file_index: idx,
                                            sha256: sha.to_string(),
                                        });
                                    }
                                    if tcp_recv_joins.is_empty() {
                                        let acked = file_received_ws.get(&idx).copied().unwrap_or(0);
                                        let enc = encrypt_frame(c, FRAME_ACK, ROLE_RESPONDER, send_seq, idx, acked, &[])?;
                                        send_seq += 1;
                                        let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                                    }
                                }
                            } else if kind == "pause" || kind == "resume" {
                                let paused = kind == "pause";
                                recv_pause_flag.store(paused, Ordering::Release);
                                if paused {
                                    if pause_started.is_none() {
                                        pause_started = Some(Instant::now());
                                    }
                                } else if let Some(ps) = pause_started.take() {
                                    paused_duration += ps.elapsed();
                                }
                                sink.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "paused",
                                    "paused": paused,
                                }));
                            } else if kind == "cancel" {
                                let _ = recv_stop_tx.send(true);
                                if let Some(ref rp) = recv_pipe_opt {
                                    rp.abort();
                                }
                                sink.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "cancelled",
                                    "message": "Transfer cancelled by sender"
                                }));
                                break;
                            } else if kind == "transfer-complete" {
                                for j in tcp_recv_joins.drain(..) {
                                    match j.await {
                                        Ok(Ok(())) => {}
                                        Ok(Err(e)) => {
                                            let _ = recv_stop_tx.send(true);
                                            if let Some(rp) = recv_pipe_opt.take() {
                                                rp.abort();
                                            }
                                            sink.emit("freesend://recv-event", serde_json::json!({ "kind": "error", "message": e }));
                                            break;
                                        }
                                        Err(e) => {
                                            let _ = recv_stop_tx.send(true);
                                            if let Some(rp) = recv_pipe_opt.take() {
                                                rp.abort();
                                            }
                                            sink.emit("freesend://recv-event", serde_json::json!({ "kind": "error", "message": format!("TCP receiver panicked: {e}") }));
                                            break;
                                        }
                                    }
                                }
                                if let Some(pipe) = recv_pipe_opt.take() {
                                    match pipe.finish().await {
                                        Ok(received_total) => {
                                            if let Some(ps) = pause_started.take() {
                                                paused_duration += ps.elapsed();
                                            }
                                            let elapsed = transfer_started
                                                .elapsed()
                                                .saturating_sub(paused_duration)
                                                .as_secs_f64()
                                                .max(0.01);
                                            let avg_speed = (received_total.saturating_sub(resumed_bytes_total) as f64) / elapsed;
                                            let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                                            let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                                            let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                                            sink.emit("freesend://recv-event", serde_json::json!({
                                                "kind": "complete",
                                                "outDir": out_dir.to_string_lossy(),
                                                "totalBytes": received_total,
                                                "avgSpeed": avg_speed,
                                            }));
                                        }
                                        Err(msg) => {
                                            sink.emit("freesend://recv-event", serde_json::json!({
                                                "kind": "error",
                                                "message": msg
                                            }));
                                        }
                                    }
                                }
                                break;
                            }
                        } else if dec.frame_type == FRAME_CHUNK {
                            let Some(ref pipe) = recv_pipe_opt else { continue; };
                            let idx = dec.meta_a;
                            let Some(mut buf) = pipe.stream_pools[0].take_async().await else {
                                break;
                            };
                            let plen = dec.plaintext.len();
                            if buf.len() < plen {
                                buf.resize(plen, 0);
                            }
                            buf[..plen].copy_from_slice(&dec.plaintext);
                            let done = dec.meta_b + plen as u64;
                            file_received_ws.insert(idx, done);
                            if pipe
                                .chunk_tx
                                .send(RecvChunkWork {
                                    stream_idx: 0,
                                    file_index: idx,
                                    offset: dec.meta_b,
                                    plain_start: 0,
                                    plain_end: plen,
                                    buf,
                                })
                                .is_err()
                            {
                                break;
                            }
                            let since_ack = chunks_since_ack.get(&idx).copied().unwrap_or(0) + 1;
                            if since_ack >= NATIVE_ACK_INTERVAL_CHUNKS {
                                chunks_since_ack.insert(idx, 0);
                                let enc = encrypt_frame(c, FRAME_ACK, ROLE_RESPONDER, send_seq, idx, done, &[])?;
                                send_seq += 1;
                                let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc))).await;
                            } else {
                                chunks_since_ack.insert(idx, since_ack);
                            }
                        }
                    }
                    Message::Close(_) => {
                        let _ = recv_stop_tx.send(true);
                        if let Some(ref rp) = recv_pipe_opt {
                            rp.abort();
                        }
                        sink.emit("freesend://recv-event", serde_json::json!({
                            "kind": "cancelled",
                            "message": "Transfer connection closed by sender"
                        }));
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    let _ = recv_stop_tx.send(true);
    for j in tcp_recv_joins {
        j.abort();
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sanitize_output_path_and_ws_url() {
        let base = Path::new("C:\\downloads");
        let traversal = sanitize_output_path(base, "../../etc/passwd").unwrap();
        assert!(traversal.starts_with(base));
        assert!(!traversal.to_string_lossy().contains(".."));

        let reserved = sanitize_output_path(base, "CON.txt").unwrap();
        assert_eq!(reserved.file_name().unwrap().to_string_lossy(), "_CON.txt");

        let spoof = sanitize_output_path(base, "payload.freesend-part").unwrap();
        assert_eq!(
            spoof.file_name().unwrap().to_string_lossy(),
            "payload.freesend-part.bin"
        );

        assert!(validate_ws_url("wss://example.com/ws").is_ok());
        assert!(validate_ws_url("ws://127.0.0.1:3000/ws").is_ok());
        assert!(validate_ws_url("ws://192.168.1.42:3000/ws").is_ok());
        assert!(validate_ws_url("ws://user:pass@192.168.1.42:3000/ws").is_err());
        assert!(validate_ws_url("javascript:alert(1)").is_err());
        assert!(is_loopback_ws_url("ws://127.0.0.1:3000/ws"));
        assert!(!is_loopback_ws_url("ws://192.168.1.42:3000/ws"));
    }

    #[tokio::test]
    async fn session_manager_cancels_all_concurrent_tasks_and_tracks_count() {
        let mgr = Arc::new(DesktopSessionManager::default());
        assert!(!mgr.has_active_session().await);

        let (rx1, g1) = mgr.register_task().await;
        let (rx2, g2) = mgr.register_task().await;
        assert!(mgr.has_active_session().await);

        mgr.cancel_active().await;
        assert!(rx1.await.is_ok());
        assert!(rx2.await.is_ok());

        drop(g1);
        assert!(mgr.has_active_session().await);
        drop(g2);
        assert!(!mgr.has_active_session().await);

        let (_tx, rx) = oneshot::channel::<String>();
        *mgr.pending_accept.lock().await = Some(_tx);
        mgr.decline_pending().await;
        assert!(rx.await.is_err());

        let (pflag, mut prx) = mgr.register_peer_pause("peer-a").await;
        assert!(!pflag.load(Ordering::Acquire));
        mgr.set_paused(true, Some("peer-a")).await;
        assert!(pflag.load(Ordering::Acquire));
        assert_eq!(prx.recv().await, Some(true));
        mgr.set_paused(false, None).await;
        assert!(!pflag.load(Ordering::Acquire));
        assert_eq!(prx.recv().await, Some(false));
        mgr.remove_peer_pause("peer-a").await;
    }

    #[test]
    fn directory_listing_and_mixed_collection_handle_folders_and_dedup() {
        let unique = format!(
            "freesend_picker_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let root = std::env::temp_dir().join(unique);
        let sub = root.join("sub_folder");
        std::fs::create_dir_all(&sub).unwrap();
        let file_a = root.join("alpha.txt");
        let file_b = sub.join("nested.bin");
        std::fs::write(&file_a, b"hello").unwrap();
        std::fs::write(&file_b, b"world!!").unwrap();

        let listing = read_directory_listing(Some(root.to_string_lossy().to_string())).unwrap();
        assert_eq!(listing.items.len(), 2);
        assert!(listing.items[0].is_dir);
        assert_eq!(listing.items[0].name, "sub_folder");
        assert!(!listing.items[1].is_dir);
        assert_eq!(listing.items[1].name, "alpha.txt");
        assert_eq!(listing.items[1].size, 5);

        let collected = collect_local_files(&[
            sub.to_string_lossy().to_string(),
            file_a.to_string_lossy().to_string(),
            file_b.to_string_lossy().to_string(),
        ])
        .unwrap();
        assert_eq!(collected.len(), 2);
        let rels: Vec<&str> = collected.iter().map(|f| f.relative_path.as_str()).collect();
        assert!(rels.contains(&"sub_folder/nested.bin"));
        assert!(rels.contains(&"alpha.txt"));

        let custom_items = collect_local_items(&[
            DesktopSendItem {
                full_path: file_b.to_string_lossy().to_string(),
                relative_path: "../CustomTree/sub_folder\\nested.bin".to_string(),
            },
        ])
        .unwrap();
        assert_eq!(custom_items.len(), 1);
        assert_eq!(custom_items[0].relative_path, "CustomTree/sub_folder/nested.bin");

        let missing = read_directory_listing(Some(root.join("missing_dir").to_string_lossy().to_string()));
        assert!(missing.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }

    async fn spawn_test_ws_relay() -> (u16, tokio::task::JoinHandle<()>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let peers: Arc<Mutex<HashMap<String, mpsc::Sender<Message>>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let infos: Arc<Mutex<HashMap<String, serde_json::Value>>> =
            Arc::new(Mutex::new(HashMap::new()));
        let handle = tokio::spawn(async move {
            let mut next_id: u64 = 1;
            while let Ok((sock, _)) = listener.accept().await {
                let my_num = next_id;
                next_id += 1;
                let pid = format!("{my_num:016x}");
                let mut pid_bytes = [0u8; 8];
                pid_bytes.copy_from_slice(&hex::decode(&pid).unwrap());
                let peers_c = peers.clone();
                let infos_c = infos.clone();
                tokio::spawn(async move {
                    let Ok(ws) = tokio_tungstenite::accept_async(sock).await else { return; };
                    let (mut wr, mut rd) = ws.split();
                    let (tx, mut rx) = mpsc::channel::<Message>(64);
                    let wtask = tokio::spawn(async move {
                        while let Some(m) = rx.recv().await {
                            if wr.send(m).await.is_err() {
                                break;
                            }
                        }
                    });
                    while let Some(Ok(msg)) = rd.next().await {
                        match msg {
                            Message::Text(txt) => {
                                let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else { continue; };
                                let mtype = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                                if mtype == "join" {
                                    let ci = val.get("clientInfo").cloned().unwrap_or(serde_json::json!({}));
                                    let mut snap = Vec::new();
                                    {
                                        let pg = peers_c.lock().await;
                                        let ig = infos_c.lock().await;
                                        for (oid, otx) in pg.iter() {
                                            let oci = ig.get(oid).cloned().unwrap_or(serde_json::json!({}));
                                            snap.push(serde_json::json!({ "peerId": oid, "clientInfo": oci }));
                                            let _ = otx.send(Message::Text(serde_json::json!({
                                                "type": "peer-joined",
                                                "peerId": pid,
                                                "clientInfo": ci,
                                            }).to_string().into())).await;
                                        }
                                    }
                                    peers_c.lock().await.insert(pid.clone(), tx.clone());
                                    infos_c.lock().await.insert(pid.clone(), ci);
                                    let _ = tx.send(Message::Text(serde_json::json!({
                                        "type": "joined",
                                        "peerId": pid,
                                        "peers": snap,
                                    }).to_string().into())).await;
                                } else {
                                    let mut env = val.clone();
                                    if let Some(obj) = env.as_object_mut() {
                                        obj.insert("from".to_string(), serde_json::Value::String(pid.clone()));
                                    }
                                    let to = val.get("to").and_then(|v| v.as_str()).map(|s| s.to_string());
                                    let out_txt = env.to_string();
                                    let pg = peers_c.lock().await;
                                    for (oid, otx) in pg.iter() {
                                        if oid != &pid && to.as_ref().map(|t| t == oid).unwrap_or(true) {
                                            let _ = otx.send(Message::Text(out_txt.clone().into())).await;
                                        }
                                    }
                                }
                            }
                            Message::Binary(bin) if bin.len() > 9 => {
                                let mode = bin[0];
                                let target = if mode == 0x01 { Some(hex::encode(&bin[1..9])) } else { None };
                                let mut out = bin.clone();
                                out[1..9].copy_from_slice(&pid_bytes);
                                let pg = peers_c.lock().await;
                                for (oid, otx) in pg.iter() {
                                    if oid != &pid && target.as_ref().map(|t| t == oid).unwrap_or(true) {
                                        let _ = otx.send(Message::Binary(out.clone())).await;
                                    }
                                }
                            }
                            Message::Close(_) => break,
                            _ => {}
                        }
                    }
                    peers_c.lock().await.remove(&pid);
                    infos_c.lock().await.remove(&pid);
                    wtask.abort();
                });
            }
        });
        (port, handle)
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn desktop_join_code_upgrades_to_4x_tcp_v2_end_to_end() {
        let (ws_port, relay_task) = spawn_test_ws_relay().await;
        let ws_url = format!("ws://127.0.0.1:{ws_port}/ws");

        let unique = format!(
            "freesend_jc_e2e_{}_{}",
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
        let bin_path = src_dir.join("movie.bin");
        let mut data = vec![0u8; 8 * 1024 * 1024 + 42];
        for (i, b) in data.iter_mut().enumerate() {
            *b = (i.wrapping_mul(13).wrapping_add(5)) as u8;
        }
        std::fs::write(&empty_path, b"").unwrap();
        std::fs::write(&bin_path, &data).unwrap();
        std::fs::write(out_dir.join("movie.bin.freesend-part"), &data[..2 * 1024 * 1024]).unwrap();

        let files = vec![
            LocalFileEntry {
                full_path: empty_path.to_string_lossy().to_string(),
                name: "empty.txt".to_string(),
                relative_path: "empty.txt".to_string(),
                size: 0,
            },
            LocalFileEntry {
                full_path: bin_path.to_string_lossy().to_string(),
                name: "movie.bin".to_string(),
                relative_path: "movie.bin".to_string(),
                size: data.len() as u64,
            },
        ];

        let send_mgr = Arc::new(DesktopSessionManager::default());
        let recv_mgr = Arc::new(DesktopSessionManager::default());
        let router = TcpV2Router::default();
        let (_ticket_tx, ticket_rx) = watch::channel(None);

        let send_mgr_c = send_mgr.clone();
        let ws_send_url = ws_url.clone();
        let send_task = tokio::spawn(run_desktop_send_with_sink(
            EventSink::noop(),
            send_mgr_c,
            ws_send_url,
            "JOIN-5544".to_string(),
            "Sender".to_string(),
            files,
            None,
            false,
            false,
            None,
            None,
            router,
            ticket_rx,
        ));

        let recv_mgr_c = recv_mgr.clone();
        let out_clone = out_dir.clone();
        let accept_task = tokio::spawn(async move {
            loop {
                if let Some(tx) = recv_mgr_c.pending_accept.lock().await.take() {
                    let _ = tx.send(out_clone.to_string_lossy().to_string());
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
        });

        let (recv_sink, mut recv_events) = EventSink::channel();
        run_desktop_receive_with_sink(
            recv_sink,
            recv_mgr.clone(),
            ws_url,
            vec![],
            "JOIN-5544".to_string(),
            out_dir.to_string_lossy().to_string(),
            "Receiver".to_string(),
        )
        .await
        .unwrap();

        let mut saw_tcp_v2 = false;
        let mut saw_complete = false;
        while let Ok((_ev, val)) = recv_events.try_recv() {
            if val.get("kind").and_then(|v| v.as_str()) == Some("transport-update")
                && val.get("transport").and_then(|v| v.as_str()) == Some("Direct 4x TCP P2P")
            {
                saw_tcp_v2 = true;
            }
            if val.get("kind").and_then(|v| v.as_str()) == Some("complete") {
                saw_complete = val.get("avgSpeed").and_then(|v| v.as_f64()).unwrap_or(0.0) > 0.0;
            }
        }
        assert!(saw_tcp_v2);
        assert!(saw_complete);

        accept_task.await.unwrap();
        assert_eq!(std::fs::read(out_dir.join("empty.txt")).unwrap(), b"");
        assert_eq!(std::fs::read(out_dir.join("movie.bin")).unwrap(), data);

        send_mgr.cancel_active().await;
        send_task.await.unwrap().unwrap();
        relay_task.abort();
        let _ = std::fs::remove_dir_all(&root);
    }
}
