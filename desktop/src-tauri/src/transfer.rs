use std::collections::{HashMap, HashSet};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Instant;

use aes_gcm::Aes256Gcm;
use futures_util::{SinkExt, StreamExt};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncSeekExt, AsyncWriteExt, BufReader, BufWriter};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, oneshot, watch, Mutex, Notify};
use tokio_tungstenite::{connect_async, tungstenite::Message};
use walkdir::WalkDir;

use crate::crypto::{
    create_ephemeral_keypair, decrypt_frame, derive_session_key, encrypt_frame, EphemeralIdentity,
};
use crate::protocol::{
    derive_room_id, format_join_code, unwrap_relay_frame, wrap_relay_frame, DISK_IO_BUFFER_BYTES,
    FRAME_ACK, FRAME_CHUNK, FRAME_CONTROL, NATIVE_ACK_INTERVAL_CHUNKS, NATIVE_CHUNK_SIZE,
    NATIVE_WINDOW_BYTES, ROLE_INITIATOR, ROLE_RESPONDER,
};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct LocalFileEntry {
    pub full_path: String,
    pub name: String,
    pub relative_path: String,
    pub size: u64,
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
    for raw_seg in relative_path.replace('\\', "/").split('/') {
        let cleaned: String = raw_seg
            .trim()
            .chars()
            .map(|c| if c.is_control() || "<>:\"|?*".contains(c) { '_' } else { c })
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

pub(crate) async fn hash_file_prefix(path: &Path, byte_count: u64) -> Result<Sha256, String> {
    let mut hasher = Sha256::new();
    if byte_count == 0 {
        return Ok(hasher);
    }
    let mut file = File::open(path)
        .await
        .map_err(|e| format!("Failed opening partial file: {e}"))?;
    let mut buf = vec![0u8; 1024 * 1024];
    let mut remaining = byte_count;
    while remaining > 0 {
        let to_read = (remaining as usize).min(buf.len());
        let n = file
            .read(&mut buf[..to_read])
            .await
            .map_err(|e| format!("Failed hashing prefix: {e}"))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
        remaining -= n as u64;
    }
    Ok(hasher)
}

fn encode_tcp_packet(frame: &[u8]) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(4 + frame.len());
    pkt.extend_from_slice(&(frame.len() as u32).to_be_bytes());
    pkt.extend_from_slice(frame);
    pkt
}

async fn write_tcp_frame(stream: &mut TcpStream, frame: &[u8]) -> Result<(), String> {
    stream
        .write_all(&encode_tcp_packet(frame))
        .await
        .map_err(|e| format!("TCP write failed: {e}"))
}

async fn read_tcp_frame(stream: &mut TcpStream) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("TCP read length failed: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len > 8 * 1024 * 1024 {
        return Err("TCP frame too large".to_string());
    }
    let mut buf = vec![0u8; len];
    stream
        .read_exact(&mut buf)
        .await
        .map_err(|e| format!("TCP read payload failed: {e}"))?;
    Ok(buf)
}

#[derive(Default)]
pub struct DesktopSessionManager {
    pub active_cancels: Mutex<Vec<oneshot::Sender<()>>>,
    pub pending_accept: Mutex<Option<oneshot::Sender<String>>>,
    active_tasks: AtomicUsize,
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
        self.active_tasks.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = oneshot::channel::<()>();
        self.active_cancels.lock().await.push(tx);
        (rx, ActiveSessionGuard { manager: self.clone() })
    }

    pub async fn has_active_session(&self) -> bool {
        self.active_tasks.load(Ordering::SeqCst) > 0
    }

    pub async fn cancel_active(&self) {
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
    cipher: Option<Arc<Aes256Gcm>>,
    safety_code: Option<String>,
    send_seq: Arc<Mutex<u64>>,
    last_seq_by_role: HashMap<u32, u64>,
    acked_by_file: Arc<Mutex<HashMap<u32, u64>>>,
    ack_notify: Arc<Notify>,
    manifest_sent: bool,
    transferring: bool,
}

pub async fn run_desktop_send(
    app: AppHandle,
    manager: Arc<DesktopSessionManager>,
    server_url: String,
    join_code: String,
    device_name: String,
    files: Vec<LocalFileEntry>,
    text: Option<String>,
    multi_recipient: bool,
) -> Result<(), String> {
    validate_ws_url(&server_url)?;
    let (mut cancel_rx, _session_guard) = manager.register_task().await;

    let room_id = derive_room_id(&join_code)?;
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();

    let (ws_stream, _) = connect_async(&server_url).await.map_err(|e| {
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

    // Optional local TCP listener for LAN-speed CLI/Desktop peers
    let tcp_listener = TcpListener::bind("0.0.0.0:0").await.ok();
    let tcp_port = tcp_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port());
    if let Some(listener) = tcp_listener {
        tokio::spawn(async move {
            loop {
                if listener.accept().await.is_err() {
                    break;
                }
            }
        });
    }
    let _ = tcp_port; // Reserved for LAN TCP endpoint advertisement when paired with CLI/Desktop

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
    let (stop_tx, stop_rx) = watch::channel(false);

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                let _ = stop_tx.send(true);
                for peer in peers.values() {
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
                            let _ = ws_tx.try_send(Message::Binary(wrap_relay_frame(Some(&peer.id), &enc).into()));
                        }
                    }
                }
                break;
            }
            maybe_msg = ws_read.next() => {
                let Some(Ok(msg)) = maybe_msg else { break; };
                match msg {
                    Message::Text(txt) => {
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else { continue; };
                        let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if msg_type == "joined" {
                            if let Some(arr) = val.get("peers").and_then(|v| v.as_array()) {
                                for p in arr {
                                    if let Some(pid) = p.get("peerId").and_then(|v| v.as_str()) {
                                        let role = p.pointer("/clientInfo/role").and_then(|v| v.as_str()).unwrap_or("");
                                        if role != "sender" {
                                            init_send_peer(&mut peers, pid, "Remote Peer", &ws_tx, &device_name).await;
                                        }
                                    }
                                }
                            }
                        } else if msg_type == "peer-joined" {
                            if let Some(pid) = val.get("peerId").and_then(|v| v.as_str()) {
                                let role = val.pointer("/clientInfo/role").and_then(|v| v.as_str()).unwrap_or("");
                                if role != "sender" {
                                    let pname = val.pointer("/clientInfo/deviceName").and_then(|v| v.as_str()).unwrap_or("Remote Peer");
                                    init_send_peer(&mut peers, pid, pname, &ws_tx, &device_name).await;
                                }
                            }
                        } else if msg_type == "key-exchange" {
                            let Some(from_id) = val.get("from").and_then(|v| v.as_str()) else { continue; };
                            let role = val.pointer("/capabilities/role").and_then(|v| v.as_str()).unwrap_or("");
                            if role == "sender" { continue; }
                            let pname = val.pointer("/capabilities/deviceName").and_then(|v| v.as_str()).unwrap_or("Remote Peer");
                            init_send_peer(&mut peers, from_id, pname, &ws_tx, &device_name).await;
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
                                        peer.cipher = Some(Arc::new(derived.cipher));
                                        peer.safety_code = Some(derived.safety_code.clone());
                                        let _ = app.emit("freesend://send-event", serde_json::json!({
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
                                        let _ = ws_tx.send(Message::Binary(wrap_relay_frame(Some(&peer.id), &enc).into())).await;
                                    }
                                }
                            }
                        } else if msg_type == "peer-left" {
                            if let Some(pid) = val.get("peerId").and_then(|v| v.as_str()) {
                                peers.remove(pid);
                                let _ = app.emit("freesend://send-event", serde_json::json!({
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
                        let Ok(dec) = decrypt_frame(&cipher, frame, Some(&mut peer.last_seq_by_role)) else { continue; };
                        if dec.frame_type == FRAME_ACK {
                            peer.acked_by_file.lock().await.insert(dec.meta_a, dec.meta_b);
                            peer.ack_notify.notify_waiters();
                        } else if dec.frame_type == FRAME_CONTROL {
                            let Ok(ctrl) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else { continue; };
                            let kind = ctrl.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                            if kind == "accept" && !peer.transferring {
                                peer.transferring = true;
                                let offsets: HashMap<u32, u64> = ctrl
                                    .get("offsets")
                                    .and_then(|v| v.as_object())
                                    .map(|obj| {
                                        obj.iter()
                                            .filter_map(|(k, v)| Some((k.parse::<u32>().ok()?, v.as_u64()?)))
                                            .collect()
                                    })
                                    .unwrap_or_default();

                                let task_app = app.clone();
                                let task_files = files_arc.clone();
                                let task_ws = ws_tx.clone();
                                let task_peer_id = peer.id.clone();
                                let task_peer_name = peer.name.clone();
                                let task_seq = peer.send_seq.clone();
                                let task_acked = peer.acked_by_file.clone();
                                let task_notify = peer.ack_notify.clone();
                                let mut task_stop = stop_rx.clone();

                                tokio::spawn(async move {
                                    let _ = stream_files_rust(
                                        &task_app,
                                        &task_ws,
                                        &task_peer_id,
                                        &task_peer_name,
                                        &cipher,
                                        task_seq,
                                        task_acked,
                                        task_notify,
                                        &mut task_stop,
                                        &task_files,
                                        total_bytes,
                                        offsets,
                                    ).await;
                                });
                            } else if kind == "cancel" {
                                peers.remove(&peer_id);
                                let _ = app.emit("freesend://send-event", serde_json::json!({
                                    "kind": "peer-left",
                                    "peerId": peer_id
                                }));
                            } else if kind == "transfer-ack" {
                                let _ = app.emit("freesend://send-event", serde_json::json!({
                                    "kind": "peer-complete",
                                    "peerId": peer.id,
                                    "peerName": peer.name,
                                    "totalBytes": total_bytes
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

    let _ = stop_tx.send(true);
    let _ = tokio::time::sleep(std::time::Duration::from_millis(60)).await;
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
) {
    if peers.contains_key(peer_id) {
        return;
    }
    let Ok(ident) = create_ephemeral_keypair() else { return; };
    let msg = serde_json::json!({
        "type": "key-exchange",
        "to": peer_id,
        "publicKeyBase64": ident.public_key_b64,
        "capabilities": {
            "deviceName": device_name,
            "role": "sender",
            "supportsWebRTC": false,
            "isDesktop": true
        }
    });
    let _ = ws_tx.send(Message::Text(msg.to_string().into())).await;
    peers.insert(
        peer_id.to_string(),
        SendPeerState {
            id: peer_id.to_string(),
            name: peer_name.to_string(),
            identity: Some(ident),
            cipher: None,
            safety_code: None,
            send_seq: Arc::new(Mutex::new(1)),
            last_seq_by_role: HashMap::new(),
            acked_by_file: Arc::new(Mutex::new(HashMap::new())),
            ack_notify: Arc::new(Notify::new()),
            manifest_sent: false,
            transferring: false,
        },
    );
}

#[allow(clippy::too_many_arguments)]
async fn stream_files_rust(
    app: &AppHandle,
    ws_tx: &mpsc::Sender<Message>,
    peer_id: &str,
    peer_name: &str,
    cipher: &Aes256Gcm,
    send_seq: Arc<Mutex<u64>>,
    acked_by_file: Arc<Mutex<HashMap<u32, u64>>>,
    ack_notify: Arc<Notify>,
    stop_rx: &mut watch::Receiver<bool>,
    files: &[LocalFileEntry],
    total_bytes: u64,
    offsets: HashMap<u32, u64>,
) -> Result<(), String> {
    let started = Instant::now();
    let mut total_sent: u64 = 0;
    let mut newly_sent: u64 = 0;
    let mut buf = vec![0u8; NATIVE_CHUNK_SIZE];
    let mut last_emit = Instant::now();

    for (idx, f) in files.iter().enumerate() {
        if *stop_rx.borrow() {
            return Ok(());
        }
        let file_index = idx as u32;
        let resume_off = offsets.get(&file_index).copied().unwrap_or(0).min(f.size);
        let path = Path::new(&f.full_path);
        let mut hasher = hash_file_prefix(path, resume_off).await?;
        if resume_off > 0 {
            total_sent += resume_off;
            acked_by_file.lock().await.insert(file_index, resume_off);
        }

        let mut file = File::open(path)
            .await
            .map_err(|e| format!("Cannot open {}: {e}", f.full_path))?;
        if resume_off > 0 {
            file.seek(std::io::SeekFrom::Start(resume_off))
                .await
                .map_err(|e| format!("Seek failed: {e}"))?;
        }
        let mut reader = BufReader::with_capacity(DISK_IO_BUFFER_BYTES, file);

        let mut offset = resume_off;
        while offset < f.size {
            if *stop_rx.borrow() {
                return Ok(());
            }
            loop {
                let acked = acked_by_file.lock().await.get(&file_index).copied().unwrap_or(0);
                if offset.saturating_sub(acked) < NATIVE_WINDOW_BYTES {
                    break;
                }
                tokio::select! {
                    _ = stop_rx.changed() => return Ok(()),
                    _ = tokio::time::timeout(std::time::Duration::from_millis(50), ack_notify.notified()) => {}
                }
            }

            let to_read = ((f.size - offset) as usize).min(NATIVE_CHUNK_SIZE);
            let n = reader
                .read(&mut buf[..to_read])
                .await
                .map_err(|e| format!("Read failed: {e}"))?;
            if n == 0 {
                break;
            }
            let slice = &buf[..n];
            hasher.update(slice);

            let mut seq_guard = send_seq.lock().await;
            let seq = *seq_guard;
            *seq_guard += 1;
            drop(seq_guard);

            let enc = encrypt_frame(cipher, FRAME_CHUNK, ROLE_INITIATOR, seq, file_index, offset, slice)?;
            ws_tx
                .send(Message::Binary(wrap_relay_frame(Some(peer_id), &enc).into()))
                .await
                .map_err(|_| "Relay closed".to_string())?;

            offset += n as u64;
            total_sent += n as u64;
            newly_sent += n as u64;

            if last_emit.elapsed().as_millis() >= 120 || total_sent == total_bytes {
                last_emit = Instant::now();
                let secs = started.elapsed().as_secs_f64().max(0.05);
                let _ = app.emit(
                    "freesend://send-event",
                    serde_json::json!({
                        "kind": "progress",
                        "peerId": peer_id,
                        "peerName": peer_name,
                        "sentBytes": total_sent,
                        "totalBytes": total_bytes,
                        "speed": (newly_sent as f64) / secs,
                        "file": f.relative_path,
                    }),
                );
            }
        }

        let sha256 = hex::encode(hasher.finalize());
        let mut seq_guard = send_seq.lock().await;
        let seq = *seq_guard;
        *seq_guard += 1;
        drop(seq_guard);
        let done_ctrl = serde_json::json!({
            "kind": "file-done",
            "fileIndex": file_index,
            "sha256": sha256
        });
        let enc = encrypt_frame(cipher, FRAME_CONTROL, ROLE_INITIATOR, seq, 0, 0, done_ctrl.to_string().as_bytes())?;
        ws_tx
            .send(Message::Binary(wrap_relay_frame(Some(peer_id), &enc).into()))
            .await
            .map_err(|_| "Relay closed".to_string())?;
    }

    let mut seq_guard = send_seq.lock().await;
    let seq = *seq_guard;
    *seq_guard += 1;
    drop(seq_guard);
    let end_ctrl = serde_json::json!({ "kind": "transfer-complete" });
    let enc = encrypt_frame(cipher, FRAME_CONTROL, ROLE_INITIATOR, seq, 0, 0, end_ctrl.to_string().as_bytes())?;
    let _ = ws_tx
        .send(Message::Binary(wrap_relay_frame(Some(peer_id), &enc).into()))
        .await;

    Ok(())
}

pub(crate) struct OpenReceiveWriter {
    pub(crate) writer: BufWriter<File>,
    pub(crate) part_path: PathBuf,
    pub(crate) final_path: PathBuf,
    pub(crate) hasher: Sha256,
}

pub(crate) async fn prepare_resume_writers(
    out_dir: &Path,
    manifest: &[ManifestFile],
    writers: &mut HashMap<u32, OpenReceiveWriter>,
    file_received: &mut HashMap<u32, u64>,
    received_total: &mut u64,
) -> Result<HashMap<String, u64>, String> {
    let mut offsets: HashMap<String, u64> = HashMap::new();
    for (i, f) in manifest.iter().enumerate() {
        let final_path = sanitize_output_path(out_dir, &f.relative_path)?;
        let part_path = PathBuf::from(format!("{}.freesend-part", final_path.display()));
        if let Ok(meta) = fs::metadata(&part_path).await {
            if meta.is_file() && meta.len() > 0 && meta.len() < f.size {
                let off = meta.len();
                let hasher = hash_file_prefix(&part_path, off).await?;
                let file = OpenOptions::new()
                    .append(true)
                    .open(&part_path)
                    .await
                    .map_err(|e| e.to_string())?;
                writers.insert(
                    i as u32,
                    OpenReceiveWriter {
                        writer: BufWriter::with_capacity(DISK_IO_BUFFER_BYTES, file),
                        part_path,
                        final_path,
                        hasher,
                    },
                );
                file_received.insert(i as u32, off);
                *received_total += off;
                offsets.insert(i.to_string(), off);
            }
        }
    }
    Ok(offsets)
}

pub(crate) async fn finalize_received_file(
    writers: &mut HashMap<u32, OpenReceiveWriter>,
    file_received: &HashMap<u32, u64>,
    manifest: &[ManifestFile],
    idx: u32,
    expected_sha256: Option<&str>,
) -> Result<(), String> {
    if let Some(meta) = manifest.get(idx as usize) {
        let actual_len = file_received.get(&idx).copied().unwrap_or(0);
        if actual_len != meta.size {
            return Err(format!("Size mismatch on {}", meta.relative_path));
        }
    }
    if let Some(mut entry) = writers.remove(&idx) {
        entry.writer.flush().await.map_err(|e| e.to_string())?;
        drop(entry.writer);
        if let Some(expected) = expected_sha256 {
            let actual = hex::encode(entry.hasher.finalize());
            if actual != expected {
                return Err(format!("SHA-256 mismatch on {}", entry.final_path.display()));
            }
        }
        fs::rename(&entry.part_path, &entry.final_path)
            .await
            .map_err(|e| e.to_string())?;
    }
    Ok(())
}

pub(crate) async fn write_received_chunk(
    out_dir: &Path,
    writers: &mut HashMap<u32, OpenReceiveWriter>,
    file_received: &mut HashMap<u32, u64>,
    received_total: &mut u64,
    meta: &ManifestFile,
    idx: u32,
    offset: u64,
    data: &[u8],
) -> Result<u64, String> {
    let expected_off = file_received.get(&idx).copied().unwrap_or(0);
    if offset != expected_off || expected_off.saturating_add(data.len() as u64) > meta.size {
        return Err("Invalid chunk offset or declared size exceeded".to_string());
    }
    if !writers.contains_key(&idx) {
        let final_path = sanitize_output_path(out_dir, &meta.relative_path)?;
        if let Some(parent) = final_path.parent() {
            fs::create_dir_all(parent).await.map_err(|e| e.to_string())?;
        }
        let part_path = PathBuf::from(format!("{}.freesend-part", final_path.display()));
        let file = File::create(&part_path).await.map_err(|e| e.to_string())?;
        writers.insert(
            idx,
            OpenReceiveWriter {
                writer: BufWriter::with_capacity(DISK_IO_BUFFER_BYTES, file),
                part_path,
                final_path,
                hasher: Sha256::new(),
            },
        );
    }

    if let Some(entry) = writers.get_mut(&idx) {
        entry.hasher.update(data);
        entry.writer.write_all(data).await.map_err(|e| e.to_string())?;
    }

    let done = expected_off + data.len() as u64;
    file_received.insert(idx, done);
    *received_total += data.len() as u64;
    Ok(done)
}

pub(crate) async fn flush_partial_writers(writers: &mut HashMap<u32, OpenReceiveWriter>) {
    for (_, mut entry) in writers.drain() {
        let _ = entry.writer.flush().await;
    }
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
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_millis(400);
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
    let mut last_err = String::new();
    for (idx, candidate) in urls_to_try.iter().enumerate() {
        let timeout_ms = if idx + 1 < urls_to_try.len() { 1800 } else { 8000 };
        match tokio::time::timeout(std::time::Duration::from_millis(timeout_ms), connect_async(candidate)).await {
            Ok(Ok((ws_stream, _))) => {
                connected_ws = Some(ws_stream);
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
    let mut cipher: Option<Aes256Gcm> = None;
    let mut send_seq: u64 = 1;
    let mut last_seq_by_role: HashMap<u32, u64> = HashMap::new();

    let mut manifest: Vec<ManifestFile> = Vec::new();
    let mut manifest_accepted = false;
    let mut completed_ok = false;
    let mut total_bytes: u64 = 0;
    let mut received_total: u64 = 0;
    let mut newly_received: u64 = 0;
    let mut out_dir = PathBuf::from(default_out_dir);
    let mut writers: HashMap<u32, OpenReceiveWriter> = HashMap::new();
    let mut file_received: HashMap<u32, u64> = HashMap::new();
    let mut chunks_since_ack: HashMap<u32, usize> = HashMap::new();
    let mut started = Instant::now();
    let mut last_emit = Instant::now();

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                if let Some(ref c) = cipher {
                    if let Ok(enc) = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                        let _ = tokio::time::timeout(
                            std::time::Duration::from_millis(250),
                            ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc).into())),
                        ).await;
                    }
                }
                let _ = app.emit("freesend://recv-event", serde_json::json!({
                    "kind": "cancelled",
                    "message": "Transfer cancelled"
                }));
                break;
            }
            maybe_msg = ws_read.next() => {
                let Some(Ok(msg)) = maybe_msg else {
                    if !completed_ok {
                        let _ = app.emit("freesend://recv-event", serde_json::json!({
                            "kind": "cancelled",
                            "message": "Sender disconnected"
                        }));
                    }
                    break;
                };
                match msg {
                    Message::Text(txt) => {
                        let Ok(val) = serde_json::from_str::<serde_json::Value>(&txt) else { continue; };
                        let msg_type = val.get("type").and_then(|v| v.as_str()).unwrap_or("");
                        if msg_type == "room-full" {
                            let _ = app.emit("freesend://recv-event", serde_json::json!({ "kind": "error", "message": "Room is full" }));
                            completed_ok = true;
                            break;
                        } else if msg_type == "peer-left" {
                            let left_id = val.get("peerId").and_then(|v| v.as_str()).unwrap_or("");
                            if sender_peer_id.as_deref() == Some(left_id) && !completed_ok {
                                let _ = app.emit("freesend://recv-event", serde_json::json!({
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
                                cipher = Some(derived.cipher);
                                let _ = app.emit("freesend://recv-event", serde_json::json!({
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
                        let dec = decrypt_frame(c, frame, Some(&mut last_seq_by_role))?;

                        if dec.frame_type == FRAME_CONTROL {
                            let Ok(ctrl) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else { continue; };
                            let kind = ctrl.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                            if kind == "manifest" {
                                manifest = ctrl.get("files")
                                    .and_then(|v| serde_json::from_value::<Vec<ManifestFile>>(v.clone()).ok())
                                    .unwrap_or_default();
                                total_bytes = manifest.iter().map(|f| f.size).sum();
                                let text = ctrl.get("text").and_then(|v| v.as_str());

                                let (acc_tx, acc_rx) = oneshot::channel::<String>();
                                *manager.pending_accept.lock().await = Some(acc_tx);

                                let _ = app.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "manifest",
                                    "files": manifest,
                                    "text": text,
                                    "totalBytes": total_bytes
                                }));

                                if manifest.is_empty() {
                                    completed_ok = true;
                                    break;
                                }

                                let chosen_dir = tokio::select! {
                                    _ = &mut cancel_rx => {
                                        let _ = app.emit("freesend://recv-event", serde_json::json!({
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
                                            let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc).into())).await;
                                            completed_ok = true;
                                            break;
                                        }
                                    }
                                };

                                out_dir = PathBuf::from(chosen_dir);
                                fs::create_dir_all(&out_dir).await.map_err(|e| e.to_string())?;

                                // Detect partial .freesend-part files for cross-reconnect resume
                                let offsets = prepare_resume_writers(
                                    &out_dir,
                                    &manifest,
                                    &mut writers,
                                    &mut file_received,
                                    &mut received_total,
                                )
                                .await?;

                                started = Instant::now();
                                manifest_accepted = true;
                                let acc_msg = serde_json::json!({ "kind": "accept", "offsets": offsets });
                                let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, acc_msg.to_string().as_bytes())?;
                                send_seq += 1;
                                ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc).into())).await.map_err(|e| e.to_string())?;
                            } else if kind == "file-done" {
                                if !manifest_accepted { continue; }
                                let idx = ctrl.get("fileIndex").and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                                if let Err(msg) = finalize_received_file(
                                    &mut writers,
                                    &file_received,
                                    &manifest,
                                    idx,
                                    ctrl.get("sha256").and_then(|v| v.as_str()),
                                )
                                .await
                                {
                                    let _ = app.emit("freesend://recv-event", serde_json::json!({
                                        "kind": "error",
                                        "message": msg
                                    }));
                                    break;
                                }
                                let acked = file_received.get(&idx).copied().unwrap_or(0);
                                let enc = encrypt_frame(c, FRAME_ACK, ROLE_RESPONDER, send_seq, idx, acked, &[])?;
                                send_seq += 1;
                                let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc).into())).await;
                            } else if kind == "cancel" {
                                let _ = app.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "cancelled",
                                    "message": "Transfer cancelled by sender"
                                }));
                                break;
                            } else if kind == "transfer-complete" {
                                completed_ok = true;
                                let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                                let enc = encrypt_frame(c, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                                let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc).into())).await;
                                let _ = app.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "complete",
                                    "outDir": out_dir.to_string_lossy(),
                                    "totalBytes": received_total
                                }));
                                break;
                            }
                        } else if dec.frame_type == FRAME_CHUNK {
                            if !manifest_accepted { continue; }
                            let idx = dec.meta_a;
                            let Some(meta) = manifest.get(idx as usize) else { continue; };
                            let done = match write_received_chunk(
                                &out_dir,
                                &mut writers,
                                &mut file_received,
                                &mut received_total,
                                meta,
                                idx,
                                dec.meta_b,
                                &dec.plaintext,
                            )
                            .await
                            {
                                Ok(d) => d,
                                Err(msg) => {
                                    let _ = app.emit("freesend://recv-event", serde_json::json!({
                                        "kind": "error",
                                        "message": msg
                                    }));
                                    break;
                                }
                            };

                            newly_received += dec.plaintext.len() as u64;
                            let since_ack = chunks_since_ack.get(&idx).copied().unwrap_or(0) + 1;
                            if since_ack >= NATIVE_ACK_INTERVAL_CHUNKS {
                                chunks_since_ack.insert(idx, 0);
                                let enc = encrypt_frame(c, FRAME_ACK, ROLE_RESPONDER, send_seq, idx, done, &[])?;
                                send_seq += 1;
                                let _ = ws_write.send(Message::Binary(wrap_relay_frame(sender_peer_id.as_deref(), &enc).into())).await;
                            } else {
                                chunks_since_ack.insert(idx, since_ack);
                            }

                            if last_emit.elapsed().as_millis() >= 120 || received_total == total_bytes {
                                last_emit = Instant::now();
                                let secs = started.elapsed().as_secs_f64().max(0.05);
                                let _ = app.emit("freesend://recv-event", serde_json::json!({
                                    "kind": "progress",
                                    "receivedBytes": received_total,
                                    "totalBytes": total_bytes,
                                    "speed": (newly_received as f64) / secs,
                                    "file": meta.relative_path,
                                }));
                            }
                        }
                    }
                    Message::Close(_) => {
                        if !completed_ok {
                            let _ = app.emit("freesend://recv-event", serde_json::json!({
                                "kind": "cancelled",
                                "message": "Transfer connection closed by sender"
                            }));
                        }
                        break;
                    }
                    _ => {}
                }
            }
        }
    }

    flush_partial_writers(&mut writers).await;
    Ok(())
}

// Keep TCP helpers referenced for LAN direct transport extensions
#[allow(dead_code)]
async fn _tcp_helpers_keepalive(mut s: TcpStream) -> Result<(), String> {
    write_tcp_frame(&mut s, &[]).await?;
    let _ = read_tcp_frame(&mut s).await?;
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

        let missing = read_directory_listing(Some(root.join("missing_dir").to_string_lossy().to_string()));
        assert!(missing.is_err());

        let _ = std::fs::remove_dir_all(&root);
    }
}
