use std::collections::{HashMap, HashSet};
use std::net::{SocketAddr, TcpListener as StdTcpListener};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::{SinkExt, StreamExt};
use rand::RngCore;
use tauri::AppHandle;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, Mutex};
use tokio_tungstenite::tungstenite::Message;

pub const LAN_DISCOVERY_PORT: u16 = 45399;

const MAX_WS_PAYLOAD: usize = 8 * 1024 * 1024;
const MAX_SIGNAL_JSON: usize = 64 * 1024;
const RELAY_HEADER_SIZE: usize = 9;
const MAX_CONN_PER_IP: usize = 64;
const MAX_ROOMS_PER_IP: usize = 32;
const ROOM_IDLE_TTL: Duration = Duration::from_secs(3600);

#[derive(Clone, serde::Serialize, serde::Deserialize, Default)]
#[serde(rename_all = "camelCase")]
struct ClientInfo {
    #[serde(default)]
    device_name: String,
    #[serde(default)]
    role: Option<String>,
    #[serde(default, rename = "supportsWebRTC")]
    supports_web_rtc: bool,
    #[serde(default)]
    force_relay: bool,
    #[serde(default)]
    is_cli: bool,
    #[serde(default)]
    is_desktop: bool,
}

struct ConnectedPeer {
    peer_id: String,
    peer_id_bytes: [u8; 8],
    ip: String,
    room_id: Option<String>,
    client_info: ClientInfo,
    tx: mpsc::Sender<Message>,
}

struct RoomState {
    peers: HashMap<String, Arc<Mutex<ConnectedPeer>>>,
    sender_ids: HashSet<String>,
    max_peers: usize,
    sender_locked: bool,
    creator_ip: String,
    last_activity: Instant,
}

#[derive(Default)]
struct RelayHub {
    rooms: HashMap<String, RoomState>,
    conn_count_by_ip: HashMap<String, usize>,
    room_count_by_ip: HashMap<String, usize>,
}

pub struct EmbeddedServerInfo {
    pub port: u16,
}

pub fn start_embedded_server(
    app: AppHandle,
    tcp_router: crate::fast_pipeline::TcpV2Router,
) -> Result<EmbeddedServerInfo, String> {
    let std_listener = bind_with_fallback()?;
    std_listener
        .set_nonblocking(true)
        .map_err(|e| format!("Failed setting nonblocking listener: {e}"))?;
    let port = std_listener
        .local_addr()
        .map_err(|e| format!("Failed reading local address: {e}"))?
        .port();

    let hub = Arc::new(Mutex::new(RelayHub::default()));
    let reaper_hub = hub.clone();
    let discovery_hub = hub.clone();

    tauri::async_runtime::spawn(async move {
        let Ok(sock) = UdpSocket::bind(("0.0.0.0", LAN_DISCOVERY_PORT)).await else {
            return;
        };
        let mut buf = [0u8; 256];
        while let Ok((n, peer_addr)) = sock.recv_from(&mut buf).await {
            let Ok(req) = std::str::from_utf8(&buf[..n]) else {
                continue;
            };
            let Some(room_id) = req.trim().strip_prefix("FREESEND_FIND:") else {
                continue;
            };
            if !(16..=128).contains(&room_id.len())
                || !room_id.chars().all(|c| c.is_ascii_hexdigit())
            {
                continue;
            }
            let has_room = {
                let h = discovery_hub.lock().await;
                h.rooms
                    .get(room_id)
                    .map(|r| r.sender_locked && !r.sender_ids.is_empty())
                    .unwrap_or(false)
            };
            if has_room {
                let reply = format!("FREESEND_HERE:{port}");
                let _ = sock.send_to(reply.as_bytes(), peer_addr).await;
            }
        }
    });

    tauri::async_runtime::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let mut expired_peers: Vec<(String, mpsc::Sender<Message>)> = Vec::new();
            {
                let mut h = reaper_hub.lock().await;
                let stale: Vec<String> = h
                    .rooms
                    .iter()
                    .filter(|(_, r)| r.last_activity.elapsed() > ROOM_IDLE_TTL)
                    .map(|(id, _)| id.clone())
                    .collect();
                for room_id in stale {
                    if let Some(removed) = h.rooms.remove(&room_id) {
                        if let Some(count) = h.room_count_by_ip.get_mut(&removed.creator_ip) {
                            if *count <= 1 {
                                h.room_count_by_ip.remove(&removed.creator_ip);
                            } else {
                                *count -= 1;
                            }
                        }
                        for peer in removed.peers.into_values() {
                            if let Ok(p) = peer.try_lock() {
                                expired_peers.push((room_id.clone(), p.tx.clone()));
                            }
                        }
                    }
                }
            }
            if !expired_peers.is_empty() {
                let closed_msg = serde_json::json!({
                    "type": "room-closed",
                    "reason": "Room closed due to inactivity",
                })
                .to_string();
                for (_room_id, tx) in expired_peers {
                    let _ = tokio::time::timeout(
                        Duration::from_secs(1),
                        tx.send(Message::Text(closed_msg.clone().into())),
                    )
                    .await;
                    let _ = tokio::time::timeout(
                        Duration::from_millis(500),
                        tx.send(Message::Close(None)),
                    )
                    .await;
                }
            }
        }
    });

    tauri::async_runtime::spawn(async move {
        let Ok(listener) = TcpListener::from_std(std_listener) else {
            return;
        };
        loop {
            let Ok((stream, addr)) = listener.accept().await else {
                continue;
            };
            let app_clone = app.clone();
            let hub_clone = hub.clone();
            let router_clone = tcp_router.clone();
            tokio::spawn(async move {
                handle_connection(app_clone, hub_clone, router_clone, stream, addr).await;
            });
        }
    });

    Ok(EmbeddedServerInfo { port })
}

fn bind_with_fallback() -> Result<StdTcpListener, String> {
    for port in 3000..=3010 {
        if let Ok(l) = StdTcpListener::bind(("0.0.0.0", port)) {
            return Ok(l);
        }
    }
    StdTcpListener::bind(("0.0.0.0", 0))
        .map_err(|e| format!("Failed binding embedded relay server: {e}"))
}

async fn handle_connection(
    app: AppHandle,
    hub: Arc<Mutex<RelayHub>>,
    tcp_router: crate::fast_pipeline::TcpV2Router,
    stream: TcpStream,
    addr: SocketAddr,
) {
    crate::fast_pipeline::tune_tcp_stream(&stream);
    let mut peek_buf = vec![0u8; 16 * 1024];
    let mut peek_len;
    let deadline = Instant::now() + Duration::from_secs(2);
    loop {
        match stream.peek(&mut peek_buf).await {
            Ok(0) => return,
            Ok(n) => {
                peek_len = n;
                if peek_buf[..n].starts_with(b"FSEND2")
                    || peek_buf[..n].windows(4).any(|w| w == b"\r\n\r\n")
                    || n == peek_buf.len()
                {
                    break;
                }
                if Instant::now() >= deadline {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
            Err(_) => return,
        }
    }

    if peek_buf[..peek_len].starts_with(b"FSEND2") {
        crate::fast_pipeline::handle_embedded_fsend2_stream(stream, &tcp_router).await;
        return;
    }

    let header_preview = String::from_utf8_lossy(&peek_buf[..peek_len]);
    let is_ws = header_preview
        .lines()
        .any(|line| {
            let lower = line.to_ascii_lowercase();
            lower.starts_with("upgrade:") && lower.contains("websocket")
        });

    if is_ws {
        let first_line = header_preview.lines().next().unwrap_or("");
        let req_path = first_line
            .split_whitespace()
            .nth(1)
            .unwrap_or("/")
            .split('?')
            .next()
            .unwrap_or("/");
        if req_path != "/ws" {
            let mut s = stream;
            let _ = s.write_all(b"HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n").await;
            return;
        }
        handle_websocket(hub, stream, addr).await;
    } else {
        handle_http(app, hub, stream).await;
    }
}

async fn handle_http(app: AppHandle, hub: Arc<Mutex<RelayHub>>, mut stream: TcpStream) {
    let mut req_buf = vec![0u8; 16 * 1024];
    let n = match tokio::time::timeout(Duration::from_secs(5), stream.read(&mut req_buf)).await {
        Ok(Ok(n)) if n > 0 => n,
        _ => return,
    };
    let req_text = String::from_utf8_lossy(&req_buf[..n]);
    let mut parts = req_text.lines().next().unwrap_or("").split_whitespace();
    let method = parts.next().unwrap_or("");
    let raw_target = parts.next().unwrap_or("/");

    if method != "GET" && method != "HEAD" {
        let _ = write_http_response(
            &mut stream,
            405,
            "Method Not Allowed",
            "text/plain; charset=utf-8",
            b"Method not allowed",
            false,
        )
        .await;
        return;
    }

    let raw_path = raw_target.split('?').next().unwrap_or("/");
    let head_only = method == "HEAD";

    if raw_path == "/health" {
        let rooms = hub.lock().await.rooms.len();
        let body = serde_json::json!({
            "ok": true,
            "mode": "desktop-embedded-relay",
            "maxFileSizeBytes": serde_json::Value::Null,
            "activeRooms": rooms,
        })
        .to_string();
        let _ = write_http_response(
            &mut stream,
            200,
            "OK",
            "application/json; charset=utf-8",
            body.as_bytes(),
            head_only,
        )
        .await;
        return;
    }

    let Some(decoded_path) = decode_http_path(raw_path) else {
        let _ = write_http_response(
            &mut stream,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not found",
            head_only,
        )
        .await;
        return;
    };

    let rel = if decoded_path == "/" || decoded_path.is_empty() {
        "index.html".to_string()
    } else {
        decoded_path.trim_start_matches('/').to_string()
    };

    if rel.split('/').any(|seg| seg.starts_with('.')) {
        let _ = write_http_response(
            &mut stream,
            404,
            "Not Found",
            "text/plain; charset=utf-8",
            b"Not found",
            head_only,
        )
        .await;
        return;
    }

    if let Some(asset) = app.asset_resolver().get(rel.clone()) {
        let content_type = if rel.ends_with(".js") || rel.ends_with(".mjs") {
            "application/javascript; charset=utf-8"
        } else if rel.ends_with(".css") {
            "text/css; charset=utf-8"
        } else if rel.ends_with(".html") {
            "text/html; charset=utf-8"
        } else {
            asset.mime_type.as_str()
        };
        let _ = write_http_response(&mut stream, 200, "OK", content_type, &asset.bytes, head_only).await;
        return;
    }

    let _ = write_http_response(
        &mut stream,
        404,
        "Not Found",
        "text/plain; charset=utf-8",
        b"Not found",
        head_only,
    )
    .await;
}

fn decode_http_path(raw: &str) -> Option<String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            if i + 2 >= bytes.len() {
                return None;
            }
            let hex_str = std::str::from_utf8(&bytes[i + 1..i + 3]).ok()?;
            let val = u8::from_str_radix(hex_str, 16).ok()?;
            if val == 0 || val == b'\\' {
                return None;
            }
            out.push(val);
            i += 3;
        } else {
            if bytes[i] == 0 || bytes[i] == b'\\' {
                return None;
            }
            out.push(bytes[i]);
            i += 1;
        }
    }
    String::from_utf8(out).ok()
}

async fn write_http_response(
    stream: &mut TcpStream,
    code: u16,
    reason: &str,
    content_type: &str,
    body: &[u8],
    head_only: bool,
) -> std::io::Result<()> {
    let header = format!(
        "HTTP/1.1 {code} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Access-Control-Allow-Origin: *\r\n\
         X-Content-Type-Options: nosniff\r\n\
         X-Frame-Options: DENY\r\n\
         Referrer-Policy: no-referrer\r\n\
         Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' blob: data:; media-src 'self' blob:; connect-src 'self' ws: wss:; frame-ancestors 'none'; base-uri 'self'; form-action 'none'\r\n\
         Connection: close\r\n\r\n",
        body.len()
    );
    stream.write_all(header.as_bytes()).await?;
    if !head_only {
        stream.write_all(body).await?;
    }
    stream.flush().await
}

async fn handle_websocket(hub: Arc<Mutex<RelayHub>>, stream: TcpStream, addr: SocketAddr) {
    let ip = addr.ip().to_string();
    {
        let mut h = hub.lock().await;
        let current = *h.conn_count_by_ip.get(&ip).unwrap_or(&0);
        if current >= MAX_CONN_PER_IP {
            return;
        }
        h.conn_count_by_ip.insert(ip.clone(), current + 1);
    }

    let ws_stream = match tokio_tungstenite::accept_async(stream).await {
        Ok(ws) => ws,
        Err(_) => {
            decrement_ip_conn(&hub, &ip).await;
            return;
        }
    };

    let mut peer_id_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut peer_id_bytes);
    let peer_id = hex::encode(peer_id_bytes);

    let (mut ws_write, mut ws_read) = ws_stream.split();
    let (tx, mut rx) = mpsc::channel::<Message>(256);

    let peer = Arc::new(Mutex::new(ConnectedPeer {
        peer_id: peer_id.clone(),
        peer_id_bytes,
        ip: ip.clone(),
        room_id: None,
        client_info: ClientInfo::default(),
        tx: tx.clone(),
    }));

    let writer_task = tokio::spawn(async move {
        while let Some(msg) = rx.recv().await {
            let sent = tokio::time::timeout(Duration::from_secs(30), ws_write.send(msg)).await;
            if !matches!(sent, Ok(Ok(()))) {
                break;
            }
        }
    });

    let mut last_pong = Instant::now();
    let mut ping_interval = tokio::time::interval(Duration::from_secs(25));
    ping_interval.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    ping_interval.tick().await;

    loop {
        tokio::select! {
            _ = ping_interval.tick() => {
                if last_pong.elapsed() > Duration::from_secs(75) {
                    break;
                }
                if tokio::time::timeout(Duration::from_secs(5), tx.send(Message::Ping(Vec::new().into())))
                    .await
                    .is_err()
                {
                    break;
                }
            }
            maybe_msg = ws_read.next() => {
                let Some(Ok(msg)) = maybe_msg else { break; };
                match msg {
                    Message::Text(txt) => {
                        last_pong = Instant::now();
                        if txt.len() > MAX_SIGNAL_JSON {
                            let _ = tokio::time::timeout(
                                Duration::from_secs(2),
                                tx.send(Message::Text(
                                    serde_json::json!({ "type": "error", "message": "Signaling message too large" })
                                        .to_string()
                                        .into(),
                                )),
                            )
                            .await;
                            continue;
                        }
                        handle_text_message(&hub, &peer, &txt).await;
                    }
                    Message::Binary(data) => {
                        last_pong = Instant::now();
                        if data.len() > MAX_WS_PAYLOAD || data.len() <= RELAY_HEADER_SIZE {
                            continue;
                        }
                        forward_binary_relay(&hub, &peer, &data).await;
                    }
                    Message::Pong(_) | Message::Ping(_) => {
                        last_pong = Instant::now();
                    }
                    Message::Close(_) => break,
                    _ => {}
                }
            }
        }
    }

    leave_room(&hub, &peer).await;
    decrement_ip_conn(&hub, &ip).await;
    drop(tx);
    let _ = writer_task.await;
}

async fn decrement_ip_conn(hub: &Arc<Mutex<RelayHub>>, ip: &str) {
    let mut h = hub.lock().await;
    if let Some(count) = h.conn_count_by_ip.get_mut(ip) {
        if *count <= 1 {
            h.conn_count_by_ip.remove(ip);
        } else {
            *count -= 1;
        }
    }
}

async fn leave_room(hub: &Arc<Mutex<RelayHub>>, peer: &Arc<Mutex<ConnectedPeer>>) {
    let (peer_id, room_opt) = {
        let mut p = peer.lock().await;
        (p.peer_id.clone(), p.room_id.take())
    };
    let Some(room_id) = room_opt else { return };

    let mut targets = Vec::new();
    {
        let mut h = hub.lock().await;
        let remove_room = if let Some(room) = h.rooms.get_mut(&room_id) {
            room.peers.remove(&peer_id);
            room.sender_ids.remove(&peer_id);
            room.last_activity = Instant::now();
            for other in room.peers.values() {
                targets.push(other.clone());
            }
            room.peers.is_empty()
        } else {
            false
        };
        if remove_room {
            if let Some(removed) = h.rooms.remove(&room_id) {
                if let Some(cnt) = h.room_count_by_ip.get_mut(&removed.creator_ip) {
                    if *cnt <= 1 {
                        h.room_count_by_ip.remove(&removed.creator_ip);
                    } else {
                        *cnt -= 1;
                    }
                }
            }
        }
    }

    let note = serde_json::json!({ "type": "peer-left", "peerId": peer_id }).to_string();
    for t in targets {
        let tx = t.lock().await.tx.clone();
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            tx.send(Message::Text(note.clone().into())),
        )
        .await;
    }
}

async fn handle_text_message(
    hub: &Arc<Mutex<RelayHub>>,
    peer: &Arc<Mutex<ConnectedPeer>>,
    raw_text: &str,
) {
    let Ok(msg) = serde_json::from_str::<serde_json::Value>(raw_text) else {
        return;
    };
    let Some(msg_type) = msg.get("type").and_then(|v| v.as_str()) else {
        return;
    };

    if msg_type == "join" {
        let Some(room_raw) = msg.get("roomId").and_then(|v| v.as_str()) else {
            return;
        };
        let clean_room = room_raw.trim();
        if !(16..=128).contains(&clean_room.len())
            || !clean_room.chars().all(|c| c.is_ascii_hexdigit())
        {
            let tx = peer.lock().await.tx.clone();
            let _ = tx
                .send(Message::Text(
                    serde_json::json!({ "type": "error", "message": "Invalid roomId format" })
                        .to_string()
                        .into(),
                ))
                .await;
            return;
        }

        let raw_ci = msg.get("clientInfo").cloned().unwrap_or_default();
        let mut ci: ClientInfo = serde_json::from_value(raw_ci).unwrap_or_default();
        ci.device_name = ci.device_name.trim().chars().take(64).collect();
        if ci.device_name.is_empty() {
            ci.device_name = "Peer".to_string();
        }
        let is_sender = ci.role.as_deref() == Some("sender");
        let multi_recipient = msg
            .get("multiRecipient")
            .and_then(|v| v.as_bool())
            .unwrap_or(false);
        let requested_max = msg
            .get("maxPeers")
            .and_then(|v| v.as_u64())
            .map(|v| (v as usize).clamp(2, 50))
            .unwrap_or(if multi_recipient { 25 } else { 2 });

        let (peer_id, peer_ip, peer_tx, current_room) = {
            let p = peer.lock().await;
            (p.peer_id.clone(), p.ip.clone(), p.tx.clone(), p.room_id.clone())
        };

        {
            let h = hub.lock().await;
            if let Some(existing) = h.rooms.get(clean_room) {
                let effective_limit = if is_sender || existing.sender_locked {
                    existing.max_peers
                } else {
                    existing.max_peers.saturating_sub(1)
                };
                let existing_others = existing
                    .peers
                    .keys()
                    .filter(|id| *id != &peer_id)
                    .count();
                if existing_others >= effective_limit {
                    let max_p = existing.max_peers;
                    drop(h);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        peer_tx.send(Message::Text(
                            serde_json::json!({ "type": "room-full", "roomId": clean_room, "maxPeers": max_p })
                                .to_string()
                                .into(),
                        )),
                    )
                    .await;
                    return;
                }
            } else {
                let ip_rooms = *h.room_count_by_ip.get(&peer_ip).unwrap_or(&0);
                if ip_rooms >= MAX_ROOMS_PER_IP {
                    drop(h);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        peer_tx.send(Message::Text(
                            serde_json::json!({ "type": "error", "message": "Too many active rooms" })
                                .to_string()
                                .into(),
                        )),
                    )
                    .await;
                    return;
                }
            }
        }

        if current_room.is_some() {
            leave_room(hub, peer).await;
        }

        let mut existing_peers_json = Vec::new();
        let mut notify_peers = Vec::new();
        let room_peer_count;
        let room_max_peers;

        {
            let mut h = hub.lock().await;
            if !h.rooms.contains_key(clean_room) {
                let ip_rooms = *h.room_count_by_ip.get(&peer_ip).unwrap_or(&0);
                if ip_rooms >= MAX_ROOMS_PER_IP {
                    drop(h);
                    let _ = tokio::time::timeout(
                        Duration::from_secs(2),
                        peer_tx.send(Message::Text(
                            serde_json::json!({ "type": "error", "message": "Too many active rooms" })
                                .to_string()
                                .into(),
                        )),
                    )
                    .await;
                    return;
                }
                h.room_count_by_ip.insert(peer_ip.clone(), ip_rooms + 1);
                h.rooms.insert(
                    clean_room.to_string(),
                    RoomState {
                        peers: HashMap::new(),
                        sender_ids: HashSet::new(),
                        max_peers: if is_sender && multi_recipient { requested_max } else { 2 },
                        sender_locked: is_sender,
                        creator_ip: peer_ip.clone(),
                        last_activity: Instant::now(),
                    },
                );
            } else if let Some(room) = h.rooms.get_mut(clean_room) {
                if is_sender && !room.sender_locked {
                    room.sender_locked = true;
                    if multi_recipient {
                        room.max_peers = room.max_peers.max(requested_max);
                    }
                }
            }

            let room = h.rooms.get_mut(clean_room).unwrap();
            let effective_limit = if is_sender || room.sender_locked {
                room.max_peers
            } else {
                room.max_peers.saturating_sub(1)
            };
            if room.peers.len() >= effective_limit {
                let max_p = room.max_peers;
                drop(h);
                let _ = tokio::time::timeout(
                    Duration::from_secs(2),
                    peer_tx.send(Message::Text(
                        serde_json::json!({ "type": "room-full", "roomId": clean_room, "maxPeers": max_p })
                            .to_string()
                            .into(),
                    )),
                )
                .await;
                return;
            }

            for (id, other) in &room.peers {
                let other_ci = other.lock().await.client_info.clone();
                existing_peers_json.push(serde_json::json!({
                    "peerId": id,
                    "clientInfo": other_ci
                }));
                notify_peers.push(other.clone());
            }

            room.peers.insert(peer_id.clone(), peer.clone());
            if is_sender {
                room.sender_ids.insert(peer_id.clone());
            }
            room.last_activity = Instant::now();
            room_peer_count = room.peers.len();
            room_max_peers = room.max_peers;
        }

        {
            let mut p = peer.lock().await;
            p.room_id = Some(clean_room.to_string());
            p.client_info = ci.clone();
        }

        let joined_msg = serde_json::json!({
            "type": "joined",
            "roomId": clean_room,
            "peerId": peer_id,
            "peerCount": room_peer_count,
            "maxPeers": room_max_peers,
            "isInitiator": room_peer_count == 1,
            "peers": existing_peers_json,
        });
        let _ = tokio::time::timeout(
            Duration::from_secs(2),
            peer_tx.send(Message::Text(joined_msg.to_string().into())),
        )
        .await;

        let peer_joined_msg = serde_json::json!({
            "type": "peer-joined",
            "peerId": peer_id,
            "clientInfo": ci,
        })
        .to_string();
        for other in notify_peers {
            let tx = other.lock().await.tx.clone();
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tx.send(Message::Text(peer_joined_msg.clone().into())),
            )
            .await;
        }
        return;
    }

    if msg_type == "leave" {
        leave_room(hub, peer).await;
        return;
    }

    if matches!(
        msg_type,
        "key-exchange" | "offer" | "answer" | "ice" | "transport-switch"
    ) {
        let (peer_id, room_opt) = {
            let p = peer.lock().await;
            (p.peer_id.clone(), p.room_id.clone())
        };
        let Some(room_id) = room_opt else { return };
        let to_target = msg.get("to").and_then(|v| v.as_str()).map(|s| s.to_string());

        let mut env = msg.clone();
        if let Some(obj) = env.as_object_mut() {
            obj.insert("from".to_string(), serde_json::Value::String(peer_id.clone()));
        }
        let serialized = env.to_string();

        let targets = {
            let mut h = hub.lock().await;
            let Some(room) = h.rooms.get_mut(&room_id) else {
                return;
            };
            room.last_activity = Instant::now();
            room.peers
                .iter()
                .filter(|(id, _)| {
                    **id != peer_id
                        && to_target
                            .as_ref()
                            .map(|t| t == *id)
                            .unwrap_or(true)
                })
                .map(|(_, p)| p.clone())
                .collect::<Vec<_>>()
        };

        for t in targets {
            let tx = t.lock().await.tx.clone();
            let _ = tokio::time::timeout(
                Duration::from_secs(2),
                tx.send(Message::Text(serialized.clone().into())),
            )
            .await;
        }
    }
}

async fn forward_binary_relay(
    hub: &Arc<Mutex<RelayHub>>,
    peer: &Arc<Mutex<ConnectedPeer>>,
    packet: &[u8],
) {
    let (peer_id, peer_id_bytes, room_opt) = {
        let p = peer.lock().await;
        (p.peer_id.clone(), p.peer_id_bytes, p.room_id.clone())
    };
    let Some(room_id) = room_opt else { return };

    let mode = packet[0];
    let target_peer = if mode == 0x01 {
        Some(hex::encode(&packet[1..9]))
    } else {
        None
    };

    let mut out_packet = packet.to_vec();
    out_packet[1..9].copy_from_slice(&peer_id_bytes);

    let targets = {
        let mut h = hub.lock().await;
        let Some(room) = h.rooms.get_mut(&room_id) else {
            return;
        };
        room.last_activity = Instant::now();
        if let Some(ref target_id) = target_peer {
            room.peers
                .get(target_id)
                .filter(|_| target_id != &peer_id)
                .cloned()
                .into_iter()
                .collect::<Vec<_>>()
        } else {
            room.peers
                .iter()
                .filter(|(id, _)| **id != peer_id)
                .map(|(_, p)| p.clone())
                .collect::<Vec<_>>()
        }
    };

    if let Some((last, rest)) = targets.split_last() {
        for t in rest {
            let tx = t.lock().await.tx.clone();
            let _ = tokio::time::timeout(
                Duration::from_secs(15),
                tx.send(Message::Binary(out_packet.clone())),
            )
            .await;
        }
        let tx = last.lock().await.tx.clone();
        let _ = tokio::time::timeout(
            Duration::from_secs(15),
            tx.send(Message::Binary(out_packet)),
        )
        .await;
    }
}
