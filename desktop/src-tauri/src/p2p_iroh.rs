use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use aes_gcm::Aes256Gcm;
use futures_util::StreamExt;
use iroh::endpoint::{presets, Connection, QuicTransportConfig, RecvStream, SendStream, VarInt};
use iroh::Endpoint;
use iroh_tickets::endpoint::EndpointTicket;
use iroh_tickets::Ticket;
use serde::{Deserialize, Serialize};
use sha2::Digest;
use tauri::{AppHandle, Emitter};
use tokio::fs::{self, File};
use tokio::io::{AsyncReadExt, AsyncSeekExt, BufReader};
use tokio::sync::{oneshot, watch, Mutex, Notify};

use crate::crypto::{create_ephemeral_keypair, decrypt_frame, derive_session_key, encrypt_frame};
use crate::protocol::{
    DISK_IO_BUFFER_BYTES, FRAME_ACK, FRAME_CHUNK, FRAME_CONTROL, NATIVE_ACK_INTERVAL_CHUNKS,
    NATIVE_CHUNK_SIZE, NATIVE_WINDOW_BYTES, ROLE_INITIATOR, ROLE_RESPONDER,
};
use crate::transfer::{
    finalize_received_file, flush_partial_writers, hash_file_prefix, prepare_resume_writers,
    write_received_chunk, DesktopSessionManager, LocalFileEntry, ManifestFile, OpenReceiveWriter,
};

pub const FREESEND_IROH_ALPN: &[u8] = b"freesend/p2p/1";
const MAX_IROH_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_HELLO_BYTES: usize = 16 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct P2pHello {
    role: String,
    device_name: String,
    public_key_base64: String,
}

fn high_throughput_quic_config() -> QuicTransportConfig {
    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(32 * 1024 * 1024))
        .receive_window(VarInt::from_u32(64 * 1024 * 1024))
        .send_window(64 * 1024 * 1024)
        .initial_rtt(Duration::from_millis(60))
        .build()
}

fn sanitize_device_name(raw: &str) -> String {
    let trimmed: String = raw
        .trim()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    if trimmed.is_empty() {
        "Peer PC".to_string()
    } else {
        trimmed
    }
}

pub fn parse_iroh_ticket(raw: &str) -> Result<EndpointTicket, String> {
    let clean = raw.trim();
    if !clean.starts_with("endpoint") {
        return Err("Invalid P2P ticket format (must start with endpoint...)".to_string());
    }
    EndpointTicket::from_str(clean).map_err(|e| format!("Invalid P2P ticket: {e}"))
}

fn describe_iroh_transport(conn: &Connection) -> &'static str {
    let paths = conn.paths();
    if paths.iter().any(|p| p.is_ip()) {
        "Direct QUIC P2P"
    } else {
        "QUIC Relay P2P"
    }
}

fn spawn_path_upgrade_watcher(app: AppHandle, conn: Connection, peer_id: Option<String>) {
    tokio::spawn(async move {
        let mut stream = conn.paths_stream();
        while let Some(paths) = stream.next().await {
            if paths.iter().any(|p| p.is_ip()) {
                if let Some(ref pid) = peer_id {
                    let _ = app.emit(
                        "freesend://send-event",
                        serde_json::json!({
                            "kind": "transport-update",
                            "peerId": pid,
                            "transport": "Direct QUIC P2P",
                        }),
                    );
                } else {
                    let _ = app.emit(
                        "freesend://recv-event",
                        serde_json::json!({
                            "kind": "transport-update",
                            "transport": "Direct QUIC P2P",
                        }),
                    );
                }
                break;
            }
        }
    });
}

async fn write_iroh_frame(send: &mut SendStream, payload: &[u8]) -> Result<(), String> {
    if payload.len() > MAX_IROH_FRAME_BYTES {
        return Err("Frame exceeds maximum P2P size".to_string());
    }
    let mut packet = Vec::with_capacity(4 + payload.len());
    packet.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    packet.extend_from_slice(payload);
    send.write_all(&packet)
        .await
        .map_err(|e| format!("P2P write failed: {e}"))?;
    Ok(())
}

async fn read_iroh_frame(recv: &mut RecvStream, max_len: usize) -> Result<Vec<u8>, String> {
    let mut len_buf = [0u8; 4];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("P2P read length failed: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > max_len {
        return Err(format!("Invalid P2P frame length: {len}"));
    }
    let mut buf = vec![0u8; len];
    recv.read_exact(&mut buf)
        .await
        .map_err(|e| format!("P2P read payload failed: {e}"))?;
    Ok(buf)
}

pub async fn run_iroh_send(
    app: AppHandle,
    manager: Arc<DesktopSessionManager>,
    join_code: String,
    device_name: String,
    files: Vec<LocalFileEntry>,
    text: Option<String>,
    multi_recipient: bool,
) -> Result<(), String> {
    let (mut cancel_rx, _session_guard) = manager.register_task().await;
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();

    let endpoint = Endpoint::builder(presets::N0)
        .transport_config(high_throughput_quic_config())
        .alpns(vec![FREESEND_IROH_ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("Failed starting direct P2P endpoint: {e}"))?;

    let _ = tokio::time::timeout(Duration::from_secs(5), endpoint.online()).await;
    let ticket = EndpointTicket::new(endpoint.addr()).encode_string();
    let _ = app.emit(
        "freesend://send-event",
        serde_json::json!({
            "kind": "p2p-ticket",
            "ticket": ticket,
        }),
    );

    let files_arc = Arc::new(files);
    let active_peers = Arc::new(AtomicUsize::new(0));
    let max_peers = if multi_recipient { 25 } else { 1 };
    let (stop_tx, stop_rx) = watch::channel(false);

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                let _ = stop_tx.send(true);
                break;
            }
            maybe_incoming = endpoint.accept() => {
                let Some(incoming) = maybe_incoming else {
                    break;
                };
                if active_peers.load(Ordering::SeqCst) >= max_peers {
                    drop(incoming);
                    continue;
                }
                let app_clone = app.clone();
                let join_clone = join_code.clone();
                let dev_clone = sanitize_device_name(&device_name);
                let files_clone = files_arc.clone();
                let text_clone = text.clone();
                let peers_counter = active_peers.clone();
                let peer_stop_rx = stop_rx.clone();
                peers_counter.fetch_add(1, Ordering::SeqCst);

                tokio::spawn(async move {
                    let _ = handle_iroh_send_connection(
                        app_clone,
                        incoming,
                        join_clone,
                        dev_clone,
                        files_clone,
                        total_bytes,
                        text_clone,
                        peer_stop_rx,
                    )
                    .await;
                    peers_counter.fetch_sub(1, Ordering::SeqCst);
                });
            }
        }
    }

    let _ = tokio::time::sleep(Duration::from_millis(80)).await;
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn handle_iroh_send_connection(
    app: AppHandle,
    incoming: iroh::endpoint::Incoming,
    join_code: String,
    device_name: String,
    files: Arc<Vec<LocalFileEntry>>,
    total_bytes: u64,
    text: Option<String>,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let conn = incoming
        .await
        .map_err(|e| format!("P2P accept error: {e}"))?;
    let peer_id = format!(
        "iroh-{}",
        &conn.remote_id().to_string()[..10.min(conn.remote_id().to_string().len())]
    );
    let transport = describe_iroh_transport(&conn).to_string();
    spawn_path_upgrade_watcher(app.clone(), conn.clone(), Some(peer_id.clone()));

    let (mut send_stream, mut recv_stream) = conn
        .accept_bi()
        .await
        .map_err(|e| format!("P2P bi-stream failed: {e}"))?;

    let hello_bytes = read_iroh_frame(&mut recv_stream, MAX_HELLO_BYTES).await?;
    let recv_hello: P2pHello =
        serde_json::from_slice(&hello_bytes).map_err(|_| "Invalid P2P handshake".to_string())?;
    if recv_hello.role != "receiver" {
        return Err("Unexpected peer role in P2P handshake".to_string());
    }
    let peer_name = sanitize_device_name(&recv_hello.device_name);

    let ident = create_ephemeral_keypair()?;
    let my_hello = P2pHello {
        role: "sender".to_string(),
        device_name: device_name.clone(),
        public_key_base64: ident.public_key_b64.clone(),
    };
    let my_hello_bytes = serde_json::to_vec(&my_hello).map_err(|e| e.to_string())?;
    write_iroh_frame(&mut send_stream, &my_hello_bytes).await?;

    let derived = derive_session_key(
        ident.secret,
        &ident.public_key_b64,
        &recv_hello.public_key_base64,
        &join_code,
    )?;
    let cipher = Arc::new(derived.cipher);

    let _ = app.emit(
        "freesend://send-event",
        serde_json::json!({
            "kind": "peer-ready",
            "peerId": peer_id,
            "peerName": peer_name,
            "safetyCode": derived.safety_code,
            "transport": transport,
        }),
    );

    let mut send_seq: u64 = 1;
    let mut last_seq_by_role: HashMap<u32, u64> = HashMap::new();

    let manifest: Vec<ManifestFile> = files
        .iter()
        .map(|f| ManifestFile {
            name: f.name.clone(),
            relative_path: f.relative_path.clone(),
            size: f.size,
            mime_type: "application/octet-stream".to_string(),
        })
        .collect();
    let ctrl = serde_json::json!({
        "kind": "manifest",
        "files": manifest,
        "text": text,
    });
    let enc_manifest = encrypt_frame(
        &cipher,
        FRAME_CONTROL,
        ROLE_INITIATOR,
        send_seq,
        0,
        0,
        ctrl.to_string().as_bytes(),
    )?;
    send_seq += 1;
    write_iroh_frame(&mut send_stream, &enc_manifest).await?;

    let send_seq_arc = Arc::new(Mutex::new(send_seq));
    let mut send_stream_opt = Some(send_stream);
    let acked_by_file = Arc::new(Mutex::new(HashMap::<u32, u64>::new()));
    let ack_notify = Arc::new(Notify::new());
    let (stream_abort_tx, stream_abort_rx) = watch::channel(false);

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                let _ = stream_abort_tx.send(true);
                if let Some(mut s) = send_stream_opt.take() {
                    let seq = {
                        let mut g = send_seq_arc.lock().await;
                        let v = *g;
                        *g += 1;
                        v
                    };
                    if let Ok(enc_cancel) = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_INITIATOR, seq, 0, 0, br#"{"kind":"cancel"}"#) {
                        let _ = tokio::time::timeout(Duration::from_millis(200), write_iroh_frame(&mut s, &enc_cancel)).await;
                    }
                    let _ = s.finish();
                }
                conn.close(1u32.into(), b"sender-cancelled");
                break;
            }
            frame_res = read_iroh_frame(&mut recv_stream, MAX_IROH_FRAME_BYTES) => {
                let Ok(raw_frame) = frame_res else {
                    let _ = stream_abort_tx.send(true);
                    break;
                };
                let Ok(dec) = decrypt_frame(&cipher, &raw_frame, Some(&mut last_seq_by_role)) else {
                    continue;
                };

                if dec.frame_type == FRAME_ACK {
                    acked_by_file.lock().await.insert(dec.meta_a, dec.meta_b);
                    ack_notify.notify_waiters();
                } else if dec.frame_type == FRAME_CONTROL {
                    let Ok(ctrl_val) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else {
                        continue;
                    };
                    let kind = ctrl_val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    if kind == "accept" {
                        if let Some(owned_send_stream) = send_stream_opt.take() {
                            let offsets: HashMap<u32, u64> = ctrl_val
                                .get("offsets")
                                .and_then(|v| v.as_object())
                                .map(|obj| {
                                    obj.iter()
                                        .filter_map(|(k, v)| Some((k.parse::<u32>().ok()?, v.as_u64()?)))
                                        .collect()
                                })
                                .unwrap_or_default();

                            let task_app = app.clone();
                            let task_conn = conn.clone();
                            let task_cipher = cipher.clone();
                            let task_seq = send_seq_arc.clone();
                            let task_acked = acked_by_file.clone();
                            let task_notify = ack_notify.clone();
                            let task_files = files.clone();
                            let task_peer_id = peer_id.clone();
                            let task_peer_name = peer_name.clone();
                            let mut task_sender_stop = stop_rx.clone();
                            let mut task_peer_stop = stream_abort_rx.clone();

                            tokio::spawn(async move {
                                let _ = stream_files_iroh(
                                    &task_app,
                                    &task_conn,
                                    owned_send_stream,
                                    &task_peer_id,
                                    &task_peer_name,
                                    &task_cipher,
                                    task_seq,
                                    task_acked,
                                    task_notify,
                                    &mut task_sender_stop,
                                    &mut task_peer_stop,
                                    &task_files,
                                    total_bytes,
                                    offsets,
                                )
                                .await;
                            });
                        }
                    } else if kind == "decline" || kind == "cancel" {
                        let _ = stream_abort_tx.send(true);
                        conn.close(2u32.into(), b"peer-cancelled");
                        break;
                    } else if kind == "transfer-ack" {
                        let _ = app.emit(
                            "freesend://send-event",
                            serde_json::json!({
                                "kind": "peer-complete",
                                "peerId": peer_id,
                                "peerName": peer_name,
                                "totalBytes": total_bytes,
                            }),
                        );
                        conn.close(0u32.into(), b"done");
                        break;
                    }
                }
            }
        }
    }

    let _ = stream_abort_tx.send(true);
    let _ = app.emit(
        "freesend://send-event",
        serde_json::json!({
            "kind": "peer-left",
            "peerId": peer_id,
        }),
    );
    Ok(())
}

#[allow(clippy::too_many_arguments)]
async fn stream_files_iroh(
    app: &AppHandle,
    conn: &Connection,
    mut send_stream: SendStream,
    peer_id: &str,
    peer_name: &str,
    cipher: &Aes256Gcm,
    send_seq: Arc<Mutex<u64>>,
    acked_by_file: Arc<Mutex<HashMap<u32, u64>>>,
    ack_notify: Arc<Notify>,
    sender_stop: &mut watch::Receiver<bool>,
    peer_stop: &mut watch::Receiver<bool>,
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
        if *sender_stop.borrow() || *peer_stop.borrow() {
            break;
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
            if *sender_stop.borrow() || *peer_stop.borrow() {
                break;
            }
            loop {
                let acked = acked_by_file.lock().await.get(&file_index).copied().unwrap_or(0);
                if offset.saturating_sub(acked) < NATIVE_WINDOW_BYTES {
                    break;
                }
                tokio::select! {
                    _ = sender_stop.changed() => break,
                    _ = peer_stop.changed() => break,
                    _ = tokio::time::timeout(Duration::from_millis(50), ack_notify.notified()) => {}
                }
                if *sender_stop.borrow() || *peer_stop.borrow() {
                    break;
                }
            }
            if *sender_stop.borrow() || *peer_stop.borrow() {
                break;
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

            let enc = encrypt_frame(
                cipher,
                FRAME_CHUNK,
                ROLE_INITIATOR,
                seq,
                file_index,
                offset,
                slice,
            )?;

            tokio::select! {
                _ = sender_stop.changed() => break,
                _ = peer_stop.changed() => break,
                res = write_iroh_frame(&mut send_stream, &enc) => {
                    res?;
                }
            }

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

        if *sender_stop.borrow() || *peer_stop.borrow() {
            break;
        }

        let sha256 = hex::encode(hasher.finalize());
        let mut seq_guard = send_seq.lock().await;
        let seq = *seq_guard;
        *seq_guard += 1;
        drop(seq_guard);

        let done_ctrl = serde_json::json!({
            "kind": "file-done",
            "fileIndex": file_index,
            "sha256": sha256,
        });
        let enc_done = encrypt_frame(
            cipher,
            FRAME_CONTROL,
            ROLE_INITIATOR,
            seq,
            0,
            0,
            done_ctrl.to_string().as_bytes(),
        )?;
        write_iroh_frame(&mut send_stream, &enc_done).await?;
    }

    if *sender_stop.borrow() {
        let mut seq_guard = send_seq.lock().await;
        let seq = *seq_guard;
        *seq_guard += 1;
        drop(seq_guard);
        if let Ok(enc_cancel) = encrypt_frame(cipher, FRAME_CONTROL, ROLE_INITIATOR, seq, 0, 0, br#"{"kind":"cancel"}"#) {
            let _ = tokio::time::timeout(Duration::from_millis(200), write_iroh_frame(&mut send_stream, &enc_cancel)).await;
        }
        let _ = send_stream.finish();
        conn.close(1u32.into(), b"sender-cancelled");
        return Ok(());
    }
    if *peer_stop.borrow() {
        let _ = send_stream.finish();
        return Ok(());
    }

    let mut seq_guard = send_seq.lock().await;
    let seq = *seq_guard;
    *seq_guard += 1;
    drop(seq_guard);
    let end_ctrl = serde_json::json!({ "kind": "transfer-complete" });
    let enc_end = encrypt_frame(
        cipher,
        FRAME_CONTROL,
        ROLE_INITIATOR,
        seq,
        0,
        0,
        end_ctrl.to_string().as_bytes(),
    )?;
    let _ = write_iroh_frame(&mut send_stream, &enc_end).await;
    let _ = send_stream.finish();
    Ok(())
}

pub async fn run_iroh_receive(
    app: AppHandle,
    manager: Arc<DesktopSessionManager>,
    p2p_ticket: String,
    join_code: String,
    default_out_dir: String,
    device_name: String,
) -> Result<(), String> {
    let ticket = parse_iroh_ticket(&p2p_ticket)?;
    let (mut cancel_rx, _session_guard) = manager.register_task().await;

    let endpoint = Endpoint::builder(presets::N0)
        .transport_config(high_throughput_quic_config())
        .bind()
        .await
        .map_err(|e| format!("Failed starting local P2P endpoint: {e}"))?;

    let addr = ticket.endpoint_addr().clone();
    let conn = tokio::select! {
        _ = &mut cancel_rx => {
            let _ = app.emit("freesend://recv-event", serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled" }));
            endpoint.close().await;
            return Ok(());
        }
        res = tokio::time::timeout(Duration::from_secs(20), endpoint.connect(addr, FREESEND_IROH_ALPN)) => {
            match res {
                Ok(Ok(c)) => c,
                Ok(Err(e)) => {
                    endpoint.close().await;
                    return Err(format!("Direct P2P connection failed: {e}"));
                }
                Err(_) => {
                    endpoint.close().await;
                    return Err("Timed out establishing direct P2P NAT tunnel to sender PC.".to_string());
                }
            }
        }
    };

    spawn_path_upgrade_watcher(app.clone(), conn.clone(), None);

    let (mut send_stream, mut recv_stream) = conn
        .open_bi()
        .await
        .map_err(|e| format!("Failed opening P2P data stream: {e}"))?;

    let ident = create_ephemeral_keypair()?;
    let my_hello = P2pHello {
        role: "receiver".to_string(),
        device_name: sanitize_device_name(&device_name),
        public_key_base64: ident.public_key_b64.clone(),
    };
    let my_hello_bytes = serde_json::to_vec(&my_hello).map_err(|e| e.to_string())?;
    write_iroh_frame(&mut send_stream, &my_hello_bytes).await?;

    let sender_hello_bytes = read_iroh_frame(&mut recv_stream, MAX_HELLO_BYTES).await?;
    let sender_hello: P2pHello = serde_json::from_slice(&sender_hello_bytes)
        .map_err(|_| "Invalid sender P2P handshake".to_string())?;
    if sender_hello.role != "sender" {
        endpoint.close().await;
        return Err("Remote peer did not present sender role".to_string());
    }
    let sender_name = sanitize_device_name(&sender_hello.device_name);

    let derived = derive_session_key(
        ident.secret,
        &ident.public_key_b64,
        &sender_hello.public_key_base64,
        &join_code,
    )?;
    let cipher = derived.cipher;
    let transport = describe_iroh_transport(&conn).to_string();

    let _ = app.emit(
        "freesend://recv-event",
        serde_json::json!({
            "kind": "ready",
            "peerName": sender_name,
            "safetyCode": derived.safety_code,
            "transport": transport,
        }),
    );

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
                if let Ok(enc) = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                    let _ = tokio::time::timeout(Duration::from_millis(200), write_iroh_frame(&mut send_stream, &enc)).await;
                    let _ = send_stream.finish();
                }
                let _ = app.emit(
                    "freesend://recv-event",
                    serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled" }),
                );
                break;
            }
            res = read_iroh_frame(&mut recv_stream, MAX_IROH_FRAME_BYTES) => {
                let raw = match res {
                    Ok(r) => r,
                    Err(_) => {
                        if !completed_ok {
                            let _ = app.emit(
                                "freesend://recv-event",
                                serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled by sender" }),
                            );
                        }
                        break;
                    }
                };
                let dec = decrypt_frame(&cipher, &raw, Some(&mut last_seq_by_role))
                    .map_err(|_| "Failed verifying encrypted P2P frame (wrong Join Code?)".to_string())?;

                if dec.frame_type == FRAME_CONTROL {
                    let Ok(ctrl) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else {
                        continue;
                    };
                    let kind = ctrl.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    if kind == "manifest" {
                        manifest = ctrl
                            .get("files")
                            .and_then(|v| serde_json::from_value::<Vec<ManifestFile>>(v.clone()).ok())
                            .unwrap_or_default();
                        total_bytes = manifest.iter().map(|f| f.size).sum();
                        let text = ctrl.get("text").and_then(|v| v.as_str());

                        let (acc_tx, acc_rx) = oneshot::channel::<String>();
                        *manager.pending_accept.lock().await = Some(acc_tx);

                        let _ = app.emit(
                            "freesend://recv-event",
                            serde_json::json!({
                                "kind": "manifest",
                                "files": manifest,
                                "text": text,
                                "totalBytes": total_bytes,
                            }),
                        );

                        if manifest.is_empty() {
                            completed_ok = true;
                            let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                            let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                            let _ = write_iroh_frame(&mut send_stream, &enc).await;
                            let _ = send_stream.finish();
                            break;
                        }

                        let chosen_dir = tokio::select! {
                            _ = &mut cancel_rx => {
                                if let Ok(enc) = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                                    let _ = tokio::time::timeout(Duration::from_millis(200), write_iroh_frame(&mut send_stream, &enc)).await;
                                }
                                let _ = app.emit(
                                    "freesend://recv-event",
                                    serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled" }),
                                );
                                break;
                            }
                            d = acc_rx => match d {
                                Ok(dir) => dir,
                                Err(_) => {
                                    completed_ok = true;
                                    let dec_msg = serde_json::json!({ "kind": "decline" });
                                    let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, dec_msg.to_string().as_bytes())?;
                                    let _ = write_iroh_frame(&mut send_stream, &enc).await;
                                    break;
                                }
                            }
                        };

                        out_dir = PathBuf::from(chosen_dir);
                        fs::create_dir_all(&out_dir).await.map_err(|e| e.to_string())?;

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
                        let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, acc_msg.to_string().as_bytes())?;
                        send_seq += 1;
                        write_iroh_frame(&mut send_stream, &enc).await?;
                    } else if kind == "cancel" {
                        let _ = app.emit(
                            "freesend://recv-event",
                            serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled by sender" }),
                        );
                        break;
                    } else if kind == "file-done" {
                        if !manifest_accepted {
                            continue;
                        }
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
                            completed_ok = true;
                            let _ = app.emit(
                                "freesend://recv-event",
                                serde_json::json!({ "kind": "error", "message": msg }),
                            );
                            break;
                        }
                        let acked = file_received.get(&idx).copied().unwrap_or(0);
                        let enc = encrypt_frame(&cipher, FRAME_ACK, ROLE_RESPONDER, send_seq, idx, acked, &[])?;
                        send_seq += 1;
                        let _ = write_iroh_frame(&mut send_stream, &enc).await;
                    } else if kind == "transfer-complete" {
                        completed_ok = true;
                        let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                        let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                        let _ = write_iroh_frame(&mut send_stream, &enc).await;
                        let _ = send_stream.finish();
                        let _ = app.emit(
                            "freesend://recv-event",
                            serde_json::json!({
                                "kind": "complete",
                                "outDir": out_dir.to_string_lossy(),
                                "totalBytes": received_total,
                            }),
                        );
                        break;
                    }
                } else if dec.frame_type == FRAME_CHUNK {
                    if !manifest_accepted {
                        continue;
                    }
                    let idx = dec.meta_a;
                    let Some(meta) = manifest.get(idx as usize) else {
                        continue;
                    };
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
                            completed_ok = true;
                            let _ = app.emit(
                                "freesend://recv-event",
                                serde_json::json!({ "kind": "error", "message": msg }),
                            );
                            break;
                        }
                    };

                    newly_received += dec.plaintext.len() as u64;
                    let since_ack = chunks_since_ack.get(&idx).copied().unwrap_or(0) + 1;
                    if since_ack >= NATIVE_ACK_INTERVAL_CHUNKS {
                        chunks_since_ack.insert(idx, 0);
                        let enc = encrypt_frame(&cipher, FRAME_ACK, ROLE_RESPONDER, send_seq, idx, done, &[])?;
                        send_seq += 1;
                        let _ = write_iroh_frame(&mut send_stream, &enc).await;
                    } else {
                        chunks_since_ack.insert(idx, since_ack);
                    }

                    if last_emit.elapsed().as_millis() >= 120 || received_total == total_bytes {
                        last_emit = Instant::now();
                        let secs = started.elapsed().as_secs_f64().max(0.05);
                        let _ = app.emit(
                            "freesend://recv-event",
                            serde_json::json!({
                                "kind": "progress",
                                "receivedBytes": received_total,
                                "totalBytes": total_bytes,
                                "speed": (newly_received as f64) / secs,
                                "file": meta.relative_path,
                            }),
                        );
                    }
                }
            }
        }
    }

    flush_partial_writers(&mut writers).await;
    conn.close(0u32.into(), b"done");
    let _ = tokio::time::timeout(Duration::from_secs(2), endpoint.close()).await;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use iroh::{EndpointAddr, PublicKey, TransportAddr};

    #[test]
    fn iroh_ticket_round_trip_and_validation() {
        let pk = PublicKey::from_str(
            "ae58ff8833241ac82d6ff7611046ed67b5072d142c588d0063e942d9a75502b6",
        )
        .unwrap();
        let addr = EndpointAddr::from_parts(
            pk,
            [TransportAddr::Ip("127.0.0.1:41234".parse().unwrap())],
        );
        let encoded = EndpointTicket::new(addr.clone()).encode_string();
        assert!(encoded.starts_with("endpoint"));

        let decoded = parse_iroh_ticket(&encoded).unwrap();
        assert_eq!(decoded.endpoint_addr(), &addr);

        assert!(parse_iroh_ticket("http://evil.example.com").is_err());
        assert!(parse_iroh_ticket("endpointinvalid").is_err());
    }
}
