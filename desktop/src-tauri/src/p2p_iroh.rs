use std::collections::HashMap;
use std::path::PathBuf;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use futures_util::StreamExt;
use iroh::endpoint::{presets, Connection, QuicTransportConfig, RecvStream, SendStream, VarInt};
use iroh::Endpoint;
use iroh_tickets::endpoint::EndpointTicket;
use iroh_tickets::Ticket;
use serde::{Deserialize, Serialize};
use tokio::sync::{mpsc, oneshot, watch, Mutex};

use crate::crypto::{
    create_ephemeral_keypair, decrypt_frame_excluding_role, derive_session_key, encrypt_frame,
    SessionCipher,
};
use crate::fast_pipeline::{
    accept_authenticated_tcp_v2_streams, build_tcp_candidates_with_ips, connect_tcp_v2_streams,
    extract_iroh_peer_tcp_candidates, handle_embedded_fsend2_stream, scan_resume_offsets,
    send_over_framed_streams_with_chunk_size, spawn_framed_receivers, EventSink, FileDoneDigest,
    ReceivePipelineHandle, TcpV2Router, TCP_V2_STREAMS,
};
use crate::protocol::{
    AEAD_TAG_SIZE, FRAME_CONTROL, HEADER_SIZE, NATIVE_CHUNK_SIZE, ROLE_INITIATOR, ROLE_RESPONDER,
};
use crate::transfer::{DesktopSessionManager, LocalFileEntry, ManifestFile};
use crate::upnp::WanPortInfo;

pub const FREESEND_IROH_ALPN: &[u8] = b"freesend/p2p/1";
const MAX_IROH_FRAME_BYTES: usize = 8 * 1024 * 1024;
const MAX_HELLO_BYTES: usize = 32 * 1024;
const QUIC_STREAM_MAGIC: &[u8; 4] = b"FSDQ";
const DIRECT_QUIC_DATA_STREAMS: usize = 2;
const DIRECT_QUIC_CHUNK_SIZE: usize = 512 * 1024;
const RELAY_QUIC_DATA_STREAMS: usize = 1;
const RELAY_QUIC_CHUNK_SIZE: usize = 256 * 1024;

#[derive(Debug, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
struct P2pHello {
    role: String,
    device_name: String,
    public_key_base64: String,
    #[serde(default)]
    tcp_endpoints: Vec<String>,
}

fn high_throughput_quic_config() -> QuicTransportConfig {
    let mut cubic = noq_proto::congestion::CubicConfig::default();
    cubic.initial_window(512 * 1024);

    QuicTransportConfig::builder()
        .stream_receive_window(VarInt::from_u32(16 * 1024 * 1024))
        .receive_window(VarInt::from_u32(32 * 1024 * 1024))
        .send_window(32 * 1024 * 1024)
        .congestion_controller_factory(Arc::new(cubic))
        .initial_rtt(Duration::from_millis(50))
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

fn spawn_path_upgrade_watcher(
    sink: EventSink,
    conn: Connection,
    peer_id: Option<String>,
    tcp_upgraded: Arc<AtomicBool>,
) {
    tokio::spawn(async move {
        let mut stream = conn.paths_stream();
        while let Some(paths) = stream.next().await {
            if tcp_upgraded.load(Ordering::Acquire) {
                break;
            }
            if paths.iter().any(|p| p.is_ip()) {
                if tcp_upgraded.load(Ordering::Acquire) {
                    break;
                }
                if let Some(ref pid) = peer_id {
                    sink.emit(
                        "freesend://send-event",
                        serde_json::json!({
                            "kind": "transport-update",
                            "peerId": pid,
                            "transport": "Direct QUIC P2P",
                        }),
                    );
                } else {
                    sink.emit(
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

async fn send_encrypted_ctrl(
    ctrl_send: &Arc<Mutex<SendStream>>,
    cipher: &SessionCipher,
    send_seq: &Arc<Mutex<u64>>,
    sender_role: u32,
    payload: &[u8],
) -> Result<(), String> {
    let seq = {
        let mut g = send_seq.lock().await;
        let v = *g;
        *g += 1;
        v
    };
    let enc = encrypt_frame(cipher, FRAME_CONTROL, sender_role, seq, 0, 0, payload)?;
    let mut stream = ctrl_send.lock().await;
    write_iroh_frame(&mut stream, &enc).await
}

#[allow(clippy::too_many_arguments)]
pub async fn run_iroh_send(
    app: tauri::AppHandle,
    manager: Arc<DesktopSessionManager>,
    join_code: String,
    device_name: String,
    files: Vec<LocalFileEntry>,
    text: Option<String>,
    multi_recipient: bool,
    embedded_port: Option<u16>,
    wan_info: Option<WanPortInfo>,
    tcp_router: TcpV2Router,
    ticket_tx: Option<watch::Sender<Option<String>>>,
) -> Result<(), String> {
    run_iroh_send_with_sink(
        EventSink::from_app(app),
        manager,
        join_code,
        device_name,
        files,
        text,
        multi_recipient,
        embedded_port,
        wan_info,
        tcp_router,
        ticket_tx,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_iroh_send_with_sink(
    sink: EventSink,
    manager: Arc<DesktopSessionManager>,
    join_code: String,
    device_name: String,
    files: Vec<LocalFileEntry>,
    text: Option<String>,
    multi_recipient: bool,
    embedded_port: Option<u16>,
    wan_info: Option<WanPortInfo>,
    tcp_router: TcpV2Router,
    ticket_tx: Option<watch::Sender<Option<String>>>,
) -> Result<(), String> {
    let (mut cancel_rx, _session_guard) = manager.register_task().await;
    let total_bytes: u64 = files.iter().map(|f| f.size).sum();

    let eph_listener = tokio::net::TcpListener::bind("0.0.0.0:0").await.ok();
    let eph_port = eph_listener
        .as_ref()
        .and_then(|l| l.local_addr().ok())
        .map(|a| a.port());

    let endpoint = Endpoint::builder(presets::N0)
        .transport_config(high_throughput_quic_config())
        .alpns(vec![FREESEND_IROH_ALPN.to_vec()])
        .bind()
        .await
        .map_err(|e| format!("Failed starting direct P2P endpoint: {e}"))?;

    let _ = tokio::time::timeout(Duration::from_secs(3), endpoint.online()).await;
    let endpoint_addr = endpoint.addr();
    let extra_ips: Vec<std::net::IpAddr> = endpoint_addr.ip_addrs().map(|a| a.ip()).collect();
    let tcp_endpoints = Arc::new(build_tcp_candidates_with_ips(
        eph_port,
        embedded_port,
        wan_info.as_ref(),
        &extra_ips,
    ));
    let ticket = EndpointTicket::new(endpoint_addr).encode_string();
    if let Some(ref tx) = ticket_tx {
        let _ = tx.send(Some(ticket.clone()));
    }
    sink.emit(
        "freesend://send-event",
        serde_json::json!({
            "kind": "p2p-ticket",
            "ticket": ticket,
        }),
    );

    let (stop_tx, stop_rx) = watch::channel(false);

    if let Some(listener) = eph_listener {
        let router_clone = tcp_router.clone();
        let mut eph_stop_rx = stop_rx.clone();
        tokio::spawn(async move {
            loop {
                tokio::select! {
                    _ = eph_stop_rx.changed() => break,
                    res = listener.accept() => {
                        let Ok((sock, _)) = res else { break; };
                        let r = router_clone.clone();
                        tokio::spawn(async move {
                            handle_embedded_fsend2_stream(sock, &r).await;
                        });
                    }
                }
            }
        });
    }

    let files_arc = Arc::new(files);
    let active_peers = Arc::new(AtomicUsize::new(0));
    let max_peers = if multi_recipient { 25 } else { 1 };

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
                let sink_clone = sink.clone();
                let join_clone = join_code.clone();
                let dev_clone = sanitize_device_name(&device_name);
                let files_clone = files_arc.clone();
                let text_clone = text.clone();
                let peers_counter = active_peers.clone();
                let peer_stop_rx = stop_rx.clone();
                let endpoints_clone = tcp_endpoints.clone();
                let router_clone = tcp_router.clone();
                let mgr_clone = manager.clone();
                peers_counter.fetch_add(1, Ordering::SeqCst);

                tokio::spawn(async move {
                    let _ = handle_iroh_send_connection(
                        sink_clone,
                        mgr_clone,
                        incoming,
                        join_clone,
                        dev_clone,
                        files_clone,
                        total_bytes,
                        text_clone,
                        endpoints_clone,
                        router_clone,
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
    sink: EventSink,
    manager: Arc<DesktopSessionManager>,
    incoming: iroh::endpoint::Incoming,
    join_code: String,
    device_name: String,
    files: Arc<Vec<LocalFileEntry>>,
    total_bytes: u64,
    text: Option<String>,
    tcp_endpoints: Arc<Vec<String>>,
    tcp_router: TcpV2Router,
    mut stop_rx: watch::Receiver<bool>,
) -> Result<(), String> {
    let conn = incoming
        .await
        .map_err(|e| format!("P2P accept error: {e}"))?;
    let peer_id = format!(
        "iroh-{}",
        &conn.remote_id().to_string()[..10.min(conn.remote_id().to_string().len())]
    );
    let initial_transport = describe_iroh_transport(&conn).to_string();
    let tcp_upgraded = Arc::new(AtomicBool::new(false));
    spawn_path_upgrade_watcher(sink.clone(), conn.clone(), Some(peer_id.clone()), tcp_upgraded.clone());

    let (mut ctrl_send, mut ctrl_recv) = conn
        .accept_bi()
        .await
        .map_err(|e| format!("P2P bi-stream failed: {e}"))?;

    let hello_bytes = read_iroh_frame(&mut ctrl_recv, MAX_HELLO_BYTES).await?;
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
        tcp_endpoints: (*tcp_endpoints).clone(),
    };

    let derived = derive_session_key(
        ident.secret,
        &ident.public_key_b64,
        &recv_hello.public_key_base64,
        &join_code,
    )?;
    let cipher = derived.cipher;
    let session_id = derived.session_id;
    let tcp_auth_key = derived.tcp_auth_key;

    // Register & start authenticating FSEND2 TCP streams BEFORE sending my_hello
    // so receiver probing never stalls waiting on challenge-response.
    let (tcp_tx, mut tcp_rx) = mpsc::unbounded_channel();
    let _route_guard = tcp_router.register(session_id, tcp_tx);
    let (tcp_cancel_tx, mut tcp_cancel_rx) = watch::channel(false);
    let mut tcp_auth_task = Some(tokio::spawn(async move {
        accept_authenticated_tcp_v2_streams(
            &mut tcp_rx,
            tcp_auth_key,
            session_id,
            TCP_V2_STREAMS,
            Duration::from_secs(3600),
            &mut tcp_cancel_rx,
        )
        .await
    }));

    let my_hello_bytes = serde_json::to_vec(&my_hello).map_err(|e| e.to_string())?;
    write_iroh_frame(&mut ctrl_send, &my_hello_bytes).await?;

    sink.emit(
        "freesend://send-event",
        serde_json::json!({
            "kind": "peer-ready",
            "peerId": peer_id,
            "peerName": peer_name,
            "safetyCode": derived.safety_code,
            "transport": initial_transport,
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
    write_iroh_frame(&mut ctrl_send, &enc_manifest).await?;

    let send_seq_arc = Arc::new(Mutex::new(send_seq));
    let ctrl_send_arc = Arc::new(Mutex::new(ctrl_send));
    let (stream_abort_tx, stream_abort_rx) = watch::channel(false);
    let abort_flag = Arc::new(AtomicBool::new(false));
    let (pause_flag, mut pause_cmd_rx) = manager.register_peer_pause(&peer_id).await;
    let transfer_paused_ms = Arc::new(AtomicU64::new(0));
    let mut pause_started: Option<Instant> = None;
    let mut transfer_started = false;
    let transfer_avg_speed = Arc::new(std::sync::Mutex::new(0.0f64));

    loop {
        tokio::select! {
            _ = stop_rx.changed() => {
                abort_flag.store(true, Ordering::Release);
                let _ = tcp_cancel_tx.send(true);
                let _ = stream_abort_tx.send(true);
                let _ = tokio::time::timeout(
                    Duration::from_millis(200),
                    send_encrypted_ctrl(&ctrl_send_arc, &cipher, &send_seq_arc, ROLE_INITIATOR, br#"{"kind":"cancel"}"#),
                ).await;
                let _ = ctrl_send_arc.lock().await.finish();
                conn.close(1u32.into(), b"sender-cancelled");
                break;
            }
            Some(paused) = pause_cmd_rx.recv() => {
                pause_flag.store(paused, Ordering::Release);
                if transfer_started {
                    if paused {
                        if pause_started.is_none() {
                            pause_started = Some(Instant::now());
                        }
                    } else if let Some(ps) = pause_started.take() {
                        transfer_paused_ms.fetch_add(ps.elapsed().as_millis() as u64, Ordering::Relaxed);
                    }
                }
                let ctrl_msg = if paused { br#"{"kind":"pause"}"#.as_slice() } else { br#"{"kind":"resume"}"#.as_slice() };
                let _ = send_encrypted_ctrl(&ctrl_send_arc, &cipher, &send_seq_arc, ROLE_INITIATOR, ctrl_msg).await;
                sink.emit(
                    "freesend://send-event",
                    serde_json::json!({
                        "kind": "peer-paused",
                        "peerId": peer_id,
                        "paused": paused,
                    }),
                );
            }
            frame_res = read_iroh_frame(&mut ctrl_recv, MAX_IROH_FRAME_BYTES) => {
                let Ok(raw_frame) = frame_res else {
                    abort_flag.store(true, Ordering::Release);
                    let _ = tcp_cancel_tx.send(true);
                    let _ = stream_abort_tx.send(true);
                    break;
                };
                let Ok(dec) = decrypt_frame_excluding_role(
                    &cipher,
                    &raw_frame,
                    Some(&mut last_seq_by_role),
                    Some(ROLE_INITIATOR),
                ) else {
                    continue;
                };

                if dec.frame_type == FRAME_CONTROL {
                    let Ok(ctrl_val) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else {
                        continue;
                    };
                    let kind = ctrl_val.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                    if kind == "pause" || kind == "resume" {
                        let paused = kind == "pause";
                        pause_flag.store(paused, Ordering::Release);
                        if transfer_started {
                            if paused {
                                if pause_started.is_none() {
                                    pause_started = Some(Instant::now());
                                }
                            } else if let Some(ps) = pause_started.take() {
                                transfer_paused_ms.fetch_add(ps.elapsed().as_millis() as u64, Ordering::Relaxed);
                            }
                        }
                        sink.emit(
                            "freesend://send-event",
                            serde_json::json!({
                                "kind": "peer-paused",
                                "peerId": peer_id,
                                "paused": paused,
                            }),
                        );
                    } else if kind == "accept" && !transfer_started {
                        transfer_started = true;
                        transfer_paused_ms.store(0, Ordering::Release);
                        pause_started = if pause_flag.load(Ordering::Acquire) {
                            Some(Instant::now())
                        } else {
                            None
                        };
                        let offsets: HashMap<u32, u64> = ctrl_val
                            .get("offsets")
                            .and_then(|v| v.as_object())
                            .map(|obj| {
                                obj.iter()
                                    .filter_map(|(k, v)| Some((k.parse::<u32>().ok()?, v.as_u64()?)))
                                    .collect()
                            })
                            .unwrap_or_default();
                        let transport_req = ctrl_val
                            .get("transport")
                            .and_then(|v| v.as_str())
                            .unwrap_or("quic-multi")
                            .to_string();
                        let stream_count = ctrl_val
                            .get("streams")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(DIRECT_QUIC_DATA_STREAMS as u64)
                            .clamp(1, 8) as usize;
                        let quic_chunk_size = ctrl_val
                            .get("chunkSize")
                            .and_then(|v| v.as_u64())
                            .unwrap_or(DIRECT_QUIC_CHUNK_SIZE as u64)
                            .clamp(64 * 1024, NATIVE_CHUNK_SIZE as u64) as usize;

                        let auth_task_opt = tcp_auth_task.take();
                        let sink_c = sink.clone();
                        let conn_c = conn.clone();
                        let cipher_c = cipher.clone();
                        let seq_c = send_seq_arc.clone();
                        let ctrl_c = ctrl_send_arc.clone();
                        let files_c = files.clone();
                        let peer_id_c = peer_id.clone();
                        let peer_name_c = peer_name.clone();
                        let abort_c = abort_flag.clone();
                        let pause_c = pause_flag.clone();
                        let tcp_up_c = tcp_upgraded.clone();
                        let tcp_cancel_tx_c = tcp_cancel_tx.clone();
                        let mut peer_stop_c = stream_abort_rx.clone();
                        let avg_speed_c = transfer_avg_speed.clone();
                        let paused_ms_c = transfer_paused_ms.clone();

                        tokio::spawn(async move {
                            let resumed_bytes: u64 = files_c
                                .iter()
                                .enumerate()
                                .map(|(i, f)| offsets.get(&(i as u32)).copied().unwrap_or(0).min(f.size))
                                .sum();
                            let expected_newly_sent = total_bytes.saturating_sub(resumed_bytes);

                            let (done_tx, mut done_rx) = mpsc::unbounded_channel::<FileDoneDigest>();
                            let ctrl_fwd = ctrl_c.clone();
                            let cipher_fwd = cipher_c.clone();
                            let seq_fwd = seq_c.clone();
                            let fwd_handle = tokio::spawn(async move {
                                while let Some(d) = done_rx.recv().await {
                                    let msg = serde_json::json!({
                                        "kind": "file-done",
                                        "fileIndex": d.file_index,
                                        "sha256": d.sha256,
                                    });
                                    let _ = send_encrypted_ctrl(
                                        &ctrl_fwd,
                                        &cipher_fwd,
                                        &seq_fwd,
                                        ROLE_INITIATOR,
                                        msg.to_string().as_bytes(),
                                    )
                                    .await;
                                }
                            });

                            let progress_sink = sink_c.clone();
                            let progress_pid = peer_id_c.clone();
                            let progress_pname = peer_name_c.clone();
                            let progress_cb = move |sent: u64, total: u64, speed: f64, rel_path: &str| {
                                progress_sink.emit(
                                    "freesend://send-event",
                                    serde_json::json!({
                                        "kind": "progress",
                                        "peerId": progress_pid,
                                        "peerName": progress_pname,
                                        "sentBytes": sent,
                                        "totalBytes": total,
                                        "speed": speed,
                                        "file": rel_path,
                                    }),
                                );
                            };

                            let xfer_started = Instant::now();
                            let send_res = if transport_req == "tcp-v2" {
                                tcp_up_c.store(true, Ordering::Release);
                                sink_c.emit(
                                    "freesend://send-event",
                                    serde_json::json!({
                                        "kind": "transport-update",
                                        "peerId": peer_id_c,
                                        "transport": "Direct 4x TCP P2P",
                                    }),
                                );
                                match auth_task_opt {
                                    Some(h) => match tokio::time::timeout(Duration::from_secs(6), h).await {
                                        Ok(Ok(Ok(pairs))) => {
                                            let write_halves: Vec<_> =
                                                pairs.into_iter().map(|(_, s)| s.into_split().1).collect();
                                            send_over_framed_streams_with_chunk_size(
                                                write_halves,
                                                cipher_c.clone(),
                                                &files_c,
                                                offsets,
                                                NATIVE_CHUNK_SIZE,
                                                36,
                                                abort_c.clone(),
                                                pause_c.clone(),
                                                peer_stop_c.clone(),
                                                done_tx,
                                                progress_cb,
                                                |mut w| async move {
                                                    let _ = tokio::io::AsyncWriteExt::shutdown(&mut w).await;
                                                },
                                            )
                                            .await
                                        }
                                        Ok(Ok(Err(e))) => Err(e),
                                        Ok(Err(e)) => Err(format!("TCP accept task panicked: {e}")),
                                        Err(_) => Err("Timed out awaiting direct TCP streams".to_string()),
                                    },
                                    None => Err("Missing direct TCP acceptor".to_string()),
                                }
                            } else {
                                let _ = tcp_cancel_tx_c.send(true);
                                if let Some(h) = auth_task_opt {
                                    h.abort();
                                }
                                let mut indexed_send: Vec<(u32, SendStream, RecvStream)> =
                                    Vec::with_capacity(stream_count);
                                let mut accept_err: Option<String> = None;
                                for _ in 0..stream_count {
                                    tokio::select! {
                                        _ = peer_stop_c.changed() => {
                                            accept_err = Some("Transfer cancelled".to_string());
                                            break;
                                        }
                                        res = tokio::time::timeout(Duration::from_secs(10), conn_c.accept_bi()) => {
                                            match res {
                                                Ok(Ok((s, mut r))) => {
                                                    let mut tag = [0u8; 8];
                                                    if r.read_exact(&mut tag).await.is_err() || &tag[0..4] != QUIC_STREAM_MAGIC {
                                                        accept_err = Some("Invalid QUIC data stream header".to_string());
                                                        break;
                                                    }
                                                    let idx = u32::from_be_bytes(tag[4..8].try_into().unwrap());
                                                    indexed_send.push((idx, s, r));
                                                }
                                                Ok(Err(e)) => {
                                                    accept_err = Some(format!("QUIC data stream accept failed: {e}"));
                                                    break;
                                                }
                                                Err(_) => {
                                                    accept_err = Some("Timed out waiting for QUIC data streams".to_string());
                                                    break;
                                                }
                                            }
                                        }
                                    }
                                }
                                if let Some(err) = accept_err {
                                    Err(err)
                                } else {
                                    indexed_send.sort_by_key(|(idx, _, _)| *idx);
                                    let mut sends = Vec::with_capacity(indexed_send.len());
                                    let mut recvs_keepalive = Vec::with_capacity(indexed_send.len());
                                    for (_, s, r) in indexed_send {
                                        sends.push(s);
                                        recvs_keepalive.push(r);
                                    }
                                    let q_pool = (stream_count * 8).max(8);
                                    let r = send_over_framed_streams_with_chunk_size(
                                        sends,
                                        cipher_c.clone(),
                                        &files_c,
                                        offsets,
                                        quic_chunk_size,
                                        q_pool,
                                        abort_c.clone(),
                                        pause_c.clone(),
                                        peer_stop_c.clone(),
                                        done_tx,
                                        progress_cb,
                                        |mut s| async move {
                                            let _ = s.finish();
                                        },
                                    )
                                    .await;
                                    drop(recvs_keepalive);
                                    r
                                }
                            };

                            let _ = fwd_handle.await;
                            let paused_dur = Duration::from_millis(paused_ms_c.load(Ordering::Relaxed));
                            let elapsed = xfer_started
                                .elapsed()
                                .saturating_sub(paused_dur)
                                .as_secs_f64()
                                .max(0.01);
                            *avg_speed_c.lock().unwrap() = (expected_newly_sent as f64) / elapsed;

                            if send_res.is_ok() && !*peer_stop_c.borrow() && !abort_c.load(Ordering::Acquire) {
                                let end_ctrl = serde_json::json!({ "kind": "transfer-complete" });
                                let _ = send_encrypted_ctrl(
                                    &ctrl_c,
                                    &cipher_c,
                                    &seq_c,
                                    ROLE_INITIATOR,
                                    end_ctrl.to_string().as_bytes(),
                                )
                                .await;
                            }
                        });
                    } else if kind == "decline" || kind == "cancel" {
                        abort_flag.store(true, Ordering::Release);
                        let _ = tcp_cancel_tx.send(true);
                        let _ = stream_abort_tx.send(true);
                        conn.close(2u32.into(), b"peer-cancelled");
                        break;
                    } else if kind == "transfer-ack" {
                        let avg_speed = *transfer_avg_speed.lock().unwrap();
                        sink.emit(
                            "freesend://send-event",
                            serde_json::json!({
                                "kind": "peer-complete",
                                "peerId": peer_id,
                                "peerName": peer_name,
                                "totalBytes": total_bytes,
                                "avgSpeed": avg_speed,
                            }),
                        );
                        conn.close(0u32.into(), b"done");
                        break;
                    }
                }
            }
        }
    }

    let _ = tcp_cancel_tx.send(true);
    if let Some(h) = tcp_auth_task.take() {
        h.abort();
    }
    let _ = stream_abort_tx.send(true);
    manager.remove_peer_pause(&peer_id).await;
    sink.emit(
        "freesend://send-event",
        serde_json::json!({
            "kind": "peer-left",
            "peerId": peer_id,
        }),
    );
    Ok(())
}

pub async fn run_iroh_receive(
    app: tauri::AppHandle,
    manager: Arc<DesktopSessionManager>,
    p2p_ticket: String,
    join_code: String,
    default_out_dir: String,
    device_name: String,
) -> Result<(), String> {
    let (cancel_rx, _session_guard) = manager.register_task().await;
    run_iroh_receive_with_task(
        EventSink::from_app(app),
        manager,
        p2p_ticket,
        join_code,
        default_out_dir,
        device_name,
        cancel_rx,
        None,
        false,
    )
    .await
}

#[allow(clippy::too_many_arguments)]
pub(crate) async fn run_iroh_receive_with_task(
    sink: EventSink,
    manager: Arc<DesktopSessionManager>,
    p2p_ticket: String,
    join_code: String,
    default_out_dir: String,
    device_name: String,
    mut cancel_rx: oneshot::Receiver<()>,
    preaccepted_dir: Option<PathBuf>,
    force_quic_only: bool,
) -> Result<(), String> {
    let ticket = parse_iroh_ticket(&p2p_ticket)?;

    let endpoint = Endpoint::builder(presets::N0)
        .transport_config(high_throughput_quic_config())
        .bind()
        .await
        .map_err(|e| format!("Failed starting local P2P endpoint: {e}"))?;

    let addr = ticket.endpoint_addr().clone();
    let conn = tokio::select! {
        _ = &mut cancel_rx => {
            sink.emit("freesend://recv-event", serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled" }));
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

    let tcp_upgraded = Arc::new(AtomicBool::new(false));
    spawn_path_upgrade_watcher(sink.clone(), conn.clone(), None, tcp_upgraded.clone());

    let (mut ctrl_send, mut ctrl_recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("Failed opening P2P control stream: {e}"))?;

    let ident = create_ephemeral_keypair()?;
    let my_hello = P2pHello {
        role: "receiver".to_string(),
        device_name: sanitize_device_name(&device_name),
        public_key_base64: ident.public_key_b64.clone(),
        tcp_endpoints: Vec::new(),
    };
    let my_hello_bytes = serde_json::to_vec(&my_hello).map_err(|e| e.to_string())?;
    write_iroh_frame(&mut ctrl_send, &my_hello_bytes).await?;

    let sender_hello_bytes = read_iroh_frame(&mut ctrl_recv, MAX_HELLO_BYTES).await?;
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
    let initial_transport = describe_iroh_transport(&conn).to_string();

    sink.emit(
        "freesend://recv-event",
        serde_json::json!({
            "kind": "ready",
            "peerName": sender_name,
            "safetyCode": derived.safety_code,
            "transport": initial_transport,
        }),
    );

    let mut send_seq: u64 = 1;
    let mut last_seq_by_role: HashMap<u32, u64> = HashMap::new();
    let mut out_dir = PathBuf::from(default_out_dir);

    let mut recv_pipe_opt: Option<ReceivePipelineHandle> = None;
    let mut recv_joins: Vec<tokio::task::JoinHandle<Result<(), String>>> = Vec::new();
    let mut quic_send_keepalive: Vec<SendStream> = Vec::new();
    let (recv_stop_tx, recv_stop_rx) = watch::channel(false);
    let recv_abort_flag = Arc::new(AtomicBool::new(false));
    let mut pause_rx = manager.subscribe_pause();
    let recv_pause_flag = Arc::new(AtomicBool::new(*pause_rx.borrow_and_update()));
    let mut pause_started: Option<Instant> = None;
    let mut paused_duration = Duration::ZERO;
    let mut transfer_started = Instant::now();
    let mut resumed_bytes_total: u64 = 0;

    loop {
        tokio::select! {
            _ = &mut cancel_rx => {
                let _ = recv_stop_tx.send(true);
                if let Some(ref rp) = recv_pipe_opt {
                    rp.abort();
                }
                if let Ok(enc) = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                    let _ = tokio::time::timeout(Duration::from_millis(200), write_iroh_frame(&mut ctrl_send, &enc)).await;
                    let _ = ctrl_send.finish();
                }
                sink.emit(
                    "freesend://recv-event",
                    serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled" }),
                );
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
                let ctrl_msg = if paused { br#"{"kind":"pause"}"#.as_slice() } else { br#"{"kind":"resume"}"#.as_slice() };
                if let Ok(enc) = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ctrl_msg) {
                    send_seq += 1;
                    let _ = write_iroh_frame(&mut ctrl_send, &enc).await;
                }
                sink.emit(
                    "freesend://recv-event",
                    serde_json::json!({ "kind": "paused", "paused": paused }),
                );
            }
            res = read_iroh_frame(&mut ctrl_recv, MAX_IROH_FRAME_BYTES) => {
                let raw = match res {
                    Ok(r) => r,
                    Err(_) => {
                        let _ = recv_stop_tx.send(true);
                        if let Some(ref rp) = recv_pipe_opt {
                            rp.abort();
                        }
                        sink.emit(
                            "freesend://recv-event",
                            serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled by sender" }),
                        );
                        break;
                    }
                };
                let dec = decrypt_frame_excluding_role(
                    &cipher,
                    &raw,
                    Some(&mut last_seq_by_role),
                    Some(ROLE_RESPONDER),
                )
                .map_err(|_| "Failed verifying encrypted P2P frame (wrong Join Code?)".to_string())?;

                if dec.frame_type != FRAME_CONTROL {
                    continue;
                }
                let Ok(ctrl) = serde_json::from_slice::<serde_json::Value>(&dec.plaintext) else {
                    continue;
                };
                let kind = ctrl.get("kind").and_then(|v| v.as_str()).unwrap_or("");
                if kind == "manifest" && recv_pipe_opt.is_none() {
                    let manifest = ctrl
                        .get("files")
                        .and_then(|v| serde_json::from_value::<Vec<ManifestFile>>(v.clone()).ok())
                        .unwrap_or_default();
                    let total_bytes: u64 = manifest.iter().map(|f| f.size).sum();
                    let text = ctrl.get("text").and_then(|v| v.as_str());

                    if let Some(dir) = preaccepted_dir.clone() {
                        out_dir = dir;
                    } else {
                        let (acc_tx, acc_rx) = oneshot::channel::<String>();
                        *manager.pending_accept.lock().await = Some(acc_tx);

                        sink.emit(
                            "freesend://recv-event",
                            serde_json::json!({
                                "kind": "manifest",
                                "files": manifest,
                                "text": text,
                                "totalBytes": total_bytes,
                            }),
                        );

                        if manifest.is_empty() {
                            let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                            let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                            let _ = write_iroh_frame(&mut ctrl_send, &enc).await;
                            let _ = ctrl_send.finish();
                            let _ = tokio::time::sleep(Duration::from_millis(20)).await;
                            break;
                        }

                        let chosen_dir = tokio::select! {
                            _ = &mut cancel_rx => {
                                if let Ok(enc) = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, br#"{"kind":"cancel"}"#) {
                                    let _ = tokio::time::timeout(Duration::from_millis(200), write_iroh_frame(&mut ctrl_send, &enc)).await;
                                }
                                sink.emit(
                                    "freesend://recv-event",
                                    serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled" }),
                                );
                                break;
                            }
                            d = acc_rx => match d {
                                Ok(dir) => dir,
                                Err(_) => {
                                    let dec_msg = serde_json::json!({ "kind": "decline" });
                                    let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, dec_msg.to_string().as_bytes())?;
                                    let _ = write_iroh_frame(&mut ctrl_send, &enc).await;
                                    break;
                                }
                            }
                        };
                        out_dir = PathBuf::from(chosen_dir);
                    }

                    if manifest.is_empty() {
                        let ack_msg = serde_json::json!({ "kind": "transfer-ack" });
                        let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                        let _ = write_iroh_frame(&mut ctrl_send, &enc).await;
                        let _ = ctrl_send.finish();
                        let _ = tokio::time::sleep(Duration::from_millis(20)).await;
                        break;
                    }

                    let out_dir_c = out_dir.clone();
                    let manifest_c = manifest.clone();
                    let (resume_u32, offsets_json, resumed) = tokio::task::spawn_blocking(move || {
                        std::fs::create_dir_all(&out_dir_c).map_err(|e| e.to_string())?;
                        scan_resume_offsets(&out_dir_c, &manifest_c)
                    })
                    .await
                    .map_err(|e| format!("Resume scan panicked: {e}"))??;
                    resumed_bytes_total = resumed;

                    let mut tcp_candidates = if force_quic_only {
                        Vec::new()
                    } else {
                        extract_iroh_peer_tcp_candidates(&conn, &sender_hello.tcp_endpoints)
                    };
                    let mut direct_tcp = if tcp_candidates.is_empty() {
                        None
                    } else {
                        connect_tcp_v2_streams(
                            &tcp_candidates,
                            derived.tcp_auth_key,
                            derived.session_id,
                            TCP_V2_STREAMS,
                        )
                        .await
                    };
                    if direct_tcp.is_none() && !force_quic_only && !conn.paths().iter().any(|p| p.is_ip()) {
                        for _ in 0..10 {
                            tokio::time::sleep(Duration::from_millis(60)).await;
                            if conn.paths().iter().any(|p| p.is_ip()) {
                                let updated = extract_iroh_peer_tcp_candidates(&conn, &sender_hello.tcp_endpoints);
                                let newly_found: Vec<String> = updated
                                    .into_iter()
                                    .filter(|c| !tcp_candidates.contains(c))
                                    .collect();
                                if !newly_found.is_empty() {
                                    tcp_candidates.extend(newly_found.clone());
                                    direct_tcp = connect_tcp_v2_streams(
                                        &newly_found,
                                        derived.tcp_auth_key,
                                        derived.session_id,
                                        TCP_V2_STREAMS,
                                    )
                                    .await;
                                }
                                break;
                            }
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
                        tcp_upgraded.store(true, Ordering::Release);
                        sink.emit(
                            "freesend://recv-event",
                            serde_json::json!({
                                "kind": "transport-update",
                                "transport": "Direct 4x TCP P2P",
                            }),
                        );
                        let acc_msg = serde_json::json!({
                            "kind": "accept",
                            "offsets": offsets_json,
                            "transport": "tcp-v2",
                            "streams": TCP_V2_STREAMS,
                        });
                        let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, acc_msg.to_string().as_bytes())?;
                        send_seq += 1;
                        write_iroh_frame(&mut ctrl_send, &enc).await?;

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
                        let tcp_reads: Vec<_> = tcp_pairs.into_iter().map(|(_, s)| s.into_split().0).collect();
                        recv_joins = spawn_framed_receivers(
                            tcp_reads,
                            cipher.clone(),
                            &pipe,
                            recv_stop_rx.clone(),
                        );
                        recv_pipe_opt = Some(pipe);
                    } else {
                        let is_direct_ip = conn.paths().iter().any(|p| p.is_ip());
                        let (q_streams, q_chunk) = if is_direct_ip {
                            (DIRECT_QUIC_DATA_STREAMS, DIRECT_QUIC_CHUNK_SIZE)
                        } else {
                            (RELAY_QUIC_DATA_STREAMS, RELAY_QUIC_CHUNK_SIZE)
                        };
                        let acc_msg = serde_json::json!({
                            "kind": "accept",
                            "offsets": offsets_json,
                            "transport": "quic-multi",
                            "streams": q_streams,
                            "chunkSize": q_chunk,
                        });
                        let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, acc_msg.to_string().as_bytes())?;
                        send_seq += 1;
                        write_iroh_frame(&mut ctrl_send, &enc).await?;

                        let mut quic_recvs = Vec::with_capacity(q_streams);
                        for idx in 0..q_streams {
                            let (mut s, r) = conn
                                .open_bi()
                                .await
                                .map_err(|e| format!("Failed opening QUIC data stream {idx}: {e}"))?;
                            let mut hdr = [0u8; 8];
                            hdr[0..4].copy_from_slice(QUIC_STREAM_MAGIC);
                            hdr[4..8].copy_from_slice(&(idx as u32).to_be_bytes());
                            s.write_all(&hdr)
                                .await
                                .map_err(|e| format!("Failed tagging QUIC data stream {idx}: {e}"))?;
                            quic_send_keepalive.push(s);
                            quic_recvs.push(r);
                        }

                        let pipe = ReceivePipelineHandle::start(
                            out_dir.clone(),
                            manifest.clone(),
                            resume_u32,
                            q_streams,
                            q_chunk + HEADER_SIZE + AEAD_TAG_SIZE,
                            recv_abort_flag.clone(),
                            recv_pause_flag.clone(),
                            prog_cb,
                        );
                        recv_joins = spawn_framed_receivers(
                            quic_recvs,
                            cipher.clone(),
                            &pipe,
                            recv_stop_rx.clone(),
                        );
                        recv_pipe_opt = Some(pipe);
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
                    sink.emit(
                        "freesend://recv-event",
                        serde_json::json!({ "kind": "paused", "paused": paused }),
                    );
                } else if kind == "cancel" {
                    let _ = recv_stop_tx.send(true);
                    if let Some(ref rp) = recv_pipe_opt {
                        rp.abort();
                    }
                    sink.emit(
                        "freesend://recv-event",
                        serde_json::json!({ "kind": "cancelled", "message": "Transfer cancelled by sender" }),
                    );
                    break;
                } else if kind == "file-done" {
                    if let Some(ref pipe) = recv_pipe_opt {
                        if let (Some(idx), Some(sha)) = (
                            ctrl.get("fileIndex").and_then(|v| v.as_u64()),
                            ctrl.get("sha256").and_then(|v| v.as_str()),
                        ) {
                            let _ = pipe.file_done_tx.send(FileDoneDigest {
                                file_index: idx as u32,
                                sha256: sha.to_string(),
                            });
                        }
                    }
                } else if kind == "transfer-complete" {
                    for j in recv_joins.drain(..) {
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
                                sink.emit("freesend://recv-event", serde_json::json!({ "kind": "error", "message": format!("Stream receiver panicked: {e}") }));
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
                                let enc = encrypt_frame(&cipher, FRAME_CONTROL, ROLE_RESPONDER, send_seq, 0, 0, ack_msg.to_string().as_bytes())?;
                                let _ = write_iroh_frame(&mut ctrl_send, &enc).await;
                                let _ = ctrl_send.finish();
                                let _ = tokio::time::sleep(Duration::from_millis(20)).await;
                                sink.emit(
                                    "freesend://recv-event",
                                    serde_json::json!({
                                        "kind": "complete",
                                        "outDir": out_dir.to_string_lossy(),
                                        "totalBytes": received_total,
                                        "avgSpeed": avg_speed,
                                    }),
                                );
                            }
                            Err(msg) => {
                                sink.emit(
                                    "freesend://recv-event",
                                    serde_json::json!({ "kind": "error", "message": msg }),
                                );
                            }
                        }
                    }
                    break;
                }
            }
        }
    }

    let _ = recv_stop_tx.send(true);
    for j in recv_joins {
        j.abort();
    }
    drop(quic_send_keepalive);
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

    async fn run_e2e_iroh_mode(force_quic_only: bool, size_bytes: usize) {
        let unique = format!(
            "freesend_iroh_e2e_{}_{}_{}",
            force_quic_only,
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

        let empty_path = src_dir.join("zero.txt");
        let file_path = src_dir.join("blob.bin");
        let mut payload = vec![0u8; size_bytes];
        for (i, b) in payload.iter_mut().enumerate() {
            *b = (i.wrapping_mul(31).wrapping_add(7)) as u8;
        }
        std::fs::write(&empty_path, b"").unwrap();
        std::fs::write(&file_path, &payload).unwrap();

        let files = vec![
            LocalFileEntry {
                full_path: empty_path.to_string_lossy().to_string(),
                name: "zero.txt".to_string(),
                relative_path: "zero.txt".to_string(),
                size: 0,
            },
            LocalFileEntry {
                full_path: file_path.to_string_lossy().to_string(),
                name: "blob.bin".to_string(),
                relative_path: "blob.bin".to_string(),
                size: payload.len() as u64,
            },
        ];

        let send_mgr = Arc::new(DesktopSessionManager::default());
        let recv_mgr = Arc::new(DesktopSessionManager::default());
        let router = TcpV2Router::default();
        let (ticket_tx, mut ticket_rx) = watch::channel(None);

        let send_mgr_c = send_mgr.clone();
        let sender_task = tokio::spawn(run_iroh_send_with_sink(
            EventSink::noop(),
            send_mgr_c,
            "IROH-9988".to_string(),
            "SenderPC".to_string(),
            files,
            None,
            false,
            None,
            None,
            router,
            Some(ticket_tx),
        ));

        ticket_rx.changed().await.unwrap();
        let ticket = ticket_rx.borrow().clone().unwrap();

        let (cancel_rx, _guard) = recv_mgr.register_task().await;
        let (recv_sink, mut recv_events) = EventSink::channel();
        run_iroh_receive_with_task(
            recv_sink,
            recv_mgr.clone(),
            ticket,
            "IROH-9988".to_string(),
            out_dir.to_string_lossy().to_string(),
            "ReceiverPC".to_string(),
            cancel_rx,
            Some(out_dir.clone()),
            force_quic_only,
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
        assert_eq!(saw_tcp_v2, !force_quic_only);
        assert!(saw_complete);

        assert_eq!(std::fs::read(out_dir.join("zero.txt")).unwrap(), b"");
        assert_eq!(std::fs::read(out_dir.join("blob.bin")).unwrap(), payload);

        send_mgr.cancel_active().await;
        sender_task.await.unwrap().unwrap();
        let _ = std::fs::remove_dir_all(&root);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 6)]
    async fn iroh_end_to_end_tcp_v2_and_quic_fallback_transfer() {
        run_e2e_iroh_mode(false, 7 * 1024 * 1024 + 19).await;
        run_e2e_iroh_mode(true, 5 * 1024 * 1024 + 11).await;
    }
}
