mod crypto;
mod embedded_server;
mod fast_pipeline;
mod p2p_iroh;
mod protocol;
mod transfer;
mod updater;
mod upnp;

use std::net::UdpSocket;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};
use serde::Serialize;
use tauri::{AppHandle, Emitter, Manager, RunEvent, State};

use crate::protocol::generate_join_code;
use crate::transfer::{
    collect_local_files, collect_local_items, display_path_string, list_quick_places,
    read_directory_listing, run_desktop_receive, run_desktop_send, DesktopSendItem,
    DesktopSessionManager, DirectoryListing, LocalFileEntry, QuickPlace,
};

#[derive(Default)]
struct EmbeddedServerState {
    port: Mutex<Option<u16>>,
    wan_info: Mutex<Option<upnp::WanPortInfo>>,
    upnp_lease: tokio::sync::Mutex<Option<(upnp::UpnpLease, String, Instant)>>,
    upnp_init_lock: tokio::sync::Mutex<()>,
    tcp_router: fast_pipeline::TcpV2Router,
}

fn detect_lan_ipv4() -> Option<String> {
    for target in ["8.8.8.8:80", "1.1.1.1:80", "192.168.1.1:80", "10.0.0.1:80"] {
        if let Ok(sock) = UdpSocket::bind("0.0.0.0:0") {
            if sock.connect(target).is_ok() {
                if let Ok(addr) = sock.local_addr() {
                    let ip = addr.ip();
                    if ip.is_ipv4() && !ip.is_loopback() && !ip.is_unspecified() {
                        return Some(ip.to_string());
                    }
                }
            }
        }
    }
    None
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlatformInfo {
    is_desktop: bool,
    downloads_dir: String,
    device_name: String,
    app_version: String,
    lan_ip: Option<String>,
    embedded_port: Option<u16>,
    wan_info: Option<upnp::WanPortInfo>,
}

#[tauri::command]
fn get_platform_info(server_state: State<'_, EmbeddedServerState>) -> PlatformInfo {
    let downloads = dirs::download_dir()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| ".".into()))
        .to_string_lossy()
        .to_string();
    let device_name = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "FreeSend PC".to_string());
    let embedded_port = *server_state.port.lock().unwrap_or_else(|e| e.into_inner());
    let wan_info = server_state.wan_info.lock().unwrap_or_else(|e| e.into_inner()).clone();
    PlatformInfo {
        is_desktop: true,
        downloads_dir: downloads,
        device_name,
        app_version: updater::current_app_version().to_string(),
        lan_ip: detect_lan_ipv4(),
        embedded_port,
        wan_info,
    }
}

async fn ensure_wan_port_internal(app: &AppHandle) -> upnp::WanPortInfo {
    let state = app.state::<EmbeddedServerState>();
    let _init_guard = state.upnp_init_lock.lock().await;

    let Some(lan_ip) = detect_lan_ipv4() else {
        let info = upnp::WanPortInfo {
            status: "unavailable".to_string(),
            external_ip: None,
            external_port: None,
            gateway: None,
            message: "No active LAN interface detected.".to_string(),
        };
        *state.wan_info.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
        return info;
    };

    let stale_lease = {
        let mut lease_guard = state.upnp_lease.lock().await;
        if let Some((ref existing, ref cached_ip, opened_at)) = *lease_guard {
            if cached_ip == &lan_ip && opened_at.elapsed() < Duration::from_secs(3000) {
                return existing.info.clone();
            }
            lease_guard.take().map(|(l, _, _)| l)
        } else {
            None
        }
    };
    if let Some(old) = stale_lease {
        let _ = tokio::time::timeout(Duration::from_millis(800), upnp::close_wan_port(&old)).await;
    }

    let port = (*state.port.lock().unwrap_or_else(|e| e.into_inner())).unwrap_or(3000);
    match upnp::open_wan_port(port, &lan_ip).await {
        Ok(lease) => {
            let info = lease.info.clone();
            *state.upnp_lease.lock().await = Some((lease, lan_ip, Instant::now()));
            *state.wan_info.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
            let _ = app.emit("freesend://wan-status", &info);
            info
        }
        Err(info) => {
            *state.wan_info.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.clone());
            let _ = app.emit("freesend://wan-status", &info);
            info
        }
    }
}

#[tauri::command]
async fn ensure_wan_port(app: AppHandle) -> Result<upnp::WanPortInfo, String> {
    Ok(ensure_wan_port_internal(&app).await)
}

#[tauri::command]
async fn inspect_local_paths(paths: Vec<String>) -> Result<Vec<LocalFileEntry>, String> {
    tokio::task::spawn_blocking(move || collect_local_files(&paths))
        .await
        .map_err(|e| format!("Failed inspecting selected items: {e}"))?
}

#[tauri::command]
fn get_quick_places() -> Vec<QuickPlace> {
    list_quick_places()
}

#[tauri::command]
async fn list_directory_entries(dir_path: Option<String>) -> Result<DirectoryListing, String> {
    tokio::task::spawn_blocking(move || read_directory_listing(dir_path))
        .await
        .map_err(|e| format!("Failed listing directory: {e}"))?
}

#[tauri::command]
#[allow(clippy::too_many_arguments)]
async fn start_desktop_send(
    app: AppHandle,
    manager: State<'_, Arc<DesktopSessionManager>>,
    server_state: State<'_, EmbeddedServerState>,
    server_url: String,
    code_length: usize,
    device_name: String,
    paths: Vec<String>,
    items: Option<Vec<DesktopSendItem>>,
    text: Option<String>,
    multi_recipient: bool,
    force_relay: Option<bool>,
) -> Result<String, String> {
    let force_relay = force_relay.unwrap_or(false);
    let files = tokio::task::spawn_blocking(move || match items {
        Some(list) if !list.is_empty() => collect_local_items(&list),
        _ => collect_local_files(&paths),
    })
    .await
    .map_err(|e| format!("Failed preparing files: {e}"))??;
    if files.is_empty() && text.as_deref().unwrap_or("").trim().is_empty() {
        return Err("Select at least one file/folder or enter text".to_string());
    }
    manager.cancel_active().await;

    let embedded_port = *server_state.port.lock().unwrap_or_else(|e| e.into_inner());
    let wan_info = server_state.wan_info.lock().unwrap_or_else(|e| e.into_inner()).clone();
    let tcp_router = server_state.tcp_router.clone();
    let (ticket_tx, ticket_rx) = tokio::sync::watch::channel::<Option<String>>(None);

    let join_code = generate_join_code(code_length.max(8));
    let ws_code = join_code.clone();
    let iroh_code = join_code.clone();
    let ws_mgr = manager.inner().clone();
    let iroh_mgr = manager.inner().clone();
    let ws_app = app.clone();
    let iroh_app = app.clone();
    let iroh_device = device_name.clone();
    let iroh_files = files.clone();
    let iroh_text = text.clone();
    let ws_router = tcp_router.clone();
    let ws_wan = wan_info.clone();

    tokio::spawn(async move {
        if let Err(err) = run_desktop_send(
            ws_app.clone(),
            ws_mgr,
            server_url,
            ws_code,
            device_name,
            files,
            text,
            multi_recipient,
            force_relay,
            embedded_port,
            ws_wan,
            ws_router,
            ticket_rx,
        )
        .await
        {
            let _ = ws_app.emit(
                "freesend://send-event",
                serde_json::json!({ "kind": "error", "message": err }),
            );
        }
    });

    if !force_relay {
        tokio::spawn(async move {
            if let Err(err) = p2p_iroh::run_iroh_send(
                iroh_app.clone(),
                iroh_mgr,
                iroh_code,
                iroh_device,
                iroh_files,
                iroh_text,
                multi_recipient,
                embedded_port,
                wan_info,
                tcp_router,
                Some(ticket_tx),
            )
            .await
            {
                let _ = iroh_app.emit(
                    "freesend://send-event",
                    serde_json::json!({ "kind": "p2p-status", "message": err }),
                );
            }
        });
    }

    Ok(join_code)
}

#[tauri::command]
async fn start_desktop_receive(
    app: AppHandle,
    manager: State<'_, Arc<DesktopSessionManager>>,
    server_url: String,
    candidate_urls: Option<Vec<String>>,
    p2p_ticket: Option<String>,
    code_or_url: String,
    out_dir: String,
    device_name: String,
) -> Result<(), String> {
    manager.cancel_active().await;
    let mgr = manager.inner().clone();
    let app_clone = app.clone();
    tokio::spawn(async move {
        let res = if let Some(ticket) = p2p_ticket.filter(|t| !t.trim().is_empty()) {
            p2p_iroh::run_iroh_receive(
                app_clone.clone(),
                mgr,
                ticket,
                code_or_url,
                out_dir,
                device_name,
            )
            .await
        } else {
            run_desktop_receive(
                app_clone.clone(),
                mgr,
                server_url,
                candidate_urls.unwrap_or_default(),
                code_or_url,
                out_dir,
                device_name,
            )
            .await
        };
        if let Err(err) = res {
            let _ = app_clone.emit(
                "freesend://recv-event",
                serde_json::json!({ "kind": "error", "message": err }),
            );
        }
    });
    Ok(())
}

#[tauri::command]
async fn accept_desktop_receive(
    manager: State<'_, Arc<DesktopSessionManager>>,
    out_dir: String,
) -> Result<(), String> {
    if let Some(tx) = manager.pending_accept.lock().await.take() {
        let _ = tx.send(out_dir);
    }
    Ok(())
}

#[tauri::command]
async fn decline_desktop_receive(
    manager: State<'_, Arc<DesktopSessionManager>>,
) -> Result<(), String> {
    manager.decline_pending().await;
    Ok(())
}

#[tauri::command]
async fn set_desktop_paused(
    manager: State<'_, Arc<DesktopSessionManager>>,
    paused: bool,
    peer_id: Option<String>,
) -> Result<(), String> {
    manager.set_paused(paused, peer_id.as_deref()).await;
    Ok(())
}

#[tauri::command]
async fn stop_desktop_session(manager: State<'_, Arc<DesktopSessionManager>>) -> Result<(), String> {
    manager.cancel_active().await;
    Ok(())
}

#[tauri::command]
async fn check_for_updates() -> Result<updater::UpdateCheckResult, String> {
    updater::check_github_update().await
}

#[tauri::command]
async fn install_update(
    app: AppHandle,
    manager: State<'_, Arc<DesktopSessionManager>>,
) -> Result<(), String> {
    updater::download_and_install_update(app, manager.inner().clone()).await
}

#[cfg_attr(mobile, tauri::mobile_entry_point)]
pub fn run() {
    if let Ok(raw_delay) = std::env::var("FREESEND_RELAUNCH_DELAY_MS") {
        if let Ok(ms) = raw_delay.trim().parse::<u64>() {
            if ms > 0 {
                std::thread::sleep(Duration::from_millis(ms.min(5000)));
            }
        }
    }
    updater::cleanup_old_binary();
    let app = tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(DesktopSessionManager::default()))
        .manage(EmbeddedServerState::default())
        .setup(|app| {
            let handle = app.handle().clone();
            let tcp_router = {
                let state = handle.state::<EmbeddedServerState>();
                state.tcp_router.clone()
            };
            if let Ok(info) = embedded_server::start_embedded_server(handle.clone(), tcp_router) {
                let state = handle.state::<EmbeddedServerState>();
                *state.port.lock().unwrap_or_else(|e| e.into_inner()) = Some(info.port);
                let wan_handle = handle.clone();
                tauri::async_runtime::spawn(async move {
                    let _ = ensure_wan_port_internal(&wan_handle).await;
                });
            }
            Ok(())
        })
        .on_window_event(|window, event| {
            if let tauri::WindowEvent::DragDrop(drop_event) = event {
                let app = window.app_handle().clone();
                match drop_event {
                    tauri::DragDropEvent::Enter { .. } | tauri::DragDropEvent::Over { .. } => {
                        let _ = app.emit(
                            "freesend://drag-hover",
                            serde_json::json!({ "active": true }),
                        );
                    }
                    tauri::DragDropEvent::Leave => {
                        let _ = app.emit(
                            "freesend://drag-hover",
                            serde_json::json!({ "active": false }),
                        );
                    }
                    tauri::DragDropEvent::Drop { paths, .. } => {
                        let _ = app.emit(
                            "freesend://drag-hover",
                            serde_json::json!({ "active": false }),
                        );
                        let str_paths: Vec<String> =
                            paths.iter().map(|p| display_path_string(p)).collect();
                        let root_count = str_paths.len();
                        let folder_count = paths.iter().filter(|p| p.is_dir()).count();
                        tauri::async_runtime::spawn(async move {
                            match tokio::task::spawn_blocking(move || {
                                collect_local_files(&str_paths)
                            })
                            .await
                            {
                                Ok(Ok(entries)) => {
                                    let _ = app.emit(
                                        "freesend://dropped-paths",
                                        serde_json::json!({
                                            "entries": entries,
                                            "rootCount": root_count,
                                            "folderCount": folder_count,
                                        }),
                                    );
                                }
                                Ok(Err(err)) => {
                                    let _ = app.emit(
                                        "freesend://dropped-paths",
                                        serde_json::json!({ "error": err }),
                                    );
                                }
                                Err(err) => {
                                    let _ = app.emit(
                                        "freesend://dropped-paths",
                                        serde_json::json!({ "error": format!("Drop failed: {err}") }),
                                    );
                                }
                            }
                        });
                    }
                    _ => {}
                }
            }
        })
        .invoke_handler(tauri::generate_handler![
            get_platform_info,
            ensure_wan_port,
            inspect_local_paths,
            get_quick_places,
            list_directory_entries,
            start_desktop_send,
            start_desktop_receive,
            accept_desktop_receive,
            decline_desktop_receive,
            set_desktop_paused,
            stop_desktop_session,
            check_for_updates,
            install_update,
        ])
        .build(tauri::generate_context!())
        .expect("error while building FreeSend desktop application");

    app.run(|app_handle, event| {
        if let RunEvent::Exit = event {
            let state = app_handle.state::<EmbeddedServerState>();
            let lease = state
                .upnp_lease
                .try_lock()
                .ok()
                .and_then(|mut g| g.take())
                .map(|(l, _, _)| l);
            if let Some(lease) = lease {
                tauri::async_runtime::block_on(async move {
                    let _ = tokio::time::timeout(
                        Duration::from_millis(800),
                        upnp::close_wan_port(&lease),
                    )
                    .await;
                });
            }
        }
    });
}
