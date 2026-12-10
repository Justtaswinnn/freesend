mod crypto;
mod protocol;
mod transfer;
mod updater;

use std::sync::Arc;
use serde::Serialize;
use tauri::{AppHandle, Emitter, State};

use crate::protocol::generate_join_code;
use crate::transfer::{
    collect_local_files, run_desktop_receive, run_desktop_send, DesktopSessionManager,
    LocalFileEntry,
};

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct PlatformInfo {
    is_desktop: bool,
    downloads_dir: String,
    device_name: String,
    app_version: String,
}

#[tauri::command]
fn get_platform_info() -> PlatformInfo {
    let downloads = dirs::download_dir()
        .unwrap_or_else(|| std::env::current_dir().unwrap_or_else(|_| ".".into()))
        .to_string_lossy()
        .to_string();
    let device_name = hostname::get()
        .map(|h| h.to_string_lossy().to_string())
        .unwrap_or_else(|_| "FreeSend PC".to_string());
    PlatformInfo {
        is_desktop: true,
        downloads_dir: downloads,
        device_name,
        app_version: updater::current_app_version().to_string(),
    }
}

#[tauri::command]
fn inspect_local_paths(paths: Vec<String>) -> Result<Vec<LocalFileEntry>, String> {
    collect_local_files(&paths)
}

#[tauri::command]
async fn start_desktop_send(
    app: AppHandle,
    manager: State<'_, Arc<DesktopSessionManager>>,
    server_url: String,
    code_length: usize,
    device_name: String,
    paths: Vec<String>,
    text: Option<String>,
    multi_recipient: bool,
) -> Result<String, String> {
    let files = collect_local_files(&paths)?;
    if files.is_empty() && text.as_deref().unwrap_or("").trim().is_empty() {
        return Err("Select at least one file/folder or enter text".to_string());
    }
    let join_code = generate_join_code(code_length.max(8));
    let code_clone = join_code.clone();
    let mgr = manager.inner().clone();
    let app_clone = app.clone();

    tokio::spawn(async move {
        if let Err(err) = run_desktop_send(
            app_clone.clone(),
            mgr,
            server_url,
            code_clone,
            device_name,
            files,
            text,
            multi_recipient,
        )
        .await
        {
            let _ = app_clone.emit(
                "freesend://send-event",
                serde_json::json!({ "kind": "error", "message": err }),
            );
        }
    });

    Ok(join_code)
}

#[tauri::command]
async fn start_desktop_receive(
    app: AppHandle,
    manager: State<'_, Arc<DesktopSessionManager>>,
    server_url: String,
    code_or_url: String,
    out_dir: String,
    device_name: String,
) -> Result<(), String> {
    let mgr = manager.inner().clone();
    let app_clone = app.clone();
    tokio::spawn(async move {
        if let Err(err) = run_desktop_receive(
            app_clone.clone(),
            mgr,
            server_url,
            code_or_url,
            out_dir,
            device_name,
        )
        .await
        {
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
    updater::cleanup_old_binary();
    tauri::Builder::default()
        .plugin(tauri_plugin_dialog::init())
        .manage(Arc::new(DesktopSessionManager::default()))
        .invoke_handler(tauri::generate_handler![
            get_platform_info,
            inspect_local_paths,
            start_desktop_send,
            start_desktop_receive,
            accept_desktop_receive,
            stop_desktop_session,
            check_for_updates,
            install_update,
        ])
        .run(tauri::generate_context!())
        .expect("error while running FreeSend desktop application");
}
