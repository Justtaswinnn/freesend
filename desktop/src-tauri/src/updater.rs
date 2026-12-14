use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use rand::RngCore;
use rustls::pki_types::ServerName;
use rustls::{ClientConfig, RootCertStore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tauri::{AppHandle, Emitter};
use tokio::fs::{self, File, OpenOptions};
use tokio::io::{AsyncReadExt, AsyncWriteExt, BufWriter};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;
use url::Url;

use crate::transfer::DesktopSessionManager;

const GITHUB_LATEST_RELEASE_URL: &str =
    "https://api.github.com/repos/Justtaswinnn/freesend/releases/latest";
const MAX_REDIRECTS: usize = 5;
const MAX_JSON_BYTES: usize = 1024 * 1024; // 1 MiB
const MAX_BINARY_BYTES: u64 = 150 * 1024 * 1024; // 150 MiB
const HTTP_METADATA_TIMEOUT: Duration = Duration::from_secs(20);
const HTTP_DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(180);

const ALLOWED_UPDATE_HOSTS: &[&str] = &[
    "api.github.com",
    "github.com",
    "objects.githubusercontent.com",
    "release-assets.githubusercontent.com",
];

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct UpdateCheckResult {
    pub current_version: String,
    pub latest_version: String,
    pub update_available: bool,
    pub release_url: String,
    pub release_notes: String,
    pub asset_name: Option<String>,
    pub asset_size: Option<u64>,
    pub sha256: Option<String>,
    pub can_apply_automatically: bool,
    pub unavailable_reason: Option<String>,
}

#[derive(Debug, Deserialize)]
struct GitHubRelease {
    tag_name: String,
    html_url: String,
    #[serde(default)]
    draft: bool,
    #[serde(default)]
    prerelease: bool,
    #[serde(default)]
    body: Option<String>,
    #[serde(default)]
    assets: Vec<GitHubAsset>,
}

#[derive(Debug, Clone, Deserialize)]
struct GitHubAsset {
    name: String,
    size: u64,
    browser_download_url: String,
    #[serde(default)]
    digest: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(rename_all = "camelCase")]
struct UpdateManifest {
    version: String,
    assets: UpdateManifestAssets,
}

#[derive(Debug, Deserialize)]
struct UpdateManifestAssets {
    exe: Option<ManifestAssetEntry>,
    setup: Option<ManifestAssetEntry>,
    msi: Option<ManifestAssetEntry>,
}

#[derive(Debug, Clone, Deserialize)]
struct ManifestAssetEntry {
    name: String,
    sha256: String,
    size: u64,
}

struct SelectedReleaseAsset {
    asset: GitHubAsset,
    expected_sha256: String,
    expected_size: u64,
    mode: UpdateInstallMode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum UpdateInstallMode {
    ReplaceExecutable,
    RunSetupInstaller,
}

pub fn current_app_version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

/// Removes leftover `.old` executable left behind after an in-place Windows update.
pub fn cleanup_old_binary() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let old_path = old_backup_path(&exe);
    if old_path.exists() {
        let _ = std::fs::remove_file(&old_path);
    }
    if let Some(dir) = exe.parent() {
        if let Ok(entries) = std::fs::read_dir(dir) {
            for entry in entries.flatten() {
                let name = entry.file_name().to_string_lossy().to_string();
                if name.starts_with(".freesend-update-") && name.ends_with(".tmp") {
                    let _ = std::fs::remove_file(entry.path());
                }
            }
        }
    }
}

fn old_backup_path(exe: &Path) -> PathBuf {
    let mut os = exe.as_os_str().to_os_string();
    os.push(".old");
    PathBuf::from(os)
}

pub fn parse_semver(raw: &str) -> Result<(u64, u64, u64), String> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    let parts: Vec<&str> = trimmed.split('.').collect();
    if parts.len() != 3 || parts.iter().any(|p| p.is_empty() || !p.chars().all(|c| c.is_ascii_digit())) {
        return Err(format!("Invalid SemVer release tag: {raw}"));
    }
    let major = parts[0].parse::<u64>().map_err(|_| format!("Invalid major version: {raw}"))?;
    let minor = parts[1].parse::<u64>().map_err(|_| format!("Invalid minor version: {raw}"))?;
    let patch = parts[2].parse::<u64>().map_err(|_| format!("Invalid patch version: {raw}"))?;
    Ok((major, minor, patch))
}

pub fn validate_update_url(raw: &str) -> Result<Url, String> {
    let parsed = Url::parse(raw).map_err(|e| format!("Invalid update URL: {e}"))?;
    if parsed.scheme() != "https" {
        return Err("Only HTTPS update URLs are allowed".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("Update URLs must not embed credentials".to_string());
    }
    if let Some(port) = parsed.port() {
        if port != 443 {
            return Err("Update URLs must use standard HTTPS port 443".to_string());
        }
    }
    let host = parsed
        .host_str()
        .map(|h| h.to_ascii_lowercase())
        .ok_or_else(|| "Update URL is missing host".to_string())?;
    if !ALLOWED_UPDATE_HOSTS.iter().any(|allowed| *allowed == host) {
        return Err(format!("Blocked untrusted update host: {host}"));
    }
    Ok(parsed)
}

fn constant_time_eq_hex(a: &str, b: &str) -> bool {
    let a_bytes = a.trim().to_ascii_lowercase().into_bytes();
    let b_bytes = b.trim().to_ascii_lowercase().into_bytes();
    if a_bytes.len() != 64 || b_bytes.len() != 64 {
        return false;
    }
    let mut diff: u8 = 0;
    for (x, y) in a_bytes.iter().zip(b_bytes.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

fn parse_github_sha256_digest(digest: Option<&str>) -> Option<String> {
    let raw = digest?.trim();
    let hex_part = raw.strip_prefix("sha256:")?.trim();
    if hex_part.len() == 64 && hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        Some(hex_part.to_ascii_lowercase())
    } else {
        None
    }
}

fn is_dir_writable(dir: &Path) -> bool {
    let mut rand_bytes = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let probe = dir.join(format!(".freesend-write-probe-{}.tmp", hex::encode(rand_bytes)));
    match std::fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
    {
        Ok(_) => {
            let _ = std::fs::remove_file(probe);
            true
        }
        Err(_) => false,
    }
}

fn tls_connector() -> Result<TlsConnector, String> {
    let mut root_store = RootCertStore::empty();
    root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());
    let config = ClientConfig::builder()
        .with_root_certificates(root_store)
        .with_no_client_auth();
    Ok(TlsConnector::from(Arc::new(config)))
}

struct ParsedHttpResponseHead {
    status: u16,
    location: Option<String>,
    content_length: Option<u64>,
    chunked: bool,
}

fn parse_response_head(head_bytes: &[u8]) -> Result<ParsedHttpResponseHead, String> {
    let text = std::str::from_utf8(head_bytes)
        .map_err(|_| "Invalid UTF-8 in HTTP response headers".to_string())?;
    let mut lines = text.split("\r\n");
    let status_line = lines
        .next()
        .ok_or_else(|| "Empty HTTP response".to_string())?;
    let mut status_parts = status_line.split_whitespace();
    let _proto = status_parts.next();
    let status_code = status_parts
        .next()
        .and_then(|s| s.parse::<u16>().ok())
        .ok_or_else(|| format!("Invalid HTTP status line: {status_line}"))?;

    let mut location = None;
    let mut content_length = None;
    let mut chunked = false;

    for line in lines {
        if line.is_empty() {
            continue;
        }
        if let Some((name, val)) = line.split_once(':') {
            let key = name.trim().to_ascii_lowercase();
            let value = val.trim();
            match key.as_str() {
                "location" => location = Some(value.to_string()),
                "content-length" => {
                    if let Ok(len) = value.parse::<u64>() {
                        content_length = Some(len);
                    }
                }
                "transfer-encoding" => {
                    if value.to_ascii_lowercase().contains("chunked") {
                        chunked = true;
                    }
                }
                _ => {}
            }
        }
    }

    Ok(ParsedHttpResponseHead {
        status: status_code,
        location,
        content_length,
        chunked,
    })
}

fn find_header_end(buf: &[u8]) -> Option<usize> {
    buf.windows(4).position(|w| w == b"\r\n\r\n")
}

async fn connect_https_and_send(
    url: &Url,
    accept: &str,
) -> Result<(tokio_rustls::client::TlsStream<TcpStream>, ParsedHttpResponseHead, Vec<u8>), String> {
    let host = url
        .host_str()
        .ok_or_else(|| "URL missing host".to_string())?
        .to_string();
    let tcp = TcpStream::connect((host.as_str(), 443))
        .await
        .map_err(|e| format!("Failed to connect to {host}: {e}"))?;
    let server_name =
        ServerName::try_from(host.clone()).map_err(|_| format!("Invalid TLS host: {host}"))?;
    let connector = tls_connector()?;
    let mut tls = connector
        .connect(server_name, tcp)
        .await
        .map_err(|e| format!("TLS handshake failed for {host}: {e}"))?;

    let mut path_and_query = url.path().to_string();
    if path_and_query.is_empty() {
        path_and_query.push('/');
    }
    if let Some(q) = url.query() {
        path_and_query.push('?');
        path_and_query.push_str(q);
    }

    let req = format!(
        "GET {path_and_query} HTTP/1.1\r\n\
         Host: {host}\r\n\
         User-Agent: FreeSend-Desktop/{ver}\r\n\
         Accept: {accept}\r\n\
         Accept-Encoding: identity\r\n\
         Connection: close\r\n\r\n",
        ver = current_app_version(),
    );
    tls.write_all(req.as_bytes())
        .await
        .map_err(|e| format!("Failed sending HTTP request: {e}"))?;
    tls.flush()
        .await
        .map_err(|e| format!("Failed flushing HTTP request: {e}"))?;

    let mut header_buf = Vec::with_capacity(4096);
    let mut temp = [0u8; 4096];
    let header_end = loop {
        let n = tls
            .read(&mut temp)
            .await
            .map_err(|e| format!("Failed reading HTTP response headers: {e}"))?;
        if n == 0 {
            return Err("Connection closed before HTTP headers completed".to_string());
        }
        header_buf.extend_from_slice(&temp[..n]);
        if let Some(pos) = find_header_end(&header_buf) {
            break pos;
        }
        if header_buf.len() > 64 * 1024 {
            return Err("HTTP response headers exceeded 64 KB limit".to_string());
        }
    };

    let head = parse_response_head(&header_buf[..header_end])?;
    let leftover = header_buf[header_end + 4..].to_vec();
    Ok((tls, head, leftover))
}

async fn read_body_chunked<R, F>(
    mut stream: R,
    initial: Vec<u8>,
    max_bytes: u64,
    mut on_chunk: F,
) -> Result<u64, String>
where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(&[u8]) -> Result<(), String>,
{
    let mut buf = initial;
    let mut total: u64 = 0;

    loop {
        let line_end = loop {
            if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                break pos;
            }
            if buf.len() > 16 * 1024 {
                return Err("Malformed chunk size header".to_string());
            }
            let mut tmp = [0u8; 8192];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("HTTP read error: {e}"))?;
            if n == 0 {
                return Err("Unexpected EOF while reading chunk size".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        };

        let size_line = std::str::from_utf8(&buf[..line_end])
            .map_err(|_| "Invalid UTF-8 in HTTP chunk size".to_string())?;
        let hex_len = size_line.split(';').next().unwrap_or("").trim();
        let chunk_len = usize::from_str_radix(hex_len, 16)
            .map_err(|_| format!("Invalid HTTP chunk size: {hex_len}"))?;
        buf.drain(..line_end + 2);

        if chunk_len == 0 {
            return Ok(total);
        }

        total = total
            .checked_add(chunk_len as u64)
            .ok_or_else(|| "Response size overflow".to_string())?;
        if total > max_bytes {
            return Err(format!("Response exceeded {} byte security limit", max_bytes));
        }

        let needed = chunk_len + 2;
        while buf.len() < needed {
            let mut tmp = vec![0u8; (needed - buf.len()).clamp(4096, 65536)];
            let n = stream
                .read(&mut tmp)
                .await
                .map_err(|e| format!("HTTP chunk body read error: {e}"))?;
            if n == 0 {
                return Err("Unexpected EOF inside HTTP chunk payload".to_string());
            }
            buf.extend_from_slice(&tmp[..n]);
        }

        on_chunk(&buf[..chunk_len])?;
        if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
            return Err("Missing CRLF terminator after HTTP chunk".to_string());
        }
        buf.drain(..needed);
    }
}

async fn read_body_streaming<R, F>(
    mut stream: R,
    initial: Vec<u8>,
    content_length: Option<u64>,
    max_bytes: u64,
    mut on_chunk: F,
) -> Result<u64, String>
where
    R: tokio::io::AsyncRead + Unpin,
    F: FnMut(&[u8]) -> Result<(), String>,
{
    if let Some(len) = content_length {
        if len > max_bytes {
            return Err(format!("Response size ({len}) exceeds {max_bytes} byte limit"));
        }
    }

    let mut total: u64 = 0;
    if !initial.is_empty() {
        let take = match content_length {
            Some(len) => initial.len().min(len as usize),
            None => initial.len(),
        };
        total += take as u64;
        if total > max_bytes {
            return Err(format!("Response exceeded {max_bytes} byte limit"));
        }
        on_chunk(&initial[..take])?;
    }

    let mut buf = vec![0u8; 65536];
    loop {
        if let Some(len) = content_length {
            if total >= len {
                break;
            }
        }
        let n = stream
            .read(&mut buf)
            .await
            .map_err(|e| format!("HTTP stream read error: {e}"))?;
        if n == 0 {
            if let Some(len) = content_length {
                if total < len {
                    return Err(format!("Truncated download: got {total} of {len} bytes"));
                }
            }
            break;
        }
        let usable = match content_length {
            Some(len) => n.min((len - total) as usize),
            None => n,
        };
        total += usable as u64;
        if total > max_bytes {
            return Err(format!("Response exceeded {max_bytes} byte limit"));
        }
        on_chunk(&buf[..usable])?;
    }

    Ok(total)
}

async fn https_get_bytes(raw_url: &str, accept: &str, max_bytes: usize) -> Result<Vec<u8>, String> {
    tokio::time::timeout(HTTP_METADATA_TIMEOUT, async {
        let mut current = validate_update_url(raw_url)?;
        for _ in 0..=MAX_REDIRECTS {
            let (tls, head, leftover) = connect_https_and_send(&current, accept).await?;
            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let loc = head
                    .location
                    .ok_or_else(|| "Redirect missing Location header".to_string())?;
                let next_url = current
                    .join(&loc)
                    .map_err(|e| format!("Invalid redirect URL: {e}"))?;
                current = validate_update_url(next_url.as_str())?;
                continue;
            }
            if !(200..300).contains(&head.status) {
                return Err(format!("GitHub returned HTTP {}", head.status));
            }
            let mut out = Vec::new();
            let push_fn = |chunk: &[u8]| -> Result<(), String> {
                if out.len() + chunk.len() > max_bytes {
                    return Err(format!("Response exceeded {max_bytes} byte limit"));
                }
                out.extend_from_slice(chunk);
                Ok(())
            };
            if head.chunked {
                read_body_chunked(tls, leftover, max_bytes as u64, push_fn).await?;
            } else {
                read_body_streaming(tls, leftover, head.content_length, max_bytes as u64, push_fn)
                    .await?;
            }
            return Ok(out);
        }
        Err("Too many HTTP redirects while contacting GitHub".to_string())
    })
    .await
    .map_err(|_| "Timed out checking GitHub for updates".to_string())?
}

async fn record_and_write_chunk(
    app: &AppHandle,
    writer: &mut BufWriter<File>,
    hasher: &mut Sha256,
    downloaded: &mut u64,
    last_emit: &mut Instant,
    expected_size: u64,
    chunk: &[u8],
) -> Result<(), String> {
    *downloaded += chunk.len() as u64;
    if *downloaded > MAX_BINARY_BYTES || *downloaded > expected_size {
        return Err("Downloaded asset exceeded expected size limit".to_string());
    }
    hasher.update(chunk);
    if last_emit.elapsed() >= Duration::from_millis(120) || *downloaded == expected_size {
        *last_emit = Instant::now();
        let _ = app.emit(
            "freesend://update-event",
            serde_json::json!({
                "kind": "progress",
                "downloadedBytes": *downloaded,
                "totalBytes": expected_size,
            }),
        );
    }
    writer
        .write_all(chunk)
        .await
        .map_err(|e| format!("Disk write error: {e}"))
}

async fn https_download_to_temp_and_hash(
    app: &AppHandle,
    raw_url: &str,
    expected_size: u64,
) -> Result<(PathBuf, String, u64), String> {
    let mut rand_bytes = [0u8; 8];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let temp_path = std::env::temp_dir().join(format!(
        "freesend-update-{}.download",
        hex::encode(rand_bytes)
    ));

    let res = tokio::time::timeout(HTTP_DOWNLOAD_TIMEOUT, async {
        let mut current = validate_update_url(raw_url)?;
        for _ in 0..=MAX_REDIRECTS {
            let (mut tls, head, mut leftover) =
                connect_https_and_send(&current, "application/octet-stream").await?;
            if matches!(head.status, 301 | 302 | 303 | 307 | 308) {
                let loc = head
                    .location
                    .ok_or_else(|| "Redirect missing Location header".to_string())?;
                let next_url = current
                    .join(&loc)
                    .map_err(|e| format!("Invalid redirect URL: {e}"))?;
                current = validate_update_url(next_url.as_str())?;
                continue;
            }
            if !(200..300).contains(&head.status) {
                return Err(format!("Download failed with HTTP {}", head.status));
            }
            if let Some(len) = head.content_length {
                if len != expected_size {
                    return Err(format!(
                        "Release asset size mismatch (expected {expected_size}, got {len})"
                    ));
                }
            }

            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(&temp_path)
                .await
                .map_err(|e| format!("Cannot create temp update file: {e}"))?;
            let mut writer = BufWriter::new(file);
            let mut hasher = Sha256::new();
            let mut downloaded: u64 = 0;
            let mut last_emit = Instant::now();

            if head.chunked {
                let mut buf = std::mem::take(&mut leftover);
                loop {
                    let line_end = loop {
                        if let Some(pos) = buf.windows(2).position(|w| w == b"\r\n") {
                            break pos;
                        }
                        if buf.len() > 16 * 1024 {
                            return Err("Malformed chunk size header in download".to_string());
                        }
                        let mut tmp = [0u8; 8192];
                        let n = tls
                            .read(&mut tmp)
                            .await
                            .map_err(|e| format!("Download read error: {e}"))?;
                        if n == 0 {
                            return Err("Unexpected EOF reading chunked download".to_string());
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    };
                    let size_line = std::str::from_utf8(&buf[..line_end])
                        .map_err(|_| "Invalid UTF-8 chunk header".to_string())?;
                    let hex_len = size_line.split(';').next().unwrap_or("").trim();
                    let chunk_len = usize::from_str_radix(hex_len, 16)
                        .map_err(|_| format!("Invalid chunk length: {hex_len}"))?;
                    let after_chunk = downloaded
                        .checked_add(chunk_len as u64)
                        .ok_or_else(|| "Download chunk size overflow".to_string())?;
                    if after_chunk > MAX_BINARY_BYTES || after_chunk > expected_size {
                        return Err("Downloaded asset exceeded expected size limit".to_string());
                    }
                    buf.drain(..line_end + 2);
                    if chunk_len == 0 {
                        break;
                    }
                    let needed = chunk_len + 2;
                    while buf.len() < needed {
                        let mut tmp = vec![0u8; (needed - buf.len()).clamp(8192, 65536)];
                        let n = tls
                            .read(&mut tmp)
                            .await
                            .map_err(|e| format!("Download chunk error: {e}"))?;
                        if n == 0 {
                            return Err("Truncated chunked download".to_string());
                        }
                        buf.extend_from_slice(&tmp[..n]);
                    }
                    if &buf[chunk_len..chunk_len + 2] != b"\r\n" {
                        return Err("Missing CRLF terminator after download chunk".to_string());
                    }
                    record_and_write_chunk(
                        &app,
                        &mut writer,
                        &mut hasher,
                        &mut downloaded,
                        &mut last_emit,
                        expected_size,
                        &buf[..chunk_len],
                    )
                    .await?;
                    buf.drain(..needed);
                }
            } else {
                if !leftover.is_empty() {
                    let take = leftover.len().min(expected_size as usize);
                    record_and_write_chunk(
                        &app,
                        &mut writer,
                        &mut hasher,
                        &mut downloaded,
                        &mut last_emit,
                        expected_size,
                        &leftover[..take],
                    )
                    .await?;
                }
                let mut buf = vec![0u8; 65536];
                while downloaded < expected_size {
                    let n = tls
                        .read(&mut buf)
                        .await
                        .map_err(|e| format!("Download stream error: {e}"))?;
                    if n == 0 {
                        break;
                    }
                    let usable = n.min((expected_size - downloaded) as usize);
                    record_and_write_chunk(
                        &app,
                        &mut writer,
                        &mut hasher,
                        &mut downloaded,
                        &mut last_emit,
                        expected_size,
                        &buf[..usable],
                    )
                    .await?;
                }
            }

            writer
                .flush()
                .await
                .map_err(|e| format!("Disk flush error: {e}"))?;

            if downloaded != expected_size {
                return Err(format!(
                    "Incomplete download: expected {expected_size} bytes, got {downloaded}"
                ));
            }

            let digest = hex::encode(hasher.finalize());
            return Ok((temp_path.clone(), digest, downloaded));
        }
        Err("Too many redirects during update download".to_string())
    })
    .await;

    match res {
        Ok(Ok(ok)) => Ok(ok),
        Ok(Err(e)) => {
            let _ = fs::remove_file(&temp_path).await;
            Err(e)
        }
        Err(_) => {
            let _ = fs::remove_file(&temp_path).await;
            Err("Timed out downloading update binary".to_string())
        }
    }
}

async fn select_verified_asset(
    release: &GitHubRelease,
    remote_version: &str,
) -> Result<SelectedReleaseAsset, String> {
    let exe_dir = std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(|d| d.to_path_buf()));
    let exe_writable = exe_dir.as_deref().map(is_dir_writable).unwrap_or(false);
    let is_nsis_install = exe_dir
        .as_deref()
        .and_then(|d| std::fs::read_dir(d).ok())
        .map(|entries| {
            entries.flatten().any(|e| {
                e.file_name()
                    .to_string_lossy()
                    .eq_ignore_ascii_case("uninstall.exe")
            })
        })
        .unwrap_or(false);

    let manifest = match release
        .assets
        .iter()
        .find(|a| a.name == "update-manifest.json")
    {
        Some(manifest_asset) => {
            let bytes = https_get_bytes(
                &manifest_asset.browser_download_url,
                "application/json",
                MAX_JSON_BYTES,
            )
            .await?;
            let parsed: UpdateManifest = serde_json::from_slice(&bytes)
                .map_err(|e| format!("Invalid update-manifest.json: {e}"))?;
            if parse_semver(&parsed.version)? != parse_semver(remote_version)? {
                return Err("Update manifest version mismatch against GitHub release tag".to_string());
            }
            Some(parsed)
        }
        None => None,
    };

    let try_pick = |mode: UpdateInstallMode,
                    manifest_entry: Option<&ManifestAssetEntry>,
                    matcher: &dyn Fn(&GitHubAsset) -> bool|
     -> Result<Option<SelectedReleaseAsset>, String> {
        let Some(gh_asset) = release.assets.iter().find(|a| matcher(a)).cloned() else {
            return Ok(None);
        };
        let gh_digest = parse_github_sha256_digest(gh_asset.digest.as_deref());

        if let Some(entry) = manifest_entry {
            if entry.name != gh_asset.name || entry.size != gh_asset.size {
                return Err(format!(
                    "Asset metadata mismatch for {} between GitHub Release and update-manifest.json",
                    gh_asset.name
                ));
            }
            if !entry.sha256.chars().all(|c| c.is_ascii_hexdigit()) || entry.sha256.len() != 64 {
                return Err("Invalid SHA-256 digest in update-manifest.json".to_string());
            }
            if let Some(ref gh_hex) = gh_digest {
                if !constant_time_eq_hex(gh_hex, &entry.sha256) {
                    return Err("SHA-256 mismatch between GitHub API digest and update-manifest.json".to_string());
                }
            }
            return Ok(Some(SelectedReleaseAsset {
                expected_sha256: entry.sha256.to_ascii_lowercase(),
                expected_size: gh_asset.size,
                asset: gh_asset,
                mode,
            }));
        }

        if let Some(gh_hex) = gh_digest {
            return Ok(Some(SelectedReleaseAsset {
                expected_sha256: gh_hex,
                expected_size: gh_asset.size,
                asset: gh_asset,
                mode,
            }));
        }

        Err("Release asset has no cryptographic SHA-256 digest (cannot verify safely)".to_string())
    };

    if exe_writable && !is_nsis_install {
        if let Ok(Some(sel)) = try_pick(
            UpdateInstallMode::ReplaceExecutable,
            manifest.as_ref().and_then(|m| m.assets.exe.as_ref()),
            &|a| a.name == "freesend-desktop-windows-x64.exe",
        ) {
            return Ok(sel);
        }
    }

    if let Some(sel) = try_pick(
        UpdateInstallMode::RunSetupInstaller,
        manifest.as_ref().and_then(|m| m.assets.setup.as_ref()),
        &|a| a.name.ends_with("-setup.exe") && a.name.starts_with("FreeSend"),
    )? {
        return Ok(sel);
    }

    if let Some(sel) = try_pick(
        UpdateInstallMode::RunSetupInstaller,
        manifest.as_ref().and_then(|m| m.assets.msi.as_ref()),
        &|a| a.name.ends_with(".msi") && a.name.starts_with("FreeSend"),
    )? {
        return Ok(sel);
    }

    Err("No compatible verified Windows update asset found in this GitHub release yet.".to_string())
}

pub async fn check_github_update() -> Result<UpdateCheckResult, String> {
    let body = https_get_bytes(
        GITHUB_LATEST_RELEASE_URL,
        "application/vnd.github+json",
        MAX_JSON_BYTES,
    )
    .await?;
    let release: GitHubRelease =
        serde_json::from_slice(&body).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;

    if release.draft || release.prerelease {
        return Ok(UpdateCheckResult {
            current_version: current_app_version().to_string(),
            latest_version: current_app_version().to_string(),
            update_available: false,
            release_url: release.html_url,
            release_notes: String::new(),
            asset_name: None,
            asset_size: None,
            sha256: None,
            can_apply_automatically: false,
            unavailable_reason: None,
        });
    }

    let current_tuple = parse_semver(current_app_version())?;
    let remote_tuple = parse_semver(&release.tag_name)?;
    let latest_version = format!("{}.{}.{}", remote_tuple.0, remote_tuple.1, remote_tuple.2);
    let update_available = remote_tuple > current_tuple;

    if !update_available {
        return Ok(UpdateCheckResult {
            current_version: current_app_version().to_string(),
            latest_version,
            update_available: false,
            release_url: release.html_url,
            release_notes: release.body.unwrap_or_default(),
            asset_name: None,
            asset_size: None,
            sha256: None,
            can_apply_automatically: false,
            unavailable_reason: None,
        });
    }

    match select_verified_asset(&release, &latest_version).await {
        Ok(selected) => Ok(UpdateCheckResult {
            current_version: current_app_version().to_string(),
            latest_version,
            update_available: true,
            release_url: release.html_url,
            release_notes: release.body.unwrap_or_default(),
            asset_name: Some(selected.asset.name),
            asset_size: Some(selected.expected_size),
            sha256: Some(selected.expected_sha256),
            can_apply_automatically: true,
            unavailable_reason: None,
        }),
        Err(reason) => Ok(UpdateCheckResult {
            current_version: current_app_version().to_string(),
            latest_version,
            update_available: true,
            release_url: release.html_url,
            release_notes: release.body.unwrap_or_default(),
            asset_name: None,
            asset_size: None,
            sha256: None,
            can_apply_automatically: false,
            unavailable_reason: Some(reason),
        }),
    }
}

pub async fn download_and_install_update(
    app: AppHandle,
    manager: Arc<DesktopSessionManager>,
) -> Result<(), String> {
    if manager.has_active_session().await {
        return Err(
            "Cannot install an update while a transfer session is active. Stop the session first."
                .to_string(),
        );
    }

    let _ = app.emit(
        "freesend://update-event",
        serde_json::json!({ "kind": "status", "message": "Fetching latest release manifest..." }),
    );

    let body = https_get_bytes(
        GITHUB_LATEST_RELEASE_URL,
        "application/vnd.github+json",
        MAX_JSON_BYTES,
    )
    .await?;
    let release: GitHubRelease =
        serde_json::from_slice(&body).map_err(|e| format!("Invalid GitHub release JSON: {e}"))?;
    if release.draft || release.prerelease {
        return Err("Latest GitHub release is not a stable release.".to_string());
    }

    let current_tuple = parse_semver(current_app_version())?;
    let remote_tuple = parse_semver(&release.tag_name)?;
    if remote_tuple <= current_tuple {
        return Err("FreeSend is already up to date.".to_string());
    }
    let latest_version = format!("{}.{}.{}", remote_tuple.0, remote_tuple.1, remote_tuple.2);
    let selected = select_verified_asset(&release, &latest_version).await?;

    let _ = app.emit(
        "freesend://update-event",
        serde_json::json!({
            "kind": "status",
            "message": format!("Downloading {}...", selected.asset.name)
        }),
    );

    let (temp_file, actual_sha256, _) = https_download_to_temp_and_hash(
        &app,
        &selected.asset.browser_download_url,
        selected.expected_size,
    )
    .await?;

    if !constant_time_eq_hex(&actual_sha256, &selected.expected_sha256) {
        let _ = fs::remove_file(&temp_file).await;
        return Err("Security check failed: downloaded binary SHA-256 does not match manifest.".to_string());
    }

    // Verify PE Windows executable signature ("MZ") or MSI OLE compound signature
    let mut header_check = [0u8; 8];
    {
        let mut f = File::open(&temp_file)
            .await
            .map_err(|e| format!("Failed opening verified update file: {e}"))?;
        f.read_exact(&mut header_check)
            .await
            .map_err(|e| format!("Failed reading update file header: {e}"))?;
    }
    let is_msi = selected.asset.name.ends_with(".msi");
    if is_msi {
        if &header_check != b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1" {
            let _ = fs::remove_file(&temp_file).await;
            return Err("Downloaded file is not a valid Windows MSI package.".to_string());
        }
    } else if &header_check[0..2] != b"MZ" {
        let _ = fs::remove_file(&temp_file).await;
        return Err("Downloaded file is not a valid Windows executable.".to_string());
    }

    let _ = app.emit(
        "freesend://update-event",
        serde_json::json!({ "kind": "status", "message": "SHA-256 verified ✓ Applying update..." }),
    );

    if manager.has_active_session().await {
        let _ = fs::remove_file(&temp_file).await;
        return Err("Transfer started during download; aborted restart safely.".to_string());
    }

    match selected.mode {
        UpdateInstallMode::ReplaceExecutable => {
            apply_exe_self_swap(&temp_file)?;
            let current_exe =
                std::env::current_exe().map_err(|e| format!("Cannot resolve current exe: {e}"))?;
            std::process::Command::new(&current_exe)
                .env("FREESEND_RELAUNCH_DELAY_MS", "450")
                .spawn()
                .map_err(|e| format!("Updated binary installed, failed to relaunch: {e}"))?;
            app.exit(0);
            Ok(())
        }
        UpdateInstallMode::RunSetupInstaller => {
            let mut rand_bytes = [0u8; 6];
            rand::thread_rng().fill_bytes(&mut rand_bytes);
            if is_msi {
                let setup_msi = std::env::temp_dir().join(format!(
                    "FreeSend-{}-setup-{}.msi",
                    latest_version,
                    hex::encode(rand_bytes)
                ));
                fs::rename(&temp_file, &setup_msi).await.map_err(|e| {
                    let _ = std::fs::remove_file(&temp_file);
                    format!("Failed preparing verified MSI installer: {e}")
                })?;
                std::process::Command::new("msiexec")
                    .arg("/i")
                    .arg(&setup_msi)
                    .spawn()
                    .map_err(|e| format!("Failed to launch verified MSI installer: {e}"))?;
            } else {
                let setup_exe = std::env::temp_dir().join(format!(
                    "FreeSend-{}-setup-{}.exe",
                    latest_version,
                    hex::encode(rand_bytes)
                ));
                fs::rename(&temp_file, &setup_exe).await.map_err(|e| {
                    let _ = std::fs::remove_file(&temp_file);
                    format!("Failed preparing verified installer: {e}")
                })?;
                std::process::Command::new(&setup_exe)
                    .spawn()
                    .map_err(|e| format!("Failed to launch verified installer: {e}"))?;
            }
            app.exit(0);
            Ok(())
        }
    }
}

fn apply_exe_self_swap(verified_temp: &Path) -> Result<(), String> {
    let current_exe =
        std::env::current_exe().map_err(|e| format!("Cannot locate running executable: {e}"))?;
    let parent_dir = current_exe
        .parent()
        .ok_or_else(|| "Executable has no parent folder".to_string())?;

    let mut rand_bytes = [0u8; 6];
    rand::thread_rng().fill_bytes(&mut rand_bytes);
    let staged_path = parent_dir.join(format!(".freesend-update-{}.tmp", hex::encode(rand_bytes)));

    if let Err(err) = std::fs::copy(verified_temp, &staged_path) {
        let _ = std::fs::remove_file(verified_temp);
        let _ = std::fs::remove_file(&staged_path);
        return Err(format!("Failed staging verified executable: {err}"));
    }
    let _ = std::fs::remove_file(verified_temp);

    let backup_path = old_backup_path(&current_exe);
    if backup_path.exists() {
        let _ = std::fs::remove_file(&backup_path);
    }

    if let Err(err) = std::fs::rename(&current_exe, &backup_path) {
        let _ = std::fs::remove_file(&staged_path);
        return Err(format!("Failed moving active executable aside: {err}"));
    }

    if let Err(err) = std::fs::rename(&staged_path, &current_exe) {
        let _ = std::fs::rename(&backup_path, &current_exe);
        let _ = std::fs::remove_file(&staged_path);
        return Err(format!("Failed placing updated executable: {err}"));
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use std::io;
    use super::*;

    #[test]
    fn semver_parsing_and_ordering() {
        assert!(parse_semver("v1.0.2").unwrap() > parse_semver("1.0.1").unwrap());
        assert_eq!(parse_semver("V1.2.3").unwrap(), (1, 2, 3));
        assert!(parse_semver("1.0.0-alpha").is_err());
        assert!(parse_semver("1.0").is_err());
    }

    #[test]
    fn url_allowlist_blocks_http_and_untrusted_hosts() {
        assert!(validate_update_url("https://api.github.com/repos/Justtaswinnn/freesend/releases/latest").is_ok());
        assert!(validate_update_url("https://objects.githubusercontent.com/github-production-release-asset/123").is_ok());
        assert!(validate_update_url("http://github.com/Justtaswinnn/freesend").is_err());
        assert!(validate_update_url("https://evil.example.com/update.exe").is_err());
        assert!(validate_update_url("https://user:pass@github.com/test").is_err());
        assert!(validate_update_url("https://github.com:8443/test").is_err());
    }

    #[test]
    fn constant_time_sha256_hex_validation() {
        let h = "a".repeat(64);
        assert!(constant_time_eq_hex(&h, &"A".repeat(64)));
        assert!(!constant_time_eq_hex(&h, &"b".repeat(64)));
        assert!(!constant_time_eq_hex("short", "short"));
    }

    #[tokio::test]
    async fn chunked_http_decoder_reassembles_body() {
        let raw = b"5\r\nHello\r\n7\r\n world!\r\n0\r\n\r\n";
        let cursor = io::Cursor::new(&raw[..]);
        let mut out = Vec::new();
        let total = read_body_chunked(cursor, Vec::new(), 1024, |c| {
            out.extend_from_slice(c);
            Ok(())
        })
        .await
        .unwrap();
        assert_eq!(total, 12);
        assert_eq!(out, b"Hello world!");
    }
}
