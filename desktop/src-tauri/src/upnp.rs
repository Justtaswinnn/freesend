use std::net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket as StdUdpSocket};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use url::Url;

const SSDP_MULTICAST_ADDR: (&str, u16) = ("239.255.255.250", 1900);
const MAX_XML_BYTES: usize = 256 * 1024;
const UPNP_HTTP_TIMEOUT: Duration = Duration::from_secs(4);
const LEASE_DURATION_SECS: u32 = 3600;

#[derive(Debug, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct WanPortInfo {
    pub status: String, // "open" | "cgnat" | "unavailable"
    pub external_ip: Option<String>,
    pub external_port: Option<u16>,
    pub gateway: Option<String>,
    pub message: String,
}

#[derive(Debug, Clone)]
pub struct UpnpLease {
    pub control_url: String,
    pub service_type: String,
    pub external_port: u16,
    pub info: WanPortInfo,
}

fn is_local_gateway_ip(ip: Ipv4Addr) -> bool {
    ip.is_private() || ip.is_link_local()
}

/// Validates that a UPnP device descriptor / control URL points to an HTTP private/link-local router IP.
pub fn validate_router_http_url(raw: &str, expected_host: Option<Ipv4Addr>) -> Result<(Url, Ipv4Addr), String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("Invalid router URL: {e}"))?;
    if parsed.scheme() != "http" {
        return Err("UPnP control URL must use HTTP".to_string());
    }
    if !parsed.username().is_empty() || parsed.password().is_some() {
        return Err("UPnP URL must not contain credentials".to_string());
    }
    let host_str = parsed
        .host_str()
        .ok_or_else(|| "UPnP URL missing host".to_string())?;
    let ipv4: Ipv4Addr = host_str
        .parse()
        .map_err(|_| "UPnP URL host must be a direct local IPv4 address".to_string())?;
    if !is_local_gateway_ip(ipv4) {
        return Err(format!("Blocked non-LAN UPnP gateway IP: {ipv4}"));
    }
    if let Some(exp) = expected_host {
        if ipv4 != exp {
            return Err("UPnP control URL host deviated from discovered router IP".to_string());
        }
    }
    Ok((parsed, ipv4))
}

fn is_non_routable_or_cgnat(ip: Ipv4Addr) -> bool {
    if ip.is_private()
        || ip.is_loopback()
        || ip.is_unspecified()
        || ip.is_link_local()
        || ip.is_multicast()
        || ip.is_broadcast()
    {
        return true;
    }
    // Carrier-Grade NAT RFC 6598: 100.64.0.0/10
    let octets = ip.octets();
    octets[0] == 100 && (64..=127).contains(&octets[1])
}

async fn discover_ssdp_locations(local_ip: Option<&str>) -> Vec<String> {
    let bind_addr = match local_ip.and_then(|s| s.parse::<Ipv4Addr>().ok()) {
        Some(v4) if !v4.is_loopback() && !v4.is_unspecified() => SocketAddr::from((v4, 0)),
        _ => SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)),
    };
    let std_sock = match StdUdpSocket::bind(bind_addr).or_else(|_| StdUdpSocket::bind("0.0.0.0:0")) {
        Ok(s) => s,
        Err(_) => return Vec::new(),
    };
    if let SocketAddr::V4(bound_v4) = std_sock.local_addr().unwrap_or(bind_addr) {
        if !bound_v4.ip().is_unspecified() {
            let _ = socket2::SockRef::from(&std_sock).set_multicast_if_v4(bound_v4.ip());
        }
    }
    if std_sock.set_nonblocking(true).is_err() {
        return Vec::new();
    }
    let Ok(sock) = UdpSocket::from_std(std_sock) else {
        return Vec::new();
    };
    let targets = [
        "urn:schemas-upnp-org:device:InternetGatewayDevice:1",
        "urn:schemas-upnp-org:device:InternetGatewayDevice:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    for st in targets {
        let packet = format!(
            "M-SEARCH * HTTP/1.1\r\n\
             HOST: 239.255.255.250:1900\r\n\
             MAN: \"ssdp:discover\"\r\n\
             MX: 2\r\n\
             ST: {st}\r\n\r\n"
        );
        let _ = sock.send_to(packet.as_bytes(), SSDP_MULTICAST_ADDR).await;
    }

    let mut locations = Vec::new();
    let mut buf = [0u8; 2048];
    let deadline = Instant::now() + Duration::from_millis(1600);
    loop {
        let rem = deadline.saturating_duration_since(Instant::now());
        if rem.is_zero() {
            break;
        }
        let Ok(Ok((n, peer))) = tokio::time::timeout(rem, sock.recv_from(&mut buf)).await else {
            break;
        };
        let IpAddr::V4(peer_v4) = peer.ip() else {
            continue;
        };
        if !is_local_gateway_ip(peer_v4) {
            continue;
        }
        let txt = String::from_utf8_lossy(&buf[..n]);
        for line in txt.lines() {
            let trimmed = line.trim();
            if trimmed.len() > 9 && trimmed[..9].eq_ignore_ascii_case("location:") {
                let loc = trimmed[9..].trim().to_string();
                if validate_router_http_url(&loc, Some(peer_v4)).is_ok() && !locations.contains(&loc) {
                    locations.push(loc);
                }
            }
        }
    }
    locations
}

async fn http_exchange(
    url: &Url,
    method: &str,
    headers: &[(&str, &str)],
    body: &[u8],
) -> Result<(u16, String), String> {
    let host = url.host_str().ok_or_else(|| "Missing host".to_string())?;
    let port = url.port().unwrap_or(80);

    tokio::time::timeout(UPNP_HTTP_TIMEOUT, async {
        let mut stream = TcpStream::connect((host, port))
            .await
            .map_err(|e| format!("Failed connecting to router {host}:{port}: {e}"))?;

        let mut path = url.path().to_string();
        if path.is_empty() {
            path.push('/');
        }
        if let Some(q) = url.query() {
            path.push('?');
            path.push_str(q);
        }

        let mut req = format!("{method} {path} HTTP/1.1\r\nHost: {host}:{port}\r\nConnection: close\r\n");
        for (k, v) in headers {
            req.push_str(&format!("{k}: {v}\r\n"));
        }
        if !body.is_empty() {
            req.push_str(&format!("Content-Length: {}\r\n", body.len()));
        }
        req.push_str("\r\n");

        stream
            .write_all(req.as_bytes())
            .await
            .map_err(|e| format!("Router write failed: {e}"))?;
        if !body.is_empty() {
            stream
                .write_all(body)
                .await
                .map_err(|e| format!("Router SOAP write failed: {e}"))?;
        }
        stream.flush().await.map_err(|e| e.to_string())?;

        let mut raw = Vec::with_capacity(8192);
        let mut chunk = [0u8; 4096];
        let mut header_end: Option<usize> = None;
        let mut expected_content_len: Option<usize> = None;
        let mut is_chunked = false;
        loop {
            let n = stream
                .read(&mut chunk)
                .await
                .map_err(|e| format!("Router read failed: {e}"))?;
            if n == 0 {
                break;
            }
            if raw.len() + n > MAX_XML_BYTES {
                return Err("Router XML exceeded size limit".to_string());
            }
            raw.extend_from_slice(&chunk[..n]);
            if header_end.is_none() {
                if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                    header_end = Some(pos);
                    let head_str = String::from_utf8_lossy(&raw[..pos]).to_ascii_lowercase();
                    is_chunked = head_str.contains("transfer-encoding:") && head_str.contains("chunked");
                    for line in head_str.lines() {
                        if let Some((k, v)) = line.split_once(':') {
                            if k.trim() == "content-length" {
                                if let Ok(len) = v.trim().parse::<usize>() {
                                    expected_content_len = Some(len);
                                }
                            }
                        }
                    }
                }
            }
            if let Some(h_end) = header_end {
                let body_bytes = &raw[h_end + 4..];
                if let Some(clen) = expected_content_len {
                    if body_bytes.len() >= clen {
                        break;
                    }
                } else if is_chunked && chunked_body_complete(body_bytes) {
                    break;
                }
            }
        }

        let Some(h_end) = header_end else {
            return Err("Malformed HTTP response from router".to_string());
        };
        let head = String::from_utf8_lossy(&raw[..h_end]).to_string();
        let status_code = head
            .lines()
            .next()
            .and_then(|l| l.split_whitespace().nth(1))
            .and_then(|s| s.parse::<u16>().ok())
            .unwrap_or(500);
        let raw_body = &raw[h_end + 4..];
        let decoded = if is_chunked {
            String::from_utf8_lossy(&decode_simple_chunked_bytes(raw_body)).to_string()
        } else if let Some(clen) = expected_content_len {
            let take = clen.min(raw_body.len());
            String::from_utf8_lossy(&raw_body[..take]).to_string()
        } else {
            String::from_utf8_lossy(raw_body).to_string()
        };
        Ok((status_code, decoded))
    })
    .await
    .map_err(|_| "Timed out talking to router UPnP".to_string())?
}

fn chunked_body_complete(mut rest: &[u8]) -> bool {
    loop {
        let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") else {
            return false;
        };
        let Ok(len_str) = std::str::from_utf8(&rest[..pos]) else {
            return false;
        };
        let hex_len = len_str.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex_len, 16) else {
            return false;
        };
        rest = &rest[pos + 2..];
        if len == 0 {
            return rest.starts_with(b"\r\n");
        }
        if rest.len() < len + 2 {
            return false;
        }
        rest = &rest[len + 2..];
    }
}

fn decode_simple_chunked_bytes(mut rest: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    while let Some(pos) = rest.windows(2).position(|w| w == b"\r\n") {
        let Ok(len_line) = std::str::from_utf8(&rest[..pos]) else {
            break;
        };
        let hex_len = len_line.split(';').next().unwrap_or("").trim();
        let Ok(len) = usize::from_str_radix(hex_len, 16) else {
            break;
        };
        let after_len = &rest[pos + 2..];
        if len == 0 || after_len.len() < len {
            break;
        }
        out.extend_from_slice(&after_len[..len]);
        rest = after_len[len..].strip_prefix(b"\r\n").unwrap_or(&after_len[len..]);
    }
    out
}

fn extract_tag_value(xml: &str, tag: &str) -> Option<String> {
    let lower_xml = xml.to_ascii_lowercase();
    let lower_tag = tag.to_ascii_lowercase();
    let mut pos = 0usize;
    while let Some(rel_lt) = lower_xml[pos..].find('<') {
        let lt = pos + rel_lt;
        let Some(rel_gt) = lower_xml[lt + 1..].find('>') else {
            break;
        };
        let gt = lt + 1 + rel_gt;
        let open_inner = lower_xml[lt + 1..gt].trim();
        let name_part = open_inner.split_whitespace().next().unwrap_or("");
        let local_name = name_part.rsplit_once(':').map(|(_, n)| n).unwrap_or(name_part);
        if !open_inner.starts_with('/') && local_name == lower_tag && !open_inner.ends_with('/') {
            let content_start = gt + 1;
            let close_suffix = format!("</{name_part}>");
            if let Some(rel_end) = lower_xml[content_start..].find(&close_suffix) {
                return Some(xml[content_start..content_start + rel_end].trim().to_string());
            }
        }
        pos = gt + 1;
    }
    None
}

pub fn parse_wan_service_from_xml(base_url: &Url, router_ip: Ipv4Addr, xml: &str) -> Option<(String, String)> {
    let preferred_types = [
        "urn:schemas-upnp-org:service:WANIPConnection:2",
        "urn:schemas-upnp-org:service:WANIPConnection:1",
        "urn:schemas-upnp-org:service:WANPPPConnection:1",
    ];
    let lower_xml = xml.to_ascii_lowercase();
    let mut search_from = 0usize;
    let mut candidates = Vec::new();
    while let Some(rel_start) = lower_xml[search_from..].find("<service") {
        let abs_start = search_from + rel_start;
        let next_char = lower_xml.as_bytes().get(abs_start + 8).copied();
        if !matches!(next_char, Some(b'>') | Some(b' ') | Some(b'\t') | Some(b'\r') | Some(b'\n')) {
            search_from = abs_start + 8;
            continue;
        }
        let Some(rel_end) = lower_xml[abs_start..].find("</service>") else {
            break;
        };
        let block = &xml[abs_start..abs_start + rel_end + "</service>".len()];
        search_from = abs_start + rel_end + "</service>".len();

        let Some(stype) = extract_tag_value(block, "serviceType") else {
            continue;
        };
        let Some(ctrl) = extract_tag_value(block, "controlURL") else {
            continue;
        };
        if let Some(rank) = preferred_types.iter().position(|p| *p == stype) {
            if let Ok(resolved) = base_url.join(&ctrl) {
                if validate_router_http_url(resolved.as_str(), Some(router_ip)).is_ok() {
                    candidates.push((rank, stype, resolved.to_string()));
                }
            }
        }
    }
    candidates.sort_by_key(|(rank, _, _)| *rank);
    candidates.into_iter().next().map(|(_, st, url)| (st, url))
}

async fn soap_call(control_url: &str, service_type: &str, action: &str, inner_xml: &str) -> Result<(u16, String), String> {
    let url = Url::parse(control_url).map_err(|e| format!("Invalid SOAP URL: {e}"))?;
    let envelope = format!(
        "<?xml version=\"1.0\"?>\r\n\
         <s:Envelope xmlns:s=\"http://schemas.xmlsoap.org/soap/envelope/\" s:encodingStyle=\"http://schemas.xmlsoap.org/soap/encoding/\">\r\n\
           <s:Body>\r\n\
             <u:{action} xmlns:u=\"{service_type}\">\r\n\
               {inner_xml}\r\n\
             </u:{action}>\r\n\
           </s:Body>\r\n\
         </s:Envelope>"
    );
    let soap_action = format!("\"{service_type}#{action}\"");
    http_exchange(
        &url,
        "POST",
        &[
            ("Content-Type", "text/xml; charset=\"utf-8\""),
            ("SOAPACTION", &soap_action),
        ],
        envelope.as_bytes(),
    )
    .await
}

fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}

pub async fn open_wan_port(internal_port: u16, local_ip: &str) -> Result<UpnpLease, WanPortInfo> {
    let locations = discover_ssdp_locations(Some(local_ip)).await;
    if locations.is_empty() {
        return Err(WanPortInfo {
            status: "unavailable".to_string(),
            external_ip: None,
            external_port: None,
            gateway: None,
            message: "No UPnP router responded on the local network.".to_string(),
        });
    }

    let mut last_err = "UPnP WANIPConnection service not exposed by router.".to_string();
    let mut cgnat_fallback: Option<WanPortInfo> = None;
    for loc in locations {
        let Ok((base_url, router_ip)) = validate_router_http_url(&loc, None) else {
            continue;
        };
        let Ok((code, xml)) = http_exchange(&base_url, "GET", &[], &[]).await else {
            continue;
        };
        if !(200..300).contains(&code) {
            continue;
        }
        let Some((service_type, control_url)) = parse_wan_service_from_xml(&base_url, router_ip, &xml) else {
            continue;
        };

        let Ok((ip_status, ip_xml)) = soap_call(&control_url, &service_type, "GetExternalIPAddress", "").await else {
            last_err = format!("Router {router_ip} failed GetExternalIPAddress.");
            continue;
        };
        if !(200..300).contains(&ip_status) {
            last_err = format!("Router {router_ip} refused external IP lookup (HTTP {ip_status}).");
            continue;
        }
        let Some(ext_ip_raw) = extract_tag_value(&ip_xml, "NewExternalIPAddress") else {
            last_err = "Router did not return NewExternalIPAddress.".to_string();
            continue;
        };
        let Ok(ext_ipv4) = ext_ip_raw.parse::<Ipv4Addr>() else {
            last_err = format!("Router returned invalid external IPv4: {ext_ip_raw}");
            continue;
        };

        if is_non_routable_or_cgnat(ext_ipv4) {
            if cgnat_fallback.is_none() {
                cgnat_fallback = Some(WanPortInfo {
                    status: "cgnat".to_string(),
                    external_ip: Some(ext_ipv4.to_string()),
                    external_port: None,
                    gateway: Some(router_ip.to_string()),
                    message: format!(
                        "ISP appears to use CGNAT or double-NAT (router WAN IP is {ext_ipv4}); direct inbound ports from internet are blocked by ISP."
                    ),
                });
            }
            continue;
        }

        // Try preferred port first, then a short offset range if another PC owns external 3000
        let safe_client = xml_escape(local_ip);
        for candidate_ext_port in [internal_port, internal_port.saturating_add(1), internal_port.saturating_add(2), internal_port.saturating_add(10)] {
            if candidate_ext_port == 0 {
                continue;
            }
            let body = format!(
                "<NewRemoteHost></NewRemoteHost>\
                 <NewExternalPort>{candidate_ext_port}</NewExternalPort>\
                 <NewProtocol>TCP</NewProtocol>\
                 <NewInternalPort>{internal_port}</NewInternalPort>\
                 <NewInternalClient>{safe_client}</NewInternalClient>\
                 <NewEnabled>1</NewEnabled>\
                 <NewPortMappingDescription>FreeSend P2P</NewPortMappingDescription>\
                 <NewLeaseDuration>{LEASE_DURATION_SECS}</NewLeaseDuration>"
            );
            match soap_call(&control_url, &service_type, "AddPortMapping", &body).await {
                Ok((map_code, _)) if (200..300).contains(&map_code) => {
                    return Ok(UpnpLease {
                        control_url,
                        service_type,
                        external_port: candidate_ext_port,
                        info: WanPortInfo {
                            status: "open".to_string(),
                            external_ip: Some(ext_ipv4.to_string()),
                            external_port: Some(candidate_ext_port),
                            gateway: Some(router_ip.to_string()),
                            message: format!(
                                "UPnP opened external port {candidate_ext_port} -> {local_ip}:{internal_port} via {router_ip}."
                            ),
                        },
                    });
                }
                Ok((map_code, _)) => {
                    last_err = format!("Router {router_ip} rejected UPnP port {candidate_ext_port} (HTTP {map_code}).");
                }
                Err(e) => {
                    last_err = e;
                }
            }
        }
    }

    if let Some(cgnat) = cgnat_fallback {
        return Err(cgnat);
    }

    Err(WanPortInfo {
        status: "unavailable".to_string(),
        external_ip: None,
        external_port: None,
        gateway: None,
        message: last_err,
    })
}

pub async fn close_wan_port(lease: &UpnpLease) {
    let body = format!(
        "<NewRemoteHost></NewRemoteHost>\
         <NewExternalPort>{}</NewExternalPort>\
         <NewProtocol>TCP</NewProtocol>",
        lease.external_port
    );
    let _ = soap_call(&lease.control_url, &lease.service_type, "DeletePortMapping", &body).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn router_url_validation_enforces_local_ipv4() {
        assert!(validate_router_http_url("http://192.168.1.1:1900/rootDesc.xml", None).is_ok());
        assert!(validate_router_http_url("http://127.0.0.1:1900/rootDesc.xml", None).is_err());
        assert!(validate_router_http_url("http://8.8.8.8:1900/rootDesc.xml", None).is_err());
        assert!(validate_router_http_url("https://192.168.1.1/rootDesc.xml", None).is_err());
        assert!(validate_router_http_url("http://user:pass@192.168.1.1/ctl", None).is_err());
    }

    #[test]
    fn extracts_wan_ip_connection_control_url() {
        let base = Url::parse("http://192.168.1.1:5000/rootDesc.xml").unwrap();
        let xml = r#"
          <root>
            <device>
              <serviceList>
                <service>
                  <serviceType>urn:schemas-upnp-org:service:WANCommonInterfaceConfig:1</serviceType>
                  <controlURL>/ctl/CmnIfCfg</controlURL>
                </service>
                <service id="wan1">
                  <ns:serviceType>urn:schemas-upnp-org:service:WANIPConnection:1</ns:serviceType>
                  <ControlURL>/ctl/IPConn</ControlURL>
                </service>
              </serviceList>
            </device>
          </root>
        "#;
        let parsed = parse_wan_service_from_xml(&base, Ipv4Addr::new(192, 168, 1, 1), xml).unwrap();
        assert_eq!(parsed.0, "urn:schemas-upnp-org:service:WANIPConnection:1");
        assert_eq!(parsed.1, "http://192.168.1.1:5000/ctl/IPConn");

        let utf8_chunked = "10\r\n<Name>R\u{00E9}sum\u{00E9}</\r\n6\r\nName>\n\r\n0\r\n\r\n";
        let decoded = String::from_utf8(decode_simple_chunked_bytes(utf8_chunked.as_bytes())).unwrap();
        assert_eq!(decoded, "<Name>R\u{00E9}sum\u{00E9}</Name>\n");
    }

    #[test]
    fn detects_cgnat_and_private_external_ips() {
        assert!(is_non_routable_or_cgnat(Ipv4Addr::new(100, 64, 12, 5)));
        assert!(is_non_routable_or_cgnat(Ipv4Addr::new(192, 168, 0, 1)));
        assert!(!is_non_routable_or_cgnat(Ipv4Addr::new(203, 0, 113, 42)));
    }
}
