//! RFC-008 §10: Firewall-Proof Peer Targets, Tor SOCKS5 Dialer & TLS WebSocket Transport.
//!
//! Supports four P2P peer addressing forms seamlessly over the same `GM2P` frame engine:
//! - IPv4 / IPv6 / DNS raw TCP (`1.2.3.4:9483`, `[2001:db8::1]:9483`, `host:9483`)
//! - Tor v3 Hidden Services (`<id>.onion:9483` or `<id>.onion`, auto-routed via SOCKS5)
//! - Cleartext WebSocket (`ws://host[:port]/v1/p2p/ws`)
//! - TLS WebSocket on Port 443 (`wss://host[:port]/v1/p2p/ws`, bypasses high-port blocks)

use std::io;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{lookup_host, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tokio_tungstenite::tungstenite;
use tokio_tungstenite::WebSocketStream;

use crate::p2p::DEFAULT_P2P_PORT;
use crate::socks5::connect_via_socks5;

pub const DEFAULT_TOR_SOCKS5_ADDR: &str = "127.0.0.1:9050";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PeerTarget {
    Tcp {
        host: String,
        port: u16,
    },
    WebSocket {
        url: String,
        use_tls: bool,
        host: String,
        port: u16,
    },
}

impl PeerTarget {
    pub fn display_label(&self) -> String {
        match self {
            PeerTarget::Tcp { host, port } => {
                if host.contains(':') {
                    format!("[{host}]:{port}")
                } else {
                    format!("{host}:{port}")
                }
            }
            PeerTarget::WebSocket { url, .. } => url.clone(),
        }
    }
}

/// Parses `--peer` strings (`host:port`, `[ipv6]:port`, `<id>.onion`, `ws://...`, `wss://...`).
pub fn parse_peer_target(raw: &str) -> Result<PeerTarget, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Peer address cannot be empty".to_string());
    }

    if trimmed.starts_with("ws://") || trimmed.starts_with("wss://") {
        let mut parsed =
            url::Url::parse(trimmed).map_err(|e| format!("Invalid WebSocket URL '{raw}': {e}"))?;
        let use_tls = parsed.scheme() == "wss";
        let host_raw = parsed
            .host_str()
            .ok_or_else(|| format!("WebSocket URL '{raw}' missing host"))?;
        let host = host_raw
            .trim_start_matches('[')
            .trim_end_matches(']')
            .to_string();
        let port = parsed
            .port_or_known_default()
            .unwrap_or(if use_tls { 443 } else { 80 });
        if parsed.path().is_empty() || parsed.path() == "/" {
            parsed.set_path("/v1/p2p/ws");
        }
        return Ok(PeerTarget::WebSocket {
            url: parsed.to_string(),
            use_tls,
            host,
            port,
        });
    }

    // Bare .onion hostname defaults to P2P port 9483
    if trimmed.to_ascii_lowercase().ends_with(".onion") && !trimmed.contains(':') {
        return Ok(PeerTarget::Tcp {
            host: trimmed.to_string(),
            port: DEFAULT_P2P_PORT,
        });
    }

    if let Some(rest) = trimmed.strip_prefix('[') {
        let (host, port_str) = rest
            .rsplit_once("]:")
            .ok_or_else(|| format!("Invalid bracketed IPv6 peer '{raw}'"))?;
        let port: u16 = port_str
            .parse()
            .map_err(|e| format!("Invalid port in '{raw}': {e}"))?;
        return Ok(PeerTarget::Tcp {
            host: host.to_string(),
            port,
        });
    }

    let (host, port_str) = trimmed
        .rsplit_once(':')
        .ok_or_else(|| format!("Peer '{raw}' must include :port (or ws:///wss:// URL)"))?;
    if host.contains(':') {
        return Err(format!("IPv6 peer '{raw}' must use [addr]:port notation"));
    }
    let port: u16 = port_str
        .parse()
        .map_err(|e| format!("Invalid port in '{raw}': {e}"))?;

    Ok(PeerTarget::Tcp {
        host: host.to_string(),
        port,
    })
}

/// Connects raw TCP either directly (IPv4/IPv6/DNS) or via SOCKS5 proxy (`.onion` / `--socks5`).
pub async fn connect_tcp_or_socks5(
    host: &str,
    port: u16,
    socks5_proxy: Option<&str>,
    onion_only: bool,
) -> Result<TcpStream, String> {
    let is_onion = host.to_ascii_lowercase().ends_with(".onion");

    if onion_only || is_onion || socks5_proxy.is_some() {
        let proxy = socks5_proxy.unwrap_or(DEFAULT_TOR_SOCKS5_ADDR);
        return connect_via_socks5(proxy, host, port).await;
    }

    let addrs: Vec<std::net::SocketAddr> = lookup_host((host, port))
        .await
        .map_err(|e| format!("DNS resolution failed for {host}:{port}: {e}"))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("DNS returned no addresses for {host}:{port}"));
    }

    // Prefer IPv4 first when mixed unless only IPv6 exists
    let mut ordered = Vec::with_capacity(addrs.len());
    ordered.extend(addrs.iter().copied().filter(|a| a.is_ipv4()));
    ordered.extend(addrs.iter().copied().filter(|a| a.is_ipv6()));

    let mut last_err = String::new();
    for addr in ordered {
        match TcpStream::connect(addr).await {
            Ok(stream) => return Ok(stream),
            Err(e) => last_err = format!("{addr}: {e}"),
        }
    }
    Err(format!("Connection to {host}:{port} failed ({last_err})"))
}

pub enum MaybeTlsSocket {
    Plain(TcpStream),
    Tls(Box<TlsStream<TcpStream>>),
}

impl AsyncRead for MaybeTlsSocket {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTlsSocket::Plain(s) => Pin::new(s).poll_read(cx, buf),
            MaybeTlsSocket::Tls(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for MaybeTlsSocket {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            MaybeTlsSocket::Plain(s) => Pin::new(s).poll_write(cx, buf),
            MaybeTlsSocket::Tls(s) => Pin::new(s).poll_write(cx, buf),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTlsSocket::Plain(s) => Pin::new(s).poll_flush(cx),
            MaybeTlsSocket::Tls(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            MaybeTlsSocket::Plain(s) => Pin::new(s).poll_shutdown(cx),
            MaybeTlsSocket::Tls(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}

/// Dials an outbound `ws://` or `wss://` P2P WebSocket endpoint (optionally via SOCKS5/Tor).
pub async fn connect_websocket_peer(
    url_str: &str,
    use_tls: bool,
    host: &str,
    port: u16,
    socks5_proxy: Option<&str>,
    onion_only: bool,
) -> Result<WebSocketStream<MaybeTlsSocket>, String> {
    let tcp = connect_tcp_or_socks5(host, port, socks5_proxy, onion_only).await?;

    let socket = if use_tls {
        let mut root_store = rustls::RootCertStore::empty();
        root_store.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned());

        let provider = Arc::new(rustls::crypto::ring::default_provider());
        let tls_cfg = rustls::ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS protocol config error: {e}"))?
            .with_root_certificates(root_store)
            .with_no_client_auth();

        let server_name = rustls_pki_types::ServerName::try_from(host.to_string())
            .map_err(|e| format!("Invalid TLS SNI hostname '{host}': {e}"))?;

        let connector = TlsConnector::from(Arc::new(tls_cfg));
        let tls_stream = connector
            .connect(server_name, tcp)
            .await
            .map_err(|e| format!("TLS handshake failed with {host}:{port}: {e}"))?;
        MaybeTlsSocket::Tls(Box::new(tls_stream))
    } else {
        MaybeTlsSocket::Plain(tcp)
    };

    let req = tungstenite::client::IntoClientRequest::into_client_request(url_str)
        .map_err(|e| format!("Invalid WebSocket request '{url_str}': {e}"))?;
    let (ws_stream, _) = tokio_tungstenite::client_async(req, socket)
        .await
        .map_err(|e| format!("WebSocket upgrade failed for '{url_str}': {e}"))?;

    Ok(ws_stream)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_peer_targets_all_modes() {
        assert_eq!(
            parse_peer_target("127.0.0.1:9483").unwrap(),
            PeerTarget::Tcp {
                host: "127.0.0.1".to_string(),
                port: 9483,
            }
        );

        assert_eq!(
            parse_peer_target("[::1]:9483").unwrap(),
            PeerTarget::Tcp {
                host: "::1".to_string(),
                port: 9483,
            }
        );

        assert_eq!(
            parse_peer_target("greymisnomerexampleaddress.onion").unwrap(),
            PeerTarget::Tcp {
                host: "greymisnomerexampleaddress.onion".to_string(),
                port: 9483,
            }
        );

        assert_eq!(
            parse_peer_target("wss://tunnel.trycloudflare.com").unwrap(),
            PeerTarget::WebSocket {
                url: "wss://tunnel.trycloudflare.com/v1/p2p/ws".to_string(),
                use_tls: true,
                host: "tunnel.trycloudflare.com".to_string(),
                port: 443,
            }
        );

        assert_eq!(
            parse_peer_target("ws://127.0.0.1:9484/v1/p2p/ws").unwrap(),
            PeerTarget::WebSocket {
                url: "ws://127.0.0.1:9484/v1/p2p/ws".to_string(),
                use_tls: false,
                host: "127.0.0.1".to_string(),
                port: 9484,
            }
        );
    }
}
