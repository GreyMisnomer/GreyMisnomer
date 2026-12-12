//! RFC-008 §10: Pure-Rust RFC 1928 SOCKS5 Client for Tor (`.onion`) & Firewall Traversal.
//!
//! Routes TCP streams (for raw `GM2P` peers or `wss://` TLS WebSocket tunnels) through a local
//! Tor daemon (`127.0.0.1:9050` / Tor Browser `9150`) or any SOCKS5 proxy.
//! Always sends `ATYP = 0x03` (domain name) for non-IP hostnames so `.onion` and DNS lookups
//! occur strictly inside the proxy without local DNS leaks.

use std::net::IpAddr;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;

/// Connects to `(target_host, target_port)` via an unauthenticated SOCKS5 proxy at `proxy_addr`.
pub async fn connect_via_socks5(
    proxy_addr: &str,
    target_host: &str,
    target_port: u16,
) -> Result<TcpStream, String> {
    if target_host.is_empty() {
        return Err("SOCKS5 target host cannot be empty".to_string());
    }

    let mut stream = TcpStream::connect(proxy_addr)
        .await
        .map_err(|e| format!("Failed to reach SOCKS5 proxy {proxy_addr}: {e}"))?;

    // 1. Method negotiation: VER=5, NMETHODS=1, METHOD=0x00 (No Authentication)
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .await
        .map_err(|e| format!("SOCKS5 greeting write error: {e}"))?;

    let mut method_resp = [0u8; 2];
    stream
        .read_exact(&mut method_resp)
        .await
        .map_err(|e| format!("SOCKS5 greeting read error: {e}"))?;
    if method_resp[0] != 0x05 || method_resp[1] != 0x00 {
        return Err(format!(
            "SOCKS5 proxy {proxy_addr} rejected no-auth greeting (ver={}, method={})",
            method_resp[0], method_resp[1]
        ));
    }

    // 2. CONNECT request: VER=5, CMD=1 (CONNECT), RSV=0
    let mut req = Vec::with_capacity(7 + target_host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00]);

    match target_host.parse::<IpAddr>() {
        Ok(IpAddr::V4(v4)) => {
            req.push(0x01);
            req.extend_from_slice(&v4.octets());
        }
        Ok(IpAddr::V6(v6)) => {
            req.push(0x04);
            req.extend_from_slice(&v6.octets());
        }
        Err(_) => {
            let host_bytes = target_host.as_bytes();
            if host_bytes.len() > 255 {
                return Err(format!(
                    "SOCKS5 target hostname too long ({} > 255 bytes)",
                    host_bytes.len()
                ));
            }
            req.push(0x03);
            req.push(host_bytes.len() as u8);
            req.extend_from_slice(host_bytes);
        }
    }
    req.extend_from_slice(&target_port.to_be_bytes());

    stream
        .write_all(&req)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT write error: {e}"))?;

    // 3. Parse reply header + drain BND.ADDR & BND.PORT
    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .await
        .map_err(|e| format!("SOCKS5 CONNECT reply error: {e}"))?;
    if hdr[0] != 0x05 {
        return Err(format!("Unexpected SOCKS reply version: {}", hdr[0]));
    }
    if hdr[1] != 0x00 {
        return Err(format!(
            "SOCKS5 CONNECT to {target_host}:{target_port} failed: {}",
            socks5_reply_reason(hdr[1])
        ));
    }

    match hdr[3] {
        0x01 => {
            let mut rest = [0u8; 6];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("SOCKS5 IPv4 bind read error: {e}"))?;
        }
        0x04 => {
            let mut rest = [0u8; 18];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("SOCKS5 IPv6 bind read error: {e}"))?;
        }
        0x03 => {
            let mut len_buf = [0u8; 1];
            stream
                .read_exact(&mut len_buf)
                .await
                .map_err(|e| format!("SOCKS5 domain length read error: {e}"))?;
            let mut rest = vec![0u8; len_buf[0] as usize + 2];
            stream
                .read_exact(&mut rest)
                .await
                .map_err(|e| format!("SOCKS5 domain bind read error: {e}"))?;
        }
        other => {
            return Err(format!("Unknown SOCKS5 reply ATYP: {other}"));
        }
    }

    Ok(stream)
}

fn socks5_reply_reason(code: u8) -> &'static str {
    match code {
        0x01 => "general SOCKS server failure",
        0x02 => "connection not allowed by ruleset",
        0x03 => "network unreachable",
        0x04 => "host unreachable",
        0x05 => "connection refused",
        0x06 => "TTL expired",
        0x07 => "command not supported",
        0x08 => "address type not supported",
        _ => "unknown error",
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpListener;

    #[tokio::test]
    async fn test_socks5_domain_and_onion_connect_handshake() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let proxy_addr = listener.local_addr().unwrap();

        let server = tokio::spawn(async move {
            let (mut sock, _) = listener.accept().await.unwrap();
            let mut greet = [0u8; 3];
            sock.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [0x05, 0x01, 0x00]);
            sock.write_all(&[0x05, 0x00]).await.unwrap();

            let mut hdr = [0u8; 5];
            sock.read_exact(&mut hdr).await.unwrap();
            assert_eq!(&hdr[..4], &[0x05, 0x01, 0x00, 0x03]);
            let dlen = hdr[4] as usize;
            let mut domain_and_port = vec![0u8; dlen + 2];
            sock.read_exact(&mut domain_and_port).await.unwrap();
            let host = String::from_utf8(domain_and_port[..dlen].to_vec()).unwrap();
            let port = u16::from_be_bytes([domain_and_port[dlen], domain_and_port[dlen + 1]]);
            assert_eq!(host, "greymisnomertestv3onionaddress123456.onion");
            assert_eq!(port, 9483);

            sock.write_all(&[0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0x25, 0x0b])
                .await
                .unwrap();

            let mut ping = [0u8; 4];
            sock.read_exact(&mut ping).await.unwrap();
            assert_eq!(&ping, b"GM2P");
            sock.write_all(b"OK!!").await.unwrap();
        });

        let mut client = connect_via_socks5(
            &proxy_addr.to_string(),
            "greymisnomertestv3onionaddress123456.onion",
            9483,
        )
        .await
        .unwrap();
        client.write_all(b"GM2P").await.unwrap();
        let mut ack = [0u8; 4];
        client.read_exact(&mut ack).await.unwrap();
        assert_eq!(&ack, b"OK!!");

        server.await.unwrap();
    }
}
