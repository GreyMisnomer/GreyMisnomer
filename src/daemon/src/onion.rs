//! RFC-008 §11 & Stage 4.8 (Task 4.49): Tor v3 Hidden Service Operator Helper.
//!
//! Reads an external Tor daemon's `<HiddenServiceDir>/hostname` file without
//! touching or storing Tor's private `hs_ed25519_secret_key`, validates strict
//! v3 onion hostname syntax, and logs copy-pasteable `--peer` commands.

use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use tracing::{info, warn};

/// Validates a Tor v3 `.onion` hostname (56 lowercase base32 chars + `.onion`).
pub fn parse_onion_hostname(raw: &str) -> Result<String, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("empty Tor hostname file".to_string());
    }
    if trimmed.contains('\n') || trimmed.contains('\r') || trimmed.contains(':') {
        return Err(format!("invalid characters in Tor hostname: {trimmed:?}"));
    }
    let lower = trimmed.to_ascii_lowercase();
    let Some(label) = lower.strip_suffix(".onion") else {
        return Err(format!("hostname does not end with .onion: {trimmed:?}"));
    };
    if label.len() != 56 {
        return Err(format!(
            "expected 56-character Tor v3 onion address, got {} characters",
            label.len()
        ));
    }
    if !label
        .bytes()
        .all(|b| b.is_ascii_lowercase() || (b'2'..=b'7').contains(&b))
    {
        return Err(format!("non-base32 characters in Tor v3 label: {label:?}"));
    }
    Ok(lower)
}

/// Reads `<service_dir>/hostname`, returning `Ok(None)` if Tor has not written it yet.
pub fn read_onion_hostname(service_dir: &Path) -> Result<Option<String>, String> {
    let hostname_path = service_dir.join("hostname");
    if !hostname_path.exists() {
        return Ok(None);
    }
    let content = fs::read_to_string(&hostname_path)
        .map_err(|e| format!("failed to read {}: {e}", hostname_path.display()))?;
    parse_onion_hostname(&content).map(Some)
}

/// Formats copy-pasteable peer CLI instructions for peers connecting via Tor SOCKS5.
pub fn format_onion_peer_hint(onion_host: &str, p2p_port: u16, p2p_ws_port: Option<u16>) -> String {
    let mut hint = format!(
        "Tor v3 Hidden Service active: {onion_host}\n  Share with peers (GM2P TCP over Tor): --peer \"{onion_host}:{p2p_port}\" --socks5 127.0.0.1:9050 --onion-only"
    );
    if let Some(ws_port) = p2p_ws_port {
        hint.push_str(&format!(
            "\n  Or if forwarding WS port {ws_port}: --peer \"ws://{onion_host}:{ws_port}/v1/p2p/ws\" --socks5 127.0.0.1:9050 --onion-only"
        ));
    }
    hint
}

/// Spawns a lightweight task that logs the `.onion` peer address once Tor writes `hostname`.
pub fn spawn_onion_service_logger(service_dir: PathBuf, p2p_port: u16, p2p_ws_port: Option<u16>) {
    tokio::spawn(async move {
        match read_onion_hostname(&service_dir) {
            Ok(Some(host)) => {
                info!("{}", format_onion_peer_hint(&host, p2p_port, p2p_ws_port));
                return;
            }
            Ok(None) => {
                info!(
                    "Waiting for Tor hidden service hostname at {}/hostname...",
                    service_dir.display()
                );
            }
            Err(e) => {
                warn!("Invalid Tor hidden service hostname: {e}");
            }
        }

        let mut ticker = tokio::time::interval(Duration::from_secs(2));
        for _ in 0..60 {
            ticker.tick().await;
            match read_onion_hostname(&service_dir) {
                Ok(Some(host)) => {
                    info!("{}", format_onion_peer_hint(&host, p2p_port, p2p_ws_port));
                    return;
                }
                Ok(None) => {}
                Err(e) => {
                    warn!("Invalid Tor hidden service hostname: {e}");
                    return;
                }
            }
        }

        warn!(
            "Timed out waiting for Tor hostname at {}/hostname (ensure Tor is running with HiddenServiceDir configured).",
            service_dir.display()
        );
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};

    const SAMPLE_V3_LABEL: &str = "abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx";

    #[test]
    fn test_parse_onion_hostname_valid_and_invalid() {
        let valid = format!("{SAMPLE_V3_LABEL}.onion\n");
        assert_eq!(
            parse_onion_hostname(&valid).unwrap(),
            format!("{SAMPLE_V3_LABEL}.onion")
        );

        assert!(parse_onion_hostname("").is_err());
        assert!(parse_onion_hostname("example.com").is_err());
        assert!(parse_onion_hostname("short1234.onion").is_err());
        assert!(parse_onion_hostname(&format!("{SAMPLE_V3_LABEL}.onion:9483")).is_err());
        assert!(parse_onion_hostname(
            "11111111111111111111111111111111111111111111111111111111.onion"
        )
        .is_err());
    }

    #[test]
    fn test_read_onion_hostname_missing_then_present() {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let dir =
            std::env::temp_dir().join(format!("gm_onion_test_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&dir).unwrap();

        assert_eq!(read_onion_hostname(&dir).unwrap(), None);

        let expected = format!("{SAMPLE_V3_LABEL}.onion");
        fs::write(dir.join("hostname"), format!("{expected}\n")).unwrap();
        assert_eq!(read_onion_hostname(&dir).unwrap(), Some(expected.clone()));

        let hint = format_onion_peer_hint(&expected, 9483, Some(9484));
        assert!(hint.contains(&format!("{expected}:9483")));
        assert!(hint.contains("--onion-only"));
        assert!(hint.contains(&format!("ws://{expected}:9484/v1/p2p/ws")));

        let _ = fs::remove_dir_all(&dir);
    }
}
