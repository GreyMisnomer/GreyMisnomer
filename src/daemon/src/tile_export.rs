//! RFC-008 §11 & Stage 4.8 (Task 4.48): Periodic Atomic Static Tile & 3-Root Checkpoint Exporter.
//!
//! Exports immutable RFC 9162 width-256 Merkle tiles (`tile/entries/...`, `tile/<level>/...`),
//! `checkpoints/<tree_size>.json` (stringified `u64` fields for JS/BigInt safety),
//! the canonical 4-line `checkpoint` note, optional verified `checkpoint.ots`,
//! and `manifest.json` atomically (`write temp -> fsync -> rename`).
//!
//! Concurrency guarantee:
//! - Snapshots all required state inside a single `redb` read transaction (zero write locks)
//!   and drops the read transaction BEFORE performing any filesystem I/O.
//! - Writes immutable tiles first, then `checkpoints/<N>.json`, then `checkpoint.ots`,
//!   then `checkpoint`, and finally `manifest.json`, so HTTP mirror readers never observe
//!   a checkpoint referencing un-exported tiles.

use crate::chain_commit::parse_header_from_checkpoint_note;
use crate::storage::{ChainStorage, StorageError};
use grey_misnomer_core::auth::hash_log_internal;
use grey_misnomer_core::merkle_log::MerkleLogTree;
use grey_misnomer_core::ots::verify_ots_bytes;
use grey_misnomer_core::tiles::{TileKey, TILE_WIDTH};
use serde::{Deserialize, Serialize};
use std::fs::{self, File};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};
use thiserror::Error;
use tracing::{debug, info, warn};

static TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Error)]
pub enum TileExportError {
    #[error("Storage error: {0}")]
    Storage(#[from] StorageError),
    #[error("IO error at {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },
    #[error("Serialization error: {0}")]
    Json(#[from] serde_json::Error),
    #[error("Checkpoint inconsistency: {0}")]
    Checkpoint(String),
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TileExportSummary {
    pub tree_size: u64,
    pub events_root: [u8; 32],
    pub uco_state_root: [u8; 32],
    pub poo_archive_root: [u8; 32],
    pub entry_tiles_written: usize,
    pub tree_tiles_written: usize,
    pub checkpoint_path: PathBuf,
    pub checkpoint_json_path: PathBuf,
    pub manifest_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedCheckpointJson {
    pub version: u16,
    pub chain_id: String,
    pub tree_size: String,
    pub timestamp_ns: String,
    pub events_root: String,
    pub uco_state_root: String,
    pub poo_archive_root: String,
    pub active_validators_hash: String,
    pub header_v2_hex: String,
    pub sequencer_pubkey: Option<String>,
    pub sequencer_sig: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExportedManifestV2 {
    pub manifest_version: u16,
    pub chain_id: String,
    pub tree_size: String,
    pub events_root: String,
    pub uco_state_root: String,
    pub poo_archive_root: String,
    pub latest_checkpoint: String,
    pub checkpoint_note: String,
    pub tiles_root: String,
    pub has_ots: bool,
    pub sequencer_pubkey: Option<String>,
    pub sequencer_sig: Option<String>,
}

/// Atomically writes `bytes` to `path` via a sibling temp file, `sync_all`, and `rename`.
pub fn atomic_write_bytes(path: &Path, bytes: &[u8]) -> Result<(), TileExportError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|source| TileExportError::Io {
        path: parent.to_path_buf(),
        source,
    })?;

    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "artifact".to_string());
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_nanos();
    let seq = TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(
        ".{file_name}.tmp.{}.{nonce}.{seq}",
        std::process::id()
    ));

    let write_res = (|| -> Result<(), std::io::Error> {
        let mut f = File::create(&tmp_path)?;
        f.write_all(bytes)?;
        f.sync_all()?;
        drop(f);
        fs::rename(&tmp_path, path)?;
        Ok(())
    })();

    if let Err(source) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(TileExportError::Io {
            path: path.to_path_buf(),
            source,
        });
    }

    Ok(())
}

/// If `checkpoint_path` already contains the exact same canonical 4-line note header
/// with appended C2SP witness cosignature lines, preserve those cosignatures.
fn preserve_matching_cosignatures(checkpoint_path: &Path, base_note: &str) -> String {
    let base_trimmed = base_note.trim_end();
    let Ok(existing) = fs::read_to_string(checkpoint_path) else {
        return format!("{base_trimmed}\n");
    };

    let mut base_lines = Vec::new();
    let mut cosig_lines = Vec::new();
    let mut seen_blank_or_sig = false;

    for line in existing.lines() {
        let t = line.trim();
        if t.is_empty() {
            seen_blank_or_sig = true;
            continue;
        }
        if t.starts_with('—') || t.starts_with("--") {
            seen_blank_or_sig = true;
            cosig_lines.push(t.to_string());
        } else if !seen_blank_or_sig {
            base_lines.push(t.to_string());
        }
    }

    let existing_base = base_lines.join("\n");
    if existing_base == base_trimmed && !cosig_lines.is_empty() {
        let mut out = format!("{base_trimmed}\n");
        for sig in cosig_lines {
            out.push_str(&sig);
            out.push('\n');
        }
        out
    } else {
        format!("{base_trimmed}\n")
    }
}

/// Exports a crash-consistent snapshot of `storage` into `out_dir`.
///
/// Returns `Ok(None)` when `tree_size == 0` (empty genesis state).
/// Never holds a `redb` write lock, and drops the read transaction prior to disk writes.
pub fn export_storage_snapshot(
    storage: &ChainStorage,
    out_dir: &Path,
) -> Result<Option<TileExportSummary>, TileExportError> {
    // 1. Capture MVCC snapshot and immediately drop `redb` read lock.
    let (tree_size, events, note_bytes, sequencer_pub, sequencer_sig, ots_proof) = {
        let rtx = storage.read_tx()?;
        let tree_size = rtx.tree_size();
        if tree_size == 0 {
            return Ok(None);
        }

        let mut events = Vec::with_capacity(tree_size as usize);
        for i in 0..tree_size {
            let ev = rtx.get_event(i)?.ok_or_else(|| {
                StorageError::Corrupted(format!("missing event leaf at index {i}"))
            })?;
            events.push(ev);
        }

        let note_bytes = rtx.get_latest_checkpoint()?.ok_or_else(|| {
            TileExportError::Checkpoint(format!(
                "missing checkpoint note for tree_size {tree_size}"
            ))
        })?;

        let sequencer_pub = rtx.get_sequencer_pubkey();
        let sequencer_sig = rtx.get_sequencer_sig(tree_size)?;
        let ots_proof = rtx.get_ots_proof(tree_size)?;

        (
            tree_size,
            events,
            note_bytes,
            sequencer_pub,
            sequencer_sig,
            ots_proof,
        )
    };

    // 2. Parse & cross-check CheckpointHeaderV2 and cumulative Merkle roots.
    let header = parse_header_from_checkpoint_note(&note_bytes)
        .map_err(|e| TileExportError::Checkpoint(e.to_string()))?;

    if header.tree_size != tree_size {
        return Err(TileExportError::Checkpoint(format!(
            "latest checkpoint tree_size {} does not match chain tree_size {tree_size}",
            header.tree_size
        )));
    }

    let mut log_tree = MerkleLogTree::new();
    for ev in &events {
        log_tree.append(ev);
    }
    let calculated_root = log_tree.root();
    if calculated_root != header.events_root {
        return Err(TileExportError::Checkpoint(format!(
            "events_root mismatch: header {}, calculated {}",
            hex::encode(header.events_root),
            hex::encode(calculated_root)
        )));
    }

    // 3. Write immutable entry tiles (skipping already-existing full tiles).
    let mut entry_tiles_written = 0usize;
    for (tile_idx, chunk) in events.chunks(TILE_WIDTH).enumerate() {
        let is_partial = chunk.len() < TILE_WIDTH;
        let key = TileKey::Entries {
            tile_index: tile_idx as u64,
            partial_width: if is_partial {
                Some(chunk.len() as u16)
            } else {
                None
            },
        };
        let target_path = out_dir.join(key.to_path());
        if !is_partial && target_path.exists() {
            continue;
        }

        let mut tile_bytes = Vec::new();
        for ev in chunk {
            tile_bytes.extend_from_slice(ev);
            if !ev.ends_with(b"\n") {
                tile_bytes.push(b'\n');
            }
        }
        atomic_write_bytes(&target_path, &tile_bytes)?;
        entry_tiles_written += 1;
    }

    // 4. Write immutable subtree hash tiles across all levels (skipping full existing tiles).
    let mut tree_tiles_written = 0usize;
    let mut current_level_hashes: Vec<[u8; 32]> = (0..events.len())
        .filter_map(|i| log_tree.leaf_hash(i))
        .collect();
    let mut level: u8 = 0;

    while !current_level_hashes.is_empty() {
        for (tile_idx, hash_chunk) in current_level_hashes.chunks(TILE_WIDTH).enumerate() {
            let is_partial = hash_chunk.len() < TILE_WIDTH;
            let key = TileKey::Subtree {
                level,
                tile_index: tile_idx as u64,
                partial_width: if is_partial {
                    Some(hash_chunk.len() as u16)
                } else {
                    None
                },
            };
            let target_path = out_dir.join(key.to_path());
            if !is_partial && target_path.exists() {
                continue;
            }

            let mut tile_bytes = Vec::with_capacity(hash_chunk.len() * 32);
            for h in hash_chunk {
                tile_bytes.extend_from_slice(h);
            }
            atomic_write_bytes(&target_path, &tile_bytes)?;
            tree_tiles_written += 1;
        }

        if current_level_hashes.len() <= 1 {
            break;
        }

        let mut next_level = Vec::with_capacity(current_level_hashes.len().div_ceil(2));
        for pair in current_level_hashes.chunks(2) {
            if pair.len() == 2 {
                next_level.push(hash_log_internal(&pair[0], &pair[1]));
            } else {
                next_level.push(pair[0]);
            }
        }
        current_level_hashes = next_level;
        level += 1;
    }

    // 5. Write checkpoints/<tree_size>.json (stringified u64 fields for JS/BigInt safety).
    let header_bytes = header.to_canonical_bytes();
    let seq_pub_hex = sequencer_pub.map(|p| p.to_hex());
    let seq_sig_hex = sequencer_sig.map(|s| s.to_hex());

    let checkpoint_json_rel = format!("checkpoints/{tree_size}.json");
    let checkpoint_json_path = out_dir.join(&checkpoint_json_rel);
    let checkpoint_json = ExportedCheckpointJson {
        version: header.version,
        chain_id: hex::encode(header.chain_id),
        tree_size: header.tree_size.to_string(),
        timestamp_ns: header.timestamp_ns.to_string(),
        events_root: hex::encode(header.events_root),
        uco_state_root: hex::encode(header.uco_state_root),
        poo_archive_root: hex::encode(header.poo_archive_root),
        active_validators_hash: hex::encode(header.active_validators_hash),
        header_v2_hex: hex::encode(header_bytes),
        sequencer_pubkey: seq_pub_hex.clone(),
        sequencer_sig: seq_sig_hex.clone(),
    };
    let mut chk_json_bytes = serde_json::to_vec_pretty(&checkpoint_json)?;
    chk_json_bytes.push(b'\n');
    atomic_write_bytes(&checkpoint_json_path, &chk_json_bytes)?;

    // 6. Prepare canonical checkpoint note (preserving matching witness cosignatures if present).
    let base_note = String::from_utf8(note_bytes)
        .map_err(|e| TileExportError::Checkpoint(format!("non-UTF-8 checkpoint note: {e}")))?;
    let checkpoint_path = out_dir.join("checkpoint");
    let final_note = preserve_matching_cosignatures(&checkpoint_path, &base_note);
    let final_note_bytes = final_note.as_bytes();

    // 7. Write checkpoint.ots only if verified against final_note_bytes; remove stale proof otherwise.
    let ots_path = out_dir.join("checkpoint.ots");
    let mut has_ots = false;
    if let Some(ots) = ots_proof {
        match verify_ots_bytes(&ots, final_note_bytes) {
            Ok(_) => {
                atomic_write_bytes(&ots_path, &ots)?;
                has_ots = true;
            }
            Err(e) => {
                warn!("Skipping checkpoint.ots export for tree_size {tree_size}: {e}");
                if ots_path.exists() {
                    let _ = fs::remove_file(&ots_path);
                }
            }
        }
    } else if ots_path.exists() {
        let keep_existing = fs::read(&ots_path)
            .ok()
            .and_then(|bytes| verify_ots_bytes(&bytes, final_note_bytes).ok())
            .is_some();
        if keep_existing {
            has_ots = true;
        } else {
            let _ = fs::remove_file(&ots_path);
        }
    }

    // 8. Publish `checkpoint` note and finally `manifest.json` atomically.
    atomic_write_bytes(&checkpoint_path, final_note_bytes)?;

    let manifest_path = out_dir.join("manifest.json");
    let manifest = ExportedManifestV2 {
        manifest_version: 2,
        chain_id: hex::encode(header.chain_id),
        tree_size: header.tree_size.to_string(),
        events_root: hex::encode(header.events_root),
        uco_state_root: hex::encode(header.uco_state_root),
        poo_archive_root: hex::encode(header.poo_archive_root),
        latest_checkpoint: checkpoint_json_rel,
        checkpoint_note: "checkpoint".to_string(),
        tiles_root: "tile/".to_string(),
        has_ots,
        sequencer_pubkey: seq_pub_hex,
        sequencer_sig: seq_sig_hex,
    };
    let mut manifest_bytes = serde_json::to_vec_pretty(&manifest)?;
    manifest_bytes.push(b'\n');
    atomic_write_bytes(&manifest_path, &manifest_bytes)?;

    Ok(Some(TileExportSummary {
        tree_size,
        events_root: header.events_root,
        uco_state_root: header.uco_state_root,
        poo_archive_root: header.poo_archive_root,
        entry_tiles_written,
        tree_tiles_written,
        checkpoint_path,
        checkpoint_json_path,
        manifest_path,
    }))
}

/// Spawns the periodic background tile & checkpoint exporter task.
pub fn spawn_tile_exporter(storage: ChainStorage, out_dir: PathBuf, interval_secs: u64) {
    let period = Duration::from_secs(interval_secs.max(1));
    tokio::spawn(async move {
        let mut last_exported_size: u64 = 0;
        let mut ticker = tokio::time::interval(period);
        info!(
            "Static tile auto-exporter active: {} (interval: {}s)",
            out_dir.display(),
            period.as_secs()
        );

        loop {
            ticker.tick().await;
            let current_size = match storage.read_tx() {
                Ok(rtx) => rtx.tree_size(),
                Err(e) => {
                    warn!("Tile exporter failed to read chainstate: {e}");
                    continue;
                }
            };

            if current_size == 0 || current_size <= last_exported_size {
                continue;
            }

            let storage_clone = storage.clone();
            let dir_clone = out_dir.clone();
            let export_res = tokio::task::spawn_blocking(move || {
                export_storage_snapshot(&storage_clone, &dir_clone)
            })
            .await;

            match export_res {
                Ok(Ok(Some(summary))) => {
                    last_exported_size = summary.tree_size;
                    info!(
                        "Exported static tiles at tree_size {} ({} entry, {} subtree tiles) -> {}",
                        summary.tree_size,
                        summary.entry_tiles_written,
                        summary.tree_tiles_written,
                        out_dir.display()
                    );
                }
                Ok(Ok(None)) => {}
                Ok(Err(e)) => {
                    warn!("Static tile export error at tree_size {current_size}: {e}");
                }
                Err(e) => {
                    debug!("Tile export worker join error: {e}");
                }
            }
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chain_commit::sequence_and_commit_tx;
    use crate::genesis::{apply_genesis_to_storage, generate_genesis_v2};
    use grey_misnomer_core::auth::Keypair;
    use grey_misnomer_core::uco_engine::{UcoMintTx, UcoTransaction};
    use tokio::sync::broadcast;

    fn temp_dir(prefix: &str) -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let d = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        fs::create_dir_all(&d).unwrap();
        d
    }

    #[test]
    fn test_atomic_write_replaces_existing_and_leaves_no_tmp() {
        let dir = temp_dir("gm_atomic_write");
        let target = dir.join("checkpoint");

        atomic_write_bytes(&target, b"v1").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v1");

        atomic_write_bytes(&target, b"v2-longer").unwrap();
        assert_eq!(fs::read(&target).unwrap(), b"v2-longer");

        let entries: Vec<_> = fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(entries, vec!["checkpoint".to_string()]);

        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn test_export_storage_snapshot_empty_then_populated_and_preserves_cosig() {
        let dir = temp_dir("gm_tile_export");
        let db_dir = dir.join("db");
        let out_dir = dir.join("mirror");
        fs::create_dir_all(&db_dir).unwrap();

        let storage = ChainStorage::open(db_dir.join("chainstate.redb")).unwrap();
        let (genesis, bundle) = generate_genesis_v2("ExportTestNet", None);
        apply_genesis_to_storage(&storage, &genesis).unwrap();

        // Empty chain produces Ok(None) cleanly
        assert!(export_storage_snapshot(&storage, &out_dir)
            .unwrap()
            .is_none());

        let (tx_chan, _) = broadcast::channel(8);
        let seq_kp = bundle.sequencer.to_keypair().unwrap();
        let vvb_kp = bundle.vvb.to_keypair().unwrap();
        let owner_kp = Keypair::generate();

        let mut mint = UcoMintTx {
            project_id: "SOLAR-EXP-01".to_string(),
            batch_id: "B-1".to_string(),
            vintage_year: 2026,
            micro_units: 5_000_000,
            initial_owner: owner_kp.pubkey(),
            methodology_hash: [0x11; 32],
            mrv_data_root: [0x22; 32],
            mrv_blob_mirrors: vec!["https://mirror-a.example/mrv".to_string()],
            challenge_window_epochs: 0,
            vvb_signatures: Vec::new(),
        };
        let sig = vvb_kp.sign(&mint.signing_preimage(&genesis.chain_id));
        mint.vvb_signatures.push((vvb_kp.pubkey(), sig));

        sequence_and_commit_tx(
            &storage,
            &tx_chan,
            &UcoTransaction::Mint(mint),
            Some(&seq_kp),
        )
        .unwrap();

        let summary = export_storage_snapshot(&storage, &out_dir)
            .unwrap()
            .expect("expected snapshot");
        assert_eq!(summary.tree_size, 1);
        assert_eq!(summary.entry_tiles_written, 1);
        assert_eq!(summary.tree_tiles_written, 1);
        assert!(out_dir.join("tile/entries/000.p/1").exists());
        assert!(out_dir.join("tile/0/000.p/1").exists());
        assert!(out_dir.join("checkpoints/1.json").exists());
        assert!(out_dir.join("checkpoint").exists());
        assert!(out_dir.join("manifest.json").exists());

        // Verify stringified u64 fields in manifest.json
        let manifest: ExportedManifestV2 =
            serde_json::from_slice(&fs::read(out_dir.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest.manifest_version, 2);
        assert_eq!(manifest.tree_size, "1");
        assert!(!manifest.has_ots);
        assert!(manifest.sequencer_sig.is_some());

        // Re-export preserves matching C2SP witness cosignature line and drops mismatched stale .ots
        let chk_path = out_dir.join("checkpoint");
        let existing_note = fs::read_to_string(&chk_path).unwrap();
        let cosig_line = "— witness-1 AAAAdeadbeef";
        fs::write(&chk_path, format!("{existing_note}{cosig_line}\n")).unwrap();
        fs::write(out_dir.join("checkpoint.ots"), b"stale-invalid-ots").unwrap();

        export_storage_snapshot(&storage, &out_dir).unwrap();
        let updated_note = fs::read_to_string(&chk_path).unwrap();
        assert!(updated_note.contains(cosig_line));
        assert!(!out_dir.join("checkpoint.ots").exists());

        let _ = fs::remove_dir_all(&dir);
    }
}
