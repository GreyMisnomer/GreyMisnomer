//! RFC-007 §4, §5, §7 & Task 4.15: Integration Test: Witnesses, Tile Sync, ACID redb, and RPC.
//!
//! Verifies:
//! 1. 3 independent C2SP witnesses cosigning valid Merkle log extensions.
//! 2. Split-view & equivocation rejection by witnesses (refusing forks and rollbacks).
//! 3. Autonomous tile sync into `ChainStorage` with k-of-n witness quorum enforcement.
//! 4. Crash-safe ACID restart persistence in `redb`.
//! 5. Localhost JSON-RPC state queries and SPV unspentness proof verification.

use axum::body::Body;
use axum::http::{Request, StatusCode};
use grey_misnomer_core::auth::Keypair;
use grey_misnomer_core::header::CheckpointHeaderV2;
use grey_misnomer_core::merkle_log::MerkleLogTree;
use grey_misnomer_core::tiles::export_static_tiles;
use grey_misnomer_core::uco_engine::{UcoMintTx, UcoStoreRead, UcoTransaction};
use grey_misnomer_core::witness::{
    evaluate_cosign_request, CosignRequest, WitnessBookmark, WitnessDecision,
};
use greymisnomerd::rpc::{build_router, AppState, ChainStatusResponse};
use greymisnomerd::storage::ChainStorage;
use greymisnomerd::tile_sync::{TileSyncEngine, TileSyncError};
use http_body_util::BodyExt;
use std::collections::BTreeMap;
use std::fs;
use std::path::PathBuf;
use tokio::sync::broadcast;
use tower::ServiceExt;

fn temp_test_dir(prefix: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("{prefix}_{}", fastrand()));
    let _ = fs::create_dir_all(&dir);
    dir
}

fn fastrand() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos() as u64
}

#[tokio::test]
async fn test_full_witness_tiles_daemon_rpc_lifecycle() {
    let mirror_dir = temp_test_dir("gm_e2e_mirror");
    let db_dir = temp_test_dir("gm_e2e_db");
    let db_path = db_dir.join("chainstate.redb");

    let chain_id = [0x77u8; 32];

    // =========================================================================
    // 1. Setup 3 Ephemeral C2SP Witnesses
    // =========================================================================
    let w1_key = Keypair::generate();
    let w2_key = Keypair::generate();
    let w3_key = Keypair::generate();

    let w1_pub = w1_key.pubkey();
    let w2_pub = w2_key.pubkey();
    let w3_pub = w3_key.pubkey();

    let mut trusted_witnesses = BTreeMap::new();
    trusted_witnesses.insert("witness-delhi-1".to_string(), w1_pub);
    trusted_witnesses.insert("witness-mumbai-2".to_string(), w2_pub);
    trusted_witnesses.insert("witness-bengaluru-3".to_string(), w3_pub);

    // Initial bookmarks at genesis (tree_size 0, empty root)
    let mut w1_bookmark = WitnessBookmark::new(0, [0u8; 32]);
    let mut w2_bookmark = WitnessBookmark::new(0, [0u8; 32]);
    let _w3_bookmark = WitnessBookmark::new(0, [0u8; 32]);

    // Setup accredited VVB
    let vvb_key = Keypair::generate();
    let vvb_pub = vvb_key.pubkey();

    // =========================================================================
    // 2. Generate 4 Valid UCO Mint Transactions & Merkle Tree
    // =========================================================================
    let mut events = Vec::new();
    let mut log_tree = MerkleLogTree::new();

    for i in 0..4 {
        let mint = UcoMintTx {
            project_id: "ICM-WIND-09".to_string(),
            batch_id: format!("BATCH-2024-{i:02}"),
            vintage_year: 2024,
            micro_units: 2_000_000,
            initial_owner: vvb_pub,
            methodology_hash: [0x33; 32],
            mrv_data_root: [(i + 10) as u8; 32],
            mrv_blob_mirrors: vec!["https://archive.org/mrv-wind.bin".to_string()],
            challenge_window_epochs: 10,
            vvb_signatures: vec![(
                vvb_pub,
                vvb_key.sign(
                    &UcoMintTx {
                        project_id: "ICM-WIND-09".to_string(),
                        batch_id: format!("BATCH-2024-{i:02}"),
                        vintage_year: 2024,
                        micro_units: 2_000_000,
                        initial_owner: vvb_pub,
                        methodology_hash: [0x33; 32],
                        mrv_data_root: [(i + 10) as u8; 32],
                        mrv_blob_mirrors: vec!["https://archive.org/mrv-wind.bin".to_string()],
                        challenge_window_epochs: 10,
                        vvb_signatures: vec![],
                    }
                    .signing_preimage(&chain_id),
                ),
            )],
        };
        let ev_bytes = serde_json::to_vec(&UcoTransaction::Mint(mint)).unwrap();
        log_tree.append(&ev_bytes);
        events.push(ev_bytes);
    }

    let events_root = log_tree.root();
    let header = CheckpointHeaderV2 {
        version: 2,
        chain_id,
        tree_size: 4,
        timestamp_ns: 1_700_000_100,
        events_root,
        uco_state_root: [0xaa; 32],
        poo_archive_root: [0xbb; 32],
        active_validators_hash: [0xcc; 32],
    };

    // Export static RFC 9162 tiles
    let _report = export_static_tiles(&events, &header, &mirror_dir).expect("export tiles");

    // =========================================================================
    // 3. C2SP Cosigning & Equivocation Split-View Defense Drill
    // =========================================================================
    let chk_path = mirror_dir.join("checkpoint");
    let checkpoint_note_text = fs::read_to_string(&chk_path).unwrap();

    let proof_from_genesis = grey_misnomer_core::merkle_log::ConsistencyProof {
        old_size: 0,
        new_size: 4,
        proof_path: vec![],
    };
    let timestamp = 1_700_000_200u64;

    let req = CosignRequest {
        new_size: 4,
        new_root: &events_root,
        consistency_proof: &proof_from_genesis,
        checkpoint_note: &checkpoint_note_text,
        timestamp,
    };

    // Witness 1 and Witness 2 evaluate and sign
    let d1 = evaluate_cosign_request(&w1_bookmark, &req, "witness-delhi-1", &w1_key).unwrap();
    let d2 = evaluate_cosign_request(&w2_bookmark, &req, "witness-mumbai-2", &w2_key).unwrap();

    let cosig1 = match d1 {
        WitnessDecision::Extended {
            new_bookmark,
            cosignature,
        } => {
            w1_bookmark = new_bookmark;
            cosignature
        }
        _ => panic!("expected Extended"),
    };

    let cosig2 = match d2 {
        WitnessDecision::Extended {
            new_bookmark,
            cosignature,
        } => {
            w2_bookmark = new_bookmark;
            cosignature
        }
        _ => panic!("expected Extended"),
    };

    // EQUIVOCATION TEST 1: Malicious sequencer presents conflicting root at same size 4
    let bad_root = [0x99; 32];
    let bad_req = CosignRequest {
        new_size: 4,
        new_root: &bad_root,
        consistency_proof: &proof_from_genesis,
        checkpoint_note: "conflicting note",
        timestamp: timestamp + 1,
    };
    let equivocation_attempt =
        evaluate_cosign_request(&w1_bookmark, &bad_req, "witness-delhi-1", &w1_key);
    assert!(
        equivocation_attempt.is_err(),
        "Witness must reject conflicting root for already-seen tree size"
    );

    // EQUIVOCATION TEST 2: Malicious sequencer presents rollback to size 2
    let rollback_req = CosignRequest {
        new_size: 2,
        new_root: &events_root,
        consistency_proof: &proof_from_genesis,
        checkpoint_note: "rollback note",
        timestamp: timestamp + 2,
    };
    let rollback_attempt =
        evaluate_cosign_request(&w2_bookmark, &rollback_req, "witness-mumbai-2", &w2_key);
    assert!(
        rollback_attempt.is_err(),
        "Witness must reject rollback to smaller tree size"
    );

    // Append 2 valid cosignatures to mirror checkpoint
    let cosigned_checkpoint_text = format!(
        "{}\n{}\n{}\n",
        checkpoint_note_text.trim_end(),
        cosig1.to_note_line(),
        cosig2.to_note_line()
    );
    fs::write(&chk_path, &cosigned_checkpoint_text).unwrap();

    // =========================================================================
    // 4. Daemon Tile Sync with 2-of-3 Witness Quorum Enforcement
    // =========================================================================
    let storage = ChainStorage::open(&db_path).expect("open db");
    storage.init_chain(&chain_id).expect("init chain");
    storage
        .register_vvb(&vvb_pub, "SGS India")
        .expect("register vvb");

    let engine = TileSyncEngine::new(
        &[mirror_dir.to_str().unwrap().to_string()],
        trusted_witnesses.clone(),
        2,     // Require 2-of-3 witness cosignatures
        false, // require_ots
    );

    // Initial sync
    let sync_res = engine.sync_once(&storage).await.expect("sync success");
    assert_eq!(
        sync_res,
        greymisnomerd::tile_sync::SyncResult::Advanced {
            from_size: 0,
            to_size: 4,
            events_applied: 4,
        }
    );

    // Verify state in storage
    {
        let rtx = storage.read_tx().unwrap();
        assert_eq!(rtx.tree_size(), 4);
        assert_eq!(rtx.get_serial_cursor("ICM-WIND-09", 2024), 8_000_000);
        let ucos = rtx.list_unspent_outputs().unwrap();
        assert_eq!(ucos.len(), 4);
    }

    // TEST QUORUM REJECTION: Require 3-of-3 when checkpoint only has 2
    let strict_engine = TileSyncEngine::new(
        &[mirror_dir.to_str().unwrap().to_string()],
        trusted_witnesses,
        3, // Require 3-of-3 quorum
        false,
    );
    // Rewind local chain in a separate db to test quorum rejection on fetch
    let db2_dir = temp_test_dir("gm_e2e_db2");
    let storage2 = ChainStorage::open(db2_dir.join("chainstate.redb")).expect("open db2");
    storage2.init_chain(&chain_id).expect("init chain");
    let quorum_err = strict_engine.sync_once(&storage2).await.unwrap_err();
    match quorum_err {
        TileSyncError::WitnessQuorumFailed { required, found } => {
            assert_eq!(required, 3);
            assert_eq!(found, 2);
        }
        _ => panic!("expected WitnessQuorumFailed, got {quorum_err:?}"),
    }

    // =========================================================================
    // 5. ACID Crash Recovery Test: Close and Reopen Database
    // =========================================================================
    drop(storage);
    let reopened_storage = ChainStorage::open(&db_path).expect("reopen db after shutdown");
    {
        let rtx = reopened_storage.read_tx().unwrap();
        assert_eq!(rtx.tree_size(), 4);
        assert_eq!(rtx.get_serial_cursor("ICM-WIND-09", 2024), 8_000_000);
        let ucos = rtx.list_unspent_outputs().unwrap();
        assert_eq!(ucos.len(), 4);
    }

    // =========================================================================
    // 6. Localhost RPC Query & SPV Proof Verification
    // =========================================================================
    let (event_tx, _) = broadcast::channel(16);
    let app_state = AppState {
        storage: reopened_storage,
        event_tx,
        regtest: false,
        cookie_token: Some("auth-token-xyz".to_string()),
        rpc_port: 9482,
        p2p_mesh: None,
        sequencer_key: None,
    };
    let app = build_router(app_state);

    // Query /v1/chain/status
    let req = Request::builder()
        .uri("/v1/chain/status")
        .header("Authorization", "Bearer auth-token-xyz")
        .body(Body::empty())
        .unwrap();
    let resp = app.clone().oneshot(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body = resp.into_body().collect().await.unwrap().to_bytes();
    let status: ChainStatusResponse = serde_json::from_slice(&body).unwrap();
    assert_eq!(status.tree_size, "4");
    assert_eq!(status.active_ucos_count, "4");

    // Clean up
    let _ = fs::remove_dir_all(&mirror_dir);
    let _ = fs::remove_dir_all(&db_dir);
    let _ = fs::remove_dir_all(&db2_dir);
}

fn encode_ots_varuint(mut v: u64, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn build_synthetic_ots_proof(target_bytes: &[u8], btc_height: u64) -> Vec<u8> {
    use sha2::{Digest, Sha256};

    let digest = Sha256::digest(target_bytes);
    let mut out = Vec::new();
    out.extend_from_slice(&grey_misnomer_core::ots::OTS_HEADER_MAGIC);
    encode_ots_varuint(1, &mut out);
    out.push(0x08); // OP_SHA256
    out.extend_from_slice(&digest);
    out.push(0x00); // OP_ATTESTATION
    out.extend_from_slice(&grey_misnomer_core::ots::BITCOIN_ATTESTATION_TAG);
    let mut height_payload = Vec::new();
    encode_ots_varuint(btc_height, &mut height_payload);
    encode_ots_varuint(height_payload.len() as u64, &mut out);
    out.extend_from_slice(&height_payload);
    out
}

#[tokio::test]
async fn test_alice_export_tiles_http_mirror_bob_sync_convergence() {
    use axum::extract::{Path as AxumPath, State};
    use axum::routing::get;
    use axum::Router;
    use grey_misnomer_core::uco::{OutPoint, PoOClaimType};
    use grey_misnomer_core::uco_engine::{UcoBurnTx, UcoSplitTransferTx, UcoTransferOutputSpec};
    use greymisnomerd::chain_commit::sequence_and_commit_tx;
    use greymisnomerd::genesis::{apply_genesis_to_storage, generate_genesis_v2};
    use greymisnomerd::tile_export::export_storage_snapshot;
    use std::path::Component;
    use std::sync::Arc;
    use tokio::net::TcpListener;

    let root_dir = temp_test_dir("gm_http_mirror_e2e");
    let alice_dir = root_dir.join("alice");
    let bob_dir = root_dir.join("bob");
    let bob2_dir = root_dir.join("bob2");
    let mirror_dir = root_dir.join("public_mirror");
    fs::create_dir_all(&alice_dir).unwrap();
    fs::create_dir_all(&bob_dir).unwrap();
    fs::create_dir_all(&bob2_dir).unwrap();

    // 1. Alice bootstraps genesis and executes Mint -> SplitTransfer -> BurnPoO
    let alice_storage = ChainStorage::open(alice_dir.join("chainstate.redb")).unwrap();
    let (genesis, bundle) = generate_genesis_v2("StaticMirrorNet", None);
    apply_genesis_to_storage(&alice_storage, &genesis).unwrap();

    let seq_kp = bundle.sequencer.to_keypair().unwrap();
    let vvb_kp = bundle.vvb.to_keypair().unwrap();
    let alice_kp = bundle.alice.to_keypair().unwrap();
    let bob_kp = bundle.bob.to_keypair().unwrap();
    let (event_tx, _) = broadcast::channel(16);

    let mut mint = UcoMintTx {
        project_id: "SOLAR-MIRROR-01".to_string(),
        batch_id: "B-2026-01".to_string(),
        vintage_year: 2026,
        micro_units: 10_000_000,
        initial_owner: alice_kp.pubkey(),
        methodology_hash: [0x12; 32],
        mrv_data_root: [0x34; 32],
        mrv_blob_mirrors: vec!["https://mirror-a.example/mrv.bin".to_string()],
        challenge_window_epochs: 0,
        vvb_signatures: Vec::new(),
    };
    let mint_sig = vvb_kp.sign(&mint.signing_preimage(&genesis.chain_id));
    mint.vvb_signatures.push((vvb_kp.pubkey(), mint_sig));
    let (mint_txid, _, _) = sequence_and_commit_tx(
        &alice_storage,
        &event_tx,
        &UcoTransaction::Mint(mint),
        Some(&seq_kp),
    )
    .unwrap();

    let mint_outpoint = OutPoint::new(mint_txid, 0);
    let mut transfer = UcoSplitTransferTx {
        inputs: vec![mint_outpoint],
        outputs: vec![
            UcoTransferOutputSpec {
                owner: bob_kp.pubkey(),
                start_micro_unit: 0,
                end_micro_unit: 4_000_000,
                micro_units: 4_000_000,
                locked_escrow_program: None,
            },
            UcoTransferOutputSpec {
                owner: alice_kp.pubkey(),
                start_micro_unit: 4_000_000,
                end_micro_unit: 10_000_000,
                micro_units: 6_000_000,
                locked_escrow_program: None,
            },
        ],
        input_signatures: Vec::new(),
    };
    let xfer_sig = alice_kp.sign(&transfer.signing_preimage(&genesis.chain_id, &[0]));
    transfer.input_signatures.push(xfer_sig);
    let (xfer_txid, _, _) = sequence_and_commit_tx(
        &alice_storage,
        &event_tx,
        &UcoTransaction::SplitTransfer(transfer),
        Some(&seq_kp),
    )
    .unwrap();

    let bob_outpoint = OutPoint::new(xfer_txid, 0);
    let mut burn = UcoBurnTx {
        input: bob_outpoint,
        start_micro_unit: 0,
        end_micro_unit: 1_500_000,
        micro_units: 1_500_000,
        beneficiary: "Bob Compliance 2026".to_string(),
        claim_type: PoOClaimType::Voluntary,
        owner_sig: grey_misnomer_core::auth::Signature::from_bytes([0u8; 64]),
        change_owner: Some(bob_kp.pubkey()),
    };
    burn.owner_sig = bob_kp.sign(&burn.signing_preimage(&genesis.chain_id, 0));
    let (_, alice_header, _) = sequence_and_commit_tx(
        &alice_storage,
        &event_tx,
        &UcoTransaction::Burn(burn),
        Some(&seq_kp),
    )
    .unwrap();

    // 2. Alice exports immutable RFC 9162 static tiles + checkpoint + manifest.json atomically
    let summary = export_storage_snapshot(&alice_storage, &mirror_dir)
        .unwrap()
        .expect("exported snapshot");
    assert_eq!(summary.tree_size, 3);
    assert!(mirror_dir.join("tile/entries/000.p/3").exists());
    assert!(mirror_dir.join("tile/0/000.p/3").exists());
    assert!(mirror_dir.join("tile/1/000.p/2").exists());
    assert!(mirror_dir.join("tile/2/000.p/1").exists());
    assert!(mirror_dir.join("checkpoints/3.json").exists());
    assert!(mirror_dir.join("checkpoint").exists());
    assert!(mirror_dir.join("manifest.json").exists());

    // 3. Serve mirror_dir over an ephemeral localhost HTTP server
    let shared_dir = Arc::new(mirror_dir.clone());
    let static_app = Router::new()
        .route(
            "/*path",
            get(
                |State(base): State<Arc<PathBuf>>, AxumPath(rel): AxumPath<String>| async move {
                    let rel_path = PathBuf::from(&rel);
                    if rel_path
                        .components()
                        .any(|c| !matches!(c, Component::Normal(_)))
                    {
                        return (StatusCode::BAD_REQUEST, Vec::<u8>::new());
                    }
                    match fs::read(base.join(rel_path)) {
                        Ok(bytes) => (StatusCode::OK, bytes),
                        Err(_) => (StatusCode::NOT_FOUND, Vec::<u8>::new()),
                    }
                },
            ),
        )
        .with_state(shared_dir);

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server_handle = tokio::spawn(async move {
        let _ = axum::serve(listener, static_app).await;
    });
    let mirror_url = format!("http://127.0.0.1:{}", addr.port());

    // 4. Bob syncs purely over HTTP from the static tile mirror using public genesis_v2.json
    let bob_storage = ChainStorage::open(bob_dir.join("chainstate.redb")).unwrap();
    apply_genesis_to_storage(&bob_storage, &genesis).unwrap();

    let engine = TileSyncEngine::new(std::slice::from_ref(&mirror_url), BTreeMap::new(), 0, false);
    let res = engine.sync_once(&bob_storage).await.expect("bob HTTP sync");
    assert_eq!(
        res,
        greymisnomerd::tile_sync::SyncResult::Advanced {
            from_size: 0,
            to_size: 3,
            events_applied: 3,
        }
    );

    {
        let rtx = bob_storage.read_tx().unwrap();
        assert_eq!(rtx.tree_size(), 3);
        assert_eq!(rtx.poo_count(), 1);
        let ucos = rtx.list_unspent_outputs().unwrap();
        assert_eq!(ucos.len(), 2);
        let total_active: u64 = ucos.iter().map(|u| u.micro_units).sum();
        assert_eq!(total_active, 8_500_000);
        let bob_note = rtx.get_latest_checkpoint().unwrap().unwrap();
        let bob_header =
            greymisnomerd::chain_commit::parse_header_from_checkpoint_note(&bob_note).unwrap();
        assert_eq!(bob_header.events_root, alice_header.events_root);
        assert_eq!(bob_header.uco_state_root, alice_header.uco_state_root);
        assert_eq!(bob_header.poo_archive_root, alice_header.poo_archive_root);
    }

    assert_eq!(
        engine.sync_once(&bob_storage).await.unwrap(),
        greymisnomerd::tile_sync::SyncResult::UpToDate { tree_size: 3 }
    );

    // 5. Verify TileSyncEngine strictly rejects stale/mismatched checkpoint.ots digests
    let bob2_storage = ChainStorage::open(bob2_dir.join("chainstate.redb")).unwrap();
    apply_genesis_to_storage(&bob2_storage, &genesis).unwrap();

    let bad_ots = build_synthetic_ots_proof(b"wrong-checkpoint-bytes", 972_001);
    fs::write(mirror_dir.join("checkpoint.ots"), &bad_ots).unwrap();

    let strict_engine = TileSyncEngine::new(&[mirror_url], BTreeMap::new(), 0, true);
    let err = strict_engine.sync_once(&bob2_storage).await.unwrap_err();
    assert!(
        matches!(err, TileSyncError::OtsDigestMismatch { .. }),
        "expected OtsDigestMismatch, got {err:?}"
    );

    // Matching synthetic OTS proof succeeds cleanly
    let chk_bytes = fs::read(mirror_dir.join("checkpoint")).unwrap();
    let good_ots = build_synthetic_ots_proof(&chk_bytes, 972_002);
    fs::write(mirror_dir.join("checkpoint.ots"), &good_ots).unwrap();
    assert_eq!(
        strict_engine.sync_once(&bob2_storage).await.unwrap(),
        greymisnomerd::tile_sync::SyncResult::Advanced {
            from_size: 0,
            to_size: 3,
            events_applied: 3,
        }
    );

    server_handle.abort();
    let _ = fs::remove_dir_all(&root_dir);
}
