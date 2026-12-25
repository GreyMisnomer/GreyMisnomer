//! Stage 6 (Task 6.7): 100,000-Transition Linear Scaling & Sub-10ms 3-Root SPV Benchmark.
//!
//! Run with:
//!   cargo run -p grey-misnomer-core --release --example scale_100k

use grey_misnomer_core::auth::Keypair;
use grey_misnomer_core::spv::{
    compute_poo_archive_root, compute_uco_state_root, generate_poo_spv_proof,
    generate_unspent_spv_proof,
};
use grey_misnomer_core::uco::PoOClaimType;
use grey_misnomer_core::uco_engine::{
    UcoBurnTx, UcoMintTx, UcoSplitTransferTx, UcoState, UcoTransaction, UcoTransferOutputSpec,
};
use std::time::Instant;

fn main() {
    let cycles = 33_334usize; // 1 Mint + 1 SplitTransfer + 1 Burn = 3 tx/cycle -> 100,002 tx
    let total_tx = cycles * 3;

    let chain_id = [0x99u8; 32];
    let vvb = Keypair::generate();
    let alice = Keypair::generate();
    let bob = Keypair::generate();

    let mut state = UcoState::new(chain_id);
    state.active_vvbs.insert(vvb.pubkey(), "Bench-VVB".into());

    println!("Running GreyMisnomer v2.0 scale benchmark ({total_tx} UCO transitions)...");
    let overall_start = Instant::now();
    let mut quarter_start = Instant::now();

    for i in 0..cycles {
        let mut mrv_root = [0u8; 32];
        mrv_root[..8].copy_from_slice(&(i as u64).to_be_bytes());

        // 1. Mint 10 credits to Alice
        let mut mint = UcoMintTx {
            project_id: "BENCH-SOLAR".to_string(),
            batch_id: format!("B-{i}"),
            vintage_year: 2026,
            micro_units: 10_000_000,
            initial_owner: alice.pubkey(),
            methodology_hash: [0x11; 32],
            mrv_data_root: mrv_root,
            mrv_blob_mirrors: vec![],
            challenge_window_epochs: 0,
            vvb_signatures: Vec::new(),
        };
        let mp = mint.signing_preimage(&chain_id);
        mint.vvb_signatures.push((vvb.pubkey(), vvb.sign(&mp)));
        let m_delta = state
            .apply_in_place(&UcoTransaction::Mint(mint))
            .expect("mint");
        let mint_op = m_delta.created_ucos[0].outpoint;
        let m_start = m_delta.created_ucos[0].start_micro_unit;
        let m_split = m_start + 4_000_000;
        let m_end = m_delta.created_ucos[0].end_micro_unit;

        // 2. SplitTransfer: 4 credits -> Bob, 6 credits -> Alice
        let mut xfer = UcoSplitTransferTx {
            inputs: vec![mint_op],
            outputs: vec![
                UcoTransferOutputSpec {
                    owner: bob.pubkey(),
                    start_micro_unit: m_start,
                    end_micro_unit: m_split,
                    micro_units: 4_000_000,
                    locked_escrow_program: None,
                },
                UcoTransferOutputSpec {
                    owner: alice.pubkey(),
                    start_micro_unit: m_split,
                    end_micro_unit: m_end,
                    micro_units: 6_000_000,
                    locked_escrow_program: None,
                },
            ],
            input_signatures: Vec::new(),
        };
        let xp = xfer.signing_preimage(&chain_id, &[0]);
        xfer.input_signatures.push(alice.sign(&xp));
        let x_delta = state
            .apply_in_place(&UcoTransaction::SplitTransfer(xfer))
            .expect("split transfer");
        let bob_op = x_delta.created_ucos[0].outpoint;

        // 3. Burn 1.5 of Bob's 4 credits (leaving 2.5 active UCO change for Bob)
        let mut burn = UcoBurnTx {
            input: bob_op,
            start_micro_unit: m_start,
            end_micro_unit: m_start + 1_500_000,
            micro_units: 1_500_000,
            beneficiary: "Bench Offset".to_string(),
            claim_type: PoOClaimType::Voluntary,
            owner_sig: grey_misnomer_core::auth::Signature::from_bytes([0u8; 64]),
            change_owner: Some(bob.pubkey()),
        };
        let bp = burn.signing_preimage(&chain_id, 0);
        burn.owner_sig = bob.sign(&bp);
        state
            .apply_in_place(&UcoTransaction::Burn(burn))
            .expect("burn");

        let done_tx = (i + 1) * 3;
        if (i + 1) % 8_333 == 0 {
            let chunk_ms = quarter_start.elapsed().as_secs_f64() * 1000.0;
            println!(
                "  milestone {:>6} tx | chunk {:>7.1} ms | active_ucos={} | poos={}",
                done_tx,
                chunk_ms,
                state.unspent_outputs.len(),
                state.poo_archive.len()
            );
            quarter_start = Instant::now();
        }
    }

    let total_secs = overall_start.elapsed().as_secs_f64();
    let tx_per_sec = total_tx as f64 / total_secs;
    println!(
        "Replay complete: {total_tx} tx in {total_secs:.3}s ({tx_per_sec:.0} tx/s) | active_ucos={} | poos={}",
        state.unspent_outputs.len(),
        state.poo_archive.len()
    );

    // Measure 3-root state computation + O(log N) SPV proof generation & verification
    let uco_root_start = Instant::now();
    let uco_root = compute_uco_state_root(&state.unspent_outputs);
    let uco_root_ms = uco_root_start.elapsed().as_secs_f64() * 1000.0;

    let poo_root_start = Instant::now();
    let poo_root = compute_poo_archive_root(&state.poo_archive);
    let poo_root_ms = poo_root_start.elapsed().as_secs_f64() * 1000.0;

    let sample_op = *state.unspent_outputs.keys().next().unwrap();
    let uco_proof = generate_unspent_spv_proof(&state.unspent_outputs, &sample_op).unwrap();
    let uco_verify_start = Instant::now();
    assert!(uco_proof.verify(&uco_root));
    let uco_verify_us = uco_verify_start.elapsed().as_secs_f64() * 1_000_000.0;

    let poo_proof =
        generate_poo_spv_proof(&state.poo_archive, state.poo_archive.len() / 2).unwrap();
    let poo_verify_start = Instant::now();
    assert!(poo_proof.verify(&poo_root));
    let poo_verify_us = poo_verify_start.elapsed().as_secs_f64() * 1_000_000.0;

    println!(
        "uco_state_root ({} leaves): {uco_root_ms:.1} ms | SPV verify: {uco_verify_us:.1} us",
        state.unspent_outputs.len()
    );
    println!(
        "poo_archive_root ({} leaves): {poo_root_ms:.1} ms | SPV verify: {poo_verify_us:.1} us",
        state.poo_archive.len()
    );
}
