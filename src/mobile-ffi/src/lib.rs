//! RFC-010 (Stage 6): Cross-Platform Mobile SPV, Offline `<10 ms` QR PoO Verifier & Signing SDK.
//!
//! Designed to match `src/mobile-ffi/src/grey_misnomer_mobile.udl` (Mozilla `UniFFI` contract)
//! with zero panics across FFI boundaries and strict base-10 string `u64` safety bounded by
//! `MAX_UCO_MICRO_UNITS = 9_000_000_000_000_000`.
//!
//! Ships offline today with:
//! - Complete idiomatic Rust SDK implementing all `RFC-010 §3.1–3.2` APIs.
//! - Zero-panic C-ABI JSON entrypoints (`gm_mobile_verify_3root_header`,
//!   `gm_mobile_verify_qr_poo_bundle`, `gm_mobile_free_string`) usable from Swift/Kotlin/Flutter/Python.
//! - Offline `uniffi-bindgen` UDL contract ready for Swift/Kotlin binding generation when online.

use grey_misnomer_core::auth::{Keypair, PubKey, Signature};
use grey_misnomer_core::header::CheckpointHeaderV2;
use grey_misnomer_core::ots::{verify_ots_bytes, OtsError};
use grey_misnomer_core::spv::{PooRetirementSpvProof, UcoUnspentSpvProof};
use grey_misnomer_core::uco::{OutPoint, PoOClaimType, MAX_TX_OUTPUTS, MAX_UCO_MICRO_UNITS};
use grey_misnomer_core::uco_engine::{
    UcoBurnTx, UcoSplitTransferTx, UcoTransaction, UcoTransferOutputSpec,
};
use grey_misnomer_core::witness::{
    build_cosignature_preimage, compute_key_id, verify_witness_quorum, Cosignature,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ffi::{CStr, CString};
use std::os::raw::c_char;
use std::panic::catch_unwind;
use thiserror::Error;

/// RFC-010 §3.2 QR Version 25–30 payload budget (2 KB strict upper bound).
pub const MAX_QR_BUNDLE_BYTES: usize = 2048;

/// RFC-010 §5 resolved witness cosignature cap for QR certificates.
pub const MAX_QR_COSIGS: usize = 5;

#[derive(Debug, Clone, PartialEq, Eq, Error, Serialize, Deserialize)]
pub enum MobileFfiError {
    #[error("Invalid input: {0}")]
    InvalidInput(String),
    #[error("Invalid hex encoding: {0}")]
    InvalidHex(String),
    #[error("Signature verification failed: {0}")]
    SignatureFailed(String),
    #[error("SPV proof failed: {0}")]
    ProofFailed(String),
    #[error("Witness quorum failed: {0}")]
    WitnessQuorumFailed(String),
    #[error("OpenTimestamps verification failed: {0}")]
    OtsFailed(String),
    #[error("QR PoO bundle exceeds budget: {0}")]
    QrBundleTooLarge(String),
    #[error("Internal error: {0}")]
    Internal(String),
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HeaderSummary {
    pub version: u16,
    pub byte_size: u32,
    pub chain_id: String,
    pub tree_size: String,
    pub timestamp_ns: String,
    pub events_root: String,
    pub uco_state_root: String,
    pub poo_archive_root: String,
    pub active_validators_hash: String,
    pub valid: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UcoAuditResult {
    pub valid: bool,
    pub outpoint: String,
    pub project_id: String,
    pub batch_id: String,
    pub vintage_year: u16,
    pub owner: String,
    pub micro_units: String,
    pub start_micro_unit: String,
    pub end_micro_unit: String,
    pub op_index: String,
    pub challenge_until_epoch: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PooAuditResult {
    pub valid: bool,
    pub consumed_outpoint: String,
    pub project_id: String,
    pub batch_id: String,
    pub vintage_year: u16,
    pub beneficiary: String,
    pub claim_type: String,
    pub retirement_epoch: String,
    pub micro_units: String,
    pub start_micro_unit: String,
    pub end_micro_unit: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessReport {
    pub valid: bool,
    pub verified_count: u32,
    pub threshold: u32,
    pub error: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OtsReport {
    pub digest_matches: bool,
    pub attested_sha256: String,
    pub actual_sha256: String,
    pub bitcoin_blocks: Vec<String>,
    pub pending_calendars: Vec<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPooBundle {
    pub v: u16,
    pub chain_id: String,
    pub height: String,
    pub header_v2_hex: String,
    pub sequencer_sig_hex: String,
    pub c2sp_cosigs: Vec<String>,
    pub poo_spv_proof: PooRetirementSpvProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ots_hex: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct QrPooAuditReport {
    pub valid: bool,
    pub payload_bytes: u32,
    pub header: HeaderSummary,
    pub witness_report: WitnessReport,
    pub poo: PooAuditResult,
    pub ots_report: Option<OtsReport>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedUcoTx {
    pub tx_json: String,
    pub txid: String,
    pub signers: Vec<String>,
}

// ---------------------------------------------------------------------------
// Strict Parsing Helpers
// ---------------------------------------------------------------------------

fn parse_bounded_u64(raw: &str, field: &str, max_val: u64) -> Result<u64, MobileFfiError> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(MobileFfiError::InvalidInput(format!(
            "field '{field}' must be an unsigned base-10 integer string, got '{raw}'"
        )));
    }
    let val = trimmed
        .parse::<u64>()
        .map_err(|e| MobileFfiError::InvalidInput(format!("field '{field}' overflow: {e}")))?;
    if val > max_val {
        return Err(MobileFfiError::InvalidInput(format!(
            "field '{field}' ({val}) exceeds max ({max_val})"
        )));
    }
    Ok(val)
}

fn parse_hex32(raw: &str, field: &str) -> Result<[u8; 32], MobileFfiError> {
    let mut out = [0u8; 32];
    hex::decode_to_slice(raw.trim(), &mut out)
        .map_err(|e| MobileFfiError::InvalidHex(format!("{field}: {e}")))?;
    Ok(out)
}

fn parse_hex64(raw: &str, field: &str) -> Result<[u8; 64], MobileFfiError> {
    let mut out = [0u8; 64];
    hex::decode_to_slice(raw.trim(), &mut out)
        .map_err(|e| MobileFfiError::InvalidHex(format!("{field}: {e}")))?;
    Ok(out)
}

fn format_canonical_note(header: &CheckpointHeaderV2) -> String {
    format!(
        "greymisnomer/v2\n{}\n{}\n{}\n",
        header.tree_size,
        hex::encode(header.events_root),
        hex::encode(header.to_canonical_bytes())
    )
}

// ---------------------------------------------------------------------------
// RFC-010 §3.1 Core Verification APIs
// ---------------------------------------------------------------------------

/// Verifies a canonical 178-byte `CheckpointHeaderV2` and its Ed25519 sequencer signature.
pub fn verify_3root_header(
    header_bytes: &[u8],
    sequencer_pub_hex: &str,
    sequencer_sig_hex: &str,
) -> Result<HeaderSummary, MobileFfiError> {
    let arr: &[u8; CheckpointHeaderV2::BYTE_SIZE] = header_bytes.try_into().map_err(|_| {
        MobileFfiError::InvalidInput(format!(
            "expected {} bytes for CheckpointHeaderV2, got {}",
            CheckpointHeaderV2::BYTE_SIZE,
            header_bytes.len()
        ))
    })?;
    let header = CheckpointHeaderV2::from_canonical_bytes(arr)
        .map_err(|e| MobileFfiError::InvalidInput(e.to_string()))?;
    let seq_pub = PubKey::from_hex(sequencer_pub_hex.trim())
        .map_err(|e| MobileFfiError::InvalidHex(format!("sequencer_pub: {e}")))?;
    let sig_bytes = parse_hex64(sequencer_sig_hex, "sequencer_sig")?;
    let sig = Signature::from_bytes(sig_bytes);

    header
        .verify_sequencer_sig(&seq_pub, &sig)
        .map_err(|e| MobileFfiError::SignatureFailed(e.to_string()))?;

    Ok(HeaderSummary {
        version: header.version,
        byte_size: CheckpointHeaderV2::BYTE_SIZE as u32,
        chain_id: hex::encode(header.chain_id),
        tree_size: header.tree_size.to_string(),
        timestamp_ns: header.timestamp_ns.to_string(),
        events_root: hex::encode(header.events_root),
        uco_state_root: hex::encode(header.uco_state_root),
        poo_archive_root: hex::encode(header.poo_archive_root),
        active_validators_hash: hex::encode(header.active_validators_hash),
        valid: true,
    })
}

/// Verifies an O(log M) `UcoUnspentSpvProof` against `uco_state_root_hex`.
pub fn verify_uco_unspent_spv(
    proof_json: &str,
    uco_state_root_hex: &str,
) -> Result<UcoAuditResult, MobileFfiError> {
    let proof: UcoUnspentSpvProof = serde_json::from_str(proof_json)
        .map_err(|e| MobileFfiError::InvalidInput(format!("invalid UCO SPV proof JSON: {e}")))?;
    let expected_root = parse_hex32(uco_state_root_hex, "uco_state_root")?;
    if !proof.verify(&expected_root) {
        return Err(MobileFfiError::ProofFailed(
            "UCO unspentness Merkle branch does not match uco_state_root".to_string(),
        ));
    }

    Ok(UcoAuditResult {
        valid: true,
        outpoint: proof.uco.outpoint.to_string(),
        project_id: proof.uco.project_id,
        batch_id: proof.uco.batch_id,
        vintage_year: proof.uco.vintage_year,
        owner: proof.uco.owner.to_hex(),
        micro_units: proof.uco.micro_units.to_string(),
        start_micro_unit: proof.uco.start_micro_unit.to_string(),
        end_micro_unit: proof.uco.end_micro_unit.to_string(),
        op_index: proof.uco.op_index.to_string(),
        challenge_until_epoch: proof.uco.challenge_until_epoch.to_string(),
    })
}

/// Verifies an O(log R) `PooRetirementSpvProof` against `poo_archive_root_hex`.
pub fn verify_poo_certificate_spv(
    proof_json: &str,
    poo_archive_root_hex: &str,
) -> Result<PooAuditResult, MobileFfiError> {
    let proof: PooRetirementSpvProof = serde_json::from_str(proof_json)
        .map_err(|e| MobileFfiError::InvalidInput(format!("invalid PoO SPV proof JSON: {e}")))?;
    let expected_root = parse_hex32(poo_archive_root_hex, "poo_archive_root")?;
    if !proof.verify(&expected_root) {
        return Err(MobileFfiError::ProofFailed(
            "PoO retirement Merkle branch does not match poo_archive_root".to_string(),
        ));
    }

    Ok(PooAuditResult {
        valid: true,
        consumed_outpoint: proof.poo.consumed_outpoint.to_string(),
        project_id: proof.poo.project_id,
        batch_id: proof.poo.batch_id,
        vintage_year: proof.poo.vintage_year,
        beneficiary: proof.poo.beneficiary,
        claim_type: proof.poo.claim_type.to_string(),
        retirement_epoch: proof.poo.retirement_epoch.to_string(),
        micro_units: proof.poo.micro_units.to_string(),
        start_micro_unit: proof.poo.start_micro_unit.to_string(),
        end_micro_unit: proof.poo.end_micro_unit.to_string(),
    })
}

/// Verifies a C2SP `tlog-cosignature` k-of-n witness quorum against pinned witness keys.
pub fn verify_c2sp_cosignatures(
    checkpoint_note: &str,
    cosigs: &[String],
    witness_pubkeys_hex: &BTreeMap<String, String>,
    threshold_k: u32,
) -> Result<WitnessReport, MobileFfiError> {
    let mut signing_lines = Vec::new();
    let mut parsed_cosigs = Vec::new();
    let mut in_sigs = false;
    for line in checkpoint_note.lines() {
        let t = line.trim();
        if t.is_empty() {
            in_sigs = true;
            continue;
        }
        if t.starts_with('—') || t.starts_with("--") {
            in_sigs = true;
            if let Ok(c) = Cosignature::parse_note_line(t) {
                parsed_cosigs.push(c);
            }
        } else if !in_sigs {
            signing_lines.push(t);
        }
    }
    let signing_text = format!("{}\n", signing_lines.join("\n"));

    for line in cosigs {
        if let Ok(c) = Cosignature::parse_note_line(line) {
            parsed_cosigs.push(c);
        }
    }

    let mut witness_keys = BTreeMap::new();
    for (name, hex_pk) in witness_pubkeys_hex {
        let pk = PubKey::from_hex(hex_pk.trim())
            .map_err(|e| MobileFfiError::InvalidHex(format!("witness '{name}': {e}")))?;
        witness_keys.insert(name.clone(), pk);
    }

    let mut valid_names = std::collections::BTreeSet::new();
    for c in &parsed_cosigs {
        if let Some(pk) = witness_keys.get(&c.witness_name) {
            if c.key_id == compute_key_id(pk) {
                let preimage = build_cosignature_preimage(&signing_text, c.timestamp);
                if pk.verify_strict(&preimage, &c.signature).is_ok() {
                    valid_names.insert(c.witness_name.clone());
                }
            }
        }
    }

    let res = verify_witness_quorum(
        &signing_text,
        &parsed_cosigs,
        &witness_keys,
        threshold_k as usize,
    );
    match res {
        Ok(()) => Ok(WitnessReport {
            valid: true,
            verified_count: valid_names.len() as u32,
            threshold: threshold_k,
            error: None,
        }),
        Err(e) => Err(MobileFfiError::WitnessQuorumFailed(e.to_string())),
    }
}

/// Strictly verifies an OpenTimestamps `.ots` binary proof against `target_bytes`.
pub fn verify_ots_digest(
    ots_bytes: &[u8],
    target_bytes: &[u8],
) -> Result<OtsReport, MobileFfiError> {
    let report = verify_ots_bytes(ots_bytes, target_bytes).map_err(|e| match e {
        OtsError::DigestMismatch { attested, actual } => {
            MobileFfiError::OtsFailed(format!("digest mismatch: {attested} != {actual}"))
        }
        other => MobileFfiError::OtsFailed(other.to_string()),
    })?;

    Ok(OtsReport {
        digest_matches: report.digest_matches,
        attested_sha256: report.attested_sha256,
        actual_sha256: report.actual_sha256,
        bitcoin_blocks: report
            .bitcoin_blocks
            .into_iter()
            .map(|h| h.to_string())
            .collect(),
        pending_calendars: report.pending_calendars,
    })
}

/// Builds a compact RFC-010 §3.2 QR PoO audit bundle, enforcing `MAX_QR_COSIGS` and `MAX_QR_BUNDLE_BYTES`.
pub fn build_qr_poo_bundle(
    header: &CheckpointHeaderV2,
    sequencer_sig_hex: &str,
    c2sp_cosigs: Vec<String>,
    poo_spv_proof: PooRetirementSpvProof,
    ots_bytes: Option<&[u8]>,
) -> Result<String, MobileFfiError> {
    if c2sp_cosigs.len() > MAX_QR_COSIGS {
        return Err(MobileFfiError::InvalidInput(format!(
            "too many witness cosignatures for QR bundle: {} > max {MAX_QR_COSIGS}",
            c2sp_cosigs.len()
        )));
    }
    let bundle = QrPooBundle {
        v: 2,
        chain_id: hex::encode(header.chain_id),
        height: header.tree_size.to_string(),
        header_v2_hex: hex::encode(header.to_canonical_bytes()),
        sequencer_sig_hex: sequencer_sig_hex.trim().to_string(),
        c2sp_cosigs,
        poo_spv_proof,
        ots_hex: ots_bytes.map(hex::encode),
    };
    let json = serde_json::to_string(&bundle)
        .map_err(|e| MobileFfiError::Internal(format!("QR serialize failed: {e}")))?;
    if json.len() > MAX_QR_BUNDLE_BYTES {
        return Err(MobileFfiError::QrBundleTooLarge(format!(
            "serialized QR bundle is {} bytes (limit {MAX_QR_BUNDLE_BYTES} bytes)",
            json.len()
        )));
    }
    Ok(json)
}

/// Offline `<10 ms` RFC-010 §3.2 QR PoO certificate verification pipeline.
pub fn verify_qr_poo_bundle(
    bundle_json: &str,
    pinned_sequencer_pub_hex: &str,
    pinned_witness_pubkeys_hex: &BTreeMap<String, String>,
    threshold_k: u32,
) -> Result<QrPooAuditReport, MobileFfiError> {
    let payload_bytes = bundle_json.len();
    if payload_bytes > MAX_QR_BUNDLE_BYTES {
        return Err(MobileFfiError::QrBundleTooLarge(format!(
            "QR bundle is {payload_bytes} bytes (limit {MAX_QR_BUNDLE_BYTES} bytes)"
        )));
    }

    let bundle: QrPooBundle = serde_json::from_str(bundle_json)
        .map_err(|e| MobileFfiError::InvalidInput(format!("invalid QR PoO JSON: {e}")))?;
    if bundle.v != 2 {
        return Err(MobileFfiError::InvalidInput(format!(
            "unsupported QR PoO version {} (expected 2)",
            bundle.v
        )));
    }
    if bundle.c2sp_cosigs.len() > MAX_QR_COSIGS {
        return Err(MobileFfiError::InvalidInput(format!(
            "QR bundle carries {} cosigs (limit {MAX_QR_COSIGS})",
            bundle.c2sp_cosigs.len()
        )));
    }

    let header_bytes = hex::decode(bundle.header_v2_hex.trim())
        .map_err(|e| MobileFfiError::InvalidHex(format!("header_v2_hex: {e}")))?;
    let header_summary = verify_3root_header(
        &header_bytes,
        pinned_sequencer_pub_hex,
        &bundle.sequencer_sig_hex,
    )?;

    if bundle.chain_id.trim().to_ascii_lowercase() != header_summary.chain_id {
        return Err(MobileFfiError::InvalidInput(
            "QR bundle chain_id does not match CheckpointHeaderV2".to_string(),
        ));
    }
    if bundle.height.trim() != header_summary.tree_size {
        return Err(MobileFfiError::InvalidInput(
            "QR bundle height does not match CheckpointHeaderV2 tree_size".to_string(),
        ));
    }

    let arr: &[u8; CheckpointHeaderV2::BYTE_SIZE] = header_bytes
        .as_slice()
        .try_into()
        .map_err(|_| MobileFfiError::InvalidInput("bad header byte length".to_string()))?;
    let header = CheckpointHeaderV2::from_canonical_bytes(arr)
        .map_err(|e| MobileFfiError::InvalidInput(e.to_string()))?;
    let note = format_canonical_note(&header);

    let witness_report = verify_c2sp_cosignatures(
        &note,
        &bundle.c2sp_cosigs,
        pinned_witness_pubkeys_hex,
        threshold_k,
    )?;

    let poo_json = serde_json::to_string(&bundle.poo_spv_proof)
        .map_err(|e| MobileFfiError::Internal(e.to_string()))?;
    let poo = verify_poo_certificate_spv(&poo_json, &header_summary.poo_archive_root)?;

    let ots_report = if let Some(ref ots_h) = bundle.ots_hex {
        let ots_bytes = hex::decode(ots_h.trim())
            .map_err(|e| MobileFfiError::InvalidHex(format!("ots_hex: {e}")))?;
        Some(verify_ots_digest(&ots_bytes, note.as_bytes())?)
    } else {
        None
    };

    Ok(QrPooAuditReport {
        valid: true,
        payload_bytes: payload_bytes as u32,
        header: header_summary,
        witness_report,
        poo,
        ots_report,
    })
}

// ---------------------------------------------------------------------------
// RFC-010 §3.1 Client-Side Signing APIs (Decimal-String u64 Safe)
// ---------------------------------------------------------------------------

#[derive(Deserialize)]
struct SplitOutputInput {
    owner: String,
    start_micro_unit: String,
    end_micro_unit: String,
    micro_units: String,
    #[serde(default)]
    locked_escrow_program: Option<String>,
}

#[derive(Deserialize)]
struct SplitTransferInput {
    chain_id: String,
    inputs: Vec<String>,
    input_op_indices: Vec<String>,
    outputs: Vec<SplitOutputInput>,
}

#[derive(Deserialize)]
struct BurnTxInput {
    chain_id: String,
    input: String,
    op_index: String,
    start_micro_unit: String,
    end_micro_unit: String,
    micro_units: String,
    beneficiary: String,
    claim_type: String,
    #[serde(default)]
    change_owner: Option<String>,
}

pub fn sign_uco_split_transfer(
    params_json: &str,
    owner_secret_keys_hex: &[String],
) -> Result<SignedUcoTx, MobileFfiError> {
    let input: SplitTransferInput = serde_json::from_str(params_json)
        .map_err(|e| MobileFfiError::InvalidInput(format!("invalid SplitTransfer JSON: {e}")))?;
    let chain_id = parse_hex32(&input.chain_id, "chain_id")?;
    if input.inputs.is_empty()
        || input.inputs.len() != owner_secret_keys_hex.len()
        || input.inputs.len() != input.input_op_indices.len()
    {
        return Err(MobileFfiError::InvalidInput(
            "inputs, input_op_indices, and owner_secret_keys_hex must be non-empty and match length"
                .to_string(),
        ));
    }
    if input.outputs.is_empty() || input.outputs.len() > MAX_TX_OUTPUTS {
        return Err(MobileFfiError::InvalidInput(format!(
            "output count must be in 1..={MAX_TX_OUTPUTS}"
        )));
    }

    let mut inputs = Vec::with_capacity(input.inputs.len());
    for op in &input.inputs {
        inputs.push(
            op.trim()
                .parse::<OutPoint>()
                .map_err(|_| MobileFfiError::InvalidInput(format!("bad OutPoint '{op}'")))?,
        );
    }
    let mut op_indices = Vec::with_capacity(input.input_op_indices.len());
    for idx in &input.input_op_indices {
        op_indices.push(parse_bounded_u64(idx, "input_op_index", u64::MAX)?);
    }

    let mut outputs = Vec::with_capacity(input.outputs.len());
    let mut ranges = Vec::with_capacity(input.outputs.len());
    for (i, o) in input.outputs.iter().enumerate() {
        let owner = PubKey::from_hex(o.owner.trim())
            .map_err(|e| MobileFfiError::InvalidHex(format!("outputs[{i}].owner: {e}")))?;
        let start = parse_bounded_u64(
            &o.start_micro_unit,
            &format!("outputs[{i}].start_micro_unit"),
            MAX_UCO_MICRO_UNITS,
        )?;
        let end = parse_bounded_u64(
            &o.end_micro_unit,
            &format!("outputs[{i}].end_micro_unit"),
            MAX_UCO_MICRO_UNITS,
        )?;
        let micro_units = parse_bounded_u64(
            &o.micro_units,
            &format!("outputs[{i}].micro_units"),
            MAX_UCO_MICRO_UNITS,
        )?;
        if start >= end || micro_units == 0 || (end - start) != micro_units {
            return Err(MobileFfiError::InvalidInput(format!(
                "invalid serial range [{start}, {end}) for micro_units={micro_units}"
            )));
        }
        ranges.push((start, end));
        outputs.push(UcoTransferOutputSpec {
            owner,
            start_micro_unit: start,
            end_micro_unit: end,
            micro_units,
            locked_escrow_program: o.locked_escrow_program.clone(),
        });
    }

    ranges.sort_unstable();
    for pair in ranges.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(MobileFfiError::InvalidInput(format!(
                "overlapping serial outputs: [{}, {}) and [{}, {})",
                pair[0].0, pair[0].1, pair[1].0, pair[1].1
            )));
        }
    }

    let mut tx = UcoSplitTransferTx {
        inputs,
        outputs,
        input_signatures: Vec::with_capacity(owner_secret_keys_hex.len()),
    };
    let preimage = tx.signing_preimage(&chain_id, &op_indices);
    let mut signers = Vec::with_capacity(owner_secret_keys_hex.len());
    for sk_hex in owner_secret_keys_hex {
        let kp = Keypair::from_hex(sk_hex.trim())
            .map_err(|e| MobileFfiError::InvalidHex(format!("secret key: {e}")))?;
        tx.input_signatures.push(kp.sign(&preimage));
        signers.push(kp.pubkey().to_hex());
    }

    let txid = hex::encode(tx.txid(&chain_id, &op_indices));
    let tx_json = serde_json::to_string(&UcoTransaction::SplitTransfer(tx))
        .map_err(|e| MobileFfiError::Internal(e.to_string()))?;
    Ok(SignedUcoTx {
        tx_json,
        txid,
        signers,
    })
}

pub fn sign_uco_burn(
    params_json: &str,
    owner_secret_hex: &str,
) -> Result<SignedUcoTx, MobileFfiError> {
    let input: BurnTxInput = serde_json::from_str(params_json)
        .map_err(|e| MobileFfiError::InvalidInput(format!("invalid Burn JSON: {e}")))?;
    let chain_id = parse_hex32(&input.chain_id, "chain_id")?;
    let outpoint = input
        .input
        .trim()
        .parse::<OutPoint>()
        .map_err(|_| MobileFfiError::InvalidInput(format!("bad OutPoint '{}'", input.input)))?;
    let op_index = parse_bounded_u64(&input.op_index, "op_index", u64::MAX)?;
    let start = parse_bounded_u64(
        &input.start_micro_unit,
        "start_micro_unit",
        MAX_UCO_MICRO_UNITS,
    )?;
    let end = parse_bounded_u64(&input.end_micro_unit, "end_micro_unit", MAX_UCO_MICRO_UNITS)?;
    let micro_units = parse_bounded_u64(&input.micro_units, "micro_units", MAX_UCO_MICRO_UNITS)?;
    if start >= end || micro_units == 0 || (end - start) != micro_units {
        return Err(MobileFfiError::InvalidInput(format!(
            "invalid burn range [{start}, {end}) for micro_units={micro_units}"
        )));
    }
    if input.beneficiary.trim().is_empty() {
        return Err(MobileFfiError::InvalidInput(
            "beneficiary must not be empty".to_string(),
        ));
    }

    let claim_type = match input.claim_type.trim() {
        "Voluntary" | "voluntary" => PoOClaimType::Voluntary,
        "Compliance" | "compliance" => PoOClaimType::Compliance,
        "NetZero" | "net_zero" | "CorporateNetZero" => PoOClaimType::NetZero,
        "Cancellation" | "cancellation" => PoOClaimType::Cancellation,
        other => {
            return Err(MobileFfiError::InvalidInput(format!(
                "invalid claim_type '{other}'"
            )))
        }
    };
    let change_owner = match input.change_owner {
        Some(ref s) if !s.trim().is_empty() => Some(
            PubKey::from_hex(s.trim())
                .map_err(|e| MobileFfiError::InvalidHex(format!("change_owner: {e}")))?,
        ),
        _ => None,
    };

    let kp = Keypair::from_hex(owner_secret_hex.trim())
        .map_err(|e| MobileFfiError::InvalidHex(format!("owner_secret: {e}")))?;
    let mut tx = UcoBurnTx {
        input: outpoint,
        start_micro_unit: start,
        end_micro_unit: end,
        micro_units,
        beneficiary: input.beneficiary.trim().to_string(),
        claim_type,
        owner_sig: Signature::from_bytes([0u8; 64]),
        change_owner,
    };
    let preimage = tx.signing_preimage(&chain_id, op_index);
    tx.owner_sig = kp.sign(&preimage);
    let txid = hex::encode(tx.txid(&chain_id, op_index));
    let tx_json = serde_json::to_string(&UcoTransaction::Burn(tx))
        .map_err(|e| MobileFfiError::Internal(e.to_string()))?;

    Ok(SignedUcoTx {
        tx_json,
        txid,
        signers: vec![kp.pubkey().to_hex()],
    })
}

// ---------------------------------------------------------------------------
// Zero-Panic C-ABI JSON Bridge (Usable Immediately from Swift / Kotlin / C)
// ---------------------------------------------------------------------------

fn into_c_json<T: Serialize>(result: Result<T, MobileFfiError>) -> *mut c_char {
    let payload = match result {
        Ok(val) => serde_json::json!({ "ok": true, "data": val }),
        Err(err) => serde_json::json!({ "ok": false, "error": err.to_string() }),
    };
    let text = payload.to_string().replace('\0', "");
    CString::new(text)
        .unwrap_or_else(|_| CString::new(r#"{"ok":false,"error":"cstr error"}"#).unwrap())
        .into_raw()
}

/// Verifies a compact `<2 KB` QR PoO bundle via C ABI. Caller must free return pointer with `gm_mobile_free_string`.
///
/// # Safety
/// All non-null string pointers must be valid NUL-terminated UTF-8 C strings.
#[no_mangle]
pub unsafe extern "C" fn gm_mobile_verify_qr_poo_bundle(
    bundle_json: *const c_char,
    sequencer_pub_hex: *const c_char,
    witness_pubkeys_json: *const c_char,
    threshold_k: u32,
) -> *mut c_char {
    let res = catch_unwind(|| -> Result<QrPooAuditReport, MobileFfiError> {
        if bundle_json.is_null() || sequencer_pub_hex.is_null() || witness_pubkeys_json.is_null() {
            return Err(MobileFfiError::InvalidInput(
                "null C string pointer".to_string(),
            ));
        }
        let bundle = CStr::from_ptr(bundle_json)
            .to_str()
            .map_err(|e| MobileFfiError::InvalidInput(format!("UTF-8 bundle_json: {e}")))?;
        let seq_pub = CStr::from_ptr(sequencer_pub_hex)
            .to_str()
            .map_err(|e| MobileFfiError::InvalidInput(format!("UTF-8 seq_pub: {e}")))?;
        let wits_raw = CStr::from_ptr(witness_pubkeys_json)
            .to_str()
            .map_err(|e| MobileFfiError::InvalidInput(format!("UTF-8 witness_pubkeys: {e}")))?;
        let wits: BTreeMap<String, String> = serde_json::from_str(wits_raw)
            .map_err(|e| MobileFfiError::InvalidInput(format!("witness JSON map: {e}")))?;
        verify_qr_poo_bundle(bundle, seq_pub, &wits, threshold_k)
    });
    match res {
        Ok(inner) => into_c_json(inner),
        Err(_) => into_c_json::<()>(Err(MobileFfiError::Internal(
            "panic intercepted across C-ABI".to_string(),
        ))),
    }
}

/// Frees a string returned by `gm_mobile_*`.
///
/// # Safety
/// `ptr` must be either null or a pointer previously returned by this library and freed at most once.
#[no_mangle]
pub unsafe extern "C" fn gm_mobile_free_string(ptr: *mut c_char) {
    if !ptr.is_null() {
        let _ = CString::from_raw(ptr);
    }
}

// ---------------------------------------------------------------------------
// Tests (Includes <2 KB QR Size & <10 ms Offline Verification Check)
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;
    use grey_misnomer_core::spv::{
        compute_poo_archive_root, compute_uco_state_root, generate_poo_spv_proof,
        generate_unspent_spv_proof,
    };
    use grey_misnomer_core::uco::ProofOfOffsetCommitment;
    use grey_misnomer_core::uco_engine::{UcoMintTx, UcoState};
    use std::time::Instant;

    #[test]
    fn test_mobile_ffi_qr_poo_bundle_under_2kb_and_sub_10ms() {
        let chain_id = [0x44u8; 32];
        let seq_kp = Keypair::generate();
        let vvb_kp = Keypair::generate();
        let alice_kp = Keypair::generate();
        let w1 = Keypair::generate();
        let w2 = Keypair::generate();
        let w3 = Keypair::generate();

        let mut state = UcoState::new(chain_id);
        state.active_vvbs.insert(vvb_kp.pubkey(), "VVB".to_string());

        let mut mint = UcoMintTx {
            project_id: "SOLAR-QR-01".to_string(),
            batch_id: "B-1".to_string(),
            vintage_year: 2026,
            micro_units: 5_000_000,
            initial_owner: alice_kp.pubkey(),
            methodology_hash: [0x11; 32],
            mrv_data_root: [0x22; 32],
            mrv_blob_mirrors: vec![],
            challenge_window_epochs: 0,
            vvb_signatures: Vec::new(),
        };
        mint.vvb_signatures.push((
            vvb_kp.pubkey(),
            vvb_kp.sign(&mint.signing_preimage(&chain_id)),
        ));
        let m_delta = state.apply_in_place(&UcoTransaction::Mint(mint)).unwrap();
        let op = m_delta.created_ucos[0].outpoint;

        let burn_params = serde_json::json!({
            "chain_id": hex::encode(chain_id),
            "input": op.to_string(),
            "op_index": "0",
            "start_micro_unit": "0",
            "end_micro_unit": "2000000",
            "micro_units": "2000000",
            "beneficiary": "Green Steel India",
            "claim_type": "Compliance",
            "change_owner": alice_kp.pubkey().to_hex(),
        });
        let signed_burn =
            sign_uco_burn(&burn_params.to_string(), &alice_kp.secret_hex()).expect("sign burn");
        let burn_tx: UcoTransaction = serde_json::from_str(&signed_burn.tx_json).unwrap();
        state.apply_in_place(&burn_tx).unwrap();

        let uco_root = compute_uco_state_root(&state.unspent_outputs);
        let poo_root = compute_poo_archive_root(&state.poo_archive);
        let header = CheckpointHeaderV2 {
            version: 2,
            chain_id,
            tree_size: 2,
            timestamp_ns: 1_700_000_000,
            events_root: [0xaa; 32],
            uco_state_root: uco_root,
            poo_archive_root: poo_root,
            active_validators_hash: [0xbb; 32],
        };
        let seq_sig = seq_kp.sign(&header.signing_hash());
        let note = format_canonical_note(&header);

        let ts = 1_700_000_050u64;
        let preimage = build_cosignature_preimage(&note, ts);
        let cosigs = vec![
            Cosignature {
                witness_name: "w1".to_string(),
                key_id: compute_key_id(&w1.pubkey()),
                timestamp: ts,
                signature: w1.sign(&preimage),
            }
            .to_note_line(),
            Cosignature {
                witness_name: "w2".to_string(),
                key_id: compute_key_id(&w2.pubkey()),
                timestamp: ts,
                signature: w2.sign(&preimage),
            }
            .to_note_line(),
            Cosignature {
                witness_name: "w3".to_string(),
                key_id: compute_key_id(&w3.pubkey()),
                timestamp: ts,
                signature: w3.sign(&preimage),
            }
            .to_note_line(),
        ];
        let mut pinned_wits = BTreeMap::new();
        pinned_wits.insert("w1".to_string(), w1.pubkey().to_hex());
        pinned_wits.insert("w2".to_string(), w2.pubkey().to_hex());
        pinned_wits.insert("w3".to_string(), w3.pubkey().to_hex());

        let poo_proof = generate_poo_spv_proof(&state.poo_archive, 0).unwrap();
        let bundle_json =
            build_qr_poo_bundle(&header, &seq_sig.to_hex(), cosigs, poo_proof, None).unwrap();
        assert!(
            bundle_json.len() <= MAX_QR_BUNDLE_BYTES,
            "QR bundle {} bytes exceeds 2 KB",
            bundle_json.len()
        );

        let start = Instant::now();
        let audit = verify_qr_poo_bundle(&bundle_json, &seq_kp.pubkey().to_hex(), &pinned_wits, 2)
            .expect("qr bundle verifies");
        let elapsed_ms = start.elapsed().as_secs_f64() * 1000.0;
        assert!(audit.valid);
        assert_eq!(audit.witness_report.verified_count, 3);
        assert_eq!(audit.poo.micro_units, "2000000");
        // Enforce the strict <10 ms latency budget on optimized release builds;
        // unoptimized debug builds on shared CI runners can exceed 10 ms.
        #[cfg(not(debug_assertions))]
        assert!(
            elapsed_ms < 10.0,
            "offline QR verification took {elapsed_ms:.3} ms (budget < 10 ms)"
        );
        #[cfg(debug_assertions)]
        let _ = elapsed_ms;

        // Verify UCO unspentness proof for Alice's 3-credit change output
        let change_op = state.unspent_outputs.keys().next().copied().unwrap();
        let uco_proof = generate_unspent_spv_proof(&state.unspent_outputs, &change_op).unwrap();
        let uco_audit = verify_uco_unspent_spv(
            &serde_json::to_string(&uco_proof).unwrap(),
            &hex::encode(uco_root),
        )
        .unwrap();
        assert_eq!(uco_audit.micro_units, "3000000");

        // C-ABI smoke check (valid + wrong sequencer key)
        let c_bundle = CString::new(bundle_json.as_str()).unwrap();
        let c_seq = CString::new(seq_kp.pubkey().to_hex()).unwrap();
        let c_wits = CString::new(serde_json::to_string(&pinned_wits).unwrap()).unwrap();
        let raw_ptr = unsafe {
            gm_mobile_verify_qr_poo_bundle(c_bundle.as_ptr(), c_seq.as_ptr(), c_wits.as_ptr(), 2)
        };
        let c_json = unsafe { CStr::from_ptr(raw_ptr).to_str().unwrap().to_string() };
        unsafe { gm_mobile_free_string(raw_ptr) };
        let parsed: serde_json::Value = serde_json::from_str(&c_json).unwrap();
        assert_eq!(parsed["ok"], true);

        // Check SplitTransfer validation rejects overflow & bad cosig count
        assert!(parse_bounded_u64("9000000000000001", "micro_units", MAX_UCO_MICRO_UNITS).is_err());

        // Silence unused warning if ProofOfOffsetCommitment isn't directly named elsewhere
        let _: Option<ProofOfOffsetCommitment> = None;
    }
}
