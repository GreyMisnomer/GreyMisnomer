// src/wasm/src/lib.rs
//
// This crate is the bridge between grey-misnomer-core (pure Rust) and the browser.
// Every public function here is decorated with #[wasm_bindgen] which makes it
// callable from JavaScript as if it were a normal JS function.

use std::collections::HashMap;

use serde::{Deserialize, Serialize};
use wasm_bindgen::prelude::*;

// Pull in everything we need from the core crate
use grey_misnomer_core::{
    auth::{
        build_authority_event_preimage, build_burn_preimage, build_genesis_preimage,
        build_mint_preimage, build_transfer_preimage, build_vvb_register_payload, Keypair,
        MintAttestationParams, PubKey,
    },
    credit::CreditStatus,
    mrv::{self, MRVCommitment, MRVRecord},
    poo::ClaimType,
    registry::{Registry, RegistryEvent},
    serial::SerialRange,
};

// ── Helper: convert any Rust error into a JS Error ───────────────────────────
fn js_err(msg: impl std::fmt::Display) -> JsValue {
    JsValue::from_str(&msg.to_string())
}

// ── Input shapes (what JS sends us as JSON strings) ──────────────────────────

#[derive(Deserialize)]
struct MrvInput {
    timestamp: u64,
    #[serde(deserialize_with = "deserialize_micro_units")]
    value: u64,
    unit: String,
    source: String,
}

fn deserialize_micro_units<'de, D>(deserializer: D) -> Result<u64, D::Error>
where
    D: serde::Deserializer<'de>,
{
    struct MicroUnitsVisitor;

    impl<'de> serde::de::Visitor<'de> for MicroUnitsVisitor {
        type Value = u64;

        fn expecting(&self, formatter: &mut std::fmt::Formatter) -> std::fmt::Result {
            formatter.write_str("an integer micro-unit or a floating-point value")
        }

        fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            Ok(v)
        }

        fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v < 0 {
                return Err(E::custom("micro-unit value cannot be negative"));
            }
            Ok(v as u64)
        }

        fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if v < 0.0 {
                return Err(E::custom("micro-unit value cannot be negative"));
            }
            let micro = (v * 1_000_000.0).round();
            if micro > u64::MAX as f64 {
                return Err(E::custom("value overflow"));
            }
            Ok(micro as u64)
        }

        fn visit_str<E>(self, v: &str) -> Result<Self::Value, E>
        where
            E: serde::de::Error,
        {
            if let Ok(u) = v.parse::<u64>() {
                Ok(u)
            } else if let Ok(f) = v.parse::<f64>() {
                self.visit_f64(f)
            } else {
                Err(E::custom(format!("invalid numeric string: {v}")))
            }
        }
    }

    deserializer.deserialize_any(MicroUnitsVisitor)
}

fn default_true() -> bool {
    true
}

#[derive(Deserialize)]
struct PoiInput {
    project_id: String,
    credit_id: String,
    serial_start: u64,
    serial_end: u64,
    cc_mint_amount: u64,
    jurisdiction: String,
    methodology_hash: String,
    #[allow(dead_code)]
    vvb_signature: String,
    owner: String,
    #[serde(default = "default_true")]
    poi_valid: bool,
}

#[derive(Deserialize)]
struct BurnInput {
    credit_id: String,
    burn_start: u64,
    burn_end: u64,
    beneficiary: String,
    claim_type: String, // "CorporateNetZero" | "Payg" | "Compliance"
}

// ── Output shapes (what we send back as JSON strings) ────────────────────────

#[derive(Serialize)]
struct CommitmentOutput {
    merkle_root_hex: String,
    algorithm: String,
    leaf_count: u64,
    timestamp: u64,
}

#[derive(Serialize)]
struct MintOutput {
    credit_id: String,
    project_id: String,
    owner: String,
    original_start: u64,
    original_end: u64,
    total_credits: u64,
    poi_status: String,
}

#[derive(Serialize)]
struct SliceOutput {
    start: u64,
    end: u64,
    size: u64,
    status: String,
}

#[derive(Serialize)]
struct BatchStateOutput {
    credit_id: String,
    owner: String,
    original_start: u64,
    original_end: u64,
    slices: Vec<SliceOutput>,
    active_total: u64,
    retired_total: u64,
}

#[derive(Serialize)]
struct PooOutput {
    project_id: String,
    credit_id: String,
    beneficiary: String,
    claim_type: String,
    serial_start: u64,
    serial_end: u64,
    cc_amount: u64,
    amount_tco2e: u64,
    burn_tx_hash: String,
    status: String,
    amounts_consistent: bool,
}

// ── Free functions (stateless) ────────────────────────────────────────────────

/// Build a BLAKE3 Merkle commitment from a JSON array of MRV records.
#[wasm_bindgen]
pub fn build_commitment(records_json: &str, timestamp: u64) -> Result<String, JsValue> {
    let inputs: Vec<MrvInput> = serde_json::from_str(records_json)
        .map_err(|e| js_err(format!("Invalid MRV records JSON: {e}")))?;

    if inputs.is_empty() {
        return Err(js_err("Cannot build commitment from empty MRV dataset"));
    }

    let records: Vec<MRVRecord> = inputs
        .into_iter()
        .map(|r| MRVRecord {
            timestamp: r.timestamp,
            value: r.value,
            unit: r.unit,
            source: r.source,
        })
        .collect();

    let commitment = mrv::commit(&records, timestamp);

    let root_hex = commitment
        .merkle_root
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let out = CommitmentOutput {
        merkle_root_hex: root_hex,
        algorithm: commitment.hash_algorithm.clone(),
        leaf_count: commitment.leaf_count,
        timestamp: commitment.timestamp,
    };

    serde_json::to_string(&out).map_err(js_err)
}

/// Verify that a specific MRV record is included in a commitment.
#[wasm_bindgen]
pub fn verify_inclusion(
    records_json: &str,
    index: usize,
    root_hex: &str,
) -> Result<String, JsValue> {
    let inputs: Vec<MrvInput> = serde_json::from_str(records_json)
        .map_err(|e| js_err(format!("Invalid records JSON: {e}")))?;

    let records: Vec<MRVRecord> = inputs
        .into_iter()
        .map(|r| MRVRecord {
            timestamp: r.timestamp,
            value: r.value,
            unit: r.unit,
            source: r.source,
        })
        .collect();

    if root_hex.len() != 64 {
        return Err(js_err("Root hex must be 64 characters (32 bytes)"));
    }
    let mut root = [0u8; 32];
    for i in 0..32 {
        root[i] = u8::from_str_radix(&root_hex[i * 2..i * 2 + 2], 16)
            .map_err(|e| js_err(format!("Invalid hex: {e}")))?;
    }

    let proof = mrv::generate_inclusion_proof(&records, index)
        .ok_or_else(|| js_err("Index out of range"))?;

    let ok = mrv::verify_inclusion_proof(&records[index], &proof, &root);
    Ok(if ok {
        "verified".to_string()
    } else {
        "failed".to_string()
    })
}

// ── WasmRegistry — stateful JS class ─────────────────────────────────────────

#[wasm_bindgen]
pub struct WasmRegistry {
    inner: Registry,
    commitments: HashMap<String, MRVCommitment>,
    last_commitment: Option<MRVCommitment>,
    #[allow(dead_code)]
    authority_key: Keypair,
    #[allow(dead_code)]
    sequencer_key: Keypair,
    vvb_key: Keypair,
    owner_keys: HashMap<PubKey, Keypair>,
    wallet_aliases: HashMap<String, PubKey>,
    pubkey_aliases: HashMap<PubKey, String>,
}

impl WasmRegistry {
    fn resolve_owner(&mut self, owner_str: &str) -> (PubKey, Keypair) {
        if let Some(pk) = self.wallet_aliases.get(owner_str) {
            if let Some(kp) = self.owner_keys.get(pk) {
                return (*pk, kp.clone());
            }
        }
        if let Ok(pk) = PubKey::from_hex(owner_str) {
            if let Some(kp) = self.owner_keys.get(&pk) {
                self.wallet_aliases.insert(owner_str.to_string(), pk);
                self.pubkey_aliases.insert(pk, owner_str.to_string());
                return (pk, kp.clone());
            }
        }
        let kp = Keypair::generate();
        let pk = kp.pubkey();
        self.owner_keys.insert(pk, kp.clone());
        self.wallet_aliases.insert(owner_str.to_string(), pk);
        self.pubkey_aliases.insert(pk, owner_str.to_string());
        (pk, kp)
    }

    fn owner_display_str(&self, pk: &PubKey) -> String {
        self.pubkey_aliases
            .get(pk)
            .cloned()
            .unwrap_or_else(|| pk.to_hex())
    }
}

#[wasm_bindgen]
impl WasmRegistry {
    #[wasm_bindgen(constructor)]
    pub fn new() -> WasmRegistry {
        let authority_key = Keypair::generate();
        let sequencer_key = Keypair::generate();
        let vvb_key = Keypair::generate();

        let mut inner = Registry::new();
        let nonce = [42u8; 32];
        let created_at = 1_700_000_000;
        let genesis_msg = build_genesis_preimage(
            "GreyMisnomer-Wasm",
            &authority_key.pubkey(),
            &sequencer_key.pubkey(),
            &nonce,
            created_at,
        );
        let genesis_event = RegistryEvent::Genesis {
            chain_name: "GreyMisnomer-Wasm".to_string(),
            authority: authority_key.pubkey(),
            sequencer: sequencer_key.pubkey(),
            nonce,
            created_at,
            authority_sig: authority_key.sign(&genesis_msg),
        };
        inner
            .apply_event(&genesis_event)
            .expect("genesis must succeed");

        let vvb_payload = build_vvb_register_payload(&vvb_key.pubkey(), "Wasm-Default-VVB");
        let vvb_msg =
            build_authority_event_preimage("vvb-register", &inner.chain_id, 0, &vvb_payload);
        let vvb_event = RegistryEvent::VvbRegister {
            authority_index: 0,
            vvb: vvb_key.pubkey(),
            label: "Wasm-Default-VVB".to_string(),
            authority_sig: authority_key.sign(&vvb_msg),
        };
        inner
            .apply_event(&vvb_event)
            .expect("vvb register must succeed");

        let mut owner_keys = HashMap::new();
        owner_keys.insert(authority_key.pubkey(), authority_key.clone());
        owner_keys.insert(sequencer_key.pubkey(), sequencer_key.clone());
        owner_keys.insert(vvb_key.pubkey(), vvb_key.clone());

        WasmRegistry {
            inner,
            commitments: HashMap::new(),
            last_commitment: None,
            authority_key,
            sequencer_key,
            vvb_key,
            owner_keys,
            wallet_aliases: HashMap::new(),
            pubkey_aliases: HashMap::new(),
        }
    }

    #[wasm_bindgen]
    pub fn store_commitment(
        &mut self,
        records_json: &str,
        timestamp: u64,
        project_id: Option<String>,
    ) -> Result<(), JsValue> {
        let inputs: Vec<MrvInput> = serde_json::from_str(records_json)
            .map_err(|e| js_err(format!("Invalid records JSON: {e}")))?;

        let records: Vec<MRVRecord> = inputs
            .into_iter()
            .map(|r| MRVRecord {
                timestamp: r.timestamp,
                value: r.value,
                unit: r.unit,
                source: r.source,
            })
            .collect();

        let comm = mrv::commit(&records, timestamp);
        if let Some(pid) = &project_id {
            if !pid.is_empty() {
                self.commitments.insert(pid.clone(), comm.clone());
            }
        }
        self.last_commitment = Some(comm);
        Ok(())
    }

    #[wasm_bindgen]
    pub fn store_project_commitment(
        &mut self,
        project_id: &str,
        records_json: &str,
        timestamp: u64,
    ) -> Result<(), JsValue> {
        self.store_commitment(records_json, timestamp, Some(project_id.to_string()))
    }

    #[wasm_bindgen]
    pub fn mint(&mut self, poi_json: &str) -> Result<String, JsValue> {
        let input: PoiInput =
            serde_json::from_str(poi_json).map_err(|e| js_err(format!("Invalid PoI JSON: {e}")))?;

        if !input.poi_valid {
            return Err(js_err("PoI is marked invalid or not issued"));
        }

        let commitment = self
            .commitments
            .get(&input.project_id)
            .cloned()
            .or_else(|| self.last_commitment.clone())
            .ok_or_else(|| {
                js_err(format!(
                    "No MRV commitment found for project '{}'. Call store_commitment() first.",
                    input.project_id
                ))
            })?;

        let range = SerialRange::new(input.serial_start, input.serial_end).map_err(js_err)?;
        let range_sz = range.size().map_err(js_err)?;

        if input.cc_mint_amount != range_sz {
            return Err(js_err(format!(
                "cc_mint_amount ({}) must equal serial range size ({})",
                input.cc_mint_amount, range_sz
            )));
        }

        let (owner_pk, _) = self.resolve_owner(&input.owner);

        let mint_params = MintAttestationParams {
            chain_id: &self.inner.chain_id,
            project_id: &input.project_id,
            credit_id: &input.credit_id,
            range_start: input.serial_start,
            range_end: input.serial_end,
            cc_mint_amount: input.cc_mint_amount,
            merkle_root: &commitment.merkle_root,
            leaf_count: commitment.leaf_count,
            mrv_timestamp: commitment.timestamp,
            methodology_hash: &input.methodology_hash,
            jurisdiction: &input.jurisdiction,
            market_scope: "Vcm",
            valid_from: 0,
            valid_until: 9_999_999_999,
            initial_owner: &owner_pk,
        };
        let mint_msg = build_mint_preimage(&mint_params);
        let vvb_sig = self.vvb_key.sign(&mint_msg);

        let event = RegistryEvent::Mint {
            project_id: input.project_id.clone(),
            credit_id: input.credit_id.clone(),
            range_start: input.serial_start,
            range_end: input.serial_end,
            cc_mint_amount: input.cc_mint_amount,
            merkle_root: commitment.merkle_root,
            leaf_count: commitment.leaf_count,
            mrv_timestamp: commitment.timestamp,
            methodology_hash: input.methodology_hash,
            jurisdiction: input.jurisdiction,
            market_scope: "Vcm".to_string(),
            valid_from: 0,
            valid_until: 9_999_999_999,
            initial_owner: owner_pk,
            vvb: self.vvb_key.pubkey(),
            vvb_sig,
        };

        let batch = self.inner.mint(&event).map_err(js_err)?;

        let out = MintOutput {
            credit_id: batch.credit_id.clone(),
            project_id: batch.project_id.clone(),
            owner: self.owner_display_str(&batch.owner),
            original_start: batch.original_range.start,
            original_end: batch.original_range.end,
            total_credits: batch.original_range.size().map_err(js_err)?,
            poi_status: "USED".to_string(),
        };

        serde_json::to_string(&out).map_err(js_err)
    }

    #[wasm_bindgen]
    pub fn transfer(&mut self, credit_id: &str, new_owner: &str) -> Result<String, JsValue> {
        let batch = self
            .inner
            .credits
            .iter()
            .find(|b| b.credit_id == credit_id)
            .ok_or_else(|| js_err(format!("Credit not found: {credit_id}")))?
            .clone();

        let (new_pk, _) = self.resolve_owner(new_owner);
        let owner_kp = self.owner_keys.get(&batch.owner).cloned().ok_or_else(|| {
            js_err(format!(
                "No private key found for owner {}",
                batch.owner.to_hex()
            ))
        })?;

        let op_index = batch.op_index;
        let transfer_msg =
            build_transfer_preimage(&self.inner.chain_id, credit_id, op_index, &new_pk);
        let owner_sig = owner_kp.sign(&transfer_msg);

        let event = RegistryEvent::Transfer {
            credit_id: credit_id.to_string(),
            op_index,
            new_owner: new_pk,
            owner_sig,
        };

        self.inner.transfer(&event).map_err(js_err)?;
        self.batch_state(credit_id)
    }

    #[wasm_bindgen]
    pub fn burn(&mut self, burn_json: &str) -> Result<String, JsValue> {
        let input: BurnInput = serde_json::from_str(burn_json)
            .map_err(|e| js_err(format!("Invalid burn JSON: {e}")))?;

        let batch = self
            .inner
            .credits
            .iter()
            .find(|b| b.credit_id == input.credit_id)
            .ok_or_else(|| js_err(format!("Credit not found: {}", input.credit_id)))?
            .clone();

        let claim_type = match input.claim_type.as_str() {
            "CorporateNetZero" => ClaimType::CorporateNetZero,
            "Payg" => ClaimType::Payg,
            "Compliance" => ClaimType::Compliance,
            other => return Err(js_err(format!("Unknown claim type: {other}"))),
        };

        let owner_kp = self.owner_keys.get(&batch.owner).cloned().ok_or_else(|| {
            js_err(format!(
                "No private key found for owner {}",
                batch.owner.to_hex()
            ))
        })?;

        let op_index = batch.op_index;
        let burn_msg = build_burn_preimage(
            &self.inner.chain_id,
            &input.credit_id,
            op_index,
            input.burn_start,
            input.burn_end,
            &input.beneficiary,
            claim_type.as_str(),
        );
        let owner_sig = owner_kp.sign(&burn_msg);

        let event = RegistryEvent::Burn {
            credit_id: input.credit_id.clone(),
            op_index,
            range_start: input.burn_start,
            range_end: input.burn_end,
            beneficiary: input.beneficiary.clone(),
            claim_type,
            owner_sig,
        };

        let poo = self.inner.burn(&event).map_err(js_err)?;

        let claim_str = match poo.claim_type {
            ClaimType::CorporateNetZero => "CorporateNetZero",
            ClaimType::Payg => "Payg",
            ClaimType::Compliance => "Compliance",
        };

        let amounts_consistent = poo.amounts_are_consistent();
        let out = PooOutput {
            project_id: poo.project_id,
            credit_id: poo.credit_id,
            beneficiary: poo.beneficiary,
            claim_type: claim_str.to_string(),
            serial_start: poo.serialization_range.start,
            serial_end: poo.serialization_range.end,
            cc_amount: poo.cc_amount,
            amount_tco2e: poo.amount_tco2e,
            burn_tx_hash: poo.burn_tx_hash,
            status: "FINALIZED".to_string(),
            amounts_consistent,
        };

        serde_json::to_string(&out).map_err(js_err)
    }

    #[wasm_bindgen]
    pub fn batch_state(&self, credit_id: &str) -> Result<String, JsValue> {
        let batch = self
            .inner
            .credits
            .iter()
            .find(|b| b.credit_id == credit_id)
            .ok_or_else(|| js_err(format!("Credit not found: {credit_id}")))?;

        let mut slices = Vec::with_capacity(batch.slices.len());
        let mut active_total: u64 = 0;
        let mut retired_total: u64 = 0;

        for s in &batch.slices {
            let sz = s.range.size().map_err(js_err)?;
            if s.status == CreditStatus::Active {
                active_total = active_total
                    .checked_add(sz)
                    .ok_or_else(|| js_err("active_total overflow"))?;
            } else if s.status == CreditStatus::Retired {
                retired_total = retired_total
                    .checked_add(sz)
                    .ok_or_else(|| js_err("retired_total overflow"))?;
            }
            slices.push(SliceOutput {
                start: s.range.start,
                end: s.range.end,
                size: sz,
                status: match s.status {
                    CreditStatus::Active => "Active".to_string(),
                    CreditStatus::Retired => "Retired".to_string(),
                    CreditStatus::Expired => "Expired".to_string(),
                },
            });
        }

        let out = BatchStateOutput {
            credit_id: batch.credit_id.clone(),
            owner: self.owner_display_str(&batch.owner),
            original_start: batch.original_range.start,
            original_end: batch.original_range.end,
            slices,
            active_total,
            retired_total,
        };

        serde_json::to_string(&out).map_err(js_err)
    }

    #[wasm_bindgen]
    pub fn full_state(&self) -> Result<String, JsValue> {
        #[derive(Serialize)]
        struct FullState {
            credit_count: usize,
            burned_range_count: usize,
            credits: Vec<BatchStateOutput>,
        }

        let mut credits = Vec::with_capacity(self.inner.credits.len());
        for b in &self.inner.credits {
            let mut slices = Vec::with_capacity(b.slices.len());
            let mut active_total: u64 = 0;
            let mut retired_total: u64 = 0;

            for s in &b.slices {
                let sz = s.range.size().map_err(js_err)?;
                if s.status == CreditStatus::Active {
                    active_total = active_total
                        .checked_add(sz)
                        .ok_or_else(|| js_err("active_total overflow"))?;
                } else if s.status == CreditStatus::Retired {
                    retired_total = retired_total
                        .checked_add(sz)
                        .ok_or_else(|| js_err("retired_total overflow"))?;
                }
                slices.push(SliceOutput {
                    start: s.range.start,
                    end: s.range.end,
                    size: sz,
                    status: match s.status {
                        CreditStatus::Active => "Active".to_string(),
                        CreditStatus::Retired => "Retired".to_string(),
                        CreditStatus::Expired => "Expired".to_string(),
                    },
                });
            }

            credits.push(BatchStateOutput {
                credit_id: b.credit_id.clone(),
                owner: self.owner_display_str(&b.owner),
                original_start: b.original_range.start,
                original_end: b.original_range.end,
                slices,
                active_total,
                retired_total,
            });
        }

        let state = FullState {
            credit_count: self.inner.credits.len(),
            burned_range_count: self.inner.burned_ranges.len(),
            credits,
        };

        serde_json::to_string(&state).map_err(js_err)
    }

    #[wasm_bindgen]
    pub fn chain_id(&self) -> String {
        hex::encode(self.inner.chain_id)
    }

    #[wasm_bindgen]
    pub fn authority(&self) -> String {
        self.inner.authority.to_hex()
    }

    #[wasm_bindgen]
    pub fn sequencer(&self) -> String {
        self.inner.sequencer.to_hex()
    }

    /// Evaluates all protocol invariants (RFC-001 + RFC-005) and returns a JSON InvariantReport.
    #[wasm_bindgen]
    pub fn check_invariants(&self) -> Result<String, JsValue> {
        let report = self.inner.check_invariants();
        serde_json::to_string(&report).map_err(js_err)
    }

    /// Invariant 1: PoI is Mandatory for Minting.
    #[wasm_bindgen]
    pub fn check_invariant_1(&self) -> bool {
        self.inner.check_invariant_1()
    }

    /// Invariant 2: Supply Authorized Cap Limit & Conservation.
    #[wasm_bindgen]
    pub fn check_invariant_2(&self) -> bool {
        self.inner.check_invariant_2()
    }

    /// Invariant 3: Global Serialization Locking Uniqueness.
    #[wasm_bindgen]
    pub fn check_invariant_3(&self) -> bool {
        self.inner.check_invariant_3()
    }

    /// Invariant 4: Burn Irreversibility.
    #[wasm_bindgen]
    pub fn check_invariant_4(&self) -> bool {
        self.inner.check_invariant_4()
    }

    /// Invariant 5: PoO Uniqueness (Double-spending prevented).
    #[wasm_bindgen]
    pub fn check_invariant_5(&self) -> bool {
        self.inner.check_invariant_5()
    }

    /// Invariant 6: PoO Non-Transferability.
    #[wasm_bindgen]
    pub fn check_invariant_6(&self) -> bool {
        self.inner.check_invariant_6()
    }

    /// Invariant 7: PoI Single-use Consumed State.
    #[wasm_bindgen]
    pub fn check_invariant_7(&self) -> bool {
        self.inner.check_invariant_7()
    }

    /// Invariant A1: Cryptographic Authorization Validity.
    #[wasm_bindgen]
    pub fn check_invariant_a1(&self) -> bool {
        self.inner.check_invariant_a1()
    }

    /// Invariant A2: Operation Index Contiguity (Replay Prevention).
    #[wasm_bindgen]
    pub fn check_invariant_a2(&self) -> bool {
        self.inner.check_invariant_a2()
    }

    /// Invariant A3: Multi-Tenant Registry Domain Separation.
    #[wasm_bindgen]
    pub fn check_invariant_a3(&self) -> bool {
        self.inner.check_invariant_a3()
    }
}

impl Default for WasmRegistry {
    fn default() -> Self {
        Self::new()
    }
}

/// In-browser event log replayer (RFC-004 / Stage 1):
/// Parses `events.jsonl`, validates the cryptographic hash chain,
/// replays every state transition through pure `apply()`, and verifies all 7 invariants.
#[wasm_bindgen]
pub fn replay_event_log(events_jsonl: &str) -> Result<String, JsValue> {
    match grey_misnomer_core::event_log::replay_log_str(events_jsonl) {
        Ok(summary) => serde_json::to_string(&summary).map_err(js_err),
        Err(err) => Err(js_err(format!("Replay verification failed: {err}"))),
    }
}

/// In-browser checkpoint verifier (RFC-005 §3.7):
/// Verifies strict Ed25519 detached signature under the authorized sequencer public key.
#[wasm_bindgen]
pub fn verify_checkpoint(
    checkpoint_json: &str,
    sequencer_pubkey_hex: &str,
) -> Result<bool, JsValue> {
    let cp = grey_misnomer_core::checkpoint::Checkpoint::from_json(checkpoint_json)
        .map_err(|e| js_err(format!("Invalid checkpoint JSON: {e}")))?;
    let pk = PubKey::from_hex(sequencer_pubkey_hex)
        .map_err(|e| js_err(format!("Invalid sequencer public key: {e}")))?;
    cp.verify(&pk).map_err(js_err)?;
    Ok(true)
}

/// In-browser checkpoint equivocation detector (RFC-005 §3.7):
/// Parses a JSON array of checkpoints and verifies no two valid checkpoints claim the same size with different heads.
#[wasm_bindgen]
pub fn detect_equivocation_wasm(checkpoints_json: &str) -> Result<String, JsValue> {
    let checkpoints: Vec<grey_misnomer_core::checkpoint::Checkpoint> =
        serde_json::from_str(checkpoints_json)
            .map_err(|e| js_err(format!("Invalid checkpoints JSON: {e}")))?;
    match grey_misnomer_core::checkpoint::detect_equivocation(&checkpoints) {
        Some(proof) => serde_json::to_string(&proof).map_err(js_err),
        None => Ok("null".to_string()),
    }
}

// ── RFC-006: In-Browser Key Generation & Transaction Signing Bindings ───────────

#[derive(Serialize)]
pub struct KeypairResponse {
    pub pubkey: String,
    pub secret_key: String,
}

#[derive(Serialize)]
pub struct SignedIntentResult {
    pub event_json: String,
    pub signer_pubkey: String,
    pub signature: String,
    pub preimage_hex: String,
}

#[derive(Deserialize)]
struct TransferIntentInput {
    chain_id: String,
    credit_id: String,
    op_index: u64,
    new_owner: String,
}

#[derive(Deserialize)]
struct BurnIntentInput {
    chain_id: String,
    credit_id: String,
    op_index: u64,
    range_start: u64,
    range_end: u64,
    beneficiary: String,
    claim_type: String,
}

#[derive(Deserialize)]
struct MintIntentInput {
    chain_id: String,
    project_id: String,
    credit_id: String,
    range_start: u64,
    range_end: u64,
    cc_mint_amount: u64,
    merkle_root: String,
    leaf_count: u64,
    mrv_timestamp: u64,
    methodology_hash: String,
    jurisdiction: String,
    market_scope: String,
    valid_from: u64,
    valid_until: u64,
    initial_owner: String,
}

#[derive(Serialize)]
pub struct SimulationResult {
    pub valid: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub seq: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub entry_hash: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub canonical_line: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub active_credits: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retired_credits: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_op_index: Option<u64>,
}

/// Generates a cryptographically secure Ed25519 keypair in the browser using CSPRNG.
#[wasm_bindgen]
pub fn generate_keypair_wasm() -> Result<String, JsValue> {
    let mut seed = [0u8; 32];
    getrandom::getrandom(&mut seed).map_err(|e| js_err(format!("CSPRNG failure: {e}")))?;
    let kp = grey_misnomer_core::auth::Keypair::from_bytes(&seed);
    let res = KeypairResponse {
        pubkey: kp.pubkey().to_hex(),
        secret_key: kp.secret_hex(),
    };
    serde_json::to_string(&res).map_err(js_err)
}

/// Derives the 32-byte Ed25519 public key hex from a 32-byte secret key hex.
#[wasm_bindgen]
pub fn derive_pubkey_wasm(secret_key_hex: &str) -> Result<String, JsValue> {
    let kp = grey_misnomer_core::auth::Keypair::from_hex(secret_key_hex).map_err(js_err)?;
    Ok(kp.pubkey().to_hex())
}

/// Signs a transfer intent with an owner's secret key, producing a valid `RegistryEvent::Transfer`.
#[wasm_bindgen]
pub fn sign_transfer_intent_wasm(
    params_json: &str,
    secret_key_hex: &str,
) -> Result<String, JsValue> {
    let input: TransferIntentInput = serde_json::from_str(params_json)
        .map_err(|e| js_err(format!("Invalid params JSON: {e}")))?;
    let kp = grey_misnomer_core::auth::Keypair::from_hex(secret_key_hex).map_err(js_err)?;

    let mut chain_id = [0u8; 32];
    hex::decode_to_slice(&input.chain_id, &mut chain_id)
        .map_err(|e| js_err(format!("Invalid chain_id hex: {e}")))?;

    let new_owner = PubKey::from_hex(&input.new_owner).map_err(js_err)?;

    let preimage = grey_misnomer_core::auth::build_transfer_preimage(
        &chain_id,
        &input.credit_id,
        input.op_index,
        &new_owner,
    );
    let signature = kp.sign(&preimage);

    let event = RegistryEvent::Transfer {
        credit_id: input.credit_id,
        op_index: input.op_index,
        new_owner,
        owner_sig: signature,
    };

    let event_json = serde_json::to_string(&event).map_err(js_err)?;

    let res = SignedIntentResult {
        event_json,
        signer_pubkey: kp.pubkey().to_hex(),
        signature: signature.to_hex(),
        preimage_hex: hex::encode(&preimage),
    };
    serde_json::to_string(&res).map_err(js_err)
}

/// Signs a burn/retirement intent with an owner's secret key, producing a valid `RegistryEvent::Burn`.
#[wasm_bindgen]
pub fn sign_burn_intent_wasm(params_json: &str, secret_key_hex: &str) -> Result<String, JsValue> {
    let input: BurnIntentInput = serde_json::from_str(params_json)
        .map_err(|e| js_err(format!("Invalid params JSON: {e}")))?;
    let kp = grey_misnomer_core::auth::Keypair::from_hex(secret_key_hex).map_err(js_err)?;

    let mut chain_id = [0u8; 32];
    hex::decode_to_slice(&input.chain_id, &mut chain_id)
        .map_err(|e| js_err(format!("Invalid chain_id hex: {e}")))?;

    let claim_type = match input.claim_type.as_str() {
        "CorporateNetZero" | "corporate_net_zero" => {
            grey_misnomer_core::poo::ClaimType::CorporateNetZero
        }
        "Payg" | "payg" => grey_misnomer_core::poo::ClaimType::Payg,
        "Compliance" | "compliance" => grey_misnomer_core::poo::ClaimType::Compliance,
        other => {
            return Err(js_err(format!(
                "Invalid claim_type '{other}': must be 'CorporateNetZero', 'Payg', or 'Compliance'"
            )))
        }
    };

    let preimage = grey_misnomer_core::auth::build_burn_preimage(
        &chain_id,
        &input.credit_id,
        input.op_index,
        input.range_start,
        input.range_end,
        &input.beneficiary,
        claim_type.as_str(),
    );
    let signature = kp.sign(&preimage);

    let event = RegistryEvent::Burn {
        credit_id: input.credit_id,
        op_index: input.op_index,
        range_start: input.range_start,
        range_end: input.range_end,
        beneficiary: input.beneficiary,
        claim_type,
        owner_sig: signature,
    };

    let event_json = serde_json::to_string(&event).map_err(js_err)?;

    let res = SignedIntentResult {
        event_json,
        signer_pubkey: kp.pubkey().to_hex(),
        signature: signature.to_hex(),
        preimage_hex: hex::encode(&preimage),
    };
    serde_json::to_string(&res).map_err(js_err)
}

/// Signs a mint intent with a VVB secret key, producing a valid `RegistryEvent::Mint`.
#[wasm_bindgen]
pub fn sign_mint_intent_wasm(
    params_json: &str,
    vvb_secret_key_hex: &str,
) -> Result<String, JsValue> {
    let input: MintIntentInput = serde_json::from_str(params_json)
        .map_err(|e| js_err(format!("Invalid params JSON: {e}")))?;
    let vvb_kp = grey_misnomer_core::auth::Keypair::from_hex(vvb_secret_key_hex).map_err(js_err)?;

    let mut chain_id = [0u8; 32];
    hex::decode_to_slice(&input.chain_id, &mut chain_id)
        .map_err(|e| js_err(format!("Invalid chain_id hex: {e}")))?;

    let mut merkle_root = [0u8; 32];
    hex::decode_to_slice(&input.merkle_root, &mut merkle_root)
        .map_err(|e| js_err(format!("Invalid merkle_root hex: {e}")))?;

    let initial_owner = PubKey::from_hex(&input.initial_owner).map_err(js_err)?;

    let params = grey_misnomer_core::auth::MintAttestationParams {
        chain_id: &chain_id,
        project_id: &input.project_id,
        credit_id: &input.credit_id,
        range_start: input.range_start,
        range_end: input.range_end,
        cc_mint_amount: input.cc_mint_amount,
        merkle_root: &merkle_root,
        leaf_count: input.leaf_count,
        mrv_timestamp: input.mrv_timestamp,
        methodology_hash: &input.methodology_hash,
        jurisdiction: &input.jurisdiction,
        market_scope: &input.market_scope,
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        initial_owner: &initial_owner,
    };

    let preimage = grey_misnomer_core::auth::build_mint_preimage(&params);
    let signature = vvb_kp.sign(&preimage);

    let event = RegistryEvent::Mint {
        project_id: input.project_id,
        credit_id: input.credit_id,
        range_start: input.range_start,
        range_end: input.range_end,
        cc_mint_amount: input.cc_mint_amount,
        merkle_root,
        leaf_count: input.leaf_count,
        mrv_timestamp: input.mrv_timestamp,
        methodology_hash: input.methodology_hash,
        jurisdiction: input.jurisdiction,
        market_scope: input.market_scope,
        valid_from: input.valid_from,
        valid_until: input.valid_until,
        initial_owner,
        vvb: vvb_kp.pubkey(),
        vvb_sig: signature,
    };

    let event_json = serde_json::to_string(&event).map_err(js_err)?;

    let res = SignedIntentResult {
        event_json,
        signer_pubkey: vvb_kp.pubkey().to_hex(),
        signature: signature.to_hex(),
        preimage_hex: hex::encode(&preimage),
    };
    serde_json::to_string(&res).map_err(js_err)
}

/// Simulates applying a proposed event against the current replayed event log.
/// Returns whether the event is valid, the projected canonical line, and new supply metrics.
#[wasm_bindgen]
pub fn simulate_apply_wasm(events_jsonl: &str, event_json: &str) -> Result<String, JsValue> {
    // 1. Replay current event log
    let summary = match grey_misnomer_core::event_log::replay_log_str(events_jsonl) {
        Ok(s) => s,
        Err(e) => {
            let res = SimulationResult {
                valid: false,
                error: Some(format!("Existing log failed verification: {e}")),
                seq: None,
                prev_hash: None,
                entry_hash: None,
                canonical_line: None,
                active_credits: None,
                retired_credits: None,
                next_op_index: None,
            };
            return serde_json::to_string(&res).map_err(js_err);
        }
    };

    // 2. Parse event JSON
    let event: RegistryEvent = match serde_json::from_str(event_json) {
        Ok(ev) => ev,
        Err(e) => {
            let res = SimulationResult {
                valid: false,
                error: Some(format!("Invalid event JSON: {e}")),
                seq: None,
                prev_hash: None,
                entry_hash: None,
                canonical_line: None,
                active_credits: None,
                retired_credits: None,
                next_op_index: None,
            };
            return serde_json::to_string(&res).map_err(js_err);
        }
    };

    // 3. Dry-run apply()
    let new_state = match grey_misnomer_core::registry::apply(&summary.state, &event) {
        Ok(st) => st,
        Err(err) => {
            let res = SimulationResult {
                valid: false,
                error: Some(err.to_string()),
                seq: None,
                prev_hash: None,
                entry_hash: None,
                canonical_line: None,
                active_credits: None,
                retired_credits: None,
                next_op_index: None,
            };
            return serde_json::to_string(&res).map_err(js_err);
        }
    };

    // 4. Verify invariants
    let report = new_state.check_invariants();
    if !report.all_passed {
        let res = SimulationResult {
            valid: false,
            error: Some("Simulated event violated registry invariants".to_string()),
            seq: None,
            prev_hash: None,
            entry_hash: None,
            canonical_line: None,
            active_credits: None,
            retired_credits: None,
            next_op_index: None,
        };
        return serde_json::to_string(&res).map_err(js_err);
    }

    // 5. Build canonical line preview
    let seq = summary.events_count;
    let prev_hash = summary.final_hash;
    let entry = match grey_misnomer_core::event_log::EventEntry::new(seq, prev_hash.clone(), event)
    {
        Ok(e) => e,
        Err(err) => {
            let res = SimulationResult {
                valid: false,
                error: Some(format!("Failed to construct entry: {err}")),
                seq: None,
                prev_hash: None,
                entry_hash: None,
                canonical_line: None,
                active_credits: None,
                retired_credits: None,
                next_op_index: None,
            };
            return serde_json::to_string(&res).map_err(js_err);
        }
    };

    let canonical_line = grey_misnomer_core::event_log::render_canonical_line(&entry);
    let entry_hash = entry.hash.clone();

    // 6. Calculate new supply & next_op_index for affected batch
    let mut active: u64 = 0;
    let mut retired: u64 = 0;
    for b in &new_state.credits {
        for s in &b.slices {
            if let Ok(sz) = s.range.size() {
                match s.status {
                    grey_misnomer_core::credit::CreditStatus::Active => {
                        active = active.saturating_add(sz)
                    }
                    grey_misnomer_core::credit::CreditStatus::Retired => {
                        retired = retired.saturating_add(sz)
                    }
                    grey_misnomer_core::credit::CreditStatus::Expired => {}
                }
            }
        }
    }

    let next_op_index = match &entry.event {
        RegistryEvent::Transfer { credit_id, .. } | RegistryEvent::Burn { credit_id, .. } => {
            new_state
                .credits
                .iter()
                .find(|b| &b.credit_id == credit_id)
                .map(|b| b.op_index)
        }
        RegistryEvent::Mint { credit_id, .. } => new_state
            .credits
            .iter()
            .find(|b| &b.credit_id == credit_id)
            .map(|b| b.op_index),
        _ => None,
    };

    let res = SimulationResult {
        valid: true,
        error: None,
        seq: Some(seq),
        prev_hash: Some(prev_hash),
        entry_hash: Some(entry_hash),
        canonical_line: Some(canonical_line),
        active_credits: Some(active),
        retired_credits: Some(retired),
        next_op_index,
    };

    serde_json::to_string(&res).map_err(js_err)
}

/// Verify an OpenTimestamps `.ots` binary proof against target bytes and return JSON metadata
/// (`OtsProofReport`: `attested_sha256`, `actual_sha256`, `digest_matches`, `bitcoin_blocks`, `pending_calendars`).
#[wasm_bindgen]
pub fn verify_ots_wasm(ots_bytes: &[u8], target_bytes: &[u8]) -> Result<String, JsValue> {
    let report = grey_misnomer_core::ots::parse_ots_proof(ots_bytes, target_bytes)
        .map_err(|e| js_err(format!("OTS parse error: {e}")))?;
    serde_json::to_string(&report).map_err(js_err)
}

// ── RFC-009 (Stage 4.9): v2 UCO Signing & 3-Root SPV / C2SP Verification ────

fn parse_u64_decimal_str(raw: &str, field: &str, max_val: u64) -> Result<u64, String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() || !trimmed.bytes().all(|b| b.is_ascii_digit()) {
        return Err(format!(
            "Field '{field}' must be an unsigned base-10 integer string, got '{raw}'"
        ));
    }
    let val = trimmed
        .parse::<u64>()
        .map_err(|e| format!("Field '{field}' overflows u64: {e}"))?;
    if val > max_val {
        return Err(format!(
            "Field '{field}' ({val}) exceeds maximum allowed ({max_val})"
        ));
    }
    Ok(val)
}

fn parse_hex32_str(raw: &str, field: &str) -> Result<[u8; 32], JsValue> {
    let trimmed = raw.trim();
    let mut out = [0u8; 32];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|e| js_err(format!("Invalid 32-byte hex for '{field}': {e}")))?;
    Ok(out)
}

fn parse_hex64_str(raw: &str, field: &str) -> Result<[u8; 64], JsValue> {
    let trimmed = raw.trim();
    let mut out = [0u8; 64];
    hex::decode_to_slice(trimmed, &mut out)
        .map_err(|e| js_err(format!("Invalid 64-byte hex for '{field}': {e}")))?;
    Ok(out)
}

fn parse_outpoint_str(raw: &str) -> Result<grey_misnomer_core::uco::OutPoint, JsValue> {
    raw.trim()
        .parse::<grey_misnomer_core::uco::OutPoint>()
        .map_err(|_| {
            js_err(format!(
                "Invalid OutPoint '{raw}' (expected <64-hex>:<vout>)"
            ))
        })
}

#[derive(Deserialize)]
struct UcoMintV2Input {
    chain_id: String,
    project_id: String,
    batch_id: String,
    vintage_year: u16,
    micro_units: String,
    initial_owner: String,
    methodology_hash: String,
    mrv_data_root: String,
    #[serde(default)]
    mrv_blob_mirrors: Vec<String>,
    #[serde(default = "default_zero_str")]
    challenge_window_epochs: String,
}

fn default_zero_str() -> String {
    "0".to_string()
}

#[derive(Deserialize)]
struct UcoTransferOutputV2Input {
    owner: String,
    start_micro_unit: String,
    end_micro_unit: String,
    micro_units: String,
    #[serde(default)]
    locked_escrow_program: Option<String>,
}

#[derive(Deserialize)]
struct UcoRangeV2Input {
    start_micro_unit: String,
    end_micro_unit: String,
}

#[derive(Deserialize)]
struct UcoSplitTransferV2Input {
    chain_id: String,
    inputs: Vec<String>,
    input_op_indices: Vec<String>,
    outputs: Vec<UcoTransferOutputV2Input>,
    #[serde(default)]
    input_range: Option<UcoRangeV2Input>,
}

#[derive(Deserialize)]
struct UcoBurnV2Input {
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

#[derive(Serialize)]
struct SignedUcoTxV2Result {
    tx_json: String,
    txid: String,
    signers: Vec<String>,
}

/// Signs a v2 `UcoTransaction::Mint` in client-side WebAssembly using decimal-string `u64` amounts.
#[wasm_bindgen]
pub fn sign_uco_mint_v2_wasm(params_json: &str, vvb_secret_hex: &str) -> Result<String, JsValue> {
    use grey_misnomer_core::uco::MAX_UCO_MICRO_UNITS;
    use grey_misnomer_core::uco_engine::{UcoMintTx, UcoTransaction};

    let input: UcoMintV2Input = serde_json::from_str(params_json)
        .map_err(|e| js_err(format!("Invalid UCO Mint JSON: {e}")))?;
    let chain_id = parse_hex32_str(&input.chain_id, "chain_id")?;
    let methodology_hash = parse_hex32_str(&input.methodology_hash, "methodology_hash")?;
    let mrv_data_root = parse_hex32_str(&input.mrv_data_root, "mrv_data_root")?;
    let initial_owner = PubKey::from_hex(input.initial_owner.trim()).map_err(js_err)?;
    let micro_units = parse_u64_decimal_str(&input.micro_units, "micro_units", MAX_UCO_MICRO_UNITS)
        .map_err(js_err)?;
    if micro_units == 0 {
        return Err(js_err("micro_units must be greater than 0"));
    }
    let challenge_window_epochs = parse_u64_decimal_str(
        &input.challenge_window_epochs,
        "challenge_window_epochs",
        u64::MAX,
    )
    .map_err(js_err)?;

    let vvb_kp = Keypair::from_hex(vvb_secret_hex.trim()).map_err(js_err)?;
    let mut tx = UcoMintTx {
        project_id: input.project_id,
        batch_id: input.batch_id,
        vintage_year: input.vintage_year,
        micro_units,
        initial_owner,
        methodology_hash,
        mrv_data_root,
        mrv_blob_mirrors: input.mrv_blob_mirrors,
        challenge_window_epochs,
        vvb_signatures: Vec::new(),
    };
    let preimage = tx.signing_preimage(&chain_id);
    let sig = vvb_kp.sign(&preimage);
    tx.vvb_signatures.push((vvb_kp.pubkey(), sig));
    let txid = tx.txid(&chain_id);
    let tx_json = serde_json::to_string(&UcoTransaction::Mint(tx)).map_err(js_err)?;

    serde_json::to_string(&SignedUcoTxV2Result {
        tx_json,
        txid: hex::encode(txid),
        signers: vec![vvb_kp.pubkey().to_hex()],
    })
    .map_err(js_err)
}

/// Signs a v2 `UcoTransaction::SplitTransfer` in client-side WebAssembly with strict
/// decimal-string `u64` safety and serial interval partition validation.
#[wasm_bindgen]
pub fn sign_uco_split_transfer_v2_wasm(
    params_json: &str,
    owner_secret_keys_json: &str,
) -> Result<String, JsValue> {
    use grey_misnomer_core::uco::{MAX_TX_OUTPUTS, MAX_UCO_MICRO_UNITS};
    use grey_misnomer_core::uco_engine::{
        UcoSplitTransferTx, UcoTransaction, UcoTransferOutputSpec,
    };

    let input: UcoSplitTransferV2Input = serde_json::from_str(params_json)
        .map_err(|e| js_err(format!("Invalid UCO SplitTransfer JSON: {e}")))?;
    let owner_secrets: Vec<String> = serde_json::from_str(owner_secret_keys_json)
        .map_err(|e| js_err(format!("Invalid owner_secret_keys_json array: {e}")))?;

    let chain_id = parse_hex32_str(&input.chain_id, "chain_id")?;
    if input.inputs.is_empty() {
        return Err(js_err("SplitTransfer requires at least one input OutPoint"));
    }
    if input.inputs.len() != owner_secrets.len() {
        return Err(js_err(format!(
            "Expected {} owner secret keys for {} inputs, got {}",
            input.inputs.len(),
            input.inputs.len(),
            owner_secrets.len()
        )));
    }
    if input.inputs.len() != input.input_op_indices.len() {
        return Err(js_err(
            "inputs and input_op_indices arrays must have identical length",
        ));
    }
    if input.outputs.is_empty() || input.outputs.len() > MAX_TX_OUTPUTS {
        return Err(js_err(format!(
            "Output count {} must be between 1 and {MAX_TX_OUTPUTS}",
            input.outputs.len()
        )));
    }

    let mut inputs = Vec::with_capacity(input.inputs.len());
    for raw_op in &input.inputs {
        inputs.push(parse_outpoint_str(raw_op)?);
    }

    let mut input_op_indices = Vec::with_capacity(input.input_op_indices.len());
    for raw_idx in &input.input_op_indices {
        input_op_indices
            .push(parse_u64_decimal_str(raw_idx, "input_op_index", u64::MAX).map_err(js_err)?);
    }

    let mut outputs = Vec::with_capacity(input.outputs.len());
    let mut intervals: Vec<(u64, u64)> = Vec::with_capacity(input.outputs.len());
    for (idx, o) in input.outputs.iter().enumerate() {
        let owner = PubKey::from_hex(o.owner.trim()).map_err(js_err)?;
        let start = parse_u64_decimal_str(
            &o.start_micro_unit,
            &format!("outputs[{idx}].start_micro_unit"),
            MAX_UCO_MICRO_UNITS,
        )
        .map_err(js_err)?;
        let end = parse_u64_decimal_str(
            &o.end_micro_unit,
            &format!("outputs[{idx}].end_micro_unit"),
            MAX_UCO_MICRO_UNITS,
        )
        .map_err(js_err)?;
        let micro_units = parse_u64_decimal_str(
            &o.micro_units,
            &format!("outputs[{idx}].micro_units"),
            MAX_UCO_MICRO_UNITS,
        )
        .map_err(js_err)?;
        if start >= end || micro_units == 0 || (end - start) != micro_units {
            return Err(js_err(format!(
                "Invalid serial interval [{start}, {end}) with micro_units={micro_units} on output {idx}"
            )));
        }
        intervals.push((start, end));
        outputs.push(UcoTransferOutputSpec {
            owner,
            start_micro_unit: start,
            end_micro_unit: end,
            micro_units,
            locked_escrow_program: o.locked_escrow_program.clone(),
        });
    }

    // Check pairwise disjointness of output intervals
    let mut sorted = intervals;
    sorted.sort_unstable();
    for pair in sorted.windows(2) {
        if pair[0].1 > pair[1].0 {
            return Err(js_err(format!(
                "Overlapping output serial intervals: [{}, {}) and [{}, {})",
                pair[0].0, pair[0].1, pair[1].0, pair[1].1
            )));
        }
    }

    // When caller supplies the single input's serial interval, verify exact contiguous partition
    if let Some(ref ir) = input.input_range {
        if inputs.len() == 1 {
            let expected_start = parse_u64_decimal_str(
                &ir.start_micro_unit,
                "input_range.start_micro_unit",
                MAX_UCO_MICRO_UNITS,
            )
            .map_err(js_err)?;
            let expected_end = parse_u64_decimal_str(
                &ir.end_micro_unit,
                "input_range.end_micro_unit",
                MAX_UCO_MICRO_UNITS,
            )
            .map_err(js_err)?;
            if sorted.first().map(|x| x.0) != Some(expected_start)
                || sorted.last().map(|x| x.1) != Some(expected_end)
            {
                return Err(js_err(format!(
                    "Outputs must cover exact input interval [{expected_start}, {expected_end})"
                )));
            }
            for pair in sorted.windows(2) {
                if pair[0].1 != pair[1].0 {
                    return Err(js_err(format!(
                        "Gap in output serial partition between {} and {}",
                        pair[0].1, pair[1].0
                    )));
                }
            }
        }
    }

    let mut tx = UcoSplitTransferTx {
        inputs,
        outputs,
        input_signatures: Vec::with_capacity(owner_secrets.len()),
    };
    let preimage = tx.signing_preimage(&chain_id, &input_op_indices);
    let mut signers = Vec::with_capacity(owner_secrets.len());
    for sk_hex in &owner_secrets {
        let kp = Keypair::from_hex(sk_hex.trim()).map_err(js_err)?;
        tx.input_signatures.push(kp.sign(&preimage));
        signers.push(kp.pubkey().to_hex());
    }

    let txid = tx.txid(&chain_id, &input_op_indices);
    let tx_json = serde_json::to_string(&UcoTransaction::SplitTransfer(tx)).map_err(js_err)?;

    serde_json::to_string(&SignedUcoTxV2Result {
        tx_json,
        txid: hex::encode(txid),
        signers,
    })
    .map_err(js_err)
}

/// Signs a v2 `UcoTransaction::Burn` (Proof-of-Offset retirement) in client-side WebAssembly.
#[wasm_bindgen]
pub fn sign_uco_burn_v2_wasm(params_json: &str, owner_secret_hex: &str) -> Result<String, JsValue> {
    use grey_misnomer_core::uco::{PoOClaimType, MAX_UCO_MICRO_UNITS};
    use grey_misnomer_core::uco_engine::{UcoBurnTx, UcoTransaction};

    let input: UcoBurnV2Input = serde_json::from_str(params_json)
        .map_err(|e| js_err(format!("Invalid UCO Burn JSON: {e}")))?;
    let chain_id = parse_hex32_str(&input.chain_id, "chain_id")?;
    let outpoint = parse_outpoint_str(&input.input)?;
    let op_index = parse_u64_decimal_str(&input.op_index, "op_index", u64::MAX).map_err(js_err)?;
    let start = parse_u64_decimal_str(
        &input.start_micro_unit,
        "start_micro_unit",
        MAX_UCO_MICRO_UNITS,
    )
    .map_err(js_err)?;
    let end = parse_u64_decimal_str(&input.end_micro_unit, "end_micro_unit", MAX_UCO_MICRO_UNITS)
        .map_err(js_err)?;
    let micro_units = parse_u64_decimal_str(&input.micro_units, "micro_units", MAX_UCO_MICRO_UNITS)
        .map_err(js_err)?;
    if start >= end || micro_units == 0 || (end - start) != micro_units {
        return Err(js_err(format!(
            "Invalid burn serial interval [{start}, {end}) with micro_units={micro_units}"
        )));
    }
    if input.beneficiary.trim().is_empty() {
        return Err(js_err("beneficiary must not be empty"));
    }

    let claim_type = match input.claim_type.trim() {
        "Voluntary" | "voluntary" => PoOClaimType::Voluntary,
        "Compliance" | "compliance" => PoOClaimType::Compliance,
        "NetZero" | "net_zero" | "CorporateNetZero" => PoOClaimType::NetZero,
        "Cancellation" | "cancellation" => PoOClaimType::Cancellation,
        other => {
            return Err(js_err(format!(
                "Invalid claim_type '{other}': expected Voluntary, Compliance, NetZero, or Cancellation"
            )))
        }
    };

    let change_owner = match input.change_owner {
        Some(ref s) if !s.trim().is_empty() => Some(PubKey::from_hex(s.trim()).map_err(js_err)?),
        _ => None,
    };

    let kp = Keypair::from_hex(owner_secret_hex.trim()).map_err(js_err)?;
    let mut tx = UcoBurnTx {
        input: outpoint,
        start_micro_unit: start,
        end_micro_unit: end,
        micro_units,
        beneficiary: input.beneficiary.trim().to_string(),
        claim_type,
        owner_sig: grey_misnomer_core::auth::Signature::from_bytes([0u8; 64]),
        change_owner,
    };
    let preimage = tx.signing_preimage(&chain_id, op_index);
    tx.owner_sig = kp.sign(&preimage);
    let txid = tx.txid(&chain_id, op_index);
    let tx_json = serde_json::to_string(&UcoTransaction::Burn(tx)).map_err(js_err)?;

    serde_json::to_string(&SignedUcoTxV2Result {
        tx_json,
        txid: hex::encode(txid),
        signers: vec![kp.pubkey().to_hex()],
    })
    .map_err(js_err)
}

fn decode_checkpoint_header_v2_input(
    input: &str,
) -> Result<
    (
        grey_misnomer_core::header::CheckpointHeaderV2,
        Option<String>,
        Option<String>,
    ),
    JsValue,
> {
    use grey_misnomer_core::header::CheckpointHeaderV2;

    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(js_err("Empty checkpoint header input"));
    }

    // 1. JSON format (checkpoints/<N>.json)
    if trimmed.starts_with('{') {
        let val: serde_json::Value = serde_json::from_str(trimmed)
            .map_err(|e| js_err(format!("Invalid checkpoint JSON: {e}")))?;
        let embedded_pk = val
            .get("sequencer_pubkey")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let embedded_sig = val
            .get("sequencer_sig")
            .and_then(|v| v.as_str())
            .map(|s| s.to_string());
        let header_hex = val
            .get("header_v2_hex")
            .and_then(|v| v.as_str())
            .ok_or_else(|| js_err("Checkpoint JSON missing 'header_v2_hex' field"))?;
        let raw = hex::decode(header_hex.trim())
            .map_err(|e| js_err(format!("Invalid header_v2_hex: {e}")))?;
        let arr: &[u8; CheckpointHeaderV2::BYTE_SIZE] = raw
            .as_slice()
            .try_into()
            .map_err(|_| js_err("header_v2_hex must decode to exactly 178 bytes"))?;
        let header = CheckpointHeaderV2::from_canonical_bytes(arr).map_err(js_err)?;
        return Ok((header, embedded_pk, embedded_sig));
    }

    // 2. Canonical 4-line note text (`greymisnomer/v2\n<tree_size>\n<events_root>\n<header_hex>`)
    if trimmed.lines().count() >= 4 {
        let hex_line = trimmed
            .lines()
            .nth(3)
            .ok_or_else(|| js_err("Missing line 4 header hex in checkpoint note"))?
            .trim();
        let raw = hex::decode(hex_line)
            .map_err(|e| js_err(format!("Invalid line 4 header hex in checkpoint note: {e}")))?;
        let arr: &[u8; CheckpointHeaderV2::BYTE_SIZE] = raw
            .as_slice()
            .try_into()
            .map_err(|_| js_err("Line 4 header must decode to exactly 178 bytes"))?;
        let header = CheckpointHeaderV2::from_canonical_bytes(arr).map_err(js_err)?;
        return Ok((header, None, None));
    }

    // 3. Raw 178-byte hex string
    let raw = hex::decode(trimmed).map_err(|e| {
        js_err(format!(
            "Input is neither JSON, 4-line note, nor valid hex: {e}"
        ))
    })?;
    let arr: &[u8; CheckpointHeaderV2::BYTE_SIZE] = raw
        .as_slice()
        .try_into()
        .map_err(|_| js_err("Raw CheckpointHeaderV2 must be exactly 178 bytes (356 hex chars)"))?;
    let header = CheckpointHeaderV2::from_canonical_bytes(arr).map_err(js_err)?;
    Ok((header, None, None))
}

/// Parses and optionally signature-verifies a 178-byte 3-root `CheckpointHeaderV2`
/// supplied as a 4-line note, `checkpoints/<N>.json`, or raw hex.
#[wasm_bindgen]
pub fn verify_checkpoint_header_v2_wasm(
    header_json_or_note: &str,
    sequencer_pubkey_hex: &str,
    sequencer_sig_hex: &str,
) -> Result<String, JsValue> {
    let (header, embedded_pk, embedded_sig) =
        decode_checkpoint_header_v2_input(header_json_or_note)?;
    let pk_str = if !sequencer_pubkey_hex.trim().is_empty() {
        Some(sequencer_pubkey_hex.trim().to_string())
    } else {
        embedded_pk
    };
    let sig_str = if !sequencer_sig_hex.trim().is_empty() {
        Some(sequencer_sig_hex.trim().to_string())
    } else {
        embedded_sig
    };

    let (valid, sig_verified, sig_error) = match (pk_str, sig_str) {
        (Some(pk_h), Some(sig_h)) => {
            let pk = PubKey::from_hex(&pk_h).map_err(js_err)?;
            let sig_bytes = parse_hex64_str(&sig_h, "sequencer_sig_hex")?;
            let sig = grey_misnomer_core::auth::Signature::from_bytes(sig_bytes);
            match header.verify_sequencer_sig(&pk, &sig) {
                Ok(()) => (true, true, None),
                Err(e) => (false, true, Some(e.to_string())),
            }
        }
        _ => (true, false, None),
    };

    let out = serde_json::json!({
        "valid": valid,
        "sig_verified": sig_verified,
        "sig_error": sig_error,
        "version": header.version,
        "byte_size": grey_misnomer_core::header::CheckpointHeaderV2::BYTE_SIZE,
        "chain_id": hex::encode(header.chain_id),
        "tree_size": header.tree_size.to_string(),
        "timestamp_ns": header.timestamp_ns.to_string(),
        "events_root": hex::encode(header.events_root),
        "uco_state_root": hex::encode(header.uco_state_root),
        "poo_archive_root": hex::encode(header.poo_archive_root),
        "active_validators_hash": hex::encode(header.active_validators_hash),
    });
    serde_json::to_string(&out).map_err(js_err)
}

/// Verifies an O(log M) `UcoUnspentSpvProof` against `expected_uco_state_root_hex`.
#[wasm_bindgen]
pub fn verify_uco_unspent_spv_wasm(
    proof_json: &str,
    expected_uco_state_root_hex: &str,
) -> Result<String, JsValue> {
    let proof: grey_misnomer_core::spv::UcoUnspentSpvProof = serde_json::from_str(proof_json)
        .map_err(|e| js_err(format!("Invalid UcoUnspentSpvProof JSON: {e}")))?;
    let expected_root = parse_hex32_str(expected_uco_state_root_hex, "expected_uco_state_root")?;
    let valid = proof.verify(&expected_root);

    let out = serde_json::json!({
        "valid": valid,
        "outpoint": proof.uco.outpoint.to_string(),
        "project_id": proof.uco.project_id,
        "batch_id": proof.uco.batch_id,
        "vintage_year": proof.uco.vintage_year,
        "owner": proof.uco.owner.to_hex(),
        "micro_units": proof.uco.micro_units.to_string(),
        "start_micro_unit": proof.uco.start_micro_unit.to_string(),
        "end_micro_unit": proof.uco.end_micro_unit.to_string(),
        "op_index": proof.uco.op_index.to_string(),
        "challenge_until_epoch": proof.uco.challenge_until_epoch.to_string(),
    });
    serde_json::to_string(&out).map_err(js_err)
}

/// Verifies an O(log R) `PooRetirementSpvProof` against `expected_poo_archive_root_hex`.
#[wasm_bindgen]
pub fn verify_poo_spv_wasm(
    proof_json: &str,
    expected_poo_archive_root_hex: &str,
) -> Result<String, JsValue> {
    let proof: grey_misnomer_core::spv::PooRetirementSpvProof = serde_json::from_str(proof_json)
        .map_err(|e| js_err(format!("Invalid PooRetirementSpvProof JSON: {e}")))?;
    let expected_root =
        parse_hex32_str(expected_poo_archive_root_hex, "expected_poo_archive_root")?;
    let valid = proof.verify(&expected_root);

    let out = serde_json::json!({
        "valid": valid,
        "consumed_outpoint": proof.poo.consumed_outpoint.to_string(),
        "project_id": proof.poo.project_id,
        "batch_id": proof.poo.batch_id,
        "vintage_year": proof.poo.vintage_year,
        "beneficiary": proof.poo.beneficiary,
        "claim_type": proof.poo.claim_type.to_string(),
        "retirement_epoch": proof.poo.retirement_epoch.to_string(),
        "micro_units": proof.poo.micro_units.to_string(),
        "start_micro_unit": proof.poo.start_micro_unit.to_string(),
        "end_micro_unit": proof.poo.end_micro_unit.to_string(),
    });
    serde_json::to_string(&out).map_err(js_err)
}

/// Verifies a C2SP `tlog-cosignature` k-of-n witness quorum over a checkpoint note.
#[wasm_bindgen]
pub fn verify_c2sp_cosig_wasm(
    checkpoint_note_text: &str,
    cosig_lines_json: &str,
    witness_pubkeys_json: &str,
    quorum_k: usize,
) -> Result<String, JsValue> {
    use grey_misnomer_core::witness::{verify_witness_quorum, Cosignature};
    use std::collections::BTreeMap;

    // Extract signing body lines and any embedded cosignature lines
    let mut signing_lines = Vec::new();
    let mut cosigs = Vec::new();
    let mut in_sigs = false;
    for line in checkpoint_note_text.lines() {
        let t = line.trim();
        if t.is_empty() {
            in_sigs = true;
            continue;
        }
        if t.starts_with('—') || t.starts_with("--") {
            in_sigs = true;
            if let Ok(c) = Cosignature::parse_note_line(t) {
                cosigs.push(c);
            }
        } else if !in_sigs {
            signing_lines.push(t);
        }
    }
    let signing_text = format!("{}\n", signing_lines.join("\n"));

    let extra_lines: Vec<String> = if cosig_lines_json.trim().is_empty() {
        Vec::new()
    } else {
        serde_json::from_str(cosig_lines_json)
            .map_err(|e| js_err(format!("Invalid cosig_lines_json: {e}")))?
    };
    for line in &extra_lines {
        if let Ok(c) = Cosignature::parse_note_line(line) {
            cosigs.push(c);
        }
    }

    let raw_witnesses: BTreeMap<String, String> = serde_json::from_str(witness_pubkeys_json)
        .map_err(|e| js_err(format!("Invalid witness_pubkeys_json: {e}")))?;
    let mut witness_keys = BTreeMap::new();
    for (name, hex_pk) in raw_witnesses {
        witness_keys.insert(name, PubKey::from_hex(hex_pk.trim()).map_err(js_err)?);
    }

    let verify_res = verify_witness_quorum(&signing_text, &cosigs, &witness_keys, quorum_k);
    let mut valid_names = std::collections::BTreeSet::new();
    for c in &cosigs {
        if let Some(pk) = witness_keys.get(&c.witness_name) {
            if c.key_id == grey_misnomer_core::witness::compute_key_id(pk) {
                let preimage = grey_misnomer_core::witness::build_cosignature_preimage(
                    &signing_text,
                    c.timestamp,
                );
                if pk.verify_strict(&preimage, &c.signature).is_ok() {
                    valid_names.insert(c.witness_name.clone());
                }
            }
        }
    }

    let out = serde_json::json!({
        "valid": verify_res.is_ok(),
        "verified_count": valid_names.len(),
        "threshold": quorum_k,
        "error": verify_res.err().map(|e| e.to_string()),
    });
    serde_json::to_string(&out).map_err(js_err)
}

const MAX_QR_BUNDLE_BYTES: usize = 2048;
const MAX_QR_COSIGS: usize = 5;

#[derive(Deserialize)]
struct QrPooBundleWasm {
    v: u16,
    chain_id: String,
    height: String,
    header_v2_hex: String,
    sequencer_sig_hex: String,
    c2sp_cosigs: Vec<String>,
    poo_spv_proof: grey_misnomer_core::spv::PooRetirementSpvProof,
    #[serde(default)]
    ots_hex: Option<String>,
}

fn verify_qr_poo_bundle_inner(
    bundle_json: &str,
    pinned_sequencer_pub_hex: &str,
    pinned_witness_pubkeys_json: &str,
    quorum_k: usize,
) -> Result<String, String> {
    use grey_misnomer_core::auth::Signature;
    use grey_misnomer_core::header::CheckpointHeaderV2;
    use grey_misnomer_core::ots::verify_ots_bytes;
    use grey_misnomer_core::witness::{
        build_cosignature_preimage, compute_key_id, verify_witness_quorum, Cosignature,
    };
    use std::collections::{BTreeMap, BTreeSet};

    let payload_bytes = bundle_json.len();
    if payload_bytes > MAX_QR_BUNDLE_BYTES {
        return Err(format!(
            "QR bundle is {payload_bytes} bytes (limit {MAX_QR_BUNDLE_BYTES} bytes)"
        ));
    }

    let bundle: QrPooBundleWasm =
        serde_json::from_str(bundle_json).map_err(|e| format!("Invalid QR PoO JSON: {e}"))?;
    if bundle.v != 2 {
        return Err(format!(
            "Unsupported QR PoO version {} (expected 2)",
            bundle.v
        ));
    }
    if bundle.c2sp_cosigs.len() > MAX_QR_COSIGS {
        return Err(format!(
            "QR bundle carries {} cosigs (limit {MAX_QR_COSIGS})",
            bundle.c2sp_cosigs.len()
        ));
    }

    let header_bytes = hex::decode(bundle.header_v2_hex.trim())
        .map_err(|e| format!("Invalid header_v2_hex: {e}"))?;
    let header_arr: &[u8; CheckpointHeaderV2::BYTE_SIZE] = header_bytes
        .as_slice()
        .try_into()
        .map_err(|_| "header_v2_hex must decode to exactly 178 bytes".to_string())?;
    let header = CheckpointHeaderV2::from_canonical_bytes(header_arr).map_err(|e| e.to_string())?;

    let seq_pub = PubKey::from_hex(pinned_sequencer_pub_hex.trim()).map_err(|e| e.to_string())?;
    let mut sig_bytes = [0u8; 64];
    hex::decode_to_slice(bundle.sequencer_sig_hex.trim(), &mut sig_bytes)
        .map_err(|e| format!("Invalid sequencer_sig_hex: {e}"))?;
    let seq_sig = Signature::from_bytes(sig_bytes);
    header
        .verify_sequencer_sig(&seq_pub, &seq_sig)
        .map_err(|e| format!("Sequencer signature failed: {e}"))?;

    let header_chain_id = hex::encode(header.chain_id);
    if bundle.chain_id.trim().to_ascii_lowercase() != header_chain_id {
        return Err("QR bundle chain_id does not match CheckpointHeaderV2".to_string());
    }
    if bundle.height.trim() != header.tree_size.to_string() {
        return Err("QR bundle height does not match CheckpointHeaderV2 tree_size".to_string());
    }

    let note = format!(
        "greymisnomer/v2\n{}\n{}\n{}\n",
        header.tree_size,
        hex::encode(header.events_root),
        hex::encode(header.to_canonical_bytes())
    );

    let mut cosigs = Vec::with_capacity(bundle.c2sp_cosigs.len());
    for line in &bundle.c2sp_cosigs {
        if let Ok(c) = Cosignature::parse_note_line(line) {
            cosigs.push(c);
        }
    }

    let raw_wits: BTreeMap<String, String> = serde_json::from_str(pinned_witness_pubkeys_json)
        .map_err(|e| format!("Invalid pinned_witness_pubkeys_json: {e}"))?;
    let mut witness_keys = BTreeMap::new();
    for (name, hex_pk) in raw_wits {
        witness_keys.insert(
            name,
            PubKey::from_hex(hex_pk.trim()).map_err(|e| e.to_string())?,
        );
    }

    let mut valid_names = BTreeSet::new();
    for c in &cosigs {
        if let Some(pk) = witness_keys.get(&c.witness_name) {
            if c.key_id == compute_key_id(pk) {
                let preimage = build_cosignature_preimage(&note, c.timestamp);
                if pk.verify_strict(&preimage, &c.signature).is_ok() {
                    valid_names.insert(c.witness_name.clone());
                }
            }
        }
    }
    verify_witness_quorum(&note, &cosigs, &witness_keys, quorum_k)
        .map_err(|e| format!("Witness quorum failed: {e}"))?;

    if !bundle.poo_spv_proof.verify(&header.poo_archive_root) {
        return Err("PoO retirement SPV proof does not match poo_archive_root".to_string());
    }

    let ots_report = if let Some(ref ots_h) = bundle.ots_hex {
        let ots_bytes = hex::decode(ots_h.trim()).map_err(|e| format!("Invalid ots_hex: {e}"))?;
        let rep = verify_ots_bytes(&ots_bytes, note.as_bytes())
            .map_err(|e| format!("OTS verification failed: {e}"))?;
        Some(serde_json::json!({
            "digest_matches": rep.digest_matches,
            "attested_sha256": rep.attested_sha256,
            "actual_sha256": rep.actual_sha256,
            "bitcoin_blocks": rep.bitcoin_blocks.into_iter().map(|b| b.to_string()).collect::<Vec<_>>(),
        }))
    } else {
        None
    };

    let out = serde_json::json!({
        "valid": true,
        "payload_bytes": payload_bytes,
        "chain_id": header_chain_id,
        "tree_size": header.tree_size.to_string(),
        "verified_witnesses": valid_names.len(),
        "threshold": quorum_k,
        "consumed_outpoint": bundle.poo_spv_proof.poo.consumed_outpoint.to_string(),
        "project_id": bundle.poo_spv_proof.poo.project_id,
        "vintage_year": bundle.poo_spv_proof.poo.vintage_year,
        "beneficiary": bundle.poo_spv_proof.poo.beneficiary,
        "claim_type": bundle.poo_spv_proof.poo.claim_type.to_string(),
        "micro_units": bundle.poo_spv_proof.poo.micro_units.to_string(),
        "start_micro_unit": bundle.poo_spv_proof.poo.start_micro_unit.to_string(),
        "end_micro_unit": bundle.poo_spv_proof.poo.end_micro_unit.to_string(),
        "ots_report": ots_report,
    });
    serde_json::to_string(&out).map_err(|e| e.to_string())
}

/// Verifies a compact `<2 KB` RFC-010 §3.2 QR PoO certificate bundle in browser WebAssembly,
/// matching `grey-misnomer-mobile-ffi::verify_qr_poo_bundle`.
#[wasm_bindgen]
pub fn verify_qr_poo_bundle_wasm(
    bundle_json: &str,
    pinned_sequencer_pub_hex: &str,
    pinned_witness_pubkeys_json: &str,
    quorum_k: usize,
) -> Result<String, JsValue> {
    verify_qr_poo_bundle_inner(
        bundle_json,
        pinned_sequencer_pub_hex,
        pinned_witness_pubkeys_json,
        quorum_k,
    )
    .map_err(js_err)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_wasm_keygen_and_derive() {
        let key_json = generate_keypair_wasm().expect("keygen must succeed");
        let parsed: serde_json::Value = serde_json::from_str(&key_json).expect("valid json");
        let pk = parsed["pubkey"].as_str().unwrap();
        let sk = parsed["secret_key"].as_str().unwrap();
        assert_eq!(pk.len(), 64);
        assert_eq!(sk.len(), 64);

        let derived = derive_pubkey_wasm(sk).expect("derive must succeed");
        assert_eq!(pk, derived);
    }

    #[test]
    fn test_wasm_sign_and_simulate() {
        let events_jsonl = include_str!("../../../events.jsonl");
        let summary_json = replay_event_log(events_jsonl).expect("replay must pass");
        let summary: serde_json::Value = serde_json::from_str(&summary_json).unwrap();
        let chain_id = summary["state"]["chain_id"].as_str().unwrap();

        // Infosys fixture key from committed events.jsonl (op_index 2)
        let infosys_bytes: [u8; 32] = [
            0x0f, 0x40, 0xaa, 0xfb, 0x63, 0xd6, 0xf2, 0x15, 0x7c, 0xef, 0x51, 0x20, 0x6b, 0x80,
            0x0c, 0xc8, 0x14, 0x2f, 0xd8, 0x20, 0x4d, 0x0b, 0xd0, 0x75, 0xd2, 0x05, 0x55, 0x51,
            0x29, 0xbc, 0x7f, 0x3b,
        ];
        let infosys = grey_misnomer_core::auth::Keypair::from_bytes(&infosys_bytes);
        let bob = grey_misnomer_core::auth::Keypair::generate();

        let transfer_params = serde_json::json!({
            "chain_id": chain_id,
            "credit_id": "CC-IN-SOLAR-2026-001",
            "op_index": 2,
            "new_owner": bob.pubkey().to_hex(),
        });

        let signed_json =
            sign_transfer_intent_wasm(&transfer_params.to_string(), &infosys.secret_hex())
                .expect("sign transfer must pass");
        let signed: serde_json::Value = serde_json::from_str(&signed_json).unwrap();
        let event_json = signed["event_json"].as_str().unwrap();

        // Simulate apply
        let sim_json =
            simulate_apply_wasm(events_jsonl, event_json).expect("simulation call succeeds");
        let sim: serde_json::Value = serde_json::from_str(&sim_json).unwrap();
        assert_eq!(sim["valid"], true);
        assert_eq!(sim["seq"], 5);
        assert_eq!(sim["next_op_index"], 3);
        assert!(sim["canonical_line"].as_str().unwrap().contains("transfer"));

        // Negative test: wrong op_index
        let bad_params = serde_json::json!({
            "chain_id": chain_id,
            "credit_id": "CC-IN-SOLAR-2026-001",
            "op_index": 99,
            "new_owner": bob.pubkey().to_hex(),
        });
        let bad_signed =
            sign_transfer_intent_wasm(&bad_params.to_string(), &infosys.secret_hex()).unwrap();
        let bad_event = serde_json::from_str::<serde_json::Value>(&bad_signed).unwrap()
            ["event_json"]
            .as_str()
            .unwrap()
            .to_string();
        let bad_sim = simulate_apply_wasm(events_jsonl, &bad_event).unwrap();
        let bad_res: serde_json::Value = serde_json::from_str(&bad_sim).unwrap();
        assert_eq!(bad_res["valid"], false);
        assert!(bad_res["error"]
            .as_str()
            .unwrap()
            .contains("operation index mismatch"));
    }

    #[test]
    fn test_wasm_verify_ots_detects_stale_digest_mismatch() {
        let stale_ots_bytes = include_bytes!("../../core/tests/fixtures/stale_events.jsonl.ots");
        let events_bytes = include_bytes!("../../../events.jsonl");
        let report_json =
            verify_ots_wasm(stale_ots_bytes, events_bytes).expect("valid ots must parse in wasm");
        let report: serde_json::Value = serde_json::from_str(&report_json).unwrap();
        assert_eq!(report["digest_matches"], false);
        assert_eq!(
            report["attested_sha256"],
            "571e3f633093538496842c7f995dc9a13dde4886bdf38bdc34202a2aa1f6a4af"
        );
        assert_eq!(
            report["bitcoin_blocks"],
            serde_json::json!([971952, 971954, 971961])
        );

        let live_ots_bytes = include_bytes!("../../../events.jsonl.ots");
        let live_json =
            verify_ots_wasm(live_ots_bytes, events_bytes).expect("live ots must parse in wasm");
        let live_report: serde_json::Value = serde_json::from_str(&live_json).unwrap();
        assert_eq!(live_report["digest_matches"], true);
    }

    #[test]
    fn test_wasm_v2_uco_sign_roundtrip_and_spv_verify() {
        use grey_misnomer_core::header::CheckpointHeaderV2;
        use grey_misnomer_core::spv::{
            compute_poo_archive_root, compute_uco_state_root, generate_poo_spv_proof,
            generate_unspent_spv_proof,
        };
        use grey_misnomer_core::uco::OutPoint;
        use grey_misnomer_core::uco_engine::{apply_uco, UcoState, UcoTransaction};
        use grey_misnomer_core::witness::{
            build_cosignature_preimage, compute_key_id, Cosignature,
        };
        use std::collections::BTreeMap;

        let chain_id = [0x42u8; 32];
        let vvb_kp = Keypair::generate();
        let alice_kp = Keypair::generate();
        let bob_kp = Keypair::generate();
        let seq_kp = Keypair::generate();
        let w1_kp = Keypair::generate();
        let w2_kp = Keypair::generate();

        let mut state = UcoState::new(chain_id);
        state
            .active_vvbs
            .insert(vvb_kp.pubkey(), "Test VVB".to_string());

        // 1. Mint 10 credits via WASM (string u64) and apply in core
        let mint_params = serde_json::json!({
            "chain_id": hex::encode(chain_id),
            "project_id": "SOLAR-WASM-01",
            "batch_id": "B-1",
            "vintage_year": 2026,
            "micro_units": "10000000",
            "initial_owner": alice_kp.pubkey().to_hex(),
            "methodology_hash": hex::encode([0x11u8; 32]),
            "mrv_data_root": hex::encode([0x22u8; 32]),
            "mrv_blob_mirrors": ["https://mirror.example/mrv"],
            "challenge_window_epochs": "0"
        });
        let mint_res: serde_json::Value = serde_json::from_str(
            &sign_uco_mint_v2_wasm(&mint_params.to_string(), &vvb_kp.secret_hex())
                .expect("sign v2 mint"),
        )
        .unwrap();
        let mint_tx: UcoTransaction =
            serde_json::from_str(mint_res["tx_json"].as_str().unwrap()).unwrap();
        let mint_delta = apply_uco(&state, &mint_tx).expect("apply mint");
        state.commit_delta(&mint_delta);
        let mint_op = OutPoint::new(mint_delta.txid, 0);

        // Overflow (> MAX_UCO_MICRO_UNITS), floats, and signs must be rejected cleanly
        assert!(parse_u64_decimal_str(
            "9000000000000001",
            "micro_units",
            grey_misnomer_core::uco::MAX_UCO_MICRO_UNITS
        )
        .is_err());
        assert!(parse_u64_decimal_str(
            "1.5",
            "micro_units",
            grey_misnomer_core::uco::MAX_UCO_MICRO_UNITS
        )
        .is_err());
        assert!(parse_u64_decimal_str(
            "-10",
            "micro_units",
            grey_misnomer_core::uco::MAX_UCO_MICRO_UNITS
        )
        .is_err());

        // 2. SplitTransfer 4 -> Bob, 6 -> Alice via WASM
        let xfer_params = serde_json::json!({
            "chain_id": hex::encode(chain_id),
            "inputs": [mint_op.to_string()],
            "input_op_indices": ["0"],
            "input_range": { "start_micro_unit": "0", "end_micro_unit": "10000000" },
            "outputs": [
                {
                    "owner": bob_kp.pubkey().to_hex(),
                    "start_micro_unit": "0",
                    "end_micro_unit": "4000000",
                    "micro_units": "4000000"
                },
                {
                    "owner": alice_kp.pubkey().to_hex(),
                    "start_micro_unit": "4000000",
                    "end_micro_unit": "10000000",
                    "micro_units": "6000000"
                }
            ]
        });
        let xfer_secrets = serde_json::json!([alice_kp.secret_hex()]);
        let xfer_res: serde_json::Value = serde_json::from_str(
            &sign_uco_split_transfer_v2_wasm(&xfer_params.to_string(), &xfer_secrets.to_string())
                .expect("sign v2 split transfer"),
        )
        .unwrap();
        let xfer_tx: UcoTransaction =
            serde_json::from_str(xfer_res["tx_json"].as_str().unwrap()).unwrap();
        let xfer_delta = apply_uco(&state, &xfer_tx).expect("apply split transfer");
        state.commit_delta(&xfer_delta);
        let bob_op = OutPoint::new(xfer_delta.txid, 0);

        // 3. Burn 1.5 credits (partial retirement -> 2.5 change to Bob) via WASM
        let burn_params = serde_json::json!({
            "chain_id": hex::encode(chain_id),
            "input": bob_op.to_string(),
            "op_index": "0",
            "start_micro_unit": "0",
            "end_micro_unit": "1500000",
            "micro_units": "1500000",
            "beneficiary": "WASM Offset Test",
            "claim_type": "Voluntary",
            "change_owner": bob_kp.pubkey().to_hex()
        });
        let burn_res: serde_json::Value = serde_json::from_str(
            &sign_uco_burn_v2_wasm(&burn_params.to_string(), &bob_kp.secret_hex())
                .expect("sign v2 burn"),
        )
        .unwrap();
        let burn_tx: UcoTransaction =
            serde_json::from_str(burn_res["tx_json"].as_str().unwrap()).unwrap();
        let burn_delta = apply_uco(&state, &burn_tx).expect("apply burn");
        state.commit_delta(&burn_delta);
        let bob_change_op = OutPoint::new(burn_delta.txid, 0);

        // 4. Verify CheckpointHeaderV2 + UCO Unspent SPV + PoO Retirement SPV in WASM
        let uco_root = compute_uco_state_root(&state.unspent_outputs);
        let poo_root = compute_poo_archive_root(&state.poo_archive);
        let header = CheckpointHeaderV2 {
            version: 2,
            chain_id,
            tree_size: 3,
            timestamp_ns: 1_700_000_000,
            events_root: [0xaa; 32],
            uco_state_root: uco_root,
            poo_archive_root: poo_root,
            active_validators_hash: [0xbb; 32],
        };
        let seq_sig = seq_kp.sign(&header.signing_hash());
        let note = format!(
            "greymisnomer/v2\n3\n{}\n{}\n",
            hex::encode(header.events_root),
            hex::encode(header.to_canonical_bytes())
        );

        let chk_ok: serde_json::Value = serde_json::from_str(
            &verify_checkpoint_header_v2_wasm(&note, &seq_kp.pubkey().to_hex(), &seq_sig.to_hex())
                .unwrap(),
        )
        .unwrap();
        assert_eq!(chk_ok["valid"], true);
        assert_eq!(chk_ok["sig_verified"], true);
        assert_eq!(chk_ok["tree_size"], "3");

        let chk_bad: serde_json::Value = serde_json::from_str(
            &verify_checkpoint_header_v2_wasm(
                &note,
                &alice_kp.pubkey().to_hex(),
                &seq_sig.to_hex(),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(chk_bad["valid"], false);

        let uco_proof = generate_unspent_spv_proof(&state.unspent_outputs, &bob_change_op).unwrap();
        let uco_spv_ok: serde_json::Value = serde_json::from_str(
            &verify_uco_unspent_spv_wasm(
                &serde_json::to_string(&uco_proof).unwrap(),
                &hex::encode(uco_root),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(uco_spv_ok["valid"], true);
        assert_eq!(uco_spv_ok["micro_units"], "2500000");

        let uco_spv_bad: serde_json::Value = serde_json::from_str(
            &verify_uco_unspent_spv_wasm(
                &serde_json::to_string(&uco_proof).unwrap(),
                &hex::encode([0xffu8; 32]),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(uco_spv_bad["valid"], false);

        let poo_proof = generate_poo_spv_proof(&state.poo_archive, 0).unwrap();
        let poo_spv_ok: serde_json::Value = serde_json::from_str(
            &verify_poo_spv_wasm(
                &serde_json::to_string(&poo_proof).unwrap(),
                &hex::encode(poo_root),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(poo_spv_ok["valid"], true);
        assert_eq!(poo_spv_ok["micro_units"], "1500000");

        // 5. Verify C2SP witness cosignature quorum in WASM
        let ts = 1_700_000_123u64;
        let preimage = build_cosignature_preimage(&note, ts);
        let c1 = Cosignature {
            witness_name: "w1".to_string(),
            key_id: compute_key_id(&w1_kp.pubkey()),
            timestamp: ts,
            signature: w1_kp.sign(&preimage),
        };
        let c2 = Cosignature {
            witness_name: "w2".to_string(),
            key_id: compute_key_id(&w2_kp.pubkey()),
            timestamp: ts,
            signature: w2_kp.sign(&preimage),
        };
        let mut wmap = BTreeMap::new();
        wmap.insert("w1".to_string(), w1_kp.pubkey().to_hex());
        wmap.insert("w2".to_string(), w2_kp.pubkey().to_hex());
        let cosig_note = format!("{note}{}\n", c1.to_note_line());
        let extra = serde_json::json!([c2.to_note_line()]);

        let w_ok: serde_json::Value = serde_json::from_str(
            &verify_c2sp_cosig_wasm(
                &cosig_note,
                &extra.to_string(),
                &serde_json::to_string(&wmap).unwrap(),
                2,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(w_ok["valid"], true);
        assert_eq!(w_ok["verified_count"], 2);

        let w_fail: serde_json::Value = serde_json::from_str(
            &verify_c2sp_cosig_wasm(&cosig_note, "[]", &serde_json::to_string(&wmap).unwrap(), 2)
                .unwrap(),
        )
        .unwrap();
        assert_eq!(w_fail["valid"], false);
        assert_eq!(w_fail["verified_count"], 1);

        // 6. Verify compact <2 KB RFC-010 QR PoO bundle parity in WASM
        let qr_bundle = serde_json::json!({
            "v": 2,
            "chain_id": hex::encode(chain_id),
            "height": "3",
            "header_v2_hex": hex::encode(header.to_canonical_bytes()),
            "sequencer_sig_hex": seq_sig.to_hex(),
            "c2sp_cosigs": [c1.to_note_line(), c2.to_note_line()],
            "poo_spv_proof": poo_proof,
        });
        let qr_json = qr_bundle.to_string();
        assert!(qr_json.len() <= MAX_QR_BUNDLE_BYTES);

        let qr_ok: serde_json::Value = serde_json::from_str(
            &verify_qr_poo_bundle_inner(
                &qr_json,
                &seq_kp.pubkey().to_hex(),
                &serde_json::to_string(&wmap).unwrap(),
                2,
            )
            .expect("qr bundle verifies in wasm"),
        )
        .unwrap();
        assert_eq!(qr_ok["valid"], true);
        assert_eq!(qr_ok["verified_witnesses"], 2);
        assert_eq!(qr_ok["micro_units"], "1500000");

        // Oversized QR bundle (> 2 KB) must be rejected cleanly
        let oversized = "x".repeat(MAX_QR_BUNDLE_BYTES + 1);
        assert!(verify_qr_poo_bundle_inner(
            &oversized,
            &seq_kp.pubkey().to_hex(),
            &serde_json::to_string(&wmap).unwrap(),
            2
        )
        .is_err());

        // Wrong pinned sequencer pubkey must fail
        assert!(verify_qr_poo_bundle_inner(
            &qr_json,
            &alice_kp.pubkey().to_hex(),
            &serde_json::to_string(&wmap).unwrap(),
            2
        )
        .is_err());
    }
}
