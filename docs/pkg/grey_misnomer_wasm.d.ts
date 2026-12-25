/* tslint:disable */
/* eslint-disable */

export class WasmRegistry {
    free(): void;
    [Symbol.dispose](): void;
    authority(): string;
    batch_state(credit_id: string): string;
    burn(burn_json: string): string;
    chain_id(): string;
    /**
     * Invariant 1: PoI is Mandatory for Minting.
     */
    check_invariant_1(): boolean;
    /**
     * Invariant 2: Supply Authorized Cap Limit & Conservation.
     */
    check_invariant_2(): boolean;
    /**
     * Invariant 3: Global Serialization Locking Uniqueness.
     */
    check_invariant_3(): boolean;
    /**
     * Invariant 4: Burn Irreversibility.
     */
    check_invariant_4(): boolean;
    /**
     * Invariant 5: PoO Uniqueness (Double-spending prevented).
     */
    check_invariant_5(): boolean;
    /**
     * Invariant 6: PoO Non-Transferability.
     */
    check_invariant_6(): boolean;
    /**
     * Invariant 7: PoI Single-use Consumed State.
     */
    check_invariant_7(): boolean;
    /**
     * Invariant A1: Cryptographic Authorization Validity.
     */
    check_invariant_a1(): boolean;
    /**
     * Invariant A2: Operation Index Contiguity (Replay Prevention).
     */
    check_invariant_a2(): boolean;
    /**
     * Invariant A3: Multi-Tenant Registry Domain Separation.
     */
    check_invariant_a3(): boolean;
    /**
     * Evaluates all protocol invariants (RFC-001 + RFC-005) and returns a JSON InvariantReport.
     */
    check_invariants(): string;
    full_state(): string;
    mint(poi_json: string): string;
    constructor();
    sequencer(): string;
    store_commitment(records_json: string, timestamp: bigint, project_id?: string | null): void;
    store_project_commitment(project_id: string, records_json: string, timestamp: bigint): void;
    transfer(credit_id: string, new_owner: string): string;
}

/**
 * Build a BLAKE3 Merkle commitment from a JSON array of MRV records.
 */
export function build_commitment(records_json: string, timestamp: bigint): string;

/**
 * Derives the 32-byte Ed25519 public key hex from a 32-byte secret key hex.
 */
export function derive_pubkey_wasm(secret_key_hex: string): string;

/**
 * In-browser checkpoint equivocation detector (RFC-005 §3.7):
 * Parses a JSON array of checkpoints and verifies no two valid checkpoints claim the same size with different heads.
 */
export function detect_equivocation_wasm(checkpoints_json: string): string;

/**
 * Generates a cryptographically secure Ed25519 keypair in the browser using CSPRNG.
 */
export function generate_keypair_wasm(): string;

/**
 * In-browser event log replayer (RFC-004 / Stage 1):
 * Parses `events.jsonl`, validates the cryptographic hash chain,
 * replays every state transition through pure `apply()`, and verifies all 7 invariants.
 */
export function replay_event_log(events_jsonl: string): string;

/**
 * Signs a burn/retirement intent with an owner's secret key, producing a valid `RegistryEvent::Burn`.
 */
export function sign_burn_intent_wasm(params_json: string, secret_key_hex: string): string;

/**
 * Signs a mint intent with a VVB secret key, producing a valid `RegistryEvent::Mint`.
 */
export function sign_mint_intent_wasm(params_json: string, vvb_secret_key_hex: string): string;

/**
 * Signs a transfer intent with an owner's secret key, producing a valid `RegistryEvent::Transfer`.
 */
export function sign_transfer_intent_wasm(params_json: string, secret_key_hex: string): string;

/**
 * Signs a v2 `UcoTransaction::Burn` (Proof-of-Offset retirement) in client-side WebAssembly.
 */
export function sign_uco_burn_v2_wasm(params_json: string, owner_secret_hex: string): string;

/**
 * Signs a v2 `UcoTransaction::Mint` in client-side WebAssembly using decimal-string `u64` amounts.
 */
export function sign_uco_mint_v2_wasm(params_json: string, vvb_secret_hex: string): string;

/**
 * Signs a v2 `UcoTransaction::SplitTransfer` in client-side WebAssembly with strict
 * decimal-string `u64` safety and serial interval partition validation.
 */
export function sign_uco_split_transfer_v2_wasm(params_json: string, owner_secret_keys_json: string): string;

/**
 * Simulates applying a proposed event against the current replayed event log.
 * Returns whether the event is valid, the projected canonical line, and new supply metrics.
 */
export function simulate_apply_wasm(events_jsonl: string, event_json: string): string;

/**
 * Verifies a C2SP `tlog-cosignature` k-of-n witness quorum over a checkpoint note.
 */
export function verify_c2sp_cosig_wasm(checkpoint_note_text: string, cosig_lines_json: string, witness_pubkeys_json: string, quorum_k: number): string;

/**
 * In-browser checkpoint verifier (RFC-005 §3.7):
 * Verifies strict Ed25519 detached signature under the authorized sequencer public key.
 */
export function verify_checkpoint(checkpoint_json: string, sequencer_pubkey_hex: string): boolean;

/**
 * Parses and optionally signature-verifies a 178-byte 3-root `CheckpointHeaderV2`
 * supplied as a 4-line note, `checkpoints/<N>.json`, or raw hex.
 */
export function verify_checkpoint_header_v2_wasm(header_json_or_note: string, sequencer_pubkey_hex: string, sequencer_sig_hex: string): string;

/**
 * Verify that a specific MRV record is included in a commitment.
 */
export function verify_inclusion(records_json: string, index: number, root_hex: string): string;

/**
 * Verify an OpenTimestamps `.ots` binary proof against target bytes and return JSON metadata
 * (`OtsProofReport`: `attested_sha256`, `actual_sha256`, `digest_matches`, `bitcoin_blocks`, `pending_calendars`).
 */
export function verify_ots_wasm(ots_bytes: Uint8Array, target_bytes: Uint8Array): string;

/**
 * Verifies an O(log R) `PooRetirementSpvProof` against `expected_poo_archive_root_hex`.
 */
export function verify_poo_spv_wasm(proof_json: string, expected_poo_archive_root_hex: string): string;

/**
 * Verifies a compact `<2 KB` RFC-010 §3.2 QR PoO certificate bundle in browser WebAssembly,
 * matching `grey-misnomer-mobile-ffi::verify_qr_poo_bundle`.
 */
export function verify_qr_poo_bundle_wasm(bundle_json: string, pinned_sequencer_pub_hex: string, pinned_witness_pubkeys_json: string, quorum_k: number): string;

/**
 * Verifies an O(log M) `UcoUnspentSpvProof` against `expected_uco_state_root_hex`.
 */
export function verify_uco_unspent_spv_wasm(proof_json: string, expected_uco_state_root_hex: string): string;

export type InitInput = RequestInfo | URL | Response | BufferSource | WebAssembly.Module;

export interface InitOutput {
    readonly memory: WebAssembly.Memory;
    readonly __wbg_wasmregistry_free: (a: number, b: number) => void;
    readonly build_commitment: (a: number, b: number, c: bigint) => [number, number, number, number];
    readonly derive_pubkey_wasm: (a: number, b: number) => [number, number, number, number];
    readonly detect_equivocation_wasm: (a: number, b: number) => [number, number, number, number];
    readonly generate_keypair_wasm: () => [number, number, number, number];
    readonly replay_event_log: (a: number, b: number) => [number, number, number, number];
    readonly sign_burn_intent_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly sign_mint_intent_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly sign_transfer_intent_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly sign_uco_burn_v2_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly sign_uco_mint_v2_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly sign_uco_split_transfer_v2_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly simulate_apply_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly verify_c2sp_cosig_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly verify_checkpoint: (a: number, b: number, c: number, d: number) => [number, number, number];
    readonly verify_checkpoint_header_v2_wasm: (a: number, b: number, c: number, d: number, e: number, f: number) => [number, number, number, number];
    readonly verify_inclusion: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly verify_ots_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly verify_poo_spv_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly verify_qr_poo_bundle_wasm: (a: number, b: number, c: number, d: number, e: number, f: number, g: number) => [number, number, number, number];
    readonly verify_uco_unspent_spv_wasm: (a: number, b: number, c: number, d: number) => [number, number, number, number];
    readonly wasmregistry_authority: (a: number) => [number, number];
    readonly wasmregistry_batch_state: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmregistry_burn: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmregistry_chain_id: (a: number) => [number, number];
    readonly wasmregistry_check_invariant_1: (a: number) => number;
    readonly wasmregistry_check_invariant_2: (a: number) => number;
    readonly wasmregistry_check_invariant_3: (a: number) => number;
    readonly wasmregistry_check_invariant_4: (a: number) => number;
    readonly wasmregistry_check_invariant_5: (a: number) => number;
    readonly wasmregistry_check_invariant_6: (a: number) => number;
    readonly wasmregistry_check_invariant_7: (a: number) => number;
    readonly wasmregistry_check_invariant_a1: (a: number) => number;
    readonly wasmregistry_check_invariant_a2: (a: number) => number;
    readonly wasmregistry_check_invariant_a3: (a: number) => number;
    readonly wasmregistry_check_invariants: (a: number) => [number, number, number, number];
    readonly wasmregistry_full_state: (a: number) => [number, number, number, number];
    readonly wasmregistry_mint: (a: number, b: number, c: number) => [number, number, number, number];
    readonly wasmregistry_new: () => number;
    readonly wasmregistry_sequencer: (a: number) => [number, number];
    readonly wasmregistry_store_commitment: (a: number, b: number, c: number, d: bigint, e: number, f: number) => [number, number];
    readonly wasmregistry_store_project_commitment: (a: number, b: number, c: number, d: number, e: number, f: bigint) => [number, number];
    readonly wasmregistry_transfer: (a: number, b: number, c: number, d: number, e: number) => [number, number, number, number];
    readonly __wbindgen_exn_store: (a: number) => void;
    readonly __externref_table_alloc: () => number;
    readonly __wbindgen_externrefs: WebAssembly.Table;
    readonly __wbindgen_malloc: (a: number, b: number) => number;
    readonly __wbindgen_realloc: (a: number, b: number, c: number, d: number) => number;
    readonly __externref_table_dealloc: (a: number) => void;
    readonly __wbindgen_free: (a: number, b: number, c: number) => void;
    readonly __wbindgen_start: () => void;
}

export type SyncInitInput = BufferSource | WebAssembly.Module;

/**
 * Instantiates the given `module`, which can either be bytes or
 * a precompiled `WebAssembly.Module`.
 *
 * @param {{ module: SyncInitInput }} module - Passing `SyncInitInput` directly is deprecated.
 *
 * @returns {InitOutput}
 */
export function initSync(module: { module: SyncInitInput } | SyncInitInput): InitOutput;

/**
 * If `module_or_path` is {RequestInfo} or {URL}, makes a request and
 * for everything else, calls `WebAssembly.instantiate` directly.
 *
 * @param {{ module_or_path: InitInput | Promise<InitInput> }} module_or_path - Passing `InitInput` directly is deprecated.
 *
 * @returns {Promise<InitOutput>}
 */
export default function __wbg_init (module_or_path?: { module_or_path: InitInput | Promise<InitInput> } | InitInput | Promise<InitInput>): Promise<InitOutput>;
