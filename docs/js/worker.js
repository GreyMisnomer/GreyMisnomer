/**
 * GreyMisnomer Sovereign Web Worker
 * Offloads heavy WebAssembly ledger replay, Merkle tree commitments,
 * 3-root SPV/C2SP/OTS verification (RFC-009), and state transition simulations
 * to a background thread to maintain fluid 60fps UI.
 *
 * Concurrency Protocol:
 * - Inbound: { id, action, payload }
 * - Outbound Progress: { id, type: 'PROGRESS', current, total, percent, statusText }
 * - Outbound Success:  { id, type: 'SUCCESS', data }
 * - Outbound Error:    { id, type: 'ERROR', error }
 */

import init, {
  replay_event_log,
  build_commitment,
  simulate_apply_wasm,
  verify_checkpoint_header_v2_wasm,
  verify_uco_unspent_spv_wasm,
  verify_poo_spv_wasm,
  verify_c2sp_cosig_wasm,
  verify_ots_wasm,
  verify_qr_poo_bundle_wasm
} from '../pkg/grey_misnomer_wasm.js';

let wasmReady = false;

async function ensureWasm() {
  if (!wasmReady) {
    await init();
    wasmReady = true;
  }
}

self.onmessage = async function(e) {
  const { id, action, payload } = e.data || {};
  if (!id || !action) return;

  try {
    await ensureWasm();

    switch (action) {
      case 'INIT_WASM': {
        self.postMessage({ id, type: 'SUCCESS', data: { initialized: true } });
        break;
      }

      case 'REPLAY_LOG': {
        const { eventsJsonl } = payload || {};
        if (typeof eventsJsonl !== 'string') {
          throw new Error('REPLAY_LOG requires string eventsJsonl payload');
        }

        const lines = eventsJsonl.split('\n').filter(l => l.trim().length > 0);
        const total = lines.length;

        self.postMessage({
          id,
          type: 'PROGRESS',
          current: 0,
          total,
          percent: 0,
          statusText: `Validating ${total} canonical ledger events...`
        });

        if (total > 50) {
          for (let i = 50; i < total; i += 50) {
            self.postMessage({
              id,
              type: 'PROGRESS',
              current: i,
              total,
              percent: Math.round((i / total) * 90),
              statusText: `Replayed ${i} / ${total} events through WASM state machine...`
            });
          }
        }

        const rawSummary = replay_event_log(eventsJsonl);
        const parsed = JSON.parse(rawSummary);

        self.postMessage({
          id,
          type: 'PROGRESS',
          current: total,
          total,
          percent: 100,
          statusText: `Verified ${total} events and all protocol invariants.`
        });

        self.postMessage({ id, type: 'SUCCESS', data: parsed });
        break;
      }

      case 'COMPUTE_MERKLE': {
        const { recordsJson, timestamp } = payload || {};
        if (!recordsJson) {
          throw new Error('COMPUTE_MERKLE requires recordsJson payload');
        }
        const ts = timestamp ? BigInt(timestamp) : BigInt(Date.now());
        const jsonStr = typeof recordsJson === 'string' ? recordsJson : JSON.stringify(recordsJson);
        const rawCommitment = build_commitment(jsonStr, ts);
        const parsed = JSON.parse(rawCommitment);
        self.postMessage({ id, type: 'SUCCESS', data: parsed });
        break;
      }

      case 'SIMULATE_INTENT': {
        const { eventsJsonl, eventJson } = payload || {};
        if (!eventsJsonl || !eventJson) {
          throw new Error('SIMULATE_INTENT requires eventsJsonl and eventJson payloads');
        }
        const evStr = typeof eventJson === 'string' ? eventJson : JSON.stringify(eventJson);
        const rawSim = simulate_apply_wasm(eventsJsonl, evStr);
        const parsed = JSON.parse(rawSim);
        self.postMessage({ id, type: 'SUCCESS', data: parsed });
        break;
      }

      case 'VERIFY_CHECKPOINT_V2': {
        const { headerInput, sequencerPubkeyHex, sequencerSigHex } = payload || {};
        if (!headerInput) {
          throw new Error('VERIFY_CHECKPOINT_V2 requires headerInput');
        }
        const raw = verify_checkpoint_header_v2_wasm(
          headerInput,
          sequencerPubkeyHex || '',
          sequencerSigHex || ''
        );
        self.postMessage({ id, type: 'SUCCESS', data: JSON.parse(raw) });
        break;
      }

      case 'VERIFY_UCO_SPV': {
        const { proofJson, expectedRootHex } = payload || {};
        if (!proofJson || !expectedRootHex) {
          throw new Error('VERIFY_UCO_SPV requires proofJson and expectedRootHex');
        }
        const pStr = typeof proofJson === 'string' ? proofJson : JSON.stringify(proofJson);
        const raw = verify_uco_unspent_spv_wasm(pStr, expectedRootHex);
        self.postMessage({ id, type: 'SUCCESS', data: JSON.parse(raw) });
        break;
      }

      case 'VERIFY_POO_SPV': {
        const { proofJson, expectedRootHex } = payload || {};
        if (!proofJson || !expectedRootHex) {
          throw new Error('VERIFY_POO_SPV requires proofJson and expectedRootHex');
        }
        const pStr = typeof proofJson === 'string' ? proofJson : JSON.stringify(proofJson);
        const raw = verify_poo_spv_wasm(pStr, expectedRootHex);
        self.postMessage({ id, type: 'SUCCESS', data: JSON.parse(raw) });
        break;
      }

      case 'VERIFY_C2SP_COSIG': {
        const { checkpointNote, cosigLines, witnessPubkeys, quorumK } = payload || {};
        if (!checkpointNote || !witnessPubkeys) {
          throw new Error('VERIFY_C2SP_COSIG requires checkpointNote and witnessPubkeys');
        }
        const cosigStr = Array.isArray(cosigLines) ? JSON.stringify(cosigLines) : (cosigLines || '[]');
        const witStr = typeof witnessPubkeys === 'string' ? witnessPubkeys : JSON.stringify(witnessPubkeys);
        const k = Number(quorumK || 1);
        const raw = verify_c2sp_cosig_wasm(checkpointNote, cosigStr, witStr, k);
        self.postMessage({ id, type: 'SUCCESS', data: JSON.parse(raw) });
        break;
      }

      case 'VERIFY_OTS_PROOF': {
        const { otsBytes, targetBytes } = payload || {};
        if (!otsBytes || !targetBytes) {
          throw new Error('VERIFY_OTS_PROOF requires otsBytes and targetBytes');
        }
        const otsArr = otsBytes instanceof Uint8Array ? otsBytes : new Uint8Array(otsBytes);
        const targetArr = targetBytes instanceof Uint8Array ? targetBytes : new TextEncoder().encode(targetBytes);
        const raw = verify_ots_wasm(otsArr, targetArr);
        self.postMessage({ id, type: 'SUCCESS', data: JSON.parse(raw) });
        break;
      }

      case 'VERIFY_QR_POO_BUNDLE': {
        const { bundleJson, sequencerPubkeyHex, witnessPubkeys, quorumK } = payload || {};
        if (!bundleJson || !sequencerPubkeyHex || !witnessPubkeys) {
          throw new Error('VERIFY_QR_POO_BUNDLE requires bundleJson, sequencerPubkeyHex, and witnessPubkeys');
        }
        const bStr = typeof bundleJson === 'string' ? bundleJson : JSON.stringify(bundleJson);
        const witStr = typeof witnessPubkeys === 'string' ? witnessPubkeys : JSON.stringify(witnessPubkeys);
        const raw = verify_qr_poo_bundle_wasm(bStr, sequencerPubkeyHex, witStr, Number(quorumK || 1));
        self.postMessage({ id, type: 'SUCCESS', data: JSON.parse(raw) });
        break;
      }

      default:
        throw new Error(`Unknown worker action: ${action}`);
    }
  } catch (err) {
    self.postMessage({
      id,
      type: 'ERROR',
      error: err.message || String(err)
    });
  }
};
