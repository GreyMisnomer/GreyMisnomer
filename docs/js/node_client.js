// docs/js/node_client.js
// RFC-007 §2.4, §7 & RFC-009 (Stage 4.9): Sovereign Daemon (:9482) Client & BigInt Codecs

export const DEFAULT_DAEMON_RPC_URL = 'http://127.0.0.1:9482';
export const MICRO_UNITS_PER_CREDIT = 1000000n;
export const MAX_SAFE_INTEGER_BIGINT = 9007199254740991n; // 2^53 - 1
export const MAX_UCO_MICRO_UNITS = 9000000000000000n; // RFC-007 protocol cap (<= 2^53 - 1)

/**
 * Validates that a daemon RPC URL points strictly to a loopback HTTP origin
 * (`127.0.0.1`, `localhost`, or `[::1]`) so session `.cookie` tokens are never leaked.
 */
export function validateLoopbackRpcUrl(rawUrl) {
  const trimmed = (rawUrl || '').trim().replace(/\/+$/, '');
  if (!trimmed) {
    throw new Error('RPC URL cannot be empty');
  }
  let parsed;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new Error(`Invalid RPC URL: ${trimmed}`);
  }
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('RPC URL must use http:// or https://');
  }
  const host = parsed.hostname.toLowerCase();
  if (host !== '127.0.0.1' && host !== 'localhost' && host !== '::1' && host !== '[::1]') {
    throw new Error(`Security block: RPC URL must be a loopback address (got ${parsed.hostname})`);
  }
  return parsed.origin;
}

/**
 * Normalizes a `.cookie` token pasted either as raw hex or `__cookie__:<token>`.
 */
export function normalizeCookieToken(raw) {
  const trimmed = (raw || '').trim();
  if (!trimmed) return null;
  if (trimmed.startsWith('__cookie__:')) {
    const inner = trimmed.slice('__cookie__:'.length).trim();
    return inner || null;
  }
  return trimmed;
}

/**
 * Formats integer micro-units into decimal credits using BigInt exclusively.
 * Zero floating point operations to prevent rounding errors.
 */
export function formatMicroUnitsToCredits(microUnits) {
  const bi = typeof microUnits === 'bigint' ? microUnits : BigInt(microUnits || '0');
  const whole = bi / MICRO_UNITS_PER_CREDIT;
  const rem = bi % MICRO_UNITS_PER_CREDIT;
  const remStr = rem.toString().padStart(6, '0').replace(/0+$/, '');
  return remStr.length > 0 ? `${whole}.${remStr}` : `${whole}`;
}

/**
 * Parses user-entered decimal credits string into integer BigInt micro-units.
 * Strictly rejects negative values, >6 fractional digits, or values exceeding MAX_UCO_MICRO_UNITS.
 */
export function parseCreditsToMicroUnits(creditsStr) {
  const trimmed = (creditsStr || '').trim();
  if (!trimmed || trimmed === '.') return 0n;
  if (trimmed.startsWith('-')) throw new Error('Credit amount cannot be negative');
  if (!/^\d*(\.\d*)?$/.test(trimmed)) {
    throw new Error('Invalid decimal format (use digits and up to 6 decimal places)');
  }
  const parts = trimmed.split('.');
  if (parts.length > 2) throw new Error('Invalid decimal format');
  const fracRaw = parts[1] || '';
  if (fracRaw.length > 6) {
    throw new Error('Invalid precision: maximum 6 decimal places (1 micro-unit = 0.000001)');
  }
  const whole = BigInt(parts[0] || '0');
  const frac = BigInt(fracRaw.padEnd(6, '0'));
  const total = whole * MICRO_UNITS_PER_CREDIT + frac;
  if (total > MAX_UCO_MICRO_UNITS) {
    throw new Error('Amount exceeds MAX_UCO_MICRO_UNITS (9,000,000,000 credits)');
  }
  return total;
}

export class NodeClient {
  constructor(baseUrl = DEFAULT_DAEMON_RPC_URL, authToken = null) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.authToken = normalizeCookieToken(authToken);
    this.isConnected = false;
    this.lastStatus = null;
    this.lastUnauthorized = false;
  }

  setBaseUrl(url) {
    this.baseUrl = validateLoopbackRpcUrl(url);
  }

  setAuthToken(token) {
    // Session-only memory storage — never persisted to localStorage.
    this.authToken = normalizeCookieToken(token);
  }

  _buildHeaders(extra = {}) {
    const headers = { ...extra };
    if (this.authToken) {
      headers['Authorization'] = `Bearer ${this.authToken}`;
    }
    return headers;
  }

  async probeConnection() {
    this.lastUnauthorized = false;
    try {
      const resp = await fetch(`${this.baseUrl}/v1/chain/status`, {
        method: 'GET',
        headers: this._buildHeaders({ 'Accept': 'application/json' }),
      });
      if (resp.status === 401) {
        this.isConnected = false;
        this.lastStatus = null;
        this.lastUnauthorized = true;
        return { ok: false, unauthorized: true, status: null };
      }
      if (resp.ok) {
        const data = await resp.json();
        this.lastStatus = {
          chainId: data.chain_id,
          treeSize: BigInt(data.tree_size || '0'),
          currentEpoch: BigInt(data.current_epoch || '0'),
          pooCount: BigInt(data.poo_count || '0'),
          activeUcosCount: BigInt(data.active_ucos_count || '0'),
          latestCheckpoint: data.latest_checkpoint,
          rpcPort: data.rpc_port,
          regtest: data.regtest,
        };
        this.isConnected = true;
        return { ok: true, unauthorized: false, status: this.lastStatus };
      }
    } catch (_) {
      this.isConnected = false;
      this.lastStatus = null;
    }
    return { ok: false, unauthorized: false, status: null };
  }

  async listUcos() {
    const items = await this._fetchJson('/v1/ucos');
    if (!Array.isArray(items)) return [];
    return items.map((u) => ({
      outpoint: u.outpoint,
      projectId: u.project_id,
      batchId: u.batch_id,
      vintageYear: u.vintage_year,
      startMicroUnit: BigInt(u.start_micro_unit || '0'),
      endMicroUnit: BigInt(u.end_micro_unit || '0'),
      microUnits: BigInt(u.micro_units || '0'),
      owner: u.owner,
      opIndex: BigInt(u.op_index || '0'),
      challengeUntilEpoch: BigInt(u.challenge_until_epoch || '0'),
    }));
  }

  async getNetworkPeers() {
    return await this._fetchJson('/v1/network/peers');
  }

  async getMempool() {
    return await this._fetchJson('/v1/mempool');
  }

  async getUco(outpoint) {
    return await this._fetchJson(`/v1/uco/${encodeURIComponent(outpoint)}`);
  }

  async getSpvProof(outpoint) {
    return await this._fetchJson(`/v1/proof/spv/${encodeURIComponent(outpoint)}`);
  }

  async getPoOProof(id) {
    return await this._fetchJson(`/v1/proof/poo/${encodeURIComponent(id)}`);
  }

  async getPoiProof(rootHex) {
    return await this._fetchJson(`/v1/proof/poi/${encodeURIComponent(rootHex)}`);
  }

  async getLatestCheckpoint() {
    const resp = await fetch(`${this.baseUrl}/v1/checkpoint/latest`, {
      headers: this._buildHeaders(),
    });
    if (!resp.ok) {
      throw new Error(`Failed to fetch checkpoint: ${resp.status}`);
    }
    return await resp.text();
  }

  async submitTransaction(tx) {
    const resp = await fetch(`${this.baseUrl}/v1/tx/submit`, {
      method: 'POST',
      headers: this._buildHeaders({ 'Content-Type': 'application/json' }),
      body: JSON.stringify(tx),
    });
    if (!resp.ok) {
      const errText = await resp.text();
      throw new Error(`Transaction submission rejected (${resp.status}): ${errText}`);
    }
    return await resp.json();
  }

  /**
   * Opens a WebSocket subscription to `/v1/events/subscribe` for live `tx_committed` updates.
   */
  subscribeEvents(onEvent, onStateChange = null) {
    const wsBase = this.baseUrl.replace(/^http:/i, 'ws:').replace(/^https:/i, 'wss:');
    const ws = new WebSocket(`${wsBase}/v1/events/subscribe`);
    if (onStateChange) onStateChange('connecting');

    ws.onopen = () => {
      if (onStateChange) onStateChange('connected');
    };
    ws.onmessage = (evt) => {
      try {
        const parsed = JSON.parse(evt.data);
        if (onEvent) onEvent(parsed);
      } catch {
        if (onEvent) onEvent({ raw: evt.data });
      }
    };
    ws.onerror = () => {
      if (onStateChange) onStateChange('offline');
    };
    ws.onclose = () => {
      if (onStateChange) onStateChange('closed');
    };
    return {
      close: () => {
        try {
          ws.close();
        } catch (_) {
          // ignore
        }
      },
    };
  }

  /**
   * Fetches static RFC 9162 mirror artifacts produced by `greymisnomerd --export-tiles-dir`
   * (Stage 4.8): `checkpoint`, optional `manifest.json`, and optional `checkpoint.ots`.
   */
  async fetchStaticMirrorSnapshot(mirrorBaseUrl) {
    const base = (mirrorBaseUrl || '').trim().replace(/\/+$/, '');
    if (!base) throw new Error('Static mirror URL is required');
    const parsed = new URL(base);
    if (parsed.protocol !== 'https:' && parsed.protocol !== 'http:') {
      throw new Error('Mirror URL must use https:// or http://');
    }

    const chkResp = await fetch(`${base}/checkpoint`);
    if (!chkResp.ok) {
      throw new Error(`Failed to fetch ${base}/checkpoint (HTTP ${chkResp.status})`);
    }
    const checkpointNote = await chkResp.text();

    let manifest = null;
    try {
      const mResp = await fetch(`${base}/manifest.json`);
      if (mResp.ok) manifest = await mResp.json();
    } catch (_) {
      manifest = null;
    }

    let otsBytes = null;
    try {
      const oResp = await fetch(`${base}/checkpoint.ots`);
      if (oResp.ok) {
        otsBytes = new Uint8Array(await oResp.arrayBuffer());
      }
    } catch (_) {
      otsBytes = null;
    }

    return { checkpointNote, manifest, otsBytes };
  }

  async _fetchJson(endpoint) {
    const resp = await fetch(`${this.baseUrl}${endpoint}`, {
      headers: this._buildHeaders({ 'Accept': 'application/json' }),
    });
    if (!resp.ok) {
      throw new Error(`RPC error (${resp.status}): ${resp.statusText}`);
    }
    return await resp.json();
  }
}
