// GreyMisnomer Public Ledger Explorer (Stage 4.10 Step 1)
// Plain-English first, cryptographic proof details on demand, zero unsafe innerHTML.

import initWasm, {
  replay_event_log,
  verify_checkpoint,
  verify_ots_wasm,
  verify_qr_poo_bundle_wasm,
} from '../pkg/grey_misnomer_wasm.js';
import {
  DEFAULT_DAEMON_RPC_URL,
  NodeClient,
  formatMicroUnitsToCredits,
  validateLoopbackRpcUrl,
} from './node_client.js';

const state = {
  wasmReady: false,
  rawEvents: '',
  entries: [],
  summary: null,
  manifest: null,
  checkpoint: null,
  checkpointVerified: false,
  otsReport: null,
  otsSize: 0,
  nodeClient: null,
  liveStatus: null,
  liveUcos: [],
  livePeers: [],
};

function el(tag, attrs = {}, children = []) {
  const node = document.createElement(tag);
  for (const [key, val] of Object.entries(attrs)) {
    if (val === null || val === undefined) continue;
    if (key === 'className') {
      node.className = val;
    } else if (key === 'textContent') {
      node.textContent = String(val);
    } else if (key.startsWith('on') && typeof val === 'function') {
      node.addEventListener(key.slice(2).toLowerCase(), val);
    } else {
      node.setAttribute(key, String(val));
    }
  }
  for (const child of children) {
    if (child === null || child === undefined) continue;
    if (typeof child === 'string' || typeof child === 'number') {
      node.appendChild(document.createTextNode(String(child)));
    } else {
      node.appendChild(child);
    }
  }
  return node;
}

function clear(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function shortHex(hex, head = 8, tail = 6) {
  if (!hex || typeof hex !== 'string') return '—';
  if (hex.length <= head + tail + 3) return hex;
  return `${hex.slice(0, head)}…${hex.slice(-tail)}`;
}

function formatNumber(n) {
  try {
    return BigInt(n).toLocaleString('en-US');
  } catch {
    return String(n);
  }
}

function formatTimestamp(unixSecs) {
  if (!unixSecs) return '—';
  const d = new Date(Number(unixSecs) * 1000);
  if (Number.isNaN(d.getTime())) return String(unixSecs);
  return d.toISOString().slice(0, 10);
}

function v1RangeCount(start, end) {
  try {
    const s = BigInt(start);
    const e = BigInt(end);
    if (e < s) return null;
    return e - s + 1n;
  } catch {
    return null;
  }
}

function isSafeRelativePath(p) {
  return (
    typeof p === 'string' &&
    p.length > 0 &&
    !p.startsWith('/') &&
    !p.includes('..') &&
    !p.includes(':')
  );
}

function describeEntry(entry) {
  const p = entry.payload || {};
  switch (entry.type) {
    case 'mint': {
      const amount = p.cc_mint_amount ?? v1RangeCount(p.range_start, p.range_end) ?? '?';
      return {
        kind: 'mint',
        badge: 'Minted',
        headline: `${formatNumber(amount)} tCO2e issued — ${p.project_id || 'Project'}`,
        sub: `${p.credit_id || 'Credit batch'} · ${p.jurisdiction || '—'} · ${p.market_scope || '—'} · Serial ${p.range_start}–${p.range_end}`,
        fields: [
          ['Credit ID', p.credit_id],
          ['Project ID', p.project_id],
          ['Serial Range', `${p.range_start}..=${p.range_end}`],
          ['MRV Root', p.merkle_root],
          ['VVB PubKey', p.vvb],
          ['Owner PubKey', p.initial_owner],
          ['Methodology', p.methodology_hash],
          ['Event Hash', entry.hash],
          ['Prev Hash', entry.prev_hash],
        ],
      };
    }
    case 'transfer':
      return {
        kind: 'transfer',
        badge: 'Transfer',
        headline: `Ownership transferred — ${p.credit_id || 'Credit'}`,
        sub: `To ${shortHex(p.new_owner, 10, 8)} · op #${p.op_index ?? '?'}`,
        fields: [
          ['Credit ID', p.credit_id],
          ['New Owner', p.new_owner],
          ['Op Index', p.op_index],
          ['Owner Signature', p.owner_sig],
          ['Event Hash', entry.hash],
          ['Prev Hash', entry.prev_hash],
        ],
      };
    case 'burn': {
      const qty = v1RangeCount(p.range_start, p.range_end);
      return {
        kind: 'burn',
        badge: 'Retired',
        headline: `${qty !== null ? formatNumber(qty) : '?'} tCO2e permanently retired`,
        sub: `${p.beneficiary || 'Beneficiary'} · ${p.claim_type || 'Offset'} · ${p.credit_id || ''}`,
        fields: [
          ['Beneficiary', p.beneficiary],
          ['Claim Type', p.claim_type],
          ['Credit ID', p.credit_id],
          ['Retired Range', `${p.range_start}..=${p.range_end}`],
          ['Op Index', p.op_index],
          ['Owner Signature', p.owner_sig],
          ['Event Hash', entry.hash],
          ['Prev Hash', entry.prev_hash],
        ],
      };
    }
    case 'vvb_register':
      return {
        kind: 'system',
        badge: 'VVB',
        headline: `Validator accredited — ${p.label || 'Accredited VVB'}`,
        sub: `Key ${shortHex(p.vvb, 10, 8)}`,
        fields: [
          ['Validator Label', p.label],
          ['VVB PubKey', p.vvb],
          ['Authority Sig', p.authority_sig],
          ['Event Hash', entry.hash],
          ['Prev Hash', entry.prev_hash],
        ],
      };
    case 'genesis':
      return {
        kind: 'system',
        badge: 'Genesis',
        headline: `Registry initialized — ${p.chain_name || 'GreyMisnomer'}`,
        sub: `Created ${formatTimestamp(p.created_at)} · Authority ${shortHex(p.authority, 8, 6)}`,
        fields: [
          ['Chain Name', p.chain_name],
          ['Created', `${formatTimestamp(p.created_at)} (${p.created_at})`],
          ['Authority', p.authority],
          ['Sequencer', p.sequencer],
          ['Event Hash', entry.hash],
        ],
      };
    default:
      return {
        kind: 'system',
        badge: String(entry.type || 'Event'),
        headline: `Event #${entry.seq} (${entry.type || 'unknown'})`,
        sub: shortHex(entry.hash, 12, 8),
        fields: [
          ['Sequence', entry.seq],
          ['Event Hash', entry.hash],
          ['Prev Hash', entry.prev_hash],
        ],
      };
  }
}

function buildEntryAccordion(entry, openByDefault = false) {
  const info = describeEntry(entry);
  const details = el('details', { className: 'tx-row' });
  if (openByDefault) details.open = true;

  const summary = el('summary', { className: 'tx-summary' }, [
    el('span', { className: `tx-badge ${info.kind}`, textContent: info.badge }),
    el('div', { className: 'tx-main' }, [
      el('div', { className: 'tx-headline', textContent: info.headline }),
      el('div', { className: 'tx-sub', textContent: info.sub }),
    ]),
    el('div', { className: 'tx-right' }, [
      el('div', { textContent: `#${entry.seq}` }),
      el('div', { textContent: shortHex(entry.hash, 6, 4) }),
    ]),
  ]);

  const kvGrid = el(
    'div',
    { className: 'kv-grid' },
    info.fields
      .filter(([, v]) => v !== undefined && v !== null && v !== '')
      .map(([k, v]) =>
        el('div', { className: 'kv' }, [
          el('span', { className: 'kv-k', textContent: k }),
          el('span', { className: 'kv-v', textContent: String(v) }),
        ])
      )
  );

  const proof = el('div', { className: 'tx-proof' }, [
    kvGrid,
    el('div', { className: 'kv-k', style: 'margin-bottom:0.3rem;', textContent: 'Canonical Entry JSON' }),
    el('pre', { className: 'raw-json', textContent: JSON.stringify(entry, null, 2) }),
  ]);

  details.appendChild(summary);
  details.appendChild(proof);
  return details;
}

function buildUcoAccordion(uco) {
  const details = el('details', { className: 'tx-row' });
  const amount = formatMicroUnitsToCredits(uco.microUnits);
  const summary = el('summary', { className: 'tx-summary' }, [
    el('span', { className: 'tx-badge mint', textContent: 'Live UCO' }),
    el('div', { className: 'tx-main' }, [
      el('div', {
        className: 'tx-headline',
        textContent: `${amount} tCO2e active — ${uco.projectId} (${uco.vintageYear})`,
      }),
      el('div', {
        className: 'tx-sub',
        textContent: `Range [${uco.startMicroUnit}, ${uco.endMicroUnit}) · Owner ${shortHex(uco.owner, 10, 8)}`,
      }),
    ]),
    el('div', { className: 'tx-right' }, [
      el('div', { textContent: shortHex(uco.outpoint, 8, 6) }),
      el('div', { textContent: 'v2 redb' }),
    ]),
  ]);

  const kvGrid = el('div', { className: 'kv-grid' }, [
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'OutPoint' }),
      el('span', { className: 'kv-v', textContent: uco.outpoint }),
    ]),
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'Owner' }),
      el('span', { className: 'kv-v', textContent: uco.owner }),
    ]),
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'Serial Range (micro-units)' }),
      el('span', { className: 'kv-v', textContent: `[${uco.startMicroUnit}, ${uco.endMicroUnit})` }),
    ]),
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'Challenge Lock Epoch' }),
      el('span', { className: 'kv-v', textContent: String(uco.challengeUntilEpoch ?? 0n) }),
    ]),
  ]);

  details.appendChild(summary);
  details.appendChild(el('div', { className: 'tx-proof' }, [kvGrid]));
  return details;
}

function ucoMatchesQuery(uco, needle) {
  const hay = [
    uco.outpoint,
    uco.projectId,
    uco.batchId,
    uco.vintageYear,
    uco.owner,
    String(uco.startMicroUnit ?? ''),
    String(uco.endMicroUnit ?? ''),
  ]
    .join(' ')
    .toLowerCase();
  return hay.includes(needle);
}

function entryMatchesQuery(entry, needle) {
  const p = entry.payload || {};
  const hay = [
    entry.seq,
    entry.type,
    entry.hash,
    entry.prev_hash,
    p.chain_name,
    p.authority,
    p.sequencer,
    p.label,
    p.vvb,
    p.project_id,
    p.credit_id,
    p.jurisdiction,
    p.market_scope,
    p.methodology_hash,
    p.merkle_root,
    p.initial_owner,
    p.new_owner,
    p.beneficiary,
    p.claim_type,
    p.range_start,
    p.range_end,
  ]
    .filter((v) => v !== undefined && v !== null && v !== '')
    .join(' ')
    .toLowerCase();
  return hay.includes(needle);
}

function renderStats() {
  const s = state.summary;
  const eventsEl = document.getElementById('statEvents');
  const eventsNote = document.getElementById('statEventsNote');
  const issuedLabel = document.getElementById('statIssuedLabel');
  const issuedEl = document.getElementById('statIssued');
  const issuedNote = document.getElementById('statIssuedNote');
  const retiredEl = document.getElementById('statRetired');
  const retiredNote = document.getElementById('statRetiredNote');
  const otsLabel = document.getElementById('statOtsLabel');
  const otsEl = document.getElementById('statOts');
  const otsNote = document.getElementById('statOtsNote');

  if (state.liveStatus) {
    eventsEl.textContent = formatNumber(state.liveStatus.treeSize);
    eventsEl.className = 'stat-value ok';
    eventsNote.textContent = `Live node epoch ${state.liveStatus.currentEpoch}`;

    let totalMicro = 0n;
    for (const u of state.liveUcos) {
      totalMicro += typeof u.microUnits === 'bigint' ? u.microUnits : 0n;
    }
    issuedLabel.textContent = 'Active Credits';
    issuedEl.textContent = `${formatMicroUnitsToCredits(totalMicro)} t`;
    issuedEl.className = 'stat-value';
    issuedNote.textContent = `${state.liveUcos.length} active UCO output(s)`;

    retiredEl.textContent = formatNumber(state.liveStatus.pooCount ?? 0n);
    retiredEl.className = 'stat-value';
    retiredNote.textContent = 'Permanent PoO retirements';

    otsLabel.textContent = 'Connected Peers';
    otsEl.textContent = `${state.livePeers.length} peer(s)`;
    otsEl.className = 'stat-value ok';
    otsNote.textContent = 'Live P2P node connected (:9482)';
    return;
  }

  issuedLabel.textContent = 'Credits Issued';
  otsLabel.textContent = 'Bitcoin Anchor';
  if (!s) return;

  eventsEl.textContent = formatNumber(s.events_count);
  eventsEl.className = s.chain_valid ? 'stat-value ok' : 'stat-value bad';
  eventsNote.textContent = s.chain_valid
    ? 'Hash-chained & WASM verified'
    : 'Chain validation failed';

  issuedEl.textContent = `${formatNumber(s.total_credits)} t`;
  issuedNote.textContent = `${formatNumber(s.active_credits)} t active · ${s.batches_count} batch(es)`;

  retiredEl.textContent = `${formatNumber(s.retired_credits)} t`;
  retiredNote.textContent = 'Permanently non-transferable';

  const rep = state.otsReport;
  if (!rep) {
    otsEl.textContent = 'Unavailable';
    otsEl.className = 'stat-value warn';
    otsNote.textContent = 'No .ots receipt loaded';
  } else if (!rep.digest_matches) {
    otsEl.textContent = 'Mismatch';
    otsEl.className = 'stat-value bad';
    otsNote.textContent = 'Proof digest does not match log';
  } else if ((rep.bitcoin_blocks || []).length > 0) {
    otsEl.textContent = `BTC #${rep.bitcoin_blocks[0]}`;
    otsEl.className = 'stat-value ok';
    otsNote.textContent = 'Confirmed in Bitcoin block';
  } else {
    otsEl.textContent = 'Pending BTC';
    otsEl.className = 'stat-value warn';
    otsNote.textContent = `SHA-256 verified · ${(rep.pending_calendars || []).length} calendar(s)`;
  }
}

function renderFeed() {
  const container = document.getElementById('activityFeed');
  const meta = document.getElementById('activityMeta');
  clear(container);

  if (state.liveStatus) {
    meta.textContent = `Live node :9482 · ${state.liveUcos.length} active v2 UCO(s)`;
    if (state.liveUcos.length === 0) {
      container.appendChild(
        el('div', {
          className: 'result-empty',
          style: 'padding:1.25rem;',
          textContent: 'Connected to live node (:9482) — 0 active UCO outputs yet. Mint a credit via CLI or Wallet to see it here.',
        })
      );
      return;
    }
    for (const uco of state.liveUcos) {
      container.appendChild(buildUcoAccordion(uco));
    }
    return;
  }

  if (state.entries.length === 0) {
    meta.textContent = 'No entries loaded';
    container.appendChild(
      el('div', { className: 'result-empty', style: 'padding:1.25rem;', textContent: 'Unable to load ledger entries.' })
    );
    return;
  }

  meta.textContent = `Public archive · v1 transparency log (${state.entries.length} events, newest first)`;
  const reversed = [...state.entries].reverse();
  for (const entry of reversed) {
    container.appendChild(buildEntryAccordion(entry, false));
  }
}

function renderTrustStrip() {
  const replayPill = document.getElementById('pillReplay');
  const cpPill = document.getElementById('pillCheckpoint');
  const otsPill = document.getElementById('pillOts');
  const mirrorsPill = document.getElementById('pillMirrors');
  const body = document.getElementById('trustBody');
  clear(body);

  const allInvOk = Boolean(state.summary && state.summary.chain_valid && state.summary.invariant_report && state.summary.invariant_report.all_passed);
  replayPill.className = allInvOk ? 'trust-pill ok' : 'trust-pill bad';
  replayPill.replaceChildren(
    document.createTextNode('WASM Replay: '),
    el('strong', { textContent: allInvOk ? 'VERIFIED' : 'FAILED' })
  );

  cpPill.className = state.checkpointVerified ? 'trust-pill ok' : 'trust-pill warn';
  cpPill.replaceChildren(
    document.createTextNode('Checkpoint: '),
    el('strong', {
      textContent: state.checkpoint
        ? `#${state.checkpoint.size} ${state.checkpointVerified ? 'VALID' : 'UNVERIFIED'}`
        : 'MISSING',
    })
  );

  const rep = state.otsReport;
  if (rep && rep.digest_matches) {
    const confirmed = (rep.bitcoin_blocks || []).length > 0;
    otsPill.className = confirmed ? 'trust-pill ok' : 'trust-pill warn';
    otsPill.replaceChildren(
      document.createTextNode('Bitcoin .ots: '),
      el('strong', { textContent: confirmed ? `BTC #${rep.bitcoin_blocks[0]}` : 'SHA-256 OK (Pending)' })
    );
  } else {
    otsPill.className = 'trust-pill bad';
    otsPill.replaceChildren(
      document.createTextNode('Bitcoin .ots: '),
      el('strong', { textContent: rep ? 'STALE MISMATCH' : 'MISSING' })
    );
  }

  const mirrorCount = state.manifest && state.manifest.mirrors ? 3 : 1;
  mirrorsPill.replaceChildren(
    document.createTextNode('Mirrors: '),
    el('strong', { textContent: `${mirrorCount} configured` })
  );

  const kv = el('div', { className: 'kv-grid' }, [
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'Chain ID' }),
      el('span', {
        className: 'kv-v',
        textContent: state.summary && state.summary.state ? state.summary.state.chain_id : '—',
      }),
    ]),
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'Head Hash' }),
      el('span', {
        className: 'kv-v',
        textContent: state.summary ? state.summary.final_hash : '—',
      }),
    ]),
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'Sequencer PubKey' }),
      el('span', {
        className: 'kv-v',
        textContent: state.summary && state.summary.state ? state.summary.state.sequencer : '—',
      }),
    ]),
    el('div', { className: 'kv' }, [
      el('span', { className: 'kv-k', textContent: 'OpenTimestamps Attested SHA-256' }),
      el('span', {
        className: 'kv-v',
        textContent: rep ? `${rep.attested_sha256} (${state.otsSize} B)` : '—',
      }),
    ]),
  ]);
  body.appendChild(kv);

  const linkRow = el('div', { className: 'mirror-links' });
  linkRow.appendChild(
    el('a', { className: 'btn btn-secondary btn-sm', href: 'events.jsonl', download: 'events.jsonl', textContent: 'events.jsonl' })
  );
  linkRow.appendChild(
    el('a', { className: 'btn btn-secondary btn-sm', href: 'events.jsonl.ots', download: 'events.jsonl.ots', textContent: 'events.jsonl.ots' })
  );
  if (state.manifest && state.manifest.mirrors) {
    const m = state.manifest.mirrors;
    if (m.ipfs && m.ipfs.events_cid) {
      const gateways = Array.isArray(m.ipfs.gateways) && m.ipfs.gateways.length > 0
        ? m.ipfs.gateways
        : ['https://dweb.link/ipfs/', 'https://ipfs.io/ipfs/'];
      for (const gw of gateways.slice(0, 2)) {
        let host = gw;
        try { host = new URL(gw).hostname; } catch {}
        linkRow.appendChild(
          el('a', {
            className: 'btn btn-secondary btn-sm',
            href: `${gw}${m.ipfs.events_cid}`,
            target: '_blank',
            rel: 'noopener',
            title: 'Public IPFS gateways may rate-limit (HTTP 429)',
            textContent: `IPFS (${host})`,
          })
        );
      }
    }
    if (m.archive_org && m.archive_org.snapshot_url) {
      linkRow.appendChild(
        el('a', {
          className: 'btn btn-secondary btn-sm',
          href: m.archive_org.snapshot_url,
          target: '_blank',
          rel: 'noopener',
          textContent: 'Archive.org Snapshot',
        })
      );
    }
  }
  linkRow.appendChild(
    el('a', { className: 'btn btn-secondary btn-sm', href: 'app.html#verify', textContent: 'Open Full Proof Verifier →' })
  );
  body.appendChild(linkRow);
}

function renderQrInspector(rawBundle, panel) {
  let parsed;
  try {
    parsed = JSON.parse(rawBundle);
  } catch {
    panel.appendChild(
      el('div', { className: 'result-empty bad-text', textContent: 'Invalid JSON bundle. Paste the complete QR PoO JSON payload.' })
    );
    return;
  }

  const utf8Bytes = new TextEncoder().encode(rawBundle).length;
  const poo = parsed.poo_spv_proof && parsed.poo_spv_proof.poo ? parsed.poo_spv_proof.poo : null;
  const info = el('div', { className: 'result-item' }, [
    el('div', { className: 'kv-grid' }, [
      el('div', { className: 'kv' }, [
        el('span', { className: 'kv-k', textContent: 'Bundle Size (UTF-8)' }),
        el('span', { className: 'kv-v', textContent: `${utf8Bytes} bytes (limit 2048 B)` }),
      ]),
      el('div', { className: 'kv' }, [
        el('span', { className: 'kv-k', textContent: 'Height / Version' }),
        el('span', { className: 'kv-v', textContent: `v${parsed.v ?? '?'} · height ${parsed.height ?? '?'}` }),
      ]),
      el('div', { className: 'kv' }, [
        el('span', { className: 'kv-k', textContent: 'Beneficiary' }),
        el('span', { className: 'kv-v', textContent: poo ? poo.beneficiary : '—' }),
      ]),
      el('div', { className: 'kv' }, [
        el('span', { className: 'kv-k', textContent: 'Amount Retired' }),
        el('span', {
          className: 'kv-v',
          textContent: poo && poo.micro_units ? `${formatMicroUnitsToCredits(poo.micro_units)} tCO2e` : '—',
        }),
      ]),
    ]),
  ]);

  const seqInput = el('input', {
    className: 'field-input',
    type: 'text',
    placeholder: '64-hex pinned sequencer pubkey',
    id: 'qrSeqPubInput',
  });
  const witInput = el('input', {
    className: 'field-input',
    type: 'text',
    placeholder: '{"w1":"<64-hex>"}',
    id: 'qrWitnessInput',
    value: '{}',
  });
  const quorumInput = el('input', {
    className: 'field-input',
    type: 'number',
    min: '1',
    max: '5',
    value: '1',
    id: 'qrQuorumInput',
    'aria-label': 'Witness quorum k',
  });
  const outcome = el('div', { className: 'result-empty', id: 'qrVerifyOutcome', style: 'margin-top:0.65rem;' });
  const btn = el('button', {
    className: 'btn btn-primary btn-sm',
    type: 'button',
    textContent: 'Verify in WASM',
    onClick: () => {
      try {
        const witJson = witInput.value.trim() || '{}';
        const witCount = Object.keys(JSON.parse(witJson)).length;
        const quorum = Number.parseInt(quorumInput.value, 10);
        if (!Number.isInteger(quorum) || quorum < 1) {
          throw new Error('Quorum k must be at least 1.');
        }
        if (witCount < quorum) {
          throw new Error(`Provide at least ${quorum} pinned witness public key(s) to verify quorum.`);
        }
        const res = JSON.parse(
          verify_qr_poo_bundle_wasm(rawBundle, seqInput.value.trim(), witJson, quorum)
        );
        outcome.className = 'ok-text';
        outcome.textContent = `VERIFIED in WebAssembly — ${formatMicroUnitsToCredits(res.micro_units)} tCO2e retired (${res.beneficiary}), ${res.verified_witnesses}/${res.threshold} witness cosignatures.`;
      } catch (err) {
        outcome.className = 'bad-text';
        outcome.textContent = `Verification rejected: ${err && err.message ? err.message : err}`;
      }
    },
  });

  const controls = el('div', { className: 'qr-verify-controls' }, [
    el('label', { className: 'field-label' }, ['Pinned Sequencer PubKey', seqInput]),
    el('label', { className: 'field-label' }, ['Pinned Witness Keys JSON', witInput]),
    el('label', { className: 'field-label' }, ['Quorum k', quorumInput]),
    btn,
  ]);

  info.appendChild(controls);
  info.appendChild(outcome);
  panel.appendChild(info);
}

function runSearch(rawQuery) {
  const q = (rawQuery || '').trim();
  const panel = document.getElementById('searchResults');
  clear(panel);

  if (!q) {
    panel.classList.remove('open');
    return;
  }

  panel.classList.add('open');
  const closeBtn = el('button', {
    className: 'btn btn-secondary btn-sm',
    type: 'button',
    textContent: 'Clear',
    onClick: () => {
      document.getElementById('explorerSearchInput').value = '';
      panel.classList.remove('open');
    },
  });

  if (q.startsWith('{') && q.includes('poo_spv_proof')) {
    panel.appendChild(
      el('div', { className: 'result-head' }, [
        el('div', { className: 'result-title', textContent: 'RFC-010 QR Proof-of-Offset Bundle Detected' }),
        closeBtn,
      ])
    );
    renderQrInspector(q, panel);
    return;
  }

  const needle = q.toLowerCase();
  const matchingEvents = state.entries.filter((e) => entryMatchesQuery(e, needle));
  const matchingUcos = state.liveUcos.filter((u) => ucoMatchesQuery(u, needle));
  const total = matchingEvents.length + matchingUcos.length;

  panel.appendChild(
    el('div', { className: 'result-head' }, [
      el('div', {
        className: 'result-title',
        textContent: total > 0 ? `${total} verified match(es) for "${q}"` : `No matches for "${q}"`,
      }),
      closeBtn,
    ])
  );

  if (total === 0) {
    panel.appendChild(
      el('div', {
        className: 'result-empty',
        textContent: 'Try searching CC-IN-SOLAR-2026-001, PRJ-001, Infosys, TUV NORD, or paste a QR PoO JSON bundle.',
      })
    );
    return;
  }

  const feed = el('div', { className: 'feed-card' });
  for (const uco of matchingUcos) {
    feed.appendChild(buildUcoAccordion(uco));
  }
  for (const entry of [...matchingEvents].reverse()) {
    feed.appendChild(buildEntryAccordion(entry, total === 1));
  }
  panel.appendChild(feed);
}

async function connectLocalNode() {
  const input = document.getElementById('localRpcUrlInput');
  const statusEl = document.getElementById('localNodeStatus');
  const pill = document.getElementById('sourcePill');
  const pillLabel = document.getElementById('sourcePillLabel');
  const tokenInput = document.getElementById('localCookieInput');

  let cleanUrl;
  try {
    cleanUrl = validateLoopbackRpcUrl(input.value);
  } catch (err) {
    statusEl.className = 'node-status bad-text';
    statusEl.textContent = String(err.message || err);
    return;
  }

  statusEl.className = 'node-status muted';
  statusEl.textContent = `Connecting to ${cleanUrl}…`;

  const client = new NodeClient(cleanUrl, tokenInput.value);
  client.setBaseUrl(cleanUrl);
  try {
    const probe = await client.probeConnection();
    if (probe.unauthorized) {
      throw new Error('Daemon requires a .cookie auth token (HTTP 401). Paste your session token above.');
    }
    if (!probe.ok || !probe.status) {
      throw new Error('Local daemon did not respond. Start greymisnomerd first.');
    }
    const status = probe.status;
    const [ucos, peers] = await Promise.all([
      client.listUcos().catch(() => []),
      client.getNetworkPeers().catch(() => ({ peers: [] })),
    ]);

    state.nodeClient = client;
    state.liveStatus = status;
    state.liveUcos = Array.isArray(ucos) ? ucos : [];
    state.livePeers = Array.isArray(peers?.peers) ? peers.peers : [];

    pill.className = 'source-pill live';
    pillLabel.textContent = `Live Node · :${new URL(cleanUrl).port || '9482'}`;
    statusEl.className = 'node-status ok-text';
    statusEl.textContent = `Connected — Chain ${shortHex(status.chainId, 10, 6)} · Height ${status.treeSize} · ${state.liveUcos.length} active UCO(s) · ${state.livePeers.length} peer(s).`;
    renderStats();
    renderFeed();
  } catch (err) {
    state.liveStatus = null;
    state.liveUcos = [];
    state.livePeers = [];
    pill.className = 'source-pill error';
    pillLabel.textContent = 'Public Archive · v1 Log';
    statusEl.className = 'node-status bad-text';
    statusEl.textContent = err && err.message ? err.message : 'Unable to reach local daemon (:9482).';
    renderStats();
    renderFeed();
  }
}

function wireEvents() {
  const form = document.getElementById('explorerSearchForm');
  const input = document.getElementById('explorerSearchInput');
  form.addEventListener('submit', (e) => {
    e.preventDefault();
    runSearch(input.value);
  });

  document.querySelectorAll('[data-quick-query]').forEach((chip) => {
    chip.addEventListener('click', () => {
      const q = chip.getAttribute('data-quick-query') || '';
      if (q === '__LATEST_PROOF__') {
        const trust = document.getElementById('trustDetails');
        trust.open = true;
        trust.scrollIntoView({ behavior: 'smooth', block: 'center' });
        return;
      }
      input.value = q;
      runSearch(q);
    });
  });

  const pill = document.getElementById('sourcePill');
  const drawer = document.getElementById('localNodeDrawer');
  pill.addEventListener('click', () => {
    drawer.classList.toggle('open');
  });

  document.getElementById('btnConnectLocalNode').addEventListener('click', connectLocalNode);
  document.getElementById('btnDisconnectLocalNode').addEventListener('click', () => {
    state.liveStatus = null;
    state.liveUcos = [];
    state.livePeers = [];
    pill.className = 'source-pill';
    document.getElementById('sourcePillLabel').textContent = 'Public Archive · v1 Log';
    document.getElementById('localNodeStatus').className = 'node-status muted';
    document.getElementById('localNodeStatus').textContent = 'Viewing public v1 transparency archive.';
    renderStats();
    renderFeed();
  });

  document.getElementById('localRpcUrlInput').value = DEFAULT_DAEMON_RPC_URL;
}

async function bootstrap() {
  wireEvents();
  try {
    await initWasm();
    state.wasmReady = true;

    const [eventsRes, manifestRes, otsRes] = await Promise.all([
      fetch('events.jsonl', { cache: 'no-store' }),
      fetch('manifest.json', { cache: 'no-store' }).catch(() => null),
      fetch('events.jsonl.ots', { cache: 'no-store' }).catch(() => null),
    ]);

    if (!eventsRes.ok) {
      throw new Error(`Failed to fetch events.jsonl (HTTP ${eventsRes.status})`);
    }
    state.rawEvents = await eventsRes.text();
    state.entries = state.rawEvents
      .split('\n')
      .map((l) => l.trim())
      .filter(Boolean)
      .map((l) => JSON.parse(l));

    state.summary = JSON.parse(replay_event_log(state.rawEvents));

    if (manifestRes && manifestRes.ok) {
      state.manifest = await manifestRes.json();
    }

    if (state.manifest && state.manifest.latest_checkpoint && isSafeRelativePath(state.manifest.latest_checkpoint.path)) {
      const cpRes = await fetch(state.manifest.latest_checkpoint.path, { cache: 'no-store' }).catch(() => null);
      if (cpRes && cpRes.ok) {
        const cpText = await cpRes.text();
        state.checkpoint = JSON.parse(cpText);
        if (state.summary && state.summary.state && state.summary.state.sequencer) {
          try {
            state.checkpointVerified = Boolean(verify_checkpoint(cpText, state.summary.state.sequencer));
          } catch {
            state.checkpointVerified = false;
          }
        }
      }
    }

    if (otsRes && otsRes.ok) {
      const otsBytes = new Uint8Array(await otsRes.arrayBuffer());
      const targetBytes = new TextEncoder().encode(state.rawEvents);
      state.otsSize = otsBytes.length;
      state.otsReport = JSON.parse(verify_ots_wasm(otsBytes, targetBytes));
    }

    renderStats();
    renderFeed();
    renderTrustStrip();
  } catch (err) {
    const feed = document.getElementById('activityFeed');
    clear(feed);
    feed.appendChild(
      el('div', {
        className: 'result-empty bad-text',
        style: 'padding:1.25rem;',
        textContent: `Verification bootstrap error: ${err && err.message ? err.message : err}`,
      })
    );
  }
}

bootstrap();
