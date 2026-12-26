const { test, expect } = require('@playwright/test');

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, Accept',
};

const CHAIN_ID = 'aa'.repeat(32);
const TXID_1 = '11'.repeat(32);
const OWNER_PUB = '22'.repeat(32);
const RECIPIENT_PUB = '33'.repeat(32);

test.describe('RFC-009 (Stage 4.9) Sovereign Node v2 Workbench & SPV Explorer', () => {
  test('Renders live v2 UCOs, peers, mempool safely with zero XSS', async ({ page }) => {
    await page.route('http://127.0.0.1:9482/v1/chain/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({
          chain_id: CHAIN_ID,
          tree_size: '3',
          current_epoch: '2',
          poo_count: '1',
          active_ucos_count: '1',
          latest_checkpoint: null,
          rpc_port: 9482,
          regtest: false,
        }),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/ucos', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify([
          {
            outpoint: `${TXID_1}:0`,
            project_id: '<img src=x onerror="window.__gmXssFired=true">SOLAR-01',
            batch_id: 'B-2026',
            vintage_year: 2026,
            start_micro_unit: '0',
            end_micro_unit: '4500000',
            micro_units: '4500000',
            owner: OWNER_PUB,
            op_index: '1',
            challenge_until_epoch: '0',
          },
        ]),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/network/peers', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({
          node_id: 'bob-win',
          p2p_port: 9483,
          peer_count: 2,
          peers: [
            {
              address: 'wss://alice.example/v1/p2p/ws',
              node_id: 'alice-mac',
              connected_at_secs: 1700000000,
              is_relay: true,
            },
            {
              address: 'abcdefghijklmnopqrstuvwxyz234567abcdefghijklmnopqrstuvwx.onion:9483',
              node_id: 'carol-tor',
              connected_at_secs: 1700000005,
              is_relay: false,
            },
          ],
        }),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/mempool', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({
          count: 1,
          transactions: [
            {
              txid: '44'.repeat(32),
              kind: 'SplitTransfer',
              timestamp: '1700000100',
            },
          ],
        }),
      });
    });

    await page.goto('/app.html');
    await page.waitForSelector('#nodeStatusBadge', { timeout: 15000 });
    await page.click('#nodeStatusBadge');

    // Verify UCO table displays BigInt-formatted credits and interval safely (zero XSS)
    const ucosLocator = page.locator('#daemonUcosContainer');
    await expect(ucosLocator).toContainText('4.5 tCO2e');
    await expect(ucosLocator).toContainText('[0, 4500000)');
    await expect(ucosLocator).toContainText('<img src=x onerror="window.__gmXssFired=true">SOLAR-01');
    const xssFired = await page.evaluate(() => Boolean(window.__gmXssFired));
    expect(xssFired).toBe(false);

    // Switch to Peers & Mempool tab
    await page.click('#daemonTabBtnNetwork');
    await expect(page.locator('#daemonPeersContainer')).toContainText('alice-mac');
    await expect(page.locator('#daemonPeersContainer')).toContainText('wss://alice.example/v1/p2p/ws');
    await expect(page.locator('#daemonPeersContainer')).toContainText('.onion:9483');
    await expect(page.locator('#daemonPeersContainer')).toContainText('RELAY');
    await expect(page.locator('#daemonMempoolContainer')).toContainText('SplitTransfer');
  });

  test('Signs v2 SplitTransfer in client-side WASM and posts contiguous intervals to /v1/tx/submit', async ({ page }) => {
    let submittedTx = null;

    await page.route('http://127.0.0.1:9482/v1/chain/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({
          chain_id: CHAIN_ID,
          tree_size: '1',
          current_epoch: '0',
          poo_count: '0',
          active_ucos_count: '1',
          latest_checkpoint: null,
          rpc_port: 9482,
          regtest: true,
        }),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/ucos', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify([
          {
            outpoint: `${TXID_1}:0`,
            project_id: 'SOLAR-SIGN-01',
            batch_id: 'B-1',
            vintage_year: 2026,
            start_micro_unit: '0',
            end_micro_unit: '10000000',
            micro_units: '10000000',
            owner: OWNER_PUB,
            op_index: '0',
            challenge_until_epoch: '0',
          },
        ]),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/network/peers', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({ node_id: 'alice', p2p_port: 9483, peer_count: 0, peers: [] }),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/mempool', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({ count: 0, transactions: [] }),
      });
    });

    await page.route('http://127.0.0.1:9482/v1/tx/submit', async (route) => {
      if (route.request().method() === 'OPTIONS') {
        await route.fulfill({ status: 204, headers: CORS_HEADERS });
        return;
      }
      submittedTx = JSON.parse(route.request().postData() || '{}');
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        headers: CORS_HEADERS,
        body: JSON.stringify({
          status: 'committed',
          txid: '55'.repeat(32),
          tree_size: '2',
        }),
      });
    });

    await page.goto('/app.html');
    await page.waitForSelector('#nodeStatusBadge', { timeout: 15000 });
    await page.click('#nodeStatusBadge');
    await expect(page.locator('#daemonUcosContainer')).toContainText('SOLAR-SIGN-01');

    // Open Transfer form on the first UCO and sign 3.5 credits (leaving 6.5 change)
    await page.locator('#daemonUcosContainer button', { hasText: 'Transfer' }).click();
    await page.fill('#daemonTxAmountInput', '3.5');
    await page.fill('#daemonTxRecipientInput', RECIPIENT_PUB);
    await page.click('#btnSubmitDaemonTx');

    await expect(page.locator('#daemonTxStatus')).toContainText('Submitted (committed)');
    expect(submittedTx).not.toBeNull();
    expect(submittedTx.SplitTransfer).toBeDefined();
    expect(submittedTx.SplitTransfer.outputs).toHaveLength(2);
    expect(submittedTx.SplitTransfer.outputs[0].start_micro_unit).toBe(0);
    expect(submittedTx.SplitTransfer.outputs[0].end_micro_unit).toBe(3500000);
    expect(submittedTx.SplitTransfer.outputs[0].micro_units).toBe(3500000);
    expect(submittedTx.SplitTransfer.outputs[1].start_micro_unit).toBe(3500000);
    expect(submittedTx.SplitTransfer.outputs[1].end_micro_unit).toBe(10000000);
    expect(submittedTx.SplitTransfer.outputs[1].micro_units).toBe(6500000);
    expect(submittedTx.SplitTransfer.input_signatures).toHaveLength(1);
    expect(submittedTx.SplitTransfer.input_signatures[0]).toHaveLength(128);
  });

  test('Handles HTTP 401 .cookie prompt, rejects non-loopback RPC URLs, and rejects >6 decimals', async ({ page }) => {
    await page.route('http://127.0.0.1:9482/v1/chain/status', async (route) => {
      const auth = route.request().headers()['authorization'] || '';
      if (auth === 'Bearer validtoken123') {
        await route.fulfill({
          status: 200,
          contentType: 'application/json',
          headers: CORS_HEADERS,
          body: JSON.stringify({
            chain_id: CHAIN_ID,
            tree_size: '0',
            current_epoch: '0',
            poo_count: '0',
            active_ucos_count: '0',
            latest_checkpoint: null,
            rpc_port: 9482,
            regtest: false,
          }),
        });
      } else {
        await route.fulfill({ status: 401, headers: CORS_HEADERS, body: 'Unauthorized' });
      }
    });

    await page.goto('/app.html');
    await page.waitForSelector('#nodeStatusBadge', { timeout: 15000 });
    await expect(page.locator('#nodeStatusText')).toHaveText('Public Archive');

    await page.click('#nodeStatusBadge');
    await expect(page.locator('#nodeStatusText')).toHaveText('Auth Required (.cookie)', { timeout: 10000 });
    await expect(page.locator('#daemonModalContent')).toContainText('HTTP 401 Unauthorized');

    // Non-loopback RPC URL must be blocked to prevent leaking .cookie tokens
    await page.fill('#daemonRpcUrlInput', 'https://evil.example:9482');
    await page.click('#btnRefreshDaemonModal');
    await expect(page.locator('#daemonConnError')).toContainText('loopback address');

    // Valid loopback + __cookie__: token unlocks cleanly
    await page.fill('#daemonRpcUrlInput', 'http://127.0.0.1:9482');
    await page.fill('#daemonAuthTokenInput', '__cookie__:validtoken123');
    await page.click('#btnRefreshDaemonModal');
    await expect(page.locator('#nodeStatusText')).toHaveText('Sovereign Node (:9482)');

    // Reject >6 decimal places in BigInt codec
    const precisionErr = await page.evaluate(() => {
      try {
        window.parseCreditsToMicroUnits('1.1234567');
        return null;
      } catch (e) {
        return e.message;
      }
    });
    expect(precisionErr).toContain('maximum 6 decimal places');
  });

  test('Verifies CheckpointHeaderV2 offline via Web Worker + WASM', async ({ page }) => {
    await page.route('http://127.0.0.1:9482/**', async (route) => {
      await route.fulfill({ status: 503, body: 'Offline' });
    });

    await page.goto('/app.html');
    await page.waitForSelector('#nodeStatusBadge', { timeout: 15000 });
    await page.waitForFunction(() => typeof window.verifyCheckpointV2FromUi === 'function');

    // Construct a canonical 178-byte CheckpointHeaderV2 (version=2, tree_size=7)
    const headerHex = await page.evaluate(() => {
      const buf = new Uint8Array(178);
      buf[0] = 0;
      buf[1] = 2; // version 2
      buf.fill(0xaa, 2, 34); // chain_id
      buf[41] = 7; // tree_size = 7
      buf.fill(0xbb, 50, 82); // events_root
      buf.fill(0xcc, 82, 114); // uco_state_root
      buf.fill(0xdd, 114, 146); // poo_archive_root
      buf.fill(0xee, 146, 178); // active_validators_hash
      return Array.from(buf).map((b) => b.toString(16).padStart(2, '0')).join('');
    });
    const note = `greymisnomer/v2\n7\n${'bb'.repeat(32)}\n${headerHex}\n`;

    await page.click('#nodeStatusBadge');
    await page.click('#daemonTabBtnSpv');
    await page.fill('#daemonSpvCheckpointInput', note);
    await page.click('#btnVerifyCheckpointV2');

    await expect(page.locator('#daemonSpvResultContainer')).toContainText('PASS — CheckpointHeaderV2 Structure (Sig Unchecked)');
    await expect(page.locator('#daemonSpvResultContainer')).toContainText('tree_size: 7 (178 bytes)');
    await expect(page.locator('#daemonSpvExpectedRootInput')).toHaveValue('cc'.repeat(32));

    // Reject oversized (>2 KB) RFC-010 QR PoO bundle cleanly in Worker WASM
    await page.fill('#daemonSpvSeqPubInput', '11'.repeat(32));
    await page.fill('#daemonSpvWitnessKeysInput', JSON.stringify({ w1: '22'.repeat(32) }));
    await page.fill('#daemonSpvQrBundleInput', 'x'.repeat(2049));
    await page.click('#btnVerifyQrPooBundle');
    await expect(page.locator('#daemonSpvResultContainer')).toContainText('FAIL — RFC-010 QR PoO Bundle Verification');
    await expect(page.locator('#daemonSpvResultContainer')).toContainText('limit 2048 bytes');
  });
});
