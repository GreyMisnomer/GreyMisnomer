const { test, expect } = require('@playwright/test');

test.describe('Public Ledger Explorer Gateway (docs/index.html)', () => {
  test('Loads live WASM-verified archive stats, clean feed, proof strip, and v2.0.1-alpha downloads with zero console errors', async ({ page }) => {
    const errors = [];
    page.on('console', (msg) => {
      if (msg.type() === 'error') errors.push(msg.text());
    });
    page.on('pageerror', (err) => errors.push(err.message));

    await page.goto('/index.html');

    await expect(page.locator('#statEvents')).toHaveText('5', { timeout: 10000 });
    await expect(page.locator('#statIssued')).toHaveText('1,000 t');
    await expect(page.locator('#statRetired')).toHaveText('200 t');
    await expect(page.locator('#statOts')).toContainText(/Pending BTC|BTC #/);

    await expect(page.locator('#sourcePillLabel')).toContainText('Public Archive');
    await expect(page.locator('#activityFeed .tx-row')).toHaveCount(5);
    await expect(page.locator('#activityFeed')).toContainText('200 tCO2e permanently retired');
    await expect(page.locator('#activityFeed')).toContainText('TUV NORD Carbon Bureau');

    // Proof details start collapsed and expand cleanly on demand
    const trust = page.locator('#trustDetails');
    await expect(trust).not.toHaveAttribute('open', '');
    await trust.locator('summary').click();
    await expect(trust).toHaveAttribute('open', '');
    await expect(page.locator('#pillReplay')).toContainText('VERIFIED');
    await expect(page.locator('#pillCheckpoint')).toContainText('VALID');

    // Downloads point directly to v2.0.1-alpha archives
    await expect(page.locator('#downloads')).toContainText('v2.0.1-alpha');
    await expect(page.locator('a[href*="grey-misnomer-aarch64-apple-darwin.tar.gz"]')).toBeVisible();
    await expect(page.locator('a[href*="grey-misnomer-x86_64-pc-windows-msvc.zip"]')).toBeVisible();

    expect(errors).toEqual([]);
  });

  test('Polymorphic search filters ledger safely and detects QR PoO bundles', async ({ page }) => {
    await page.goto('/index.html');
    await expect(page.locator('#statEvents')).toHaveText('5', { timeout: 10000 });

    // Quick chip search
    await page.click('button[data-quick-query="Infosys"]');
    const results = page.locator('#searchResults');
    await expect(results).toHaveClass(/open/);
    await expect(results).toContainText('1 verified match');
    await expect(results).toContainText('Infosys Bangalore Campus Scope 2 Offset');

    // Internal JSON key names like "payload" must NOT match data search
    await page.fill('#explorerSearchInput', 'payload');
    await page.click('#btnExplorerSearch');
    await expect(results).toContainText('No matches for');

    // XSS payload must render as plain text, never execute
    await page.fill('#explorerSearchInput', '<img src=x onerror="window.__xss=1">');
    await page.click('#btnExplorerSearch');
    await expect(results).toContainText('No matches for');
    const xssFired = await page.evaluate(() => Boolean(window.__xss));
    expect(xssFired).toBe(false);

    // Pasted QR PoO JSON routes to inline bundle verifier and rejects missing witness key
    const fakeQr = JSON.stringify({
      v: 2,
      chain_id: '00'.repeat(32),
      height: '3',
      header_v2_hex: '00'.repeat(178),
      sequencer_sig_hex: '00'.repeat(64),
      c2sp_cosigs: [],
      poo_spv_proof: {
        poo: {
          beneficiary: 'QR Test Org',
          micro_units: '1500000',
        },
      },
    });
    await page.fill('#explorerSearchInput', fakeQr);
    await page.click('#btnExplorerSearch');
    await expect(results).toContainText('QR Proof-of-Offset Bundle Detected');
    await expect(results).toContainText('1.5 tCO2e');
    await expect(page.locator('#qrQuorumInput')).toBeVisible();
    await page.click('#searchResults button:has-text("Verify in WASM")');
    await expect(page.locator('#qrVerifyOutcome')).toContainText('Provide at least 1 pinned witness');
  });

  test('On-demand local node (:9482) switches live stats, searches BigInt UCOs, and handles 401 cleanly', async ({ page }) => {
    await page.route('http://127.0.0.1:9482/v1/chain/status', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify({
          chain_id: 'ab'.repeat(32),
          tree_size: '3',
          current_epoch: '1',
          poo_count: '1',
          active_ucos_count: '1',
          rpc_port: 9482,
          regtest: false,
        }),
      });
    });
    await page.route('http://127.0.0.1:9482/v1/ucos', async (route) => {
      await route.fulfill({
        status: 200,
        contentType: 'application/json',
        body: JSON.stringify([
          {
            outpoint: `${'cd'.repeat(32)}:0`,
            project_id: 'SOLAR-LIVE-01',
            batch_id: 'B-1',
            vintage_year: 2026,
            start_micro_unit: '0',
            end_micro_unit: '2500000',
            micro_units: '2500000',
            owner: 'ef'.repeat(32),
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
        body: JSON.stringify({ peers: [{ node_id: 'bob-win' }] }),
      });
    });

    await page.goto('/index.html');
    await expect(page.locator('#statEvents')).toHaveText('5', { timeout: 10000 });

    await page.click('#sourcePill');
    await page.click('#btnConnectLocalNode');

    await expect(page.locator('#sourcePillLabel')).toContainText('Live Node');
    await expect(page.locator('#statEvents')).toHaveText('3');
    await expect(page.locator('#statIssuedLabel')).toHaveText('Active Credits');
    await expect(page.locator('#statIssued')).toHaveText('2.5 t');
    await expect(page.locator('#statOtsLabel')).toHaveText('Connected Peers');
    await expect(page.locator('#statOts')).toContainText('1 peer');

    // BigInt-safe search over live UCO
    await page.fill('#explorerSearchInput', 'SOLAR-LIVE-01');
    await page.click('#btnExplorerSearch');
    await expect(page.locator('#searchResults')).toContainText('2.5 tCO2e active');

    // Live node with 0 active UCOs must show honest empty state, NOT v1 archive rows
    await page.route('http://127.0.0.1:9482/v1/ucos', async (route) => {
      await route.fulfill({ status: 200, contentType: 'application/json', body: '[]' });
    });
    await page.click('#btnConnectLocalNode');
    await expect(page.locator('#activityFeed')).toContainText('0 active UCO outputs yet');

    // Switch back to 401 and verify clear .cookie message
    await page.route('http://127.0.0.1:9482/v1/chain/status', async (route) => {
      await route.fulfill({ status: 401, body: 'Unauthorized' });
    });
    await page.click('#btnConnectLocalNode');
    await expect(page.locator('#localNodeStatus')).toContainText('401');
    await expect(page.locator('#sourcePillLabel')).toContainText('Public Archive');
  });
});
