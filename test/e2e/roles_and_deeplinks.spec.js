const { test, expect } = require('@playwright/test');

test.describe('Role-Only Visibility, Zero Console Errors & Deep-Link Routing', () => {
  test('Public Viewer loads read-only with live verified metrics, zero console/HTTP errors, and no admin clutter', async ({ page }) => {
    const consoleErrors = [];
    const httpErrors = [];
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('response', (r) => {
      if (r.status() >= 400) httpErrors.push(`${r.status()} ${r.url()}`);
    });

    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });
    await expect(page.locator('#dash-pub-events')).toHaveText('5', { timeout: 10000 });
    await expect(page.locator('#dash-pub-status')).toContainText('Verified');

    // Public viewer only sees public read-only nav items
    await expect(page.locator('#roleSwitcher')).toHaveValue('viewer');
    await expect(page.locator('#modeBadge')).toContainText('Read-Only Public View');
    for (const id of ['#nav-dashboard', '#nav-registry', '#nav-marketplace', '#nav-audit']) {
      await expect(page.locator(id)).toBeVisible();
    }
    for (const id of ['#nav-projects', '#nav-mrv', '#nav-verification', '#nav-portfolio', '#nav-signer', '#nav-mempool', '#nav-governance', '#nav-admin', '#btnKeyManager', '#btnMempoolTracker']) {
      await expect(page.locator(id)).toBeHidden();
    }

    expect(consoleErrors).toEqual([]);
    expect(httpErrors).toEqual([]);
  });

  test('Every deep-link routes accurately, blocks unauthorized roles inline, and handles unknown hashes without errors', async ({ page }) => {
    const consoleErrors = [];
    const httpErrors = [];
    page.on('console', (m) => {
      if (m.type() === 'error') consoleErrors.push(m.text());
    });
    page.on('response', (r) => {
      if (r.status() >= 400) httpErrors.push(`${r.status()} ${r.url()}`);
    });

    // 1. #verify -> Ledger & Proofs
    await page.goto('/app.html#verify');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });
    await expect(page.locator('#view-audit')).toHaveClass(/active/);

    // 2. #projects as viewer -> inline restricted card with 1-click role switch
    await page.goto('/app.html#projects');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });
    await expect(page.locator('#view-access-message')).toHaveClass(/active/);
    await expect(page.locator('#accessCardTitle')).toContainText('Restricted Page: My Projects');
    await page.click('#accessCardActions button:has-text("Switch to Project Developer")');
    await expect(page.locator('#roleSwitcher')).toHaveValue('developer');
    await expect(page.locator('#view-projects')).toHaveClass(/active/);

    // 3. #signer as auditor -> strictly blocked inline
    await page.selectOption('#roleSwitcher', 'auditor');
    await page.evaluate(() => { window.location.hash = '#signer'; });
    await expect(page.locator('#view-access-message')).toHaveClass(/active/);
    await expect(page.locator('#accessCardTitle')).toContainText('Restricted Page: Sign Action');

    // 4. Unknown deep-link -> clear Page Not Found card (never silent empty page)
    await page.evaluate(() => { window.location.hash = '#does-not-exist'; });
    await expect(page.locator('#view-access-message')).toHaveClass(/active/);
    await expect(page.locator('#accessCardTitle')).toContainText('Page Not Found (#does-not-exist)');
    await page.click('#accessCardActions button:has-text("Go to Overview")');
    await expect(page.locator('#view-dashboard')).toHaveClass(/active/);

    // 5. #sandbox -> explicit opt-in Admin Sandbox
    await page.goto('/app.html#sandbox');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });
    await expect(page.locator('#roleSwitcher')).toHaveValue('admin');
    await expect(page.locator('#nav-admin')).toBeVisible();

    // 6. #wallet -> opens node wallet modal (intercept offline cleanly)
    await page.route('http://127.0.0.1:9482/**', async (route) => {
      await route.fulfill({ status: 503, body: 'Offline' });
    });
    await page.goto('/app.html#wallet');
    await page.waitForSelector('#modalDaemon.show', { timeout: 15000 });

    // 7. index.html handoff deep-links resolve to valid targets
    await page.goto('/index.html');
    await expect(page.locator('a[href="app.html#wallet"]')).toBeVisible();
    await expect(page.locator('a[href="app.html#sandbox"]')).toBeVisible();

    expect(consoleErrors.filter((e) => !e.includes('503'))).toEqual([]);
    expect(httpErrors.filter((e) => !e.startsWith('503'))).toEqual([]);
  });

  test('Role switcher maintains unified plain-English identities without 0x mismatches', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    await page.selectOption('#roleSwitcher', 'developer');
    await expect(page.locator('#dashDesc')).toContainText('ABC Solar Energy Pvt. Ltd.');
    await expect(page.locator('#admin-wallet')).not.toHaveValue(/^0x/);

    await page.selectOption('#roleSwitcher', 'validator');
    await expect(page.locator('#dashDesc')).toContainText('Bureau of Energy Efficiency');
    await expect(page.locator('#admin-wallet')).not.toHaveValue(/^0x/);

    await page.selectOption('#roleSwitcher', 'buyer');
    await expect(page.locator('#dashDesc')).toContainText('GreenCorp Industries');
    await expect(page.locator('#admin-wallet')).not.toHaveValue(/^0x/);

    await page.selectOption('#roleSwitcher', 'auditor');
    await expect(page.locator('#dashDesc')).toContainText('Independent Audit Firm');
  });
});
