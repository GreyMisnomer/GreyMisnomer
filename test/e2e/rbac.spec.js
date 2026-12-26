const { test, expect } = require('@playwright/test');

test.describe('Role-Based Access Control (RBAC) Core Flows', () => {

  test('Developer can see Mint button for own project, Buyer cannot', async ({ page }) => {
    await page.goto('/app.html');
    
    // Wait for WASM module to load (the page shows a role switcher only after init)
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    // Developer registers a project
    await page.selectOption('#roleSwitcher', 'developer');
    await page.click('#nav-projects');
    
    await page.fill('#prj-name', 'E2E Solar Project');
    await page.fill('#prj-id', 'E2E-SOL-001');
    await page.click('button:has-text("Register Project")');
    
    // Verify project appears in the list
    const devTable = await page.textContent('#projectsList');
    expect(devTable).toContain('E2E-SOL-001');
    
    // Switch to Buyer
    await page.selectOption('#roleSwitcher', 'buyer');
    
    // Ensure buyer cannot see the Projects tab in sidebar (truly hidden, not just dimmed)
    await expect(page.locator('#nav-projects')).toBeHidden();
    
    // Force navigate via JS (simulate malicious buyer)
    await page.evaluate(() => window.navigate('projects'));
    
    // The navigate function should reject and show toast
    const toast = page.locator('#toast');
    await expect(toast).toHaveText('This module is not available for your current role.');
  });

  test('Toast notification auto-dismisses after timeout', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    // Switch to auditor (most restricted role)
    await page.selectOption('#roleSwitcher', 'auditor');

    // Attempt to navigate to a locked module
    await page.evaluate(() => window.navigate('projects'));

    // Toast should appear
    const toast = page.locator('#toast');
    await expect(toast).toHaveClass(/show/);

    // Wait 6 seconds for auto-dismiss (JS timeout is 5s)
    await page.waitForTimeout(6000);
    
    // Toast should no longer have the 'show' class
    await expect(toast).not.toHaveClass(/show/);
  });

  test('Unauthorized nav items are truly hidden for each role (not just dimmed)', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    // Default role is read-only Public Viewer
    await expect(page.locator('#roleSwitcher')).toHaveValue('viewer');
    await expect(page.locator('#nav-projects')).toBeHidden();
    await expect(page.locator('#nav-signer')).toBeHidden();
    await expect(page.locator('#nav-mempool')).toBeHidden();
    await expect(page.locator('#btnKeyManager')).toBeHidden();
    await expect(page.locator('#btnMempoolTracker')).toBeHidden();

    // Buyer: projects, mrv, verification, governance, admin hidden
    await page.selectOption('#roleSwitcher', 'buyer');
    await expect(page.locator('#nav-projects')).toBeHidden();
    await expect(page.locator('#nav-mrv')).toBeHidden();
    await expect(page.locator('#nav-verification')).toBeHidden();
    await expect(page.locator('#nav-governance')).toBeHidden();
    await expect(page.locator('#nav-admin')).toBeHidden();
    // marketplace, portfolio, audit, dashboard visible
    await expect(page.locator('#nav-marketplace')).toBeVisible();
    await expect(page.locator('#nav-portfolio')).toBeVisible();
    await expect(page.locator('#nav-dashboard')).toBeVisible();

    // Validator: projects, mrv, marketplace, portfolio, signer, mempool hidden
    await page.selectOption('#roleSwitcher', 'validator');
    await expect(page.locator('#nav-projects')).toBeHidden();
    await expect(page.locator('#nav-mrv')).toBeHidden();
    await expect(page.locator('#nav-marketplace')).toBeHidden();
    await expect(page.locator('#nav-portfolio')).toBeHidden();
    await expect(page.locator('#nav-signer')).toBeHidden();
    await expect(page.locator('#nav-mempool')).toBeHidden();
    // governance, verification, registry, audit visible
    await expect(page.locator('#nav-governance')).toBeVisible();
    await expect(page.locator('#nav-verification')).toBeVisible();

    // Auditor: strictly read-only — NO signer, NO queue, NO keys button
    await page.selectOption('#roleSwitcher', 'auditor');
    await expect(page.locator('#nav-signer')).toBeHidden();
    await expect(page.locator('#nav-mempool')).toBeHidden();
    await expect(page.locator('#btnKeyManager')).toBeHidden();
    await expect(page.locator('#btnMempoolTracker')).toBeHidden();

    // Admin: all modules visible
    await page.selectOption('#roleSwitcher', 'admin');
    await expect(page.locator('#nav-projects')).toBeVisible();
    await expect(page.locator('#nav-governance')).toBeVisible();
    await expect(page.locator('#nav-marketplace')).toBeVisible();
    await expect(page.locator('#nav-verification')).toBeVisible();
    await expect(page.locator('#nav-signer')).toBeVisible();
  });

  test('Role switch auto-redirects to dashboard if current view is locked', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    // As developer, navigate to projects
    await page.selectOption('#roleSwitcher', 'developer');
    await page.click('#nav-projects');
    await expect(page.locator('#view-projects')).toHaveClass(/active/);

    // Switch to buyer — projects is locked, should auto-redirect to dashboard
    await page.selectOption('#roleSwitcher', 'buyer');
    await expect(page.locator('#view-dashboard')).toHaveClass(/active/);
  });

  test('Audit tab displays empty state when no credits minted, and renders real invariant checks', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    // Step 1: Check audit tab initial empty state
    await page.selectOption('#roleSwitcher', 'auditor');
    await page.click('#nav-audit');
    await expect(page.locator('#view-audit')).toHaveClass(/active/);
    const emptyState = page.locator('#auditGrid .empty-state');
    await expect(emptyState).toContainText('No Audit Data');

    // Step 2: Switch to Admin and register a project
    await page.selectOption('#roleSwitcher', 'admin');
    await page.click('#nav-projects');
    await page.click('button:has-text("+ Register Project")');

    // Step 3: Go to MRV and commit demo dataset
    await page.click('#nav-mrv');
    await page.click('button:has-text("Seed Demo Dataset")');
    await page.click('button:has-text("Compute Merkle Tree Commitment")');
    await expect(page.locator('#mrvCommitmentDisplay')).toContainText('Merkle Commitment Successful');

    // Step 4: Go to Verification and approve PoI
    await page.click('#nav-verification');
    await page.click('button:has-text("Approve & Issue PoI")');

    // Step 5: Go to Projects and Mint credits
    await page.click('#nav-projects');
    await page.click('button:has-text("🪙 Mint")');

    // Step 6: Go to Audit view and verify all 7 invariant checks pass
    await page.click('#nav-audit');
    await expect(page.locator('#view-audit')).toHaveClass(/active/);

    const cards = page.locator('#auditGrid .audit-card');
    await expect(cards).toHaveCount(7);
    for (let i = 0; i < 7; i++) {
      await expect(cards.nth(i)).toHaveClass(/ok/);
    }
  });

  test('Public Immutable Ledger WASM verifier independently verifies events.jsonl and all 7 invariants', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    // Navigate to Audit view
    await page.selectOption('#roleSwitcher', 'auditor');
    await page.click('#nav-audit');
    await expect(page.locator('#view-audit')).toHaveClass(/active/);

    // Verify verification badge shows verified status
    const badge = page.locator('#ledgerVerificationBadge');
    await expect(badge).toHaveClass(/ok/, { timeout: 10000 });
    await expect(badge).toContainText('VERIFIED');

    // Check chain status and metrics
    await expect(page.locator('#ledgerChainStatus')).toContainText('VALID');
    await expect(page.locator('#ledgerEventsCount')).toContainText('5');
    await expect(page.locator('#ledgerActiveSupply')).toContainText('800');
    await expect(page.locator('#ledgerRetiredSupply')).toContainText('200');

    // Check all 7 public ledger invariant cards
    const publicCards = page.locator('#publicLedgerInvariantsGrid .audit-card');
    await expect(publicCards).toHaveCount(7);
    for (let i = 0; i < 7; i++) {
      await expect(publicCards.nth(i)).toHaveClass(/ok/);
    }

    // Check all 3 cryptographic authorization invariant cards
    const authCards = page.locator('#publicLedgerAuthGrid .audit-card');
    await expect(authCards).toHaveCount(3);
    for (let i = 0; i < 3; i++) {
      await expect(authCards.nth(i)).toHaveClass(/ok/);
    }

    // Check that sequential events table rendered all 5 events
    const rows = page.locator('#ledgerEventsTableBody tr');
    await expect(rows).toHaveCount(5);
  });

  test('Public Ledger Tamper Sandbox detects forged entry and displays cryptographic rejection', async ({ page }) => {
    await page.goto('/app.html');
    await page.waitForSelector('#roleSwitcher', { timeout: 15000 });

    await page.click('#nav-audit');
    await expect(page.locator('#view-audit')).toHaveClass(/active/);

    // Open Tamper Sandbox
    await page.click('#btnToggleTamperSandbox');
    await expect(page.locator('#tamperSandbox')).toBeVisible();

    // Trigger corruption test
    await page.click('button:has-text("Corrupt a Hash")');

    // Banner should show cryptographic rejection
    const banner = page.locator('#tamperResultBanner');
    await expect(banner).toBeVisible();
    await expect(banner).toHaveClass(/error/);
    await expect(banner).toContainText('WASM CRYPTOGRAPHIC REJECTION');

    // Reset back
    await page.click('button:has-text("Reset to Authentic Log")');
    await page.click('button:has-text("Replay Modified Log in WASM")');
    await expect(banner).toHaveClass(/success/);
    await expect(banner).toContainText('REPLAY SUCCESS');
  });

});