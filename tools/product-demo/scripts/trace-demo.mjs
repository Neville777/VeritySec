/**
 * trace-demo.mjs — Playwright Trace Viewer demo for VeritySec
 *
 * Records a full workflow (login -> dashboard -> academy -> browse) with:
 *   - Playwright Tracing (screenshots, DOM snapshots, sources)
 *   - Video recording (1920x1080)
 *   - Manual screenshots at key moments
 *
 * Output:  ./output/trace.zip   (open with: npx playwright show-trace output/trace.zip)
 *          ./output/video/       (webm video)
 *          ./output/screenshots/ (png screenshots)
 */

import { chromium } from 'playwright';
import { mkdirSync, existsSync } from 'fs';
import { resolve, dirname } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const OUTPUT_DIR = resolve(__dirname, '..', 'output');
const SCREENSHOTS_DIR = resolve(OUTPUT_DIR, 'screenshots');
const VIDEO_DIR = resolve(OUTPUT_DIR, 'video');
const TRACE_PATH = resolve(OUTPUT_DIR, 'trace.zip');

const BASE_URL = 'https://localhost:8765';
const CREDENTIALS = { username: 'admin', password: 'VerityReplay2026!' };

// Ensure output directories exist
for (const dir of [OUTPUT_DIR, SCREENSHOTS_DIR, VIDEO_DIR]) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

/** Helper: take a named screenshot and log it */
async function snap(page, name) {
  const path = resolve(SCREENSHOTS_DIR, `${name}.png`);
  await page.screenshot({ path, fullPage: false });
  console.log(`  [screenshot] ${name}.png`);
}

/** Helper: wait a moment for animations / data loads */
function pause(ms = 1500) {
  return new Promise(r => setTimeout(r, ms));
}

async function main() {
  console.log('=== VeritySec Trace Demo ===\n');

  // 1. Launch browser
  console.log('[1] Launching Chromium...');
  const browser = await chromium.launch({
    headless: true,
    args: ['--disable-gpu', '--no-sandbox'],
  });

  // 2. Create context with video recording + ignore self-signed cert
  console.log('[2] Creating browser context (video + ignoreHTTPSErrors)...');
  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport: { width: 1920, height: 1080 },
    recordVideo: {
      dir: VIDEO_DIR,
      size: { width: 1920, height: 1080 },
    },
    locale: 'en-US',
    colorScheme: 'dark',
  });

  // 3. Start tracing
  console.log('[3] Starting tracing (screenshots + snapshots + sources)...');
  await context.tracing.start({
    screenshots: true,
    snapshots: true,
    sources: true,
  });

  const page = await context.newPage();
  page.setDefaultTimeout(15000);

  try {
    // ===== STEP A: Navigate to app =====
    console.log('\n--- A. Navigating to VeritySec app ---');
    await page.goto(`${BASE_URL}/app`, { waitUntil: 'networkidle' });
    await pause(1000);
    await snap(page, '01-app-loaded');

    // ===== STEP B: Login =====
    console.log('--- B. Logging in ---');

    // Wait for the login overlay to appear (it may auto-show or we may need to trigger it)
    const loginOverlay = page.locator('#login-overlay');
    const loginVisible = await loginOverlay.isVisible().catch(() => false);

    if (!loginVisible) {
      console.log('  Login overlay not visible yet, waiting...');
      // The app may show login after a short delay or require interaction
      await pause(2000);
    }

    // Check again - if still not visible, the app might auto-redirect to login
    const loginForm = page.locator('#login-form');
    const formVisible = await loginForm.isVisible({ timeout: 5000 }).catch(() => false);

    if (formVisible) {
      console.log('  Filling login form...');
      await page.fill('#login-username', CREDENTIALS.username);
      await page.fill('#login-password', CREDENTIALS.password);
      await snap(page, '02-login-filled');

      console.log('  Submitting...');
      await page.click('#login-form button[type="submit"]');
      await pause(3000);
      await snap(page, '03-post-login');
    } else {
      console.log('  Login form not found - may already be authenticated');
      await snap(page, '02-no-login-form');
    }

    // ===== STEP C: Dashboard =====
    console.log('--- C. Dashboard ---');
    // After login we should be on the dashboard
    await page.waitForSelector('.main-sidebar', { timeout: 10000 }).catch(() => {
      console.log('  Warning: main sidebar not found');
    });
    await pause(2000);
    await snap(page, '04-dashboard');

    // ===== STEP D: Navigate to Academy =====
    console.log('--- D. Navigating to Academy ---');
    // Click the Academy nav item
    const academyNav = page.locator('.nav-item[data-page="academy"] .nav-item-content');
    if (await academyNav.isVisible().catch(() => false)) {
      await academyNav.click();
      await pause(2000);
      await snap(page, '05-academy-main');
    } else {
      // Try direct navigation via hash
      console.log('  Academy nav not visible, trying hash navigation...');
      await page.evaluate(() => {
        if (typeof switchPage === 'function') switchPage('academy');
      });
      await pause(2000);
      await snap(page, '05-academy-main');
    }

    // ===== STEP E: Browse Academy tabs =====
    console.log('--- E. Browsing Academy tabs ---');

    // Learning Paths tab (default)
    console.log('  [tab] Learning Paths');
    await pause(1500);
    await snap(page, '06-academy-paths');

    // My Enrollments tab
    const enrollmentsTab = page.locator('button[data-tab="enrollments"]');
    if (await enrollmentsTab.isVisible().catch(() => false)) {
      console.log('  [tab] My Enrollments');
      await enrollmentsTab.click();
      await pause(1500);
      await snap(page, '07-academy-enrollments');
    }

    // Progress tab
    const progressTab = page.locator('button[data-tab="progress"]');
    if (await progressTab.isVisible().catch(() => false)) {
      console.log('  [tab] Progress');
      await progressTab.click();
      await pause(1500);
      await snap(page, '08-academy-progress');
    }

    // Labs tab
    const labsTab = page.locator('button[data-tab="labs"]');
    if (await labsTab.isVisible().catch(() => false)) {
      console.log('  [tab] Labs');
      await labsTab.click();
      await pause(1500);
      await snap(page, '09-academy-labs');
    }

    // ===== STEP F: Visit Projects page =====
    console.log('--- F. Navigating to Projects ---');
    const projectsNav = page.locator('.nav-item[data-page="projects"] .nav-item-content');
    if (await projectsNav.isVisible().catch(() => false)) {
      await projectsNav.click();
      await pause(2000);
      await snap(page, '10-projects');
    } else {
      await page.evaluate(() => {
        if (typeof switchPage === 'function') switchPage('projects');
      });
      await pause(2000);
      await snap(page, '10-projects');
    }

    // ===== STEP G: Visit Vulnerabilities page =====
    console.log('--- G. Navigating to Vulnerabilities ---');
    const vulnNav = page.locator('.nav-item[data-page="vulnerabilities"] .nav-item-content');
    if (await vulnNav.isVisible().catch(() => false)) {
      await vulnNav.click();
      await pause(2000);
      await snap(page, '11-vulnerabilities');
    } else {
      await page.evaluate(() => {
        if (typeof switchPage === 'function') switchPage('vulnerabilities');
      });
      await pause(2000);
      await snap(page, '11-vulnerabilities');
    }

    // ===== STEP H: Visit MITRE ATT&CK page =====
    console.log('--- H. Navigating to MITRE ATT&CK ---');
    await page.evaluate(() => {
      if (typeof switchPage === 'function') switchPage('mitre-attack');
    });
    await pause(2000);
    await snap(page, '12-mitre-attack');

    // ===== STEP I: Return to Dashboard =====
    console.log('--- I. Returning to Dashboard ---');
    await page.evaluate(() => {
      if (typeof switchPage === 'function') switchPage('dashboard');
    });
    await pause(1500);
    await snap(page, '13-dashboard-final');

    console.log('\n=== Workflow complete ===');

  } catch (err) {
    console.error(`\n[ERROR] ${err.message}`);
    await snap(page, 'error-state').catch(() => {});
  }

  // 4. Stop tracing and save
  console.log('\n[4] Stopping tracing...');
  await context.tracing.stop({ path: TRACE_PATH });
  console.log(`  Trace saved to: ${TRACE_PATH}`);

  // 5. Close and save video
  console.log('[5] Closing context (finalizing video)...');
  const videoPath = await page.video()?.path();
  await context.close();
  await browser.close();

  if (videoPath) {
    console.log(`  Video saved to: ${videoPath}`);
  }

  console.log('\n=== Done ===');
  console.log(`\nOutput files:`);
  console.log(`  Trace:       ${TRACE_PATH}`);
  console.log(`  Screenshots: ${SCREENSHOTS_DIR}/`);
  console.log(`  Video:       ${VIDEO_DIR}/`);
  console.log(`\nTo view the trace:`);
  console.log(`  npx playwright show-trace ${TRACE_PATH}`);
}

main().catch(err => {
  console.error('Fatal error:', err);
  process.exit(1);
});
