#!/usr/bin/env node
/**
 * demo-engine.mjs — Pure capture engine. No editorial content.
 *
 * Records a real VeritySec workflow via Playwright, producing:
 *   - Video (.webm)
 *   - Trace (.zip with DOM snapshots, network, screenshots)
 *   - Manual screenshots at key action boundaries
 *   - Action log (what happened, when, what was on screen)
 *
 * Usage:
 *   node scripts/demo-engine.mjs scenarios/academy-tour.json
 *   node scripts/demo-engine.mjs scenarios/academy-tour.json --headed
 *   node scripts/demo-engine.mjs scenarios/academy-tour.json --format vertical
 *   node scripts/demo-engine.mjs scenarios/academy-tour.json --all-formats
 */

import { chromium } from 'playwright';
import { mkdirSync, existsSync, readFileSync, writeFileSync } from 'fs';
import { resolve, dirname, basename } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));
const ROOT = resolve(__dirname, '..');
const BASE_URL = 'https://localhost:8765';
const CREDENTIALS = { username: 'admin', password: 'VerityReplay2026!' };

const VIEWPORTS = {
  landscape: { width: 1920, height: 1080, label: '16:9 Landscape' },
  vertical:  { width: 1080, height: 1920, label: '9:16 Vertical' },
  square:    { width: 1080, height: 1080, label: '1:1 Square' },
};

const args = process.argv.slice(2);
const scenarioFile = args.find(a => !a.startsWith('--'));
const headed = args.includes('--headed');
const allFormats = args.includes('--all-formats');

function getOpt(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
  const eq = args.find(a => a.startsWith(`--${name}=`));
  if (eq) return eq.split('=').slice(1).join('=');
  return fallback;
}

const requestedFormat = getOpt('format', 'landscape');
const cursorProfile = getOpt('cursor', 'natural');

const CURSOR_PROFILES = {
  natural:   { speedMul: 1.0, dwellMin: 50,  dwellRange: 80,  ripple: true },
  cinematic: { speedMul: 0.6, dwellMin: 100, dwellRange: 120, ripple: true },
  fast:      { speedMul: 2.5, dwellMin: 20,  dwellRange: 30,  ripple: true },
  off:       { speedMul: 0,   dwellMin: 0,   dwellRange: 0,   ripple: false },
};

if (!scenarioFile) {
  console.log('Usage: node scripts/demo-engine.mjs <scenario.json> [--headed] [--cursor natural|cinematic|fast|off]');
  process.exit(1);
}

const scenario = JSON.parse(readFileSync(resolve(ROOT, scenarioFile), 'utf8'));
const cursorConfig = CURSOR_PROFILES[scenario.cursorProfile || cursorProfile] || CURSOR_PROFILES.natural;

function pause(ms) { return new Promise(r => setTimeout(r, ms)); }

// ─── Tracking injection script (runs in-page) ───────────────────────
const TRACKING_SCRIPT = `
window.__demoTracking = (() => {
  const elements = [];
  let elementIntervalId = null;
  const redactCount = { total: 0 };
  let redactObserver = null;

  const startTime = Date.now();
  function ts() { return (Date.now() - startTime) / 1000; }

  // ── Element bounds tracking (for camera system) ──
  function scanElements(selectors) {
    const t = ts();
    for (const [id, sel] of Object.entries(selectors || {})) {
      const el = document.querySelector(sel);
      if (el) {
        const r = el.getBoundingClientRect();
        elements.push({
          time: parseFloat(t.toFixed(2)),
          elementId: id,
          selector: sel,
          bounds: { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) },
          visible: r.width > 0 && r.height > 0 && r.top < window.innerHeight && r.bottom > 0
        });
      }
    }
  }

  // ── DOM-level redaction (replaces text before capture) ──
  const SOLID_BLOCK = '\\u2588'; // █

  function redactTextInNode(node, patterns, replacements) {
    if (node.nodeType === Node.TEXT_NODE) {
      let text = node.textContent;
      let changed = false;
      for (let i = 0; i < patterns.length; i++) {
        if (text.includes(patterns[i])) {
          text = text.split(patterns[i]).join(replacements[i]);
          changed = true;
          redactCount.total++;
        }
      }
      if (changed) node.textContent = text;
      return;
    }
    if (node.nodeType === Node.ELEMENT_NODE) {
      // Redact input/textarea values
      if (node.tagName === 'INPUT' || node.tagName === 'TEXTAREA') {
        let val = node.value || '';
        for (let i = 0; i < patterns.length; i++) {
          if (val.includes(patterns[i])) {
            node.value = val.split(patterns[i]).join(replacements[i]);
            redactCount.total++;
          }
        }
      }
      // Redact title/alt/placeholder attributes
      for (const attr of ['title', 'alt', 'placeholder', 'data-hostname']) {
        const v = node.getAttribute(attr);
        if (!v) continue;
        for (let i = 0; i < patterns.length; i++) {
          if (v.includes(patterns[i])) {
            node.setAttribute(attr, v.split(patterns[i]).join(replacements[i]));
            redactCount.total++;
          }
        }
      }
      for (const child of node.childNodes) {
        redactTextInNode(child, patterns, replacements);
      }
    }
  }

  function startRedaction(patterns) {
    if (!patterns || patterns.length === 0) return;
    const replacements = patterns.map(p => SOLID_BLOCK.repeat(p.length));
    let suppressing = false;

    // Initial pass
    redactTextInNode(document.body, patterns, replacements);

    // Watch for streamed content (LLM responses arrive as DOM mutations)
    redactObserver = new MutationObserver((mutations) => {
      if (suppressing) return;
      suppressing = true;
      try {
        for (const m of mutations) {
          if (m.type === 'childList') {
            for (const node of m.addedNodes) {
              redactTextInNode(node, patterns, replacements);
            }
          } else if (m.type === 'characterData') {
            const text = m.target.textContent;
            for (let i = 0; i < patterns.length; i++) {
              if (text.includes(patterns[i])) {
                m.target.textContent = text.split(patterns[i]).join(replacements[i]);
                redactCount.total++;
              }
            }
          }
        }
      } finally { suppressing = false; }
    });
    redactObserver.observe(document.body, {
      childList: true, subtree: true, characterData: true
    });
  }

  function pushToNode() {
    if (typeof window.__demoTrackingPush === 'function' && elements.length > 0) {
      window.__demoTrackingPush({ elements: [...elements], redactCount: redactCount.total });
      elements.length = 0;
      redactCount.total = 0;
    }
  }

  return {
    start(selectors, patterns, interval) {
      startRedaction(patterns);
      elementIntervalId = setInterval(() => {
        scanElements(selectors);
        pushToNode();
      }, interval || 2000);
      scanElements(selectors);
      // Push before unload so data survives navigation
      window.addEventListener('beforeunload', pushToNode);
    },
    stop() {
      if (elementIntervalId) clearInterval(elementIntervalId);
      if (redactObserver) redactObserver.disconnect();
      pushToNode();
    },
    flush() {
      return { elements: [...elements], redactCount: redactCount.total };
    },
  };
})();
`;

// ─── Smooth cursor motion (ported from demoreel/motion.ts) ───────────
function mulberry32(seed) {
  let a = seed >>> 0;
  return () => {
    a = (a + 0x6d2b79f5) >>> 0;
    let t = a;
    t = Math.imul(t ^ (t >>> 15), t | 1);
    t ^= t + Math.imul(t ^ (t >>> 7), t | 61);
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

function hashString(s) {
  let h = 0;
  for (let i = 0; i < s.length; i++) h = ((h << 5) - h + s.charCodeAt(i)) | 0;
  return h >>> 0;
}

const rand = mulberry32(hashString(scenario.id || scenarioFile || 'demo'));

function easeAimed(t) {
  const cubic = t < 0.5 ? 4 * t * t * t : 1 - (-2 * t + 2) ** 3 / 2;
  const quint = 1 - (1 - t) ** 5;
  return 0.45 * cubic + 0.55 * quint;
}

function travelDuration(distance, targetSize = 40) {
  if (distance < 2) return 0;
  if (cursorConfig.speedMul === 0) return 0;
  const fitts = 190 + 120 * Math.log2(distance / Math.max(targetSize, 8) + 1);
  return Math.round(Math.min(950, Math.max(240, fitts)) / cursorConfig.speedMul);
}

function makePath(from, to) {
  const dx = to.x - from.x, dy = to.y - from.y;
  const dist = Math.hypot(dx, dy);
  const nx = dist > 0 ? -dy / dist : 0;
  const ny = dist > 0 ? dx / dist : 0;
  const arc = dist * (0.06 + rand() * 0.08) * (rand() < 0.5 ? -1 : 1);
  const c1 = { x: from.x + dx * 0.3 + nx * arc, y: from.y + dy * 0.3 + ny * arc };
  const c2 = { x: from.x + dx * 0.75 + nx * arc * 0.4, y: from.y + dy * 0.75 + ny * arc * 0.4 };
  return t => {
    const u = 1 - t;
    return {
      x: u*u*u*from.x + 3*u*u*t*c1.x + 3*u*t*t*c2.x + t*t*t*to.x,
      y: u*u*u*from.y + 3*u*u*t*c1.y + 3*u*t*t*c2.y + t*t*t*to.y,
    };
  };
}

let cursorPos = { x: 960, y: 540 };

async function getElementCenter(page, selector) {
  const result = await page.evaluate((sel) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return null;
    const vw = window.innerWidth, vh = window.innerHeight;
    const fullyVisible = r.top >= 0 && r.bottom <= vh && r.left >= 0 && r.right <= vw;
    if (!fullyVisible) {
      el.scrollIntoView({ behavior: 'instant', block: 'center', inline: 'center' });
      return { scrolled: true };
    }
    return { x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height };
  }, selector);
  if (!result) return null;
  if (result.scrolled) {
    await pause(50);
    return page.evaluate((sel) => {
      const el = document.querySelector(sel);
      if (!el) return null;
      const r = el.getBoundingClientRect();
      return { x: r.x + r.width / 2, y: r.y + r.height / 2, w: r.width, h: r.height };
    }, selector);
  }
  return result;
}

function aimPoint(center, w, h) {
  const jitterX = Math.min(24, w * 0.3) * (rand() * 2 - 1);
  const jitterY = Math.min(8, h * 0.3) * (rand() * 2 - 1);
  return { x: Math.round(center.x + jitterX), y: Math.round(center.y + jitterY) };
}

async function smoothMove(page, to) {
  const from = { ...cursorPos };
  const dist = Math.hypot(to.x - from.x, to.y - from.y);
  const duration = travelDuration(dist);
  if (duration === 0) { cursorPos = to; return; }

  const path = makePath(from, to);
  const steps = Math.max(8, Math.round(duration / 16));

  for (let i = 1; i <= steps; i++) {
    const t = easeAimed(i / steps);
    const p = path(t);
    await page.mouse.move(p.x, p.y);
  }
  cursorPos = to;
}

async function clickRipple(page, x, y) {
  await page.evaluate(({x, y}) => {
    const el = document.createElement('div');
    el.style.cssText = `position:fixed;left:${x-20}px;top:${y-20}px;width:40px;height:40px;border-radius:50%;background:rgba(99,102,241,0.55);pointer-events:none;z-index:99999;animation:__dr_ripple 0.45s cubic-bezier(0.22,0.6,0.34,1) forwards`;
    if (!document.getElementById('__dr_ripple_style')) {
      const style = document.createElement('style');
      style.id = '__dr_ripple_style';
      style.textContent = '@keyframes __dr_ripple{from{transform:scale(0.35);opacity:0.95}to{transform:scale(1.75);opacity:0}}';
      document.head.appendChild(style);
    }
    document.body.appendChild(el);
    setTimeout(() => el.remove(), 500);
  }, {x, y});
}

async function smoothClick(page, selector, logAction) {
  if (cursorConfig.speedMul === 0) {
    await page.click(selector).catch(() => {});
    return;
  }
  const el = await getElementCenter(page, selector);
  if (!el) {
    logAction?.('error', { message: `element not found: ${selector}` });
    await page.click(selector).catch(() => {});
    return;
  }
  const target = aimPoint(el, el.w, el.h);
  await smoothMove(page, target);
  await pause(cursorConfig.dwellMin + Math.round(rand() * cursorConfig.dwellRange));
  if (cursorConfig.ripple) await clickRipple(page, target.x, target.y);
  await page.mouse.click(target.x, target.y);
}

async function smoothFill(page, selector, text) {
  if (cursorConfig.speedMul === 0) {
    await page.fill(selector, text);
    return;
  }
  const el = await getElementCenter(page, selector);
  if (el) {
    const target = aimPoint(el, el.w, el.h);
    await smoothMove(page, target);
    await pause(cursorConfig.dwellMin + Math.round(rand() * cursorConfig.dwellRange));
    if (cursorConfig.ripple) await clickRipple(page, target.x, target.y);
    await page.mouse.click(target.x, target.y);
  }
  await page.fill(selector, text);
}

async function smoothType(page, selector, text, delay = 50) {
  if (cursorConfig.speedMul === 0) {
    await page.click(selector).catch(() => {});
    await page.type(selector, text, { delay });
    return;
  }
  const el = await getElementCenter(page, selector);
  if (el) {
    const target = aimPoint(el, el.w, el.h);
    await smoothMove(page, target);
    await pause(cursorConfig.dwellMin + Math.round(rand() * cursorConfig.dwellRange));
    if (cursorConfig.ripple) await clickRipple(page, target.x, target.y);
    await page.mouse.click(target.x, target.y);
  }
  await page.type(selector, text, { delay });
}

async function captureActionBox(page, selector) {
  if (!selector) return null;
  return page.evaluate((sel) => {
    const el = document.querySelector(sel);
    if (!el) return null;
    const r = el.getBoundingClientRect();
    if (r.width === 0 && r.height === 0) return null;
    return { x: Math.round(r.x), y: Math.round(r.y), width: Math.round(r.width), height: Math.round(r.height) };
  }, selector).catch(() => null);
}

// ─── Action executor ──────────────────────────────────────────────────
async function executeAction(page, action, logAction) {
  const { type, ...params } = action;

  switch (type) {
    case 'navigate':
      logAction('navigate', { path: params.path });
      await page.goto(`${BASE_URL}${params.path}`, { waitUntil: 'networkidle', timeout: 15000 }).catch(() => {});
      await pause(params.wait || 1500);
      break;

    case 'login':
      logAction('login', { user: params.username || CREDENTIALS.username });
      await page.goto(`${BASE_URL}/app`, { waitUntil: 'networkidle' });
      await pause(1500);
      const formVisible = await page.locator('#login-form').isVisible({ timeout: 5000 }).catch(() => false);
      if (formVisible) {
        await smoothFill(page, '#login-username', params.username || CREDENTIALS.username);
        await pause(300);
        await smoothFill(page, '#login-password', params.password || CREDENTIALS.password);
        await pause(500);
        const loginBox = await captureActionBox(page, '#login-form');
        if (loginBox) logAction('action_box', { action: 'login', selector: '#login-form', box: loginBox });
        await smoothClick(page, '#login-form button[type="submit"]', logAction);
        await pause(3000);
      }
      break;

    case 'click':
      logAction('click', { selector: params.selector });
      await smoothClick(page, params.selector, logAction).catch(e => {
        logAction('error', { message: `click failed: ${e.message}`, selector: params.selector });
      });
      { const box = await captureActionBox(page, params.selector); if (box) logAction('action_box', { action: 'click', selector: params.selector, box }); }
      await pause(params.wait || 1500);
      break;

    case 'switchPage':
      logAction('switchPage', { page: params.page });
      await page.evaluate((p) => {
        if (typeof switchPage === 'function') switchPage(p);
      }, params.page);
      await pause(params.wait || 2000);
      break;

    case 'type':
      logAction('type', { selector: params.selector, length: params.text?.length });
      await smoothFill(page, params.selector, params.text);
      { const box = await captureActionBox(page, params.selector); if (box) logAction('action_box', { action: 'type', selector: params.selector, box }); }
      await pause(params.wait || 500);
      break;

    case 'typeText':
      logAction('typeText', { selector: params.selector, length: params.text?.length });
      await smoothType(page, params.selector, params.text, params.delay || 50);
      { const box = await captureActionBox(page, params.selector); if (box) logAction('action_box', { action: 'typeText', selector: params.selector, box }); }
      await pause(params.wait || 500);
      break;

    case 'waitForText':
      logAction('waitForText', { text: params.text });
      try {
        await page.waitForFunction(
          (txt) => document.body.innerText.toLowerCase().includes(txt.toLowerCase()),
          params.text,
          { timeout: params.timeout || 60000, polling: 1000 }
        );
        logAction('waitForText_found', { text: params.text });
      } catch {
        logAction('waitForText_timeout', { text: params.text });
      }
      await pause(params.wait || 1000);
      break;

    case 'scroll':
      logAction('scroll', { selector: params.selector });
      if (params.selector) {
        const scrollEl = await getElementCenter(page, params.selector);
        if (scrollEl) await smoothMove(page, { x: scrollEl.x, y: scrollEl.y });
      }
      await page.evaluate((sel) => {
        const el = sel ? document.querySelector(sel) : window;
        if (el && el !== window) el.scrollIntoView({ behavior: 'smooth', block: 'center' });
        else window.scrollBy({ top: 300, behavior: 'smooth' });
      }, params.selector || null);
      if (params.selector) { const box = await captureActionBox(page, params.selector); if (box) logAction('action_box', { action: 'scroll', selector: params.selector, box }); }
      await pause(params.wait || 1000);
      break;

    case 'scrollDown':
      logAction('scrollDown', { pixels: params.pixels || 500 });
      await page.evaluate((px) => {
        const container = document.querySelector('.chat-messages-container') || document.querySelector('.chat-scroll-container') || window;
        if (container === window) window.scrollBy({ top: px, behavior: 'smooth' });
        else container.scrollTop = container.scrollHeight;
      }, params.pixels || 500);
      await pause(params.wait || 1000);
      break;

    case 'highlight':
      logAction('highlight', { selector: params.selector });
      await pause(params.duration || 1500);
      break;

    case 'pause':
      logAction('pause', { duration: params.duration });
      await pause(params.duration || 1500);
      break;

    case 'waitFor':
      logAction('waitFor', { selector: params.selector });
      await page.waitForSelector(params.selector, { timeout: params.timeout || 10000 }).catch(() => {
        logAction('error', { message: 'waitFor timed out', selector: params.selector });
      });
      { const box = await captureActionBox(page, params.selector); if (box) logAction('action_box', { action: 'waitFor', selector: params.selector, box }); }
      break;

    case 'eval':
      logAction('eval', {});
      await page.evaluate(params.code).catch(e => {
        logAction('error', { message: `eval failed: ${e.message}` });
      });
      await pause(params.wait || 1000);
      break;
  }
}

// ─── Record one format ───────────────────────────────────────────────
async function recordFormat(fmt) {
  const vp = VIEWPORTS[fmt] || VIEWPORTS.landscape;
  const viewport = { width: vp.width, height: vp.height };
  const suffix = fmt === 'landscape' ? '' : `-${fmt}`;

  const runId = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
  const outputDir = resolve(ROOT, 'output', `${scenario.id}${suffix}-${runId}`);
  const screenshotDir = resolve(outputDir, 'screenshots');
  const videoDir = resolve(outputDir, 'video');
  for (const d of [outputDir, screenshotDir, videoDir]) mkdirSync(d, { recursive: true });

  const actionLog = [];
  let screenshotCount = 0;
  let errorCount = 0;
  let requiredFailures = 0;
  let recordingEndTime = 0;
  const recordStart = Date.now();
  function ts() { return ((Date.now() - recordStart) / 1000).toFixed(2); }
  function logAction(type, detail) {
    actionLog.push({ time: ts(), type, ...detail });
    if (type === 'error') errorCount++;
  }

  async function snap(page, label) {
    screenshotCount++;
    const name = `${String(screenshotCount).padStart(3, '0')}-${label}.png`;
    await page.screenshot({ path: resolve(screenshotDir, name), fullPage: false });
    logAction('screenshot', { label, file: name });
    console.log(`  📸 ${name} (${ts()}s)`);
    return name;
  }

  async function runScene(page, scene, index) {
    console.log(`\n  [${index + 1}/${scenario.scenes.length}] ${scene.id}`);
    logAction('scene_start', { id: scene.id, index });
    const pageTitle = await page.title().catch(() => '');
    logAction('page_state', { title: pageTitle, url: page.url() });

    for (const action of (scene.actions || [])) {
      console.log(`    → ${action.type}${action.selector ? ` (${action.selector})` : ''}`);
      const prevErrors = errorCount;
      await executeAction(page, action, logAction);
      if (action.required && errorCount > prevErrors) {
        requiredFailures++;
      }
    }

    await snap(page, scene.id || `scene-${index + 1}`);
    logAction('scene_end', { id: scene.id });
    if (scene.hold) await pause(scene.hold);
  }

  cursorPos = { x: Math.round(vp.width / 2), y: Math.round(vp.height / 2) };

  console.log(`\n══ Recording: ${scenario.title} [${vp.label}] ══`);
  console.log(`Viewport: ${viewport.width}x${viewport.height} | Scenes: ${scenario.scenes.length} | Mode: ${headed ? 'headed' : 'headless'}`);
  console.log(`Cursor:  ${scenario.cursorProfile || cursorProfile} (speed ${cursorConfig.speedMul}x, ripple ${cursorConfig.ripple ? 'on' : 'off'})\n`);

  const browser = await chromium.launch({
    headless: !headed,
    args: ['--disable-gpu', '--no-sandbox'],
  });

  const context = await browser.newContext({
    ignoreHTTPSErrors: true,
    viewport,
    recordVideo: { dir: videoDir, size: viewport },
    locale: 'en-US',
    colorScheme: scenario.colorScheme || 'dark',
  });

  const enableTrace = args.includes('--trace');
  if (enableTrace) await context.tracing.start({ screenshots: true, snapshots: true, sources: true });
  const page = await context.newPage();
  page.setDefaultTimeout(15000);
  logAction('recording_start', { scenario: scenario.id, format: fmt, viewport });

  const tracking = scenario.tracking || {};
  const hasTracking = !!(tracking.elements || tracking.redact);
  const collectedElements = [];
  let collectedRedactCount = 0;
  if (hasTracking) {
    // exposeFunction survives navigations — page sends data to Node accumulator
    await page.exposeFunction('__demoTrackingPush', (data) => {
      if (data.elements) collectedElements.push(...data.elements);
      if (data.redactCount) collectedRedactCount += data.redactCount;
    });
    const trackingInit = `${TRACKING_SCRIPT}\nwindow.__demoTracking.start(${JSON.stringify(tracking.elements || {})}, ${JSON.stringify(tracking.redact || [])}, ${tracking.captureInterval || 2000});`;
    await page.addInitScript(trackingInit);
    await page.evaluate(trackingInit);
    console.log(`  Tracking: ${Object.keys(tracking.elements || {}).length} element(s), ${(tracking.redact || []).length} redaction pattern(s)`);
  }

  try {
    for (let i = 0; i < scenario.scenes.length; i++) {
      await runScene(page, scenario.scenes[i], i);
    }
    const status = requiredFailures > 0 ? 'failed'
      : errorCount > 0 ? 'completed_with_errors'
      : 'completed';
    logAction('recording_end', { status, error_count: errorCount, required_failures: requiredFailures });
    recordingEndTime = parseFloat(ts());
    if (status === 'completed') {
      console.log('\n  ✓ Recording complete');
    } else if (status === 'completed_with_errors') {
      console.log(`\n  ⚠ Recording complete with ${errorCount} error(s)`);
    } else {
      console.log(`\n  ✗ Recording failed: ${requiredFailures} required action(s) failed`);
    }
  } catch (err) {
    logAction('recording_end', { status: 'interrupted', error: err.message, error_count: errorCount + 1 });
    recordingEndTime = parseFloat(ts());
    console.error(`\n  ✗ Error: ${err.message}`);
    await snap(page, 'error');
  }

  if (hasTracking) {
    // Final flush from the page into the Node accumulator
    const trackingAvailable = await page.evaluate(() => typeof window.__demoTracking !== 'undefined').catch(() => false);
    if (trackingAvailable) {
      await page.evaluate(() => window.__demoTracking.stop());
    }
    // Brief pause to let any pending pushToNode callbacks complete
    await pause(200);

    if (collectedElements.length > 0) {
      writeFileSync(resolve(outputDir, 'element-targets.json'), JSON.stringify(collectedElements, null, 2));
      console.log(`  Element targets: ${collectedElements.length} captures`);
    }

    if (collectedRedactCount > 0) {
      console.log(`  DOM redactions: ${collectedRedactCount} replacement(s) applied during recording`);
    }

    // Scan output files for leaked redaction patterns
    const patterns = tracking.redact || [];
    if (patterns.length > 0) {
      const filesToCheck = ['action-log.json', 'scenario.json'];
      const leaks = [];
      for (const f of filesToCheck) {
        const fp = resolve(outputDir, f);
        if (!existsSync(fp)) continue;
        const content = readFileSync(fp, 'utf8');
        for (const p of patterns) {
          if (content.includes(p)) leaks.push({ file: f, pattern: p });
        }
      }
      if (leaks.length > 0) {
        console.warn(`  ⚠ Sensitive text found in output files:`);
        for (const l of leaks) console.warn(`    ${l.file}: "${l.pattern}"`);
      } else {
        console.log(`  ✓ Output files clean — no redacted patterns found`);
      }
    }
  }

  if (enableTrace) await context.tracing.stop({ path: resolve(outputDir, 'trace.zip') });
  const rawVideoPath = await page.video()?.path();
  await context.close();
  await browser.close();

  if (rawVideoPath && existsSync(rawVideoPath)) {
    try {
      const { execSync } = await import('child_process');
      execSync(`ffmpeg -y -i "${rawVideoPath}" -c:v libx264 -crf 20 -preset medium -pix_fmt yuv420p -movflags +faststart "${resolve(outputDir, 'recording.mp4')}"`, { stdio: 'pipe' });
      console.log(`  MP4: recording.mp4`);
    } catch {}
  }

  let rawVideoDurationMs = null;
  let mp4DurationMs = null;
  try {
    const { execSync: probe } = await import('child_process');
    const mp4Path = resolve(outputDir, 'recording.mp4');
    if (existsSync(mp4Path)) {
      const d = probe(`ffprobe -v quiet -show_entries format=duration -of csv=p=0 "${mp4Path}"`, { encoding: 'utf8' });
      mp4DurationMs = Math.round(parseFloat(d.trim()) * 1000);
    }
    if (rawVideoPath && existsSync(rawVideoPath)) {
      const d = probe(`ffprobe -v quiet -show_entries format=duration -of csv=p=0 "${rawVideoPath}"`, { encoding: 'utf8' });
      rawVideoDurationMs = Math.round(parseFloat(d.trim()) * 1000);
    }
  } catch {}

  const timelineActions = actionLog.filter(a => a.time != null);
  const eventTimelineMs = timelineActions.length >= 2
    ? Math.round((parseFloat(timelineActions[timelineActions.length - 1].time) - parseFloat(timelineActions[0].time)) * 1000)
    : null;

  const manifest = {
    scenario: { id: scenario.id, title: scenario.title, objective: scenario.objective, audience: scenario.audience },
    provenance: {
      engagement_id: scenario.engagement_id || null,
      project_id: scenario.project_id || null,
      recording_id: `rec_${scenario.id}_${runId}`,
    },
    recording: {
      timestamp: new Date().toISOString(),
      execution_duration_ms: Math.round(parseFloat(ts()) * 1000),
      event_timeline_duration_ms: eventTimelineMs,
      raw_video_duration_ms: rawVideoDurationMs,
      final_video_duration_ms: mp4DurationMs,
      duration_seconds: mp4DurationMs != null ? mp4DurationMs / 1000 : recordingEndTime,
      format: fmt,
      viewport,
      screenshots: screenshotCount,
      error_count: errorCount,
      cursorProfile: scenario.cursorProfile || cursorProfile,
    },
    actions: actionLog,
  };
  writeFileSync(resolve(outputDir, 'action-log.json'), JSON.stringify(manifest, null, 2));
  writeFileSync(resolve(outputDir, 'scenario.json'), JSON.stringify(scenario, null, 2));
  console.log(`  Action log: action-log.json (${actionLog.length} events)`);
  console.log(`\n  Output: ${outputDir}/`);

  return outputDir;
}

// ─── Main ─────────────────────────────────────────────────────────────
async function main() {
  const formats = allFormats ? ['landscape', 'vertical', 'square'] : [requestedFormat];

  for (const fmt of formats) {
    await recordFormat(fmt);
  }

  if (formats.length > 1) {
    console.log(`\n══ All ${formats.length} formats recorded ══`);
  }
}

main().catch(err => { console.error('Fatal:', err); process.exit(1); });
