#!/usr/bin/env node
/**
 * generate-camera.mjs — Auto-zoom camera from action bounding boxes
 *
 * Derives zoom regions from recorded actions' target boxes.
 * Uses discrete depth tiers, merges consecutive zooms, and
 * generates smoothstep-timed camera storyboard.
 *
 * Usage:
 *   node scripts/generate-camera.mjs output/chat-nmap-scan-2026.../
 *   node scripts/generate-camera.mjs output/chat-nmap-scan-2026.../ --style cinematic
 */

import { readFileSync, writeFileSync, existsSync, readdirSync, mkdirSync } from 'fs';
import { resolve, basename, join } from 'path';
import { execSync } from 'child_process';

const args = process.argv.slice(2);
const recordingDir = args.find(a => !a.startsWith('--'));

function getOpt(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
  const eq = args.find(a => a.startsWith(`--${name}=`));
  if (eq) return eq.split('=').slice(1).join('=');
  return fallback;
}

const cameraStyle = getOpt('style', 'professional');

if (!recordingDir || !existsSync(recordingDir)) {
  console.log('Usage: node scripts/generate-camera.mjs <recording-dir> [--style <style>]');
  console.log('\nStyles: professional (default), cinematic, minimal');
  process.exit(1);
}

const absDir = resolve(recordingDir);

// ─── Load evidence ───────────────────────────────────────────────────
const actionLog = JSON.parse(readFileSync(join(absDir, 'action-log.json'), 'utf8'));
const scenario = existsSync(join(absDir, 'scenario.json'))
  ? JSON.parse(readFileSync(join(absDir, 'scenario.json'), 'utf8'))
  : {};

const elementTargets = existsSync(join(absDir, 'element-targets.json'))
  ? JSON.parse(readFileSync(join(absDir, 'element-targets.json'), 'utf8'))
  : [];

const viewport = actionLog.recording?.viewport || { width: 1920, height: 1080 };
const totalDuration = actionLog.recording?.duration_seconds || 0;

console.log(`\n══ Camera Storyboard Generator ══`);
console.log(`Recording: ${basename(absDir)}`);
console.log(`Duration:  ${totalDuration.toFixed(1)}s`);
console.log(`Viewport:  ${viewport.width}x${viewport.height}`);
console.log(`Elements:  ${elementTargets.length} captures`);
console.log(`Style:     ${cameraStyle}`);

// ─── Discrete zoom depth tiers ──────────────────────────────────────
const DEPTH_SCALES = { 1: 1.25, 2: 1.5, 3: 1.8, 4: 2.2, 5: 3.5, 6: 5.0 };

// ─── Style presets ───────────────────────────────────────────────────
const STYLES = {
  professional: {
    maxDepth: 3,
    fillWidth: 0.8,
    fillHeight: 0.5,
    leadMs: 350,
    holdMs: 800,
    mergeGapMs: 1400,
    minDurationMs: 300,
    rampInMs: 1000,
    rampOutMs: 1000,
  },
  cinematic: {
    maxDepth: 4,
    fillWidth: 0.7,
    fillHeight: 0.45,
    leadMs: 500,
    holdMs: 1200,
    mergeGapMs: 2000,
    minDurationMs: 500,
    rampInMs: 1200,
    rampOutMs: 1200,
  },
  minimal: {
    maxDepth: 2,
    fillWidth: 0.85,
    fillHeight: 0.6,
    leadMs: 250,
    holdMs: 600,
    mergeGapMs: 1000,
    minDurationMs: 300,
    rampInMs: 800,
    rampOutMs: 800,
  },
};

const config = STYLES[cameraStyle] || STYLES.professional;

// ─── Extract action boxes from action log ────────────────────────────
function extractActionBoxes() {
  const actions = [];
  for (const ev of actionLog.actions) {
    if (ev.type === 'action_box' && ev.box) {
      actions.push({
        time: parseFloat(ev.time) * 1000,
        action: ev.action,
        selector: ev.selector,
        box: ev.box,
      });
    }
  }
  if (actions.length === 0 && elementTargets.length > 0) {
    for (const et of elementTargets) {
      if (et.visible && et.bounds.width > 0) {
        actions.push({
          time: et.time * 1000,
          action: 'tracked',
          selector: et.selector,
          box: et.bounds,
        });
      }
    }
  }
  return actions.sort((a, b) => a.time - b.time);
}

// ─── Compute deepest zoom depth where box fits ──────────────────────
function depthForBox(box) {
  const fitW = (viewport.width * config.fillWidth) / Math.max(1, box.width);
  const fitH = (viewport.height * config.fillHeight) / Math.max(1, box.height);
  const maxScale = Math.min(fitW, fitH, DEPTH_SCALES[config.maxDepth]);

  let best = null;
  for (const d of [1, 2, 3, 4, 5, 6]) {
    if (DEPTH_SCALES[d] <= maxScale + 1e-6) best = d;
  }
  return best;
}

// ─── Union of two boxes ─────────────────────────────────────────────
function unionBox(a, b) {
  const x = Math.min(a.x, b.x);
  const y = Math.min(a.y, b.y);
  return {
    x,
    y,
    width: Math.max(a.x + a.width, b.x + b.width) - x,
    height: Math.max(a.y + a.height, b.y + b.height) - y,
  };
}

// ─── Derive zoom regions ────────────────────────────────────────────
function deriveZoomRegions(actionBoxes) {
  const regions = [];
  let current = null;

  const flush = (cutAt) => {
    if (!current) return;
    if (cutAt !== undefined) current.endMs = Math.min(current.endMs, cutAt);
    if (current.endMs - current.startMs >= config.minDurationMs) {
      regions.push(current);
    }
    current = null;
  };

  const flushEvents = new Set();
  for (const ev of actionLog.actions) {
    if (ev.type === 'navigate' || ev.type === 'scroll' || ev.type === 'scrollDown') {
      flushEvents.add(parseFloat(ev.time) * 1000);
    }
  }

  for (const a of actionBoxes) {
    for (const ft of flushEvents) {
      if (current && ft > current.startMs && ft < a.time) {
        flush(ft - 150);
        flushEvents.delete(ft);
      }
    }

    const depth = depthForBox(a.box);
    if (depth === null) continue;

    const startMs = a.time - config.leadMs;
    const endMs = a.time + config.holdMs;

    if (current && startMs - current.endMs < config.mergeGapMs) {
      const merged = unionBox(current.box, a.box);
      const mergedDepth = depthForBox(merged);
      if (mergedDepth !== null && mergedDepth >= Math.max(2, Math.min(current.depth, depth) - 1)) {
        current.box = merged;
        current.depth = mergedDepth;
        current.endMs = endMs;
        current.actions.push(a);
        continue;
      }
      current.endMs = Math.min(current.endMs, startMs - 1);
    }

    flush();
    current = {
      startMs,
      endMs,
      box: a.box,
      depth,
      actions: [a],
    };
  }
  flush();
  return regions;
}

// ─── Compute crop for a zoom region ──────────────────────────────────
function computeCrop(region) {
  const zoom = DEPTH_SCALES[region.depth];
  const cropW = Math.round(viewport.width / zoom) & ~1;
  const cropH = Math.round(viewport.height / zoom) & ~1;

  const cx = region.box.x + region.box.width / 2;
  const cy = region.box.y + region.box.height / 2;

  let cropX = Math.round(cx - cropW / 2);
  let cropY = Math.round(cy - cropH / 2);

  cropX = Math.max(0, Math.min(cropX, viewport.width - cropW));
  cropY = Math.max(0, Math.min(cropY, viewport.height - cropH));

  return { x: cropX, y: cropY, width: cropW, height: cropH };
}

// ─── Build camera storyboard ─────────────────────────────────────────
const actionBoxes = extractActionBoxes();
console.log(`\nAction boxes: ${actionBoxes.length}`);

const zoomRegions = deriveZoomRegions(actionBoxes);

const moves = zoomRegions.map((r, i) => {
  const crop = computeCrop(r);
  return {
    id: `zoom-${i + 1}`,
    mode: r.depth >= 3 ? 'detail' : 'focus',
    reason: r.actions.map(a => a.action).join(', '),
    startTime: parseFloat((r.startMs / 1000).toFixed(3)),
    endTime: parseFloat((r.endMs / 1000).toFixed(3)),
    rampIn: config.rampInMs / 1000,
    rampOut: config.rampOutMs / 1000,
    crop,
    zoom: parseFloat(DEPTH_SCALES[r.depth].toFixed(2)),
    depth: r.depth,
    focus: {
      cx: parseFloat(((r.box.x + r.box.width / 2) / viewport.width).toFixed(4)),
      cy: parseFloat(((r.box.y + r.box.height / 2) / viewport.height).toFixed(4)),
    },
  };
});

// ─── Generate camera previews ────────────────────────────────────────
const sourceVideo = join(absDir, 'recording.mp4');
const previewDir = join(absDir, 'camera-preview');
if (existsSync(sourceVideo) && moves.length > 0) {
  mkdirSync(previewDir, { recursive: true });
  for (const move of moves) {
    const midTime = ((move.startTime + move.endTime) / 2).toFixed(1);
    const outFile = join(previewDir, `${move.id}-${move.mode}.png`);
    try {
      const { x, y, width, height } = move.crop;
      execSync(
        `ffmpeg -y -ss ${midTime} -i "${sourceVideo}" -vframes 1 -vf "crop=${width}:${height}:${x}:${y},scale=960:540" -q:v 2 "${outFile}"`,
        { stdio: 'pipe', timeout: 10000 }
      );
    } catch {}
  }
}

// ─── Write output ────────────────────────────────────────────────────
const overviewTime = totalDuration - moves.reduce((s, m) => s + m.endTime - m.startTime, 0);
const focusTime = moves.reduce((s, m) => s + m.endTime - m.startTime, 0);

const cameraStoryboard = {
  version: 2,
  style: cameraStyle,
  viewport,
  totalDuration,
  config,
  renderMode: 'smoothstep',
  moves,
  stats: {
    totalMoves: moves.length,
    actionBoxes: actionBoxes.length,
    overviewTime: parseFloat(Math.max(0, overviewTime).toFixed(1)),
    focusTime: parseFloat(focusTime.toFixed(1)),
    modes: {
      focus: moves.filter(m => m.mode === 'focus').length,
      detail: moves.filter(m => m.mode === 'detail').length,
    },
  },
};

writeFileSync(join(absDir, 'camera-storyboard.json'), JSON.stringify(cameraStoryboard, null, 2));

// ─── Summary ─────────────────────────────────────────────────────────
console.log(`\n── Camera Storyboard v2 ──`);
console.log(`  Zoom regions: ${moves.length}`);
console.log(`  Overview:     ${Math.max(0, overviewTime).toFixed(1)}s`);
console.log(`  Focus:        ${focusTime.toFixed(1)}s`);
console.log(`  Depths:       ${moves.map(m => `${m.depth}(${DEPTH_SCALES[m.depth]}x)`).join(', ') || 'none'}`);

console.log(`\nCamera timeline:`);
for (const m of moves) {
  const bar = m.mode === 'detail' ? '█' : '▓';
  console.log(`  ${m.startTime.toFixed(1)}s–${m.endTime.toFixed(1)}s ${bar} ${m.zoom}x ${m.reason}`);
}

console.log(`\nOutput: camera-storyboard.json`);
console.log(`Next:   node scripts/render-video.mjs ${absDir}/`);
