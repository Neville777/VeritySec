#!/usr/bin/env node
/**
 * time-compression.mjs — Intelligent execution-time compression
 *
 * Analyzes action logs and classifies time intervals by activity type,
 * generating variable-speed regions instead of a flat multiplier.
 *
 * Key improvement over simple idle detection:
 *   - A running nmap scan (4+ minutes) gets 10x, not the same 3x as a brief pause
 *   - Tool invocation moments stay at 1x so the viewer sees the tool being called
 *   - Results appearing stay at 1x so the viewer can read them
 *   - True idle gaps get maximum compression (20-30x)
 *
 * Usage (standalone):
 *   node scripts/time-compression.mjs output/chat-nmap-scan-2026.../
 *
 * Usage (module):
 *   import { analyzeTimeCompression, getSceneSubSegments } from './time-compression.mjs';
 */

import { readFileSync, existsSync } from 'fs';
import { resolve, basename, join } from 'path';

// ─── State constants ──────────────────────────────────────────────────
export const States = Object.freeze({
  SETUP:               'SETUP',
  USER_ACTION:         'USER_ACTION',
  AI_RESPONSE:         'AI_RESPONSE',
  REASONING:           'REASONING',
  TOOL_INVOCATION:     'TOOL_INVOCATION',
  TOOL_EXECUTING:      'TOOL_EXECUTING',
  INTERMEDIATE_OUTPUT: 'INTERMEDIATE_OUTPUT',
  RESULTS:             'RESULTS',
  IDLE:                'IDLE',
  EVIDENCE:            'EVIDENCE',
});

// ─── Default speed per state ──────────────────────────────────────────
const DEFAULT_SPEEDS = {
  [States.SETUP]:               2,
  [States.USER_ACTION]:         1,
  [States.AI_RESPONSE]:         1,
  [States.REASONING]:           1,
  [States.TOOL_INVOCATION]:     1,
  [States.TOOL_EXECUTING]:      10,   // overridden adaptively
  [States.INTERMEDIATE_OUTPUT]: 1,
  [States.RESULTS]:             1,
  [States.IDLE]:                20,
  [States.EVIDENCE]:            1,
};

/** Adaptive speed for tool execution based on how long it ran. */
function getExecutionSpeed(durationSec) {
  if (durationSec < 10) return 3;
  if (durationSec < 30) return 6;
  if (durationSec < 120) return 8;
  if (durationSec < 300) return 10;
  return 12;
}

/** Format seconds as M:SS */
function formatDuration(sec) {
  const m = Math.floor(sec / 60);
  const s = Math.round(sec % 60);
  return `${m}:${String(s).padStart(2, '0')}`;
}

// ─── Parse scenes from action log ─────────────────────────────────────
function parseScenes(actionLog) {
  const scenes = [];
  let current = null;
  for (const ev of actionLog.actions) {
    if (ev.type === 'scene_start') {
      current = {
        id: ev.id,
        index: ev.index,
        start: parseFloat(ev.time),
        actions: [],
        screenshots: [],
        errors: [],
      };
    } else if (ev.type === 'scene_end' && current) {
      current.end = parseFloat(ev.time);
      current.duration = current.end - current.start;
      scenes.push(current);
      current = null;
    } else if (current) {
      if (ev.type === 'screenshot') current.screenshots.push(ev.file);
      else if (ev.type === 'error') current.errors.push(ev.message);
      else current.actions.push(ev);
    }
  }
  return scenes;
}

// ─── Identify tool execution windows from waitForText pairs ───────────
function findToolExecutionWindows(actions) {
  const windows = [];
  const waitStarts = new Map();

  for (const ev of actions) {
    if (ev.type === 'waitForText' || ev.type === 'waitFor') {
      const key = ev.text || ev.selector || ev.type;
      waitStarts.set(key, {
        time: parseFloat(ev.time),
        text: ev.text || ev.selector || '',
        type: ev.type,
      });
    } else if (ev.type === 'waitForText_found' || ev.type === 'waitForText_timeout' ||
               ev.type === 'waitFor_found' || ev.type === 'waitFor_timeout') {
      const key = ev.text || ev.selector || ev.type.replace(/_found|_timeout/, '');
      const start = waitStarts.get(key);
      if (start) {
        const endTime = parseFloat(ev.time);
        const duration = endTime - start.time;

        // Only consider waits > 5 seconds as meaningful tool execution
        if (duration > 5) {
          windows.push({
            startTime: start.time,
            endTime,
            duration,
            waitText: start.text,
            resolved: ev.type.endsWith('_found'),
            timedOut: ev.type.endsWith('_timeout'),
          });
        }
        waitStarts.delete(key);
      }
    }
  }

  return windows;
}

// ─── Detect idle gaps within a scene (between events) ─────────────────
function findIntraSceneIdle(scene, minGapSec = 5) {
  const gaps = [];
  const events = scene.actions
    .map(a => parseFloat(a.time))
    .filter(t => !isNaN(t))
    .sort((a, b) => a - b);

  // Add scene boundaries
  const times = [scene.start, ...events, scene.end];

  for (let i = 0; i < times.length - 1; i++) {
    const gap = times[i + 1] - times[i];
    if (gap > minGapSec) {
      gaps.push({
        start: times[i] + 0.5,   // small buffer after last event
        end: times[i + 1] - 0.5, // small buffer before next event
        duration: gap - 1.0,
      });
    }
  }

  return gaps;
}

// ─── Classify scene by its content ────────────────────────────────────
function classifyScene(scene) {
  const actionTypes = new Set(scene.actions.map(a => a.type));
  const id = scene.id.toLowerCase();

  // Setup scenes
  if (id === 'login' || actionTypes.has('login') || actionTypes.has('switchPage')) {
    return { state: States.SETUP, label: `Setup: ${scene.id}` };
  }
  if (id.includes('open-chat') || id.includes('navigate')) {
    return { state: States.SETUP, label: `Setup: ${scene.id}` };
  }

  // User input
  if (actionTypes.has('typeText') || actionTypes.has('type')) {
    return { state: States.USER_ACTION, label: `User input: ${scene.id}` };
  }
  if (id.includes('send-message') || id.includes('submit')) {
    return { state: States.USER_ACTION, label: `User action: ${scene.id}` };
  }

  // Reasoning / AI thinking
  if (id.includes('reasoning') || id.includes('escalation') || id.includes('thinking')) {
    return { state: States.REASONING, label: `AI reasoning: ${scene.id}` };
  }

  // Results viewing
  if (id.includes('result') || id.includes('table') || id.includes('scroll-to') ||
      id.includes('scroll-up') || id.includes('scroll-down')) {
    return { state: States.RESULTS, label: `Results: ${scene.id}` };
  }

  // Evidence panels
  if (id.includes('environment') || id.includes('worklog') || id.includes('evidence') ||
      id.includes('audit') || id.includes('log')) {
    return { state: States.EVIDENCE, label: `Evidence: ${scene.id}` };
  }

  // Cleanup / UI management
  if (id.includes('close') || id.includes('stop') || id.includes('scroll-to-top')) {
    return { state: States.SETUP, label: `UI cleanup: ${scene.id}` };
  }

  // Final view
  if (id.includes('final')) {
    return { state: States.RESULTS, label: `Final view: ${scene.id}` };
  }

  // Default: if it has clicks, it's user action
  if (actionTypes.has('click')) {
    return { state: States.USER_ACTION, label: `UI action: ${scene.id}` };
  }

  return { state: States.AI_RESPONSE, label: scene.id };
}

// ─── Main analysis function ───────────────────────────────────────────
/**
 * Analyze an action log and produce classified intervals with speed regions.
 *
 * @param {object} actionLog - Parsed action-log.json
 * @returns {{ intervals, speedRegions, overlays, scenes, toolWindows, stats }}
 */
export function analyzeTimeCompression(actionLog) {
  const scenes = parseScenes(actionLog);
  const toolWindows = findToolExecutionWindows(actionLog.actions);
  const totalDuration = actionLog.recording.duration_seconds;
  const intervals = [];

  for (const scene of scenes) {
    // Check if this scene contains a tool execution window
    const overlappingWindows = toolWindows.filter(w =>
      w.startTime >= scene.start - 1 && w.startTime <= scene.end
    );

    if (overlappingWindows.length > 0) {
      // Scene contains tool execution — split into sub-intervals
      let cursor = scene.start;

      for (const win of overlappingWindows) {
        // Pre-execution portion (TOOL_INVOCATION or scene activity before wait)
        const invocationBuffer = Math.min(3, win.duration * 0.02);
        const invocationEnd = win.startTime + invocationBuffer;

        if (cursor < win.startTime) {
          // Activity before the wait started
          const cls = classifyScene(scene);
          intervals.push({
            start: cursor,
            end: win.startTime,
            state: cls.state,
            label: cls.label,
            scene: scene.id,
            speed: DEFAULT_SPEEDS[cls.state],
          });
        }

        // Tool invocation moment (keep at 1x)
        intervals.push({
          start: win.startTime,
          end: invocationEnd,
          state: States.TOOL_INVOCATION,
          label: `Tool invoked: waiting for "${win.waitText}"`,
          scene: scene.id,
          speed: 1,
        });

        // Tool execution (compressed)
        const execSpeed = getExecutionSpeed(win.duration);
        const execDuration = win.endTime - invocationEnd;
        intervals.push({
          start: invocationEnd,
          end: win.endTime,
          state: States.TOOL_EXECUTING,
          label: `Executing: ${win.waitText}`,
          scene: scene.id,
          speed: execSpeed,
          originalDuration: execDuration,
          compressedDuration: execDuration / execSpeed,
          toolWindow: win,
        });

        cursor = win.endTime;
      }

      // Post-execution portion (results appearing)
      if (cursor < scene.end) {
        intervals.push({
          start: cursor,
          end: scene.end,
          state: States.RESULTS,
          label: `Post-execution: ${scene.id}`,
          scene: scene.id,
          speed: 1,
        });
      }
    } else {
      // No tool execution — classify the whole scene
      const cls = classifyScene(scene);
      const baseSpeed = DEFAULT_SPEEDS[cls.state];

      // Check for internal idle gaps
      const internalIdle = findIntraSceneIdle(scene, 5);
      if (internalIdle.length > 0 && scene.duration > 10) {
        // Split scene around idle gaps
        let cursor = scene.start;
        for (const gap of internalIdle) {
          if (cursor < gap.start) {
            intervals.push({
              start: cursor,
              end: gap.start,
              state: cls.state,
              label: cls.label,
              scene: scene.id,
              speed: baseSpeed,
            });
          }
          intervals.push({
            start: gap.start,
            end: gap.end,
            state: States.IDLE,
            label: `Idle within ${scene.id}`,
            scene: scene.id,
            speed: DEFAULT_SPEEDS[States.IDLE],
          });
          cursor = gap.end;
        }
        if (cursor < scene.end) {
          intervals.push({
            start: cursor,
            end: scene.end,
            state: cls.state,
            label: cls.label,
            scene: scene.id,
            speed: baseSpeed,
          });
        }
      } else {
        intervals.push({
          start: scene.start,
          end: scene.end,
          state: cls.state,
          label: cls.label,
          scene: scene.id,
          speed: baseSpeed,
        });
      }
    }
  }

  // Sort intervals by start time
  intervals.sort((a, b) => a.start - b.start);

  // Build speed regions (merge adjacent same-speed intervals)
  const speedRegions = [];
  for (const iv of intervals) {
    const last = speedRegions[speedRegions.length - 1];
    if (last && last.speed === iv.speed && last.state === iv.state &&
        Math.abs(last.end - iv.start) < 0.5) {
      last.end = iv.end;
      last.label = last.label; // keep first label
    } else {
      speedRegions.push({
        start: iv.start,
        end: iv.end,
        speed: iv.speed,
        state: iv.state,
        label: iv.label,
        scene: iv.scene,
      });
    }
  }

  // Generate overlay specs for compressed regions
  const overlays = [];
  for (const region of speedRegions) {
    if (region.speed > 1 && region.state === States.TOOL_EXECUTING) {
      const originalSec = region.end - region.start;
      const compressedSec = originalSec / region.speed;
      const toolLabel = deriveToolLabel(region, scenes);

      overlays.push({
        recordingStart: region.start,
        recordingEnd: region.end,
        originalDuration: originalSec,
        compressedDuration: compressedSec,
        speed: region.speed,
        text: `${toolLabel} (${formatDuration(originalSec)} compressed to ${formatDuration(compressedSec)})`,
        shortText: `${toolLabel}...`,
        scene: region.scene,
      });
    }
  }

  // Compute stats
  const originalTotal = intervals.reduce((s, iv) => s + (iv.end - iv.start), 0);
  const compressedTotal = intervals.reduce((s, iv) => s + (iv.end - iv.start) / iv.speed, 0);
  const timeSaved = originalTotal - compressedTotal;

  const byState = {};
  for (const iv of intervals) {
    if (!byState[iv.state]) byState[iv.state] = { count: 0, originalSec: 0, compressedSec: 0 };
    byState[iv.state].count++;
    byState[iv.state].originalSec += iv.end - iv.start;
    byState[iv.state].compressedSec += (iv.end - iv.start) / iv.speed;
  }

  return {
    intervals,
    speedRegions,
    overlays,
    scenes,
    toolWindows,
    stats: {
      originalDuration: originalTotal,
      compressedDuration: compressedTotal,
      timeSaved,
      compressionRatio: originalTotal / compressedTotal,
      byState,
    },
  };
}

/** Derive a human-readable tool label from context. */
function deriveToolLabel(region, scenes) {
  const scene = scenes.find(s => s.id === region.scene);
  const sceneId = region.scene || '';

  // Extract tool name from scene ID or label
  if (sceneId.includes('scan')) return 'Scanning';
  if (sceneId.includes('nmap')) return 'Nmap scanning';
  if (sceneId.includes('wait-for')) {
    const suffix = sceneId.replace('wait-for-', '').replace(/-/g, ' ');
    return suffix.charAt(0).toUpperCase() + suffix.slice(1) + ' executing';
  }

  // Check the waited-for text
  if (region.label && region.label.includes('Executing:')) {
    const waitText = region.label.replace('Executing: ', '');
    if (waitText.length < 30) return `Waiting for: ${waitText}`;
  }

  return 'Tool executing';
}

// ─── Scene sub-segment computation ────────────────────────────────────
/**
 * Split a storyboard scene into sub-segments based on compression analysis.
 * Returns sub-segments with individual speeds, or null if no splitting needed.
 *
 * @param {object} scene - A storyboard scene with rawStart, rawEnd
 * @param {object[]} speedRegions - From analyzeTimeCompression
 * @param {object[]} overlays - From analyzeTimeCompression
 * @returns {object[]|null} Array of sub-segments or null
 */
export function getSceneSubSegments(scene, speedRegions, overlays) {
  const rawStart = scene.rawStart;
  const rawEnd = scene.rawEnd;

  if (rawStart === undefined || rawEnd === undefined) return null;

  // Find speed regions that overlap this scene
  const relevant = speedRegions.filter(r =>
    r.end > rawStart && r.start < rawEnd
  );

  // If all regions have the same speed, no splitting needed
  const speeds = new Set(relevant.map(r => r.speed));
  if (speeds.size <= 1) return null;

  const subSegments = [];
  for (const r of relevant) {
    const segStart = Math.max(r.start, rawStart);
    const segEnd = Math.min(r.end, rawEnd);
    if (segEnd <= segStart) continue;

    const rawDuration = segEnd - segStart;
    const compressedDuration = rawDuration / r.speed;

    // Find overlay for this region
    const overlay = overlays.find(o =>
      o.recordingStart <= segStart && o.recordingEnd >= segEnd &&
      o.scene === r.scene
    );

    subSegments.push({
      rawStart: parseFloat(segStart.toFixed(3)),
      rawEnd: parseFloat(segEnd.toFixed(3)),
      speed: r.speed,
      state: r.state,
      label: r.label,
      rawDuration: parseFloat(rawDuration.toFixed(3)),
      compressedDuration: parseFloat(compressedDuration.toFixed(3)),
      overlay: overlay ? overlay.text : null,
    });
  }

  return subSegments.length > 1 ? subSegments : null;
}

/**
 * Compute the compressed duration for a scene, applying intelligent speed.
 *
 * @param {object} scene - A scene with start, end (raw recording time)
 * @param {object[]} speedRegions - From analyzeTimeCompression
 * @returns {number} Compressed duration in seconds
 */
export function getCompressedSceneDuration(scene, speedRegions) {
  const start = scene.start !== undefined ? scene.start : scene.rawStart;
  const end = scene.end !== undefined ? scene.end : scene.rawEnd;

  if (start === undefined || end === undefined) return scene.duration || 0;

  let compressed = 0;
  let cursor = start;

  // Find overlapping speed regions
  const relevant = speedRegions
    .filter(r => r.end > start && r.start < end)
    .sort((a, b) => a.start - b.start);

  for (const r of relevant) {
    const segStart = Math.max(r.start, start);
    const segEnd = Math.min(r.end, end);
    if (segEnd <= segStart) continue;

    // Gap before this region (at 1x)
    if (segStart > cursor) {
      compressed += segStart - cursor;
    }

    compressed += (segEnd - segStart) / r.speed;
    cursor = segEnd;
  }

  // Remaining time after last region (at 1x)
  if (cursor < end) {
    compressed += end - cursor;
  }

  return compressed;
}

// ─── Overlay FFmpeg filter generation ─────────────────────────────────
/**
 * Generate FFmpeg drawtext filter expressions for execution overlays.
 *
 * @param {object[]} overlays - From analyzeTimeCompression
 * @param {object[]} subSegmentMapping - Maps recording time to output time
 * @param {object} opts - { fontSize, fontColor, bgColor, y, x }
 * @returns {string[]} Array of drawtext filter strings
 */
export function generateOverlayFilters(overlays, subSegmentMapping, opts = {}) {
  const fontSize = opts.fontSize || 24;
  const fontColor = opts.fontColor || 'white@0.9';
  const bgColor = opts.bgColor || 'black@0.6';
  const yPos = opts.y || 'h-80';
  const xPos = opts.x || '(w-text_w)/2';

  const filters = [];

  for (const overlay of overlays) {
    // Find the output time for this overlay by checking the mapping
    const mapping = subSegmentMapping.find(m =>
      m.recordingStart <= overlay.recordingStart &&
      m.recordingEnd >= overlay.recordingEnd
    );

    if (!mapping) continue;

    // Calculate output start/end times
    const offsetInSegment = overlay.recordingStart - mapping.recordingStart;
    const outputStart = mapping.outputStart + offsetInSegment / mapping.speed;
    const outputEnd = outputStart + overlay.compressedDuration;

    // Escape text for FFmpeg drawtext
    const escapedText = overlay.text
      .replace(/\\/g, '\\\\')
      .replace(/'/g, "'\\\\\\''")
      .replace(/:/g, '\\:')
      .replace(/%/g, '%%');

    filters.push(
      `drawtext=text='${escapedText}'` +
      `:fontsize=${fontSize}` +
      `:fontcolor=${fontColor}` +
      `:borderw=2:bordercolor=black@0.4` +
      `:box=1:boxcolor=${bgColor}:boxborderw=10` +
      `:x=${xPos}:y=${yPos}` +
      `:enable='between(t,${outputStart.toFixed(3)},${outputEnd.toFixed(3)})'`
    );
  }

  return filters;
}

/**
 * Generate a single combined overlay filter string for a compressed segment.
 * This is simpler — the overlay is active for the entire segment's output duration.
 *
 * @param {string} text - Overlay text
 * @param {number} outputDuration - Duration in output video seconds
 * @param {object} opts - { fontSize, fontColor, bgColor }
 * @returns {string} drawtext filter string (without enable, applied to whole segment)
 */
export function generateSegmentOverlayFilter(text, outputDuration, opts = {}) {
  const fontSize = opts.fontSize || 24;
  const fontColor = opts.fontColor || 'white@0.85';
  const bgColor = opts.bgColor || 'black@0.55';

  const escapedText = text
    .replace(/\\/g, '\\\\')
    .replace(/'/g, "'\\\\\\''")
    .replace(/:/g, '\\:')
    .replace(/%/g, '%%');

  return (
    `drawtext=text='${escapedText}'` +
    `:fontsize=${fontSize}` +
    `:fontcolor=${fontColor}` +
    `:borderw=2:bordercolor=black@0.3` +
    `:box=1:boxcolor=${bgColor}:boxborderw=10` +
    `:x=(w-text_w)/2:y=h-80`
  );
}

// ─── Backward-compatible idle analysis ───────────────────────────────
/**
 * Returns idle analysis in the same shape as the old detectIdleRegions(),
 * for backward compatibility with creative-brief.json consumers.
 */
export function toLegacyIdleAnalysis(analysis) {
  const speedRegions = [];

  for (const r of analysis.speedRegions) {
    if (r.speed <= 1) continue;

    const durationMs = Math.round((r.end - r.start) * 1000);
    speedRegions.push({
      startMs: Math.round(r.start * 1000),
      endMs: Math.round(r.end * 1000),
      originalDurationMs: durationMs,
      speed: r.speed,
      savedMs: Math.round(durationMs * (1 - 1 / r.speed)),
      state: r.state,
      label: r.label,
    });
  }

  const idle = analysis.intervals
    .filter(iv => iv.state === States.IDLE || iv.state === States.TOOL_EXECUTING)
    .map(iv => ({
      startMs: Math.round(iv.start * 1000),
      endMs: Math.round(iv.end * 1000),
      durationMs: Math.round((iv.end - iv.start) * 1000),
    }));

  return {
    idle,
    speedRegions,
    totalSavedMs: speedRegions.reduce((s, r) => s + r.savedMs, 0),
  };
}

// ─── CLI mode ─────────────────────────────────────────────────────────
const isMain = process.argv[1] && (
  process.argv[1].endsWith('time-compression.mjs') ||
  process.argv[1].endsWith('time-compression')
);

if (isMain) {
  const recordingDir = process.argv.slice(2).find(a => !a.startsWith('--'));

  if (!recordingDir || !existsSync(recordingDir)) {
    console.log('Usage: node scripts/time-compression.mjs <recording-dir>');
    process.exit(1);
  }

  const absDir = resolve(recordingDir);
  const actionLog = JSON.parse(readFileSync(join(absDir, 'action-log.json'), 'utf8'));

  console.log(`\n${'='.repeat(60)}`);
  console.log(`  Intelligent Time Compression Analysis`);
  console.log(`${'='.repeat(60)}`);
  console.log(`  Recording: ${basename(absDir)}`);
  console.log(`  Total duration: ${actionLog.recording.duration_seconds.toFixed(1)}s`);

  const analysis = analyzeTimeCompression(actionLog);

  // Print classified intervals
  console.log(`\n── Classified Intervals (${analysis.intervals.length}) ──\n`);
  console.log(
    '  ' +
    'Time'.padEnd(16) +
    'State'.padEnd(20) +
    'Speed'.padEnd(8) +
    'Duration'.padEnd(12) +
    'Label'
  );
  console.log('  ' + '-'.repeat(80));

  for (const iv of analysis.intervals) {
    const dur = iv.end - iv.start;
    const timeRange = `${iv.start.toFixed(1)}s-${iv.end.toFixed(1)}s`;
    const speedStr = iv.speed === 1 ? '1x' : `${iv.speed}x`;
    const durStr = `${dur.toFixed(1)}s`;
    const compStr = iv.speed > 1 ? ` -> ${(dur / iv.speed).toFixed(1)}s` : '';
    console.log(
      '  ' +
      timeRange.padEnd(16) +
      iv.state.padEnd(20) +
      speedStr.padEnd(8) +
      (durStr + compStr).padEnd(12) +
      iv.label
    );
  }

  // Print tool execution windows
  if (analysis.toolWindows.length > 0) {
    console.log(`\n── Tool Execution Windows (${analysis.toolWindows.length}) ──\n`);
    for (const w of analysis.toolWindows) {
      const status = w.resolved ? 'completed' : 'timed out';
      console.log(`  ${w.startTime.toFixed(1)}s - ${w.endTime.toFixed(1)}s  (${formatDuration(w.duration)})  ${status}`);
      console.log(`    Waiting for: "${w.waitText}"`);
    }
  }

  // Print speed regions
  console.log(`\n── Speed Regions (${analysis.speedRegions.length}) ──\n`);
  for (const r of analysis.speedRegions) {
    const dur = r.end - r.start;
    const compressed = dur / r.speed;
    const speedStr = r.speed === 1 ? '1x (normal)' : `${r.speed}x`;
    console.log(
      `  ${r.start.toFixed(1)}s-${r.end.toFixed(1)}s  ${formatDuration(dur)} -> ${formatDuration(compressed)}  ${speedStr}  [${r.state}]`
    );
  }

  // Print overlays
  if (analysis.overlays.length > 0) {
    console.log(`\n── Execution Overlays ──\n`);
    for (const o of analysis.overlays) {
      console.log(`  "${o.text}"`);
      console.log(`    Recording: ${o.recordingStart.toFixed(1)}s - ${o.recordingEnd.toFixed(1)}s`);
      console.log(`    Speed: ${o.speed}x`);
    }
  }

  // Print stats
  console.log(`\n── Compression Stats ──\n`);
  console.log(`  Original duration:   ${formatDuration(analysis.stats.originalDuration)} (${analysis.stats.originalDuration.toFixed(1)}s)`);
  console.log(`  Compressed duration: ${formatDuration(analysis.stats.compressedDuration)} (${analysis.stats.compressedDuration.toFixed(1)}s)`);
  console.log(`  Time saved:          ${formatDuration(analysis.stats.timeSaved)} (${analysis.stats.timeSaved.toFixed(1)}s)`);
  console.log(`  Compression ratio:   ${analysis.stats.compressionRatio.toFixed(2)}x`);

  console.log(`\n  By state:`);
  for (const [state, data] of Object.entries(analysis.stats.byState)) {
    const pct = ((data.originalSec / analysis.stats.originalDuration) * 100).toFixed(0);
    console.log(
      `    ${state.padEnd(22)} ${data.count} region(s), ` +
      `${data.originalSec.toFixed(1)}s -> ${data.compressedSec.toFixed(1)}s  (${pct}% of recording)`
    );
  }

  // Per-scene compressed durations
  console.log(`\n── Per-Scene Compression ──\n`);
  for (const scene of analysis.scenes) {
    const compressed = getCompressedSceneDuration(scene, analysis.speedRegions);
    const ratio = scene.duration / compressed;
    const subSegs = getSceneSubSegments(
      { rawStart: scene.start, rawEnd: scene.end },
      analysis.speedRegions,
      analysis.overlays
    );
    const segInfo = subSegs ? ` (${subSegs.length} sub-segments)` : '';
    console.log(
      `  ${scene.id.padEnd(25)} ${scene.duration.toFixed(1)}s -> ${compressed.toFixed(1)}s  (${ratio.toFixed(1)}x)${segInfo}`
    );
  }

  console.log('');
}
