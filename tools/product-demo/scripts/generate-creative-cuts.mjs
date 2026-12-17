#!/usr/bin/env node
/**
 * generate-creative-cuts.mjs — Multi-cut creative brief from one recording
 *
 * Analyzes a recording's action log and generates multiple storyboards
 * with different hooks, pacing, and narratives for different platforms.
 *
 * Usage:
 *   node scripts/generate-creative-cuts.mjs output/chat-nmap-scan-2026.../
 */

import { readFileSync, writeFileSync, existsSync, readdirSync } from 'fs';
import { resolve, basename, join } from 'path';
import { analyzeTimeCompression, getCompressedSceneDuration, getSceneSubSegments, toLegacyIdleAnalysis } from './time-compression.mjs';

const args = process.argv.slice(2);
const useAI = args.includes('--ai');
const recordingDir = args.find(a => !a.startsWith('--'));

if (!recordingDir || !existsSync(recordingDir)) {
  console.log('Usage: node scripts/generate-creative-cuts.mjs <recording-dir>');
  process.exit(1);
}

const absDir = resolve(recordingDir);

// ─── Load evidence ───────────────────────────────────────────────────
const actionLog = JSON.parse(readFileSync(join(absDir, 'action-log.json'), 'utf8'));
const scenario = existsSync(join(absDir, 'scenario.json'))
  ? JSON.parse(readFileSync(join(absDir, 'scenario.json'), 'utf8'))
  : {};

const screenshots = existsSync(join(absDir, 'screenshots'))
  ? readdirSync(join(absDir, 'screenshots')).filter(f => f.endsWith('.png')).sort()
  : [];

const totalDuration = actionLog.recording.duration_seconds;
const viewport = actionLog.recording.viewport || { width: 1920, height: 1080 };

console.log(`\n══ Creative Cuts Generator ══`);
console.log(`Recording: ${basename(absDir)}`);
console.log(`Duration:  ${totalDuration.toFixed(1)}s`);
console.log(`Screenshots: ${screenshots.length}`);

// ─── Parse scenes from action log ────────────────────────────────────
function parseScenes() {
  const scenes = [];
  let current = null;
  for (const ev of actionLog.actions) {
    if (ev.type === 'scene_start') {
      current = { id: ev.id, start: parseFloat(ev.time), actions: [], screenshots: [], errors: [] };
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

const allScenes = parseScenes();

// ─── Intelligent time compression ───────────────────────────────────
const compressionAnalysis = analyzeTimeCompression(actionLog);
const idleAnalysis = toLegacyIdleAnalysis(compressionAnalysis);

// ─── Classify scenes by interest ─────────────────────────────────────
const SCENE_INTEREST = {
  'login':              { interest: 'low',    category: 'setup',     label: 'Authentication' },
  'open-chat':          { interest: 'low',    category: 'setup',     label: 'Open chat' },
  'type-prompt':        { interest: 'high',   category: 'user-action', label: 'User request' },
  'send-message':       { interest: 'medium', category: 'trigger',   label: 'Send message' },
  'open-reasoning':     { interest: 'high',   category: 'escalation', label: 'Agent escalation' },
  'wait-for-scan':      { interest: 'high',   category: 'execution', label: 'Tool execution' },
  'close-reasoning':    { interest: 'low',    category: 'cleanup',   label: 'Close reasoning' },
  'stop-autoscroll':    { interest: 'low',    category: 'cleanup',   label: 'Stop autoscroll' },
  'scroll-to-results':  { interest: 'medium', category: 'results',   label: 'Scroll to results' },
  'scroll-up-to-table': { interest: 'high',   category: 'results',   label: 'Results table' },
  'scroll-down-past-table': { interest: 'medium', category: 'results', label: 'Analysis details' },
  'scroll-to-top':      { interest: 'low',    category: 'cleanup',   label: 'Scroll to top' },
  'open-environment':   { interest: 'high',   category: 'evidence',  label: 'Environment panel' },
  'close-environment':  { interest: 'low',    category: 'cleanup',   label: 'Close environment' },
  'expand-worklog':     { interest: 'medium', category: 'evidence',  label: 'Work log' },
  'final-view':         { interest: 'medium', category: 'closing',   label: 'Final view' },
};

function classifyScene(scene) {
  return SCENE_INTEREST[scene.id] || { interest: 'low', category: 'unknown', label: scene.id };
}

// ─── Idle detection (ported from demoreel/idle.ts) ───────────────────
function detectIdleRegions(opts = {}) {
  const minMs = opts.minMs || 1200;
  const keepMs = opts.keepMs || 600;
  const speedFactor = opts.speed || 3;

  // Build busy intervals from actions
  const busy = [];
  for (const ev of actionLog.actions) {
    const tMs = parseFloat(ev.time) * 1000;
    if (ev.type === 'scene_start' || ev.type === 'scene_end' || ev.type === 'screenshot') continue;
    if (ev.type === 'recording_start' || ev.type === 'recording_end') continue;
    if (ev.type === 'page_state') continue;
    if (ev.type === 'action_box') continue;
    if (['click', 'type', 'typeText', 'login', 'navigate', 'switchPage', 'eval'].includes(ev.type)) {
      busy.push([tMs - 200, tMs + 500]);
    } else if (['waitForText', 'waitForText_found', 'waitFor'].includes(ev.type)) {
      busy.push([tMs - 100, tMs + 300]);
    } else if (['scroll', 'scrollDown'].includes(ev.type)) {
      busy.push([tMs - 100, tMs + 800]);
    } else if (ev.type === 'error') {
      busy.push([tMs - 100, tMs + 200]);
    } else {
      busy.push([tMs - 100, tMs + 200]);
    }
  }

  for (const scene of allScenes) {
    busy.push([scene.start * 1000 - 200, scene.start * 1000 + 500]);
    busy.push([scene.end * 1000 - 200, scene.end * 1000 + 200]);
  }

  busy.sort((a, b) => a[0] - b[0]);
  const merged = [];
  for (const [s, e] of busy) {
    const last = merged[merged.length - 1];
    if (last && s <= last[1]) {
      last[1] = Math.max(last[1], e);
    } else {
      merged.push([s, e]);
    }
  }

  const durationMs = totalDuration * 1000;
  const idle = [];
  let prev = 0;
  for (const [s, e] of merged) {
    if (s - prev > minMs) {
      idle.push({ startMs: prev, endMs: s, durationMs: s - prev });
    }
    prev = e;
  }
  if (durationMs - prev > minMs) {
    idle.push({ startMs: prev, endMs: durationMs, durationMs: durationMs - prev });
  }

  const speedRegions = [];
  for (const r of idle) {
    const trimmedStart = r.startMs + keepMs / 2;
    const trimmedEnd = r.endMs - keepMs / 2;
    if (trimmedEnd - trimmedStart < 200) continue;
    speedRegions.push({
      startMs: Math.round(trimmedStart),
      endMs: Math.round(trimmedEnd),
      originalDurationMs: Math.round(trimmedEnd - trimmedStart),
      speed: speedFactor,
      savedMs: Math.round((trimmedEnd - trimmedStart) * (1 - 1 / speedFactor)),
    });
  }

  return { idle, speedRegions, totalSavedMs: speedRegions.reduce((s, r) => s + r.savedMs, 0) };
}

// ─── Identify interesting moments ────────────────────────────────────
function findInterestingMoments() {
  const moments = [];
  for (const scene of allScenes) {
    const info = classifyScene(scene);
    const actionTypes = scene.actions.map(a => a.type);

    if (actionTypes.includes('typeText') || actionTypes.includes('type')) {
      moments.push({ time: scene.start, type: 'user-input', scene: scene.id, label: 'User submits request' });
    }
    if (scene.id.includes('reasoning') || scene.id.includes('escalation')) {
      moments.push({ time: scene.start, type: 'escalation', scene: scene.id, label: 'Agent escalation' });
    }
    if (actionTypes.includes('waitForText')) {
      moments.push({ time: scene.start, type: 'execution-start', scene: scene.id, label: 'Tool execution begins' });
    }
    if (actionTypes.some(t => t === 'waitForText_found')) {
      const found = scene.actions.find(a => a.type === 'waitForText_found');
      moments.push({ time: parseFloat(found.time), type: 'results-appear', scene: scene.id, label: 'Results appear' });
    }
    if (scene.id.includes('environment')) {
      moments.push({ time: scene.start, type: 'evidence-panel', scene: scene.id, label: 'Evidence panel opened' });
    }
    if (scene.errors.length > 0 && info.interest !== 'low') {
      moments.push({ time: scene.start, type: 'error', scene: scene.id, label: 'Error encountered' });
    }
  }
  return moments;
}

const interestingMoments = findInterestingMoments();

// ─── Caption generators per narrative style ──────────────────────────
const CAPTIONS = {
  professional: {
    'login':              'Sign in to VeritySec',
    'open-chat':          'Opening the AI chat interface',
    'type-prompt':        'USER: Run an nmap service version scan against localhost',
    'send-message':       'Message sent — AI begins processing',
    'open-reasoning':     'Light agent routes request to investigation agent',
    'wait-for-scan':      'Nmap scanning localhost — 1,000 TCP ports with version detection',
    'close-reasoning':    null,
    'stop-autoscroll':    null,
    'scroll-to-results':  'Scan complete — reviewing results',
    'scroll-up-to-table': 'Service table: SMTP, MySQL, PostgreSQL, Node.js, Tor, Prometheus',
    'scroll-down-past-table': 'AI analysis: observations, details and recommended next steps',
    'scroll-to-top':      null,
    'open-environment':   'Persistent environment — investigation state survives conversations',
    'close-environment':  null,
    'expand-worklog':     'Detailed work log of every investigation step',
    'final-view':         '14 services mapped — ready for deeper investigation',
  },
  conversational: {
    'login':              null,
    'open-chat':          null,
    'type-prompt':        'I asked an AI to investigate my own machine...',
    'send-message':       'Let\'s see what it finds',
    'open-reasoning':     'It already knows this needs special tools',
    'wait-for-scan':      'Running a real nmap scan right now',
    'close-reasoning':    null,
    'stop-autoscroll':    null,
    'scroll-to-results':  'Wait — 14 open ports?',
    'scroll-up-to-table': 'SMTP, MySQL, Tor... on my machine',
    'scroll-down-past-table': 'And it already has recommendations',
    'scroll-to-top':      null,
    'open-environment':   'It remembers everything between sessions',
    'close-environment':  null,
    'expand-worklog':     null,
    'final-view':         'Full security investigation in under 5 minutes',
  },
  punchy: {
    'login':              null,
    'open-chat':          null,
    'type-prompt':        'Scan.',
    'send-message':       null,
    'open-reasoning':     'Escalation.',
    'wait-for-scan':      '1,000 ports.',
    'close-reasoning':    null,
    'stop-autoscroll':    null,
    'scroll-to-results':  '14 open.',
    'scroll-up-to-table': 'SMTP. MySQL. Tor. Prometheus.',
    'scroll-down-past-table': null,
    'scroll-to-top':      null,
    'open-environment':   'Evidence captured.',
    'close-environment':  null,
    'expand-worklog':     null,
    'final-view':         'VeritySec.',
  },
  architectural: {
    'login':              null,
    'open-chat':          'The chat interface connects to the agent orchestrator',
    'type-prompt':        'Natural language request enters the lightweight routing agent',
    'send-message':       'The router classifies this as a security investigation task',
    'open-reasoning':     'The lightweight agent recognizes this needs investigation tools',
    'wait-for-scan':      'Investigation agent invokes nmap with version detection flags',
    'close-reasoning':    null,
    'stop-autoscroll':    null,
    'scroll-to-results':  'Tool output parsed and structured into evidence model',
    'scroll-up-to-table': 'Service enumeration results with version fingerprinting',
    'scroll-down-past-table': 'Agent generates analysis with observations and next steps',
    'scroll-to-top':      null,
    'open-environment':   'Persistent environment stores state across conversation sessions',
    'close-environment':  null,
    'expand-worklog':     'Complete audit trail of agent decisions and tool invocations',
    'final-view':         'Two-tier agent architecture: routing + specialized execution',
  },
};

// ─── Cut definitions ─────────────────────────────────────────────────
const CUT_DEFINITIONS = [
  {
    id: 'technical-demo',
    title: 'VeritySec AI Chat — Live Nmap Scan',
    hook: 'Full walkthrough of an AI-powered security investigation',
    platform: 'linkedin',
    aspect: '16:9',
    duration_target: 90,
    narrative_style: 'professional',
    include_scenes: null, // null = include all
    exclude_scenes: ['stop-autoscroll', 'close-reasoning', 'close-environment', 'scroll-to-top'],
    mode: 'conversation',
  },
  {
    id: 'curiosity-hook',
    title: 'What happens when AI investigates your machine?',
    hook: 'I asked an AI to investigate my own machine...',
    platform: 'tiktok',
    aspect: '9:16',
    duration_target: 25,
    narrative_style: 'conversational',
    include_scenes: ['type-prompt', 'send-message', 'open-reasoning', 'wait-for-scan', 'scroll-to-results', 'scroll-up-to-table', 'final-view'],
    exclude_scenes: [],
    mode: 'conversation',
  },
  {
    id: 'quick-teaser',
    title: 'AI Security Scan in 10 Seconds',
    hook: 'Scan. Escalate. 14 ports. Evidence.',
    platform: 'all',
    aspect: '9:16',
    duration_target: 12,
    narrative_style: 'punchy',
    include_scenes: ['type-prompt', 'open-reasoning', 'wait-for-scan', 'scroll-up-to-table', 'open-environment', 'final-view'],
    exclude_scenes: [],
    mode: 'conversation',
  },
  {
    id: 'behind-the-scenes',
    title: 'How AI Agents Hand Off Security Tasks',
    hook: 'The lightweight agent recognizes this needs investigation tools',
    platform: 'linkedin',
    aspect: '16:9',
    duration_target: 30,
    narrative_style: 'architectural',
    include_scenes: ['open-chat', 'type-prompt', 'send-message', 'open-reasoning', 'wait-for-scan', 'scroll-up-to-table', 'open-environment', 'expand-worklog', 'final-view'],
    exclude_scenes: [],
    mode: 'conversation',
  },
];

// ─── Build storyboard for a cut ──────────────────────────────────────
function buildStoryboard(cut) {
  const captions = CAPTIONS[cut.narrative_style] || CAPTIONS.professional;

  let selectedScenes;
  if (cut.include_scenes) {
    selectedScenes = allScenes.filter(s => cut.include_scenes.includes(s.id));
  } else {
    selectedScenes = allScenes.filter(s => !cut.exclude_scenes.includes(s.id));
  }

  selectedScenes = selectedScenes.filter(s => captions[s.id] !== null && captions[s.id] !== undefined);

  if (selectedScenes.length === 0) return null;

  // Smart pacing: use intelligent compression for tool execution scenes,
  // then cap any single scene so it doesn't dominate short cuts
  const totalRawDuration = selectedScenes.reduce((sum, s) => sum + s.duration, 0);

  // Use compressed durations as pacing basis — this makes tool execution
  // scenes proportionally smaller without losing their start/end moments
  const compressedDurations = selectedScenes.map(s =>
    getCompressedSceneDuration(s, compressionAnalysis.speedRegions)
  );

  const maxScenePct = cut.duration_target <= 15 ? 0.3 : cut.duration_target <= 30 ? 0.35 : cut.duration_target <= 60 ? 0.45 : 1.0;
  const maxSceneTime = cut.duration_target * maxScenePct;
  const minDuration = cut.duration_target <= 15 ? 1.0 : 1.5;

  // Iterative redistribution: cap overlong scenes, give freed time to others
  const finalDurations = [...compressedDurations];
  for (let pass = 0; pass < 5; pass++) {
    const total = finalDurations.reduce((s, d) => s + d, 0);
    const scale = cut.duration_target / total;
    for (let i = 0; i < finalDurations.length; i++) finalDurations[i] *= scale;

    let excess = 0;
    let uncappedCount = 0;
    for (let i = 0; i < finalDurations.length; i++) {
      if (finalDurations[i] > maxSceneTime) {
        excess += finalDurations[i] - maxSceneTime;
        finalDurations[i] = maxSceneTime;
      } else {
        uncappedCount++;
      }
    }
    if (excess < 0.1 || uncappedCount === 0) break;

    const bonus = excess / uncappedCount;
    for (let i = 0; i < finalDurations.length; i++) {
      if (finalDurations[i] < maxSceneTime) {
        finalDurations[i] = Math.max(minDuration, finalDurations[i] + bonus);
      }
    }
  }

  // Final scale to hit exact target
  const adjTotal = finalDurations.reduce((s, d) => s + d, 0);
  const finalScale = cut.duration_target / adjTotal;
  for (let i = 0; i < finalDurations.length; i++) finalDurations[i] *= finalScale;

  const speedFactor = totalRawDuration / cut.duration_target;

  const storyboardScenes = [];
  let videoTime = 0;

  for (let i = 0; i < selectedScenes.length; i++) {
    const scene = selectedScenes[i];
    const sceneDuration = finalDurations[i];
    const caption = captions[scene.id];

    // Compute sub-segments for scenes with tool execution
    const subSegments = getSceneSubSegments(
      { rawStart: scene.start, rawEnd: scene.end },
      compressionAnalysis.speedRegions,
      compressionAnalysis.overlays
    );

    const sceneObj = {
      id: scene.id,
      start: parseFloat(videoTime.toFixed(1)),
      end: parseFloat((videoTime + sceneDuration).toFixed(1)),
      rawStart: parseFloat(scene.start.toFixed(2)),
      rawEnd: parseFloat(scene.end.toFixed(2)),
      caption,
      source: scene.id === 'type-prompt' ? 'recorded' : 'narration',
      screenshot: scene.screenshots[0] || null,
    };

    if (subSegments) {
      sceneObj.subSegments = subSegments;
      sceneObj.hasCompression = true;
    }

    storyboardScenes.push(sceneObj);

    videoTime += sceneDuration;
  }

  const isSegmented = selectedScenes.length < allScenes.length;
  return {
    meta: {
      scenario_id: scenario.id || basename(absDir),
      title: cut.title,
      objective: cut.hook,
      style: cut.narrative_style,
      mode: cut.mode,
      duration_target: cut.duration_target,
      duration_recorded: parseFloat(totalRawDuration.toFixed(1)),
      speed_factor: parseFloat(speedFactor.toFixed(2)),
      segmented: isSegmented,
      format: cut.aspect === '9:16' ? 'vertical' : cut.aspect === '1:1' ? 'square' : 'landscape',
      aspect: cut.aspect || '16:9',
      platform: cut.platform || 'all',
      generated_at: new Date().toISOString(),
      idle_regions: idleAnalysis.speedRegions.filter(r => {
        const cutStart = storyboardScenes[0]?.rawStart * 1000 || 0;
        const cutEnd = (storyboardScenes[storyboardScenes.length - 1]?.rawEnd || totalDuration) * 1000;
        return r.startMs >= cutStart && r.endMs <= cutEnd;
      }),
      compression_regions: compressionAnalysis.speedRegions.filter(r => {
        const cutStart = storyboardScenes[0]?.rawStart || 0;
        const cutEnd = storyboardScenes[storyboardScenes.length - 1]?.rawEnd || totalDuration;
        return r.end > cutStart && r.start < cutEnd;
      }),
      overlays: compressionAnalysis.overlays.filter(o => {
        const cutStart = storyboardScenes[0]?.rawStart || 0;
        const cutEnd = storyboardScenes[storyboardScenes.length - 1]?.rawEnd || totalDuration;
        return o.recordingEnd > cutStart && o.recordingStart < cutEnd;
      }),
    },
    scenes: storyboardScenes,
  };
}

// ─── Generate SRT / VTT ─────────────────────────────────────────────
function formatSrtTime(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  const ms = Math.round((seconds % 1) * 1000);
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')},${String(ms).padStart(3, '0')}`;
}

function generateCaptions(storyboard) {
  let srt = '';
  let vtt = 'WEBVTT\n\n';

  storyboard.scenes.forEach((scene, i) => {
    const start = formatSrtTime(scene.start);
    const end = formatSrtTime(scene.end);

    srt += `${i + 1}\n${start} --> ${end}\n${scene.caption}\n\n`;
    vtt += `${i + 1}\n${start.replace(',', '.')} --> ${end.replace(',', '.')}\n${scene.caption}\n\n`;
  });

  return { srt, vtt };
}

// ─── Generate all cuts ───────────────────────────────────────────────
const briefCuts = [];

for (const cut of CUT_DEFINITIONS) {
  const storyboard = buildStoryboard(cut);
  if (!storyboard) {
    console.log(`\n  ✗ ${cut.id} — no scenes matched`);
    continue;
  }

  // Auto-add zoom for vertical cuts
  const cutAspectRB = cut.aspect || '16:9';
  if (cutAspectRB === '9:16' && storyboard.scenes.length > 1) {
    const elemTargetsPath = join(absDir, 'element-targets.json');
    let cx = 0.35;
    if (existsSync(elemTargetsPath)) {
      try {
        const targets = JSON.parse(readFileSync(elemTargetsPath, 'utf8'));
        const chatEntries = targets.filter(e =>
          (e.elementId === 'chat-messages' || e.elementId === 'chat-content-area') && e.visible
        );
        if (chatEntries.length > 0) {
          const last = chatEntries[chatEntries.length - 1];
          cx = (last.bounds.x + last.bounds.width / 2) / (viewport.width || 1920);
        }
      } catch (e) { /* ignore */ }
    }
    const lastScene = storyboard.scenes[storyboard.scenes.length - 1];
    storyboard.scenes[1].zoom = {
      level: 1.8,
      cx: parseFloat(cx.toFixed(2)),
      cy: 0.45,
      rampIn: 2.5,
      rampOut: 1.0,
      endAt: parseFloat((lastScene.end + 5).toFixed(1)),
    };
  }

  const { srt, vtt } = generateCaptions(storyboard);

  writeFileSync(join(absDir, `storyboard-${cut.id}.json`), JSON.stringify(storyboard, null, 2));
  writeFileSync(join(absDir, `captions-${cut.id}.srt`), srt);
  writeFileSync(join(absDir, `captions-${cut.id}.vtt`), vtt);

  const actualDuration = storyboard.scenes[storyboard.scenes.length - 1]?.end || 0;

  briefCuts.push({
    id: cut.id,
    title: cut.title,
    hook: cut.hook,
    platform: cut.platform,
    aspect: cut.aspect,
    duration_target: cut.duration_target,
    duration_actual: parseFloat(actualDuration.toFixed(1)),
    speed_factor: storyboard.meta.speed_factor,
    scenes: storyboard.scenes.map(s => s.id),
    scene_count: storyboard.scenes.length,
    narrative_style: cut.narrative_style,
    files: {
      storyboard: `storyboard-${cut.id}.json`,
      srt: `captions-${cut.id}.srt`,
      vtt: `captions-${cut.id}.vtt`,
    },
  });
}

// ─── Write creative brief ────────────────────────────────────────────
const creativeBrief = {
  recording: basename(absDir),
  scenario_id: scenario.id || basename(absDir),
  title: scenario.title || 'VeritySec Demo',
  total_duration: totalDuration,
  viewport,
  interesting_moments: interestingMoments,
  idle: idleAnalysis,
  cuts: briefCuts,
  generated_at: new Date().toISOString(),
};

writeFileSync(join(absDir, 'creative-brief.json'), JSON.stringify(creativeBrief, null, 2));

// ─── Summary ─────────────────────────────────────────────────────────
console.log(`\n── Creative Brief ──`);
console.log(`  ${briefCuts.length} cuts generated\n`);

const colW = { id: 20, dur: 10, scenes: 8, platform: 10, hook: 50 };
console.log(
  '  ' +
  'Cut'.padEnd(colW.id) +
  'Duration'.padEnd(colW.dur) +
  'Scenes'.padEnd(colW.scenes) +
  'Platform'.padEnd(colW.platform) +
  'Hook'
);
console.log('  ' + '─'.repeat(colW.id + colW.dur + colW.scenes + colW.platform + colW.hook));

for (const cut of briefCuts) {
  const dur = `${cut.duration_actual.toFixed(0)}s (${cut.speed_factor.toFixed(1)}x)`;
  console.log(
    '  ' +
    cut.id.padEnd(colW.id) +
    dur.padEnd(colW.dur) +
    String(cut.scene_count).padEnd(colW.scenes) +
    cut.platform.padEnd(colW.platform) +
    cut.hook.slice(0, colW.hook)
  );
}

console.log(`\n── Files Generated ──`);
console.log(`  creative-brief.json`);
for (const cut of briefCuts) {
  console.log(`  storyboard-${cut.id}.json  (${cut.scene_count} scenes)`);
  console.log(`  captions-${cut.id}.srt`);
  console.log(`  captions-${cut.id}.vtt`);
}

console.log(`\n── Interesting Moments ──`);
for (const m of interestingMoments) {
  console.log(`  ${m.time.toFixed(1)}s  ${m.type.padEnd(18)} ${m.label}`);
}

console.log(`\n── Intelligent Time Compression ──`);
console.log(`  Compression regions: ${compressionAnalysis.speedRegions.length}`);
console.log(`  Tool windows:        ${compressionAnalysis.toolWindows.length}`);
console.log(`  Original duration:   ${compressionAnalysis.stats.originalDuration.toFixed(1)}s`);
console.log(`  Compressed duration: ${compressionAnalysis.stats.compressedDuration.toFixed(1)}s`);
console.log(`  Time saved:          ${compressionAnalysis.stats.timeSaved.toFixed(1)}s (${compressionAnalysis.stats.compressionRatio.toFixed(2)}x ratio)`);
for (const r of compressionAnalysis.speedRegions) {
  if (r.speed <= 1) continue;
  const dur = r.end - r.start;
  console.log(`  ${r.start.toFixed(1)}s–${r.end.toFixed(1)}s  ${dur.toFixed(1)}s → ${(dur/r.speed).toFixed(1)}s (${r.speed}x, ${r.state})`);
}
if (compressionAnalysis.overlays.length > 0) {
  console.log(`  Overlays:`);
  for (const o of compressionAnalysis.overlays) {
    console.log(`    "${o.text}"`);
  }
}

// ─── AI Creative Director (optional) ────────────────────────────────
if (useAI) {
  console.log(`\n══ Claude Creative Director ══`);
  const { runCreativeDirector, buildEventCatalog, sanitizeCatalog } = await import('./creative-director.mjs');
  const result = await runCreativeDirector(actionLog, allScenes, idleAnalysis, {
    title: scenario.title || 'VeritySec Demo',
  });

  if (result.success) {
    const aiDir = result.storyboard;

    // Build storyboards from AI-proposed cuts using the same buildStoryboard logic
    // but with AI-generated captions and cut definitions
    const aiCuts = [];
    for (const cut of aiDir.cuts || []) {
      const aiCaptions = aiDir.captions?.[cut.narrative_style] || {};

      // Build storyboard using AI captions
      let selectedScenes;
      if (cut.include_scenes) {
        selectedScenes = allScenes.filter(s => cut.include_scenes.includes(s.id));
      } else {
        selectedScenes = allScenes.filter(s => !(cut.exclude_scenes || []).includes(s.id));
      }
      selectedScenes = selectedScenes.filter(s => aiCaptions[s.id] !== null && aiCaptions[s.id] !== undefined);

      if (selectedScenes.length === 0) {
        console.log(`  ✗ ai-${cut.id} — no scenes matched`);
        continue;
      }

      // Reuse pacing logic from buildStoryboard with intelligent compression
      const totalRawDuration = selectedScenes.reduce((sum, s) => sum + s.duration, 0);
      const compressedDurations = selectedScenes.map(s =>
        getCompressedSceneDuration(s, compressionAnalysis.speedRegions)
      );
      const dTarget = cut.duration_target || 60;
      const maxScenePct = dTarget <= 15 ? 0.3 : dTarget <= 30 ? 0.35 : dTarget <= 60 ? 0.45 : 1.0;
      const maxSceneTime = dTarget * maxScenePct;
      const minDuration = dTarget <= 15 ? 1.0 : 1.5;

      const finalDurations = [...compressedDurations];
      for (let pass = 0; pass < 5; pass++) {
        const total = finalDurations.reduce((s, d) => s + d, 0);
        const scale = dTarget / total;
        for (let i = 0; i < finalDurations.length; i++) finalDurations[i] *= scale;
        let excess = 0, uncappedCount = 0;
        for (let i = 0; i < finalDurations.length; i++) {
          if (finalDurations[i] > maxSceneTime) { excess += finalDurations[i] - maxSceneTime; finalDurations[i] = maxSceneTime; }
          else uncappedCount++;
        }
        if (excess < 0.1 || uncappedCount === 0) break;
        const bonus = excess / uncappedCount;
        for (let i = 0; i < finalDurations.length; i++) {
          if (finalDurations[i] < maxSceneTime) finalDurations[i] = Math.max(minDuration, finalDurations[i] + bonus);
        }
      }
      const adjTotal = finalDurations.reduce((s, d) => s + d, 0);
      const finalScale = dTarget / adjTotal;
      for (let i = 0; i < finalDurations.length; i++) finalDurations[i] *= finalScale;

      const storyboardScenes = [];
      let videoTime = 0;
      for (let i = 0; i < selectedScenes.length; i++) {
        const scene = selectedScenes[i];
        const subSegments = getSceneSubSegments(
          { rawStart: scene.start, rawEnd: scene.end },
          compressionAnalysis.speedRegions,
          compressionAnalysis.overlays
        );
        const sceneObj = {
          id: scene.id,
          start: parseFloat(videoTime.toFixed(1)),
          end: parseFloat((videoTime + finalDurations[i]).toFixed(1)),
          rawStart: parseFloat(scene.start.toFixed(2)),
          rawEnd: parseFloat(scene.end.toFixed(2)),
          caption: aiCaptions[scene.id],
          source: 'ai-directed',
          screenshot: scene.screenshots[0] || null,
          event_refs: cut.scenes_detail?.find(sd => sd.scene_id === scene.id)?.event_ids || [],
        };
        if (subSegments) {
          sceneObj.subSegments = subSegments;
          sceneObj.hasCompression = true;
        }
        storyboardScenes.push(sceneObj);
        videoTime += finalDurations[i];
      }

      const cutAspect = cut.aspect || '16:9';
      const cutFormat = cutAspect === '9:16' ? 'vertical' : cutAspect === '1:1' ? 'square' : 'landscape';

      // Auto-add zoom for vertical cuts: first scene shows overview, then zoom into chat content
      if (cutAspect === '9:16' && storyboardScenes.length > 1) {
        const elemTargetsPath = join(absDir, 'element-targets.json');
        let cx = 0.35;
        if (existsSync(elemTargetsPath)) {
          try {
            const targets = JSON.parse(readFileSync(elemTargetsPath, 'utf8'));
            const chatEntries = targets.filter(e =>
              (e.elementId === 'chat-messages' || e.elementId === 'chat-content-area') && e.visible
            );
            if (chatEntries.length > 0) {
              const last = chatEntries[chatEntries.length - 1];
              cx = (last.bounds.x + last.bounds.width / 2) / (viewport.width || 1920);
            }
          } catch (e) { /* ignore */ }
        }
        const lastScene = storyboardScenes[storyboardScenes.length - 1];
        storyboardScenes[1].zoom = {
          level: 1.8,
          cx: parseFloat(cx.toFixed(2)),
          cy: 0.45,
          rampIn: 2.5,
          rampOut: 1.0,
          endAt: parseFloat((lastScene.end + 5).toFixed(1)),
        };
      }

      const storyboard = {
        meta: {
          scenario_id: scenario.id || basename(absDir),
          title: cut.title,
          objective: cut.hook,
          style: cut.narrative_style,
          mode: cut.mode || 'conversation',
          segmented: true,
          format: cutFormat,
          aspect: cutAspect,
          platform: cut.platform || 'all',
          duration_target: dTarget,
          duration_recorded: parseFloat(totalRawDuration.toFixed(1)),
          speed_factor: parseFloat((totalRawDuration / dTarget).toFixed(2)),
          generated_by: `claude/${result.model}`,
          generated_at: new Date().toISOString(),
          idle_regions: idleAnalysis.speedRegions.filter(r => {
            const cutStart = storyboardScenes[0]?.rawStart * 1000 || 0;
            const cutEnd = (storyboardScenes[storyboardScenes.length - 1]?.rawEnd || totalDuration) * 1000;
            return r.startMs >= cutStart && r.endMs <= cutEnd;
          }),
        },
        scenes: storyboardScenes,
      };

      const { srt, vtt } = generateCaptions(storyboard);
      const cutId = `ai-${cut.id}`;
      writeFileSync(join(absDir, `storyboard-${cutId}.json`), JSON.stringify(storyboard, null, 2));
      writeFileSync(join(absDir, `captions-${cutId}.srt`), srt);
      writeFileSync(join(absDir, `captions-${cutId}.vtt`), vtt);

      aiCuts.push({
        id: cutId,
        title: cut.title,
        hook: cut.hook,
        platform: cut.platform,
        aspect: cut.aspect || '16:9',
        duration_target: dTarget,
        duration_actual: parseFloat((storyboardScenes[storyboardScenes.length - 1]?.end || 0).toFixed(1)),
        speed_factor: storyboard.meta.speed_factor,
        scenes: storyboardScenes.map(s => s.id),
        scene_count: storyboardScenes.length,
        narrative_style: cut.narrative_style,
        generated_by: `claude/${result.model}`,
        files: { storyboard: `storyboard-${cutId}.json`, srt: `captions-${cutId}.srt`, vtt: `captions-${cutId}.vtt` },
      });
    }

    // Write AI creative brief alongside the rule-based one
    const aiBrief = {
      recording: basename(absDir),
      scenario_id: scenario.id || basename(absDir),
      title: scenario.title || 'VeritySec Demo',
      total_duration: totalDuration,
      viewport,
      narrative_summary: aiDir.narrative_summary,
      scene_analysis: aiDir.scene_analysis,
      cuts: aiCuts,
      claim_warnings: result.claimWarnings,
      generated_by: `claude/${result.model}`,
      generated_at: new Date().toISOString(),
    };

    writeFileSync(join(absDir, 'creative-brief-ai.json'), JSON.stringify(aiBrief, null, 2));

    // Also write the event catalog for downstream tools
    const catalogArray = [];
    for (const [, ev] of result.catalog) {
      catalogArray.push({ event_id: ev.event_id, type: ev.type, time: ev.time, scene_id: ev.scene_id });
    }
    writeFileSync(join(absDir, 'event-catalog.json'), JSON.stringify(catalogArray, null, 2));

    console.log(`\n── AI Creative Brief ──`);
    console.log(`  ${aiCuts.length} AI-directed cuts generated`);
    console.log(`  Narrative: ${aiDir.narrative_summary?.slice(0, 120)}...`);
    console.log(`  Claim checks: ${result.claimWarnings.length}`);
    console.log(`\n── AI Files Generated ──`);
    console.log(`  creative-brief-ai.json`);
    console.log(`  event-catalog.json`);
    const neededFormats = new Set();
    for (const cut of aiCuts) {
      console.log(`  storyboard-${cut.id}.json  (${cut.scene_count} scenes, ${cut.aspect})`);
      console.log(`  captions-${cut.id}.srt`);
      const fmt = cut.aspect === '9:16' ? 'vertical' : cut.aspect === '1:1' ? 'square' : 'landscape';
      neededFormats.add(fmt);
    }
    const recordingFormat = actionLog.recording?.format || 'landscape';
    const missing = [...neededFormats].filter(f => f !== recordingFormat);
    if (missing.length > 0) {
      console.log(`\n  ⚠ Cuts need ${missing.join(', ')} recording(s) — this recording is ${recordingFormat}.`);
      console.log(`    Re-record with: node scripts/demo-engine.mjs <scenario> --format ${missing.join(' --format ')}`);
      console.log(`    Or use --all-formats to record all formats in one run.`);
    }
  } else {
    console.error(`\n  AI creative direction failed: ${result.error || result.errors?.join('; ')}`);
    console.log('  Rule-based cuts still available above.');
  }
}

console.log(`\nNext: node scripts/render-video.mjs ${absDir}/ --storyboard storyboard-<cut>.json --captions captions-<cut>.srt`);
