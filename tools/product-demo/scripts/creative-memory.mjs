#!/usr/bin/env node
/**
 * creative-memory.mjs — Persistent Creative Learning System
 *
 * Adds memory, self-evaluation, and iterative improvement to the
 * VeritySec video production pipeline. Tracks lessons learned from
 * past productions, evaluates new ones (heuristics + Claude), and
 * provides context-aware recommendations for future creative decisions.
 *
 * Data lives in data/creative-memory.json and survives across sessions.
 *
 * Usage:
 *   node scripts/creative-memory.mjs evaluate <recording-dir> --cut <cut-id>
 *   node scripts/creative-memory.mjs feedback <recording-dir> --cut <id> --score <0-10> --notes "..."
 *   node scripts/creative-memory.mjs context --scenario <id> --platform <platform>
 *   node scripts/creative-memory.mjs history
 *   node scripts/creative-memory.mjs lessons
 *   node scripts/creative-memory.mjs approve <lesson-id>    -- explicitly approve a proposed lesson
 *   node scripts/creative-memory.mjs reject <lesson-id>     -- explicitly reject a proposed lesson
 *   node scripts/creative-memory.mjs patterns
 *   node scripts/creative-memory.mjs reset
 *
 * Exports:
 *   getCreativeContext(scenario, platform)  -> context for creative director
 *   evaluateProduction(recordingDir, cutId) -> evaluation result
 *   recordFeedback(recordingDir, cutId, score, notes) -> updated production
 *   getMemory() / saveMemory(mem)          -> raw memory access
 */

import { readFileSync, writeFileSync, existsSync, mkdirSync, readdirSync } from 'fs';
import { resolve, basename, join, dirname } from 'path';
import { fileURLToPath } from 'url';
import { randomBytes } from 'crypto';

const __dirname = dirname(fileURLToPath(import.meta.url));
const PROJECT_ROOT = resolve(__dirname, '..');
const MEMORY_PATH = join(PROJECT_ROOT, 'data', 'creative-memory.json');
const DATA_DIR = join(PROJECT_ROOT, 'data');

// ─── .env loader (matches creative-director.mjs pattern) ───────────
function loadEnv(path) {
  if (!existsSync(path)) return;
  for (const line of readFileSync(path, 'utf8').split('\n')) {
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith('#')) continue;
    const eq = trimmed.indexOf('=');
    if (eq < 0) continue;
    const key = trimmed.slice(0, eq).trim();
    const val = trimmed.slice(eq + 1).trim().replace(/^["']|["']$/g, '');
    if (!process.env[key]) process.env[key] = val;
  }
}

loadEnv(join(PROJECT_ROOT, '.env'));

// ─── Platform Norms ────────────────────────────────────────────────
export const PLATFORM_NORMS = {
  tiktok: {
    maxDuration: 60,
    idealDuration: [15, 30],
    hookWindow: 3,
    aspectRatio: '9:16',
    scenePacingRange: [1.5, 4],
    textSize: 'large',
    captionStyle: 'bold-centered',
    attentionDensity: 'high',
  },
  youtube_shorts: {
    maxDuration: 60,
    idealDuration: [30, 60],
    hookWindow: 5,
    aspectRatio: '9:16',
    scenePacingRange: [2, 6],
    textSize: 'large',
    captionStyle: 'bold-centered',
    attentionDensity: 'medium',
  },
  youtube: {
    maxDuration: 600,
    idealDuration: [120, 300],
    hookWindow: 10,
    aspectRatio: '16:9',
    scenePacingRange: [5, 15],
    textSize: 'medium',
    captionStyle: 'subtitle',
    attentionDensity: 'low',
  },
  linkedin: {
    maxDuration: 120,
    idealDuration: [30, 90],
    hookWindow: 5,
    aspectRatio: '1:1',
    scenePacingRange: [3, 8],
    textSize: 'medium',
    captionStyle: 'subtitle',
    attentionDensity: 'medium',
  },
  twitter: {
    maxDuration: 140,
    idealDuration: [15, 60],
    hookWindow: 3,
    aspectRatio: '16:9',
    scenePacingRange: [2, 5],
    textSize: 'medium',
    captionStyle: 'bold-centered',
    attentionDensity: 'medium',
  },
};

// ─── Memory Store ──────────────────────────────────────────────────

function emptyMemory() {
  return {
    lessons: [],
    productions: [],
    patterns: {
      zoom_cx_by_platform: {},
      compression_speed_by_state: {},
      scene_duration_by_type: {},
    },
    version: 1,
  };
}

export function getMemory() {
  if (!existsSync(MEMORY_PATH)) {
    return emptyMemory();
  }
  try {
    return JSON.parse(readFileSync(MEMORY_PATH, 'utf8'));
  } catch {
    return emptyMemory();
  }
}

export function saveMemory(mem) {
  if (!existsSync(DATA_DIR)) {
    mkdirSync(DATA_DIR, { recursive: true });
  }
  writeFileSync(MEMORY_PATH, JSON.stringify(mem, null, 2));
}

function generateId(prefix) {
  const hex = randomBytes(6).toString('hex');
  return `${prefix}_${hex}`;
}

// ─── Heuristic Evaluator ──────────────────────────────────────────

function scorePacing(storyboard, platform) {
  const norms = PLATFORM_NORMS[platform] || PLATFORM_NORMS.youtube;
  const scenes = storyboard.scenes || [];
  if (scenes.length === 0) return { score: 0, notes: 'No scenes' };

  const totalDuration = scenes[scenes.length - 1]?.end || 0;
  const sceneDurations = scenes.map(s => (s.end || 0) - (s.start || 0));
  const [minPace, maxPace] = norms.scenePacingRange;

  let inRange = 0;
  const outliers = [];
  for (let i = 0; i < sceneDurations.length; i++) {
    const d = sceneDurations[i];
    if (d >= minPace && d <= maxPace) {
      inRange++;
    } else {
      outliers.push({ scene: scenes[i].id, duration: d.toFixed(1), expected: `${minPace}-${maxPace}s` });
    }
  }

  const pctInRange = inRange / scenes.length;

  // Duration vs ideal range
  const [idealMin, idealMax] = norms.idealDuration;
  let durationPenalty = 0;
  if (totalDuration < idealMin) {
    durationPenalty = Math.min(2, (idealMin - totalDuration) / idealMin * 4);
  } else if (totalDuration > idealMax) {
    durationPenalty = Math.min(3, (totalDuration - idealMax) / idealMax * 4);
  }

  // Over maxDuration is a hard penalty
  if (totalDuration > norms.maxDuration) {
    durationPenalty += 3;
  }

  const rawScore = pctInRange * 10 - durationPenalty;
  const score = Math.max(0, Math.min(10, rawScore));

  const notes = [];
  if (outliers.length > 0) {
    notes.push(`${outliers.length}/${scenes.length} scenes outside pacing range`);
  }
  if (totalDuration > norms.maxDuration) {
    notes.push(`Total ${totalDuration.toFixed(0)}s exceeds platform max ${norms.maxDuration}s`);
  }
  if (totalDuration < idealMin) {
    notes.push(`Total ${totalDuration.toFixed(0)}s below ideal minimum ${idealMin}s`);
  }

  return { score: parseFloat(score.toFixed(1)), notes: notes.join('; ') || 'Good pacing', outliers };
}

function scoreCompression(storyboard) {
  const meta = storyboard.meta || {};
  const compressionRegions = meta.compression_regions || meta.idle_regions || [];

  if (compressionRegions.length === 0) {
    // No compression data available — neutral score
    return { score: 5, notes: 'No compression data available' };
  }

  let reasonableCount = 0;
  const issues = [];

  for (const r of compressionRegions) {
    const speed = r.speed || 1;
    const state = r.state || 'UNKNOWN';

    // Reasonable speed ranges by state
    const ranges = {
      TOOL_EXECUTING: [3, 15],
      IDLE: [10, 50],
      SETUP: [1.5, 5],
      RESULTS: [1, 2],
      REASONING: [1, 3],
      AI_RESPONSE: [1, 3],
      EVIDENCE: [1, 2],
      USER_ACTION: [1, 1.5],
      TOOL_INVOCATION: [1, 2],
    };

    const [minSpeed, maxSpeed] = ranges[state] || [1, 20];
    if (speed >= minSpeed && speed <= maxSpeed) {
      reasonableCount++;
    } else if (speed > maxSpeed) {
      issues.push(`${state} at ${speed}x (expected ${minSpeed}-${maxSpeed}x)`);
    }
  }

  const pctReasonable = reasonableCount / compressionRegions.length;
  const score = Math.max(0, Math.min(10, pctReasonable * 10));

  return {
    score: parseFloat(score.toFixed(1)),
    notes: issues.length > 0 ? issues.join('; ') : 'Compression ratios look reasonable',
    regions: compressionRegions.length,
  };
}

function scoreCoverage(storyboard, actionLog) {
  const scenes = storyboard.scenes || [];
  const sceneIds = new Set(scenes.map(s => s.id));

  // Key event types from the action log that should ideally appear in a cut
  const keyEventTypes = ['typeText', 'type', 'click', 'waitForText', 'waitForText_found', 'error'];
  const allActions = (actionLog.actions || []).filter(a => keyEventTypes.includes(a.type));

  // Parse scene boundaries from action log
  const allSceneBounds = [];
  let current = null;
  for (const ev of actionLog.actions) {
    if (ev.type === 'scene_start') {
      current = { id: ev.id, start: parseFloat(ev.time), end: 0 };
    } else if (ev.type === 'scene_end' && current) {
      current.end = parseFloat(ev.time);
      allSceneBounds.push(current);
      current = null;
    }
  }

  // Count key events that fall within included scenes
  const includedBounds = allSceneBounds.filter(s => sceneIds.has(s.id));
  let coveredEvents = 0;
  for (const ev of allActions) {
    const t = parseFloat(ev.time);
    if (includedBounds.some(s => t >= s.start && t <= s.end)) {
      coveredEvents++;
    }
  }

  const coverage = allActions.length > 0 ? coveredEvents / allActions.length : 0;
  const score = Math.min(10, coverage * 10);

  return {
    score: parseFloat(score.toFixed(1)),
    notes: `${coveredEvents}/${allActions.length} key events covered (${(coverage * 100).toFixed(0)}%)`,
    covered: coveredEvents,
    total: allActions.length,
  };
}

function scoreAttention(storyboard, attentionPlan) {
  const scenes = storyboard.scenes || [];
  if (!attentionPlan || !attentionPlan.attention_plan || attentionPlan.attention_plan.length === 0) {
    return { score: 3, notes: 'No attention plan found' };
  }

  const events = attentionPlan.attention_plan;
  const sceneIds = new Set(scenes.map(s => s.id));

  // Check: are attention events placed on scenes that are in this cut?
  const relevantEvents = events.filter(e => sceneIds.has(e.scene_id));
  const coverageRatio = sceneIds.size > 0 ? relevantEvents.length / sceneIds.size : 0;

  // Check: effect diversity
  const effectTypes = new Set(relevantEvents.map(e => e.effect));

  // Check: density — platform-appropriate
  const totalDuration = scenes[scenes.length - 1]?.end || 1;
  const per10s = (relevantEvents.length / totalDuration) * 10;

  let densityScore = 10;
  if (per10s < 0.5) densityScore = 4;        // too sparse
  else if (per10s > 4) densityScore = 5;      // too dense
  else if (per10s >= 1 && per10s <= 3) densityScore = 10;  // sweet spot
  else densityScore = 7;

  const rawScore = (coverageRatio * 4 + densityScore * 4 + Math.min(effectTypes.size / 3, 1) * 2);
  const score = Math.max(0, Math.min(10, rawScore));

  return {
    score: parseFloat(score.toFixed(1)),
    notes: `${relevantEvents.length} effects on ${sceneIds.size} scenes, ${effectTypes.size} effect types, ${per10s.toFixed(1)} per 10s`,
    relevant: relevantEvents.length,
    density: per10s,
  };
}

function scoreFormat(storyboard, platform) {
  const norms = PLATFORM_NORMS[platform] || PLATFORM_NORMS.youtube;
  const meta = storyboard.meta || {};

  let score = 10;
  const issues = [];

  // Check aspect ratio
  if (meta.aspect && meta.aspect !== norms.aspectRatio) {
    score -= 3;
    issues.push(`Aspect ${meta.aspect} vs platform expected ${norms.aspectRatio}`);
  }

  // Check format/aspect match
  const expectedFormat = norms.aspectRatio === '9:16' ? 'vertical' : norms.aspectRatio === '1:1' ? 'square' : 'landscape';
  if (meta.format && meta.format !== expectedFormat) {
    score -= 2;
    issues.push(`Format ${meta.format} vs expected ${expectedFormat}`);
  }

  return {
    score: Math.max(0, score),
    notes: issues.length > 0 ? issues.join('; ') : 'Format matches platform requirements',
  };
}

function scoreHook(storyboard, platform) {
  const norms = PLATFORM_NORMS[platform] || PLATFORM_NORMS.youtube;
  const scenes = storyboard.scenes || [];

  if (scenes.length === 0) return { score: 0, notes: 'No scenes' };

  const firstScene = scenes[0];
  const firstDuration = (firstScene.end || 0) - (firstScene.start || 0);
  const hookWindow = norms.hookWindow;

  let score = 7; // baseline
  const notes = [];

  // Does the first scene fit within the hook window?
  if (firstDuration <= hookWindow) {
    score += 1;
    notes.push(`First scene (${firstDuration.toFixed(1)}s) fits hook window (${hookWindow}s)`);
  } else {
    score -= 2;
    notes.push(`First scene (${firstDuration.toFixed(1)}s) exceeds hook window (${hookWindow}s)`);
  }

  // Does the storyboard have a caption on the first scene?
  if (firstScene.caption) {
    score += 1;
    notes.push('Has hook caption');
  } else {
    score -= 1;
    notes.push('Missing hook caption');
  }

  // Is there visual action in the first scene? (source = 'recorded' implies real input)
  if (firstScene.source === 'recorded') {
    score += 1;
    notes.push('Hook shows real user action');
  }

  return {
    score: Math.max(0, Math.min(10, score)),
    notes: notes.join('; '),
  };
}

export function heuristicEvaluate(storyboard, actionLog, attentionPlan, platform) {
  const pacing = scorePacing(storyboard, platform);
  const compression = scoreCompression(storyboard);
  const coverage = scoreCoverage(storyboard, actionLog);
  const attention = scoreAttention(storyboard, attentionPlan);
  const format = scoreFormat(storyboard, platform);
  const hook = scoreHook(storyboard, platform);

  const breakdown = {
    pacing: pacing.score,
    compression: compression.score,
    coverage: coverage.score,
    attention: attention.score,
    format: format.score,
    hook: hook.score,
  };

  // Weighted average — pacing and hook matter most for short-form
  const weights = { pacing: 0.2, compression: 0.1, coverage: 0.15, attention: 0.15, format: 0.15, hook: 0.25 };
  const overall = Object.entries(breakdown).reduce(
    (sum, [key, val]) => sum + val * (weights[key] || 0.15), 0
  );

  return {
    overall: parseFloat(overall.toFixed(1)),
    breakdown,
    details: { pacing, compression, coverage, attention, format, hook },
    source: 'heuristic',
  };
}

// ─── Claude Evaluator ─────────────────────────────────────────────

async function claudeEvaluate(storyboard, actionLog, platform, screenshotPaths) {
  const apiKey = process.env.ANTHROPIC_API_KEY;
  if (!apiKey) {
    console.log('  [Claude evaluator] ANTHROPIC_API_KEY not set, skipping');
    return null;
  }

  let Anthropic;
  try {
    const sdk = await import('@anthropic-ai/sdk');
    Anthropic = sdk.default;
  } catch {
    console.log('  [Claude evaluator] @anthropic-ai/sdk not available, skipping');
    return null;
  }

  const client = new Anthropic();
  const model = process.env.ANTHROPIC_MODEL || 'claude-sonnet-5-5';

  const meta = storyboard.meta || {};
  const scenes = storyboard.scenes || [];

  // Build content blocks: storyboard text + up to 3 key screenshots
  const content = [];

  content.push({
    type: 'text',
    text: `Evaluate this video storyboard for a ${platform} demo video.

STORYBOARD:
- Title: ${meta.title || 'Untitled'}
- Platform: ${platform}
- Aspect: ${meta.aspect || 'unknown'}
- Target duration: ${meta.duration_target || 'unknown'}s
- Actual duration: ${scenes[scenes.length - 1]?.end || 0}s
- Speed factor: ${meta.speed_factor || 'unknown'}x
- Scenes (${scenes.length}):
${scenes.map(s => `  ${s.id}: ${s.start?.toFixed(1)}s-${s.end?.toFixed(1)}s "${s.caption || 'no caption'}"`).join('\n')}

PLATFORM NORMS for ${platform}:
${JSON.stringify(PLATFORM_NORMS[platform] || PLATFORM_NORMS.youtube, null, 2)}

RECORDING CONTEXT:
- Total raw duration: ${actionLog.recording?.duration_seconds || 'unknown'}s
- Scenario: ${actionLog.scenario?.title || 'unknown'}
- Viewport: ${actionLog.recording?.viewport?.width || 1920}x${actionLog.recording?.viewport?.height || 1080}

Evaluate this storyboard on these dimensions (score each 0-10):
1. storytelling: Does it tell a compelling story? Is there a clear arc?
2. hook: Will the first 3 seconds grab attention on ${platform}?
3. pacing: Does the rhythm match ${platform} viewer expectations?
4. clarity: Will the visual flow be clear to someone unfamiliar with the tool?
5. compression: Is time compression used well? Are fast-forward sections reasonable?
6. engagement: Would a ${platform} user watch to the end?

Respond with ONLY valid JSON (no markdown fences):
{
  "scores": {
    "storytelling": <0-10>,
    "hook": <0-10>,
    "pacing": <0-10>,
    "clarity": <0-10>,
    "compression": <0-10>,
    "engagement": <0-10>
  },
  "overall": <0-10 weighted average>,
  "strengths": ["...", "..."],
  "improvements": ["...", "..."],
  "lessons_learned": [
    {
      "category": "pacing|framing|attention|compression|storytelling|platform",
      "insight": "One-sentence actionable insight",
      "confidence": <0.0-1.0>
    }
  ]
}

Be honest and specific. Don't inflate scores.`,
  });

  // Add screenshots if available (up to 3 key ones)
  const keyScreenshots = selectKeyScreenshots(screenshotPaths, scenes);
  for (const imgPath of keyScreenshots) {
    try {
      const imgData = readFileSync(imgPath);
      const base64 = imgData.toString('base64');
      const mediaType = 'image/png';
      content.push({
        type: 'image',
        source: { type: 'base64', media_type: mediaType, data: base64 },
      });
      content.push({
        type: 'text',
        text: `[Screenshot: ${basename(imgPath)}]`,
      });
    } catch {
      // Skip unreadable screenshots
    }
  }

  console.log(`  [Claude evaluator] Calling ${model} with storyboard + ${keyScreenshots.length} screenshots...`);

  try {
    const response = await client.messages.create({
      model,
      max_tokens: 4000,
      messages: [{ role: 'user', content }],
    });

    const textBlock = response.content?.find(b => b.type === 'text');
    if (!textBlock) return null;

    const cleaned = textBlock.text.replace(/^```json?\s*/m, '').replace(/\s*```\s*$/m, '').trim();
    const result = JSON.parse(cleaned);

    return {
      ...result,
      source: 'claude',
      model,
    };
  } catch (err) {
    console.error(`  [Claude evaluator] Error: ${err.message}`);
    return null;
  }
}

function selectKeyScreenshots(screenshotPaths, scenes) {
  if (!screenshotPaths || screenshotPaths.length === 0) return [];

  // Pick screenshots from key moments: first, middle, last
  const selected = [];
  const sceneScreenshots = scenes
    .filter(s => s.screenshot)
    .map(s => screenshotPaths.find(p => p.endsWith(s.screenshot)))
    .filter(Boolean);

  if (sceneScreenshots.length === 0) return [];

  // First (hook), middle (action), last (result)
  selected.push(sceneScreenshots[0]);
  if (sceneScreenshots.length > 2) {
    selected.push(sceneScreenshots[Math.floor(sceneScreenshots.length / 2)]);
  }
  if (sceneScreenshots.length > 1) {
    selected.push(sceneScreenshots[sceneScreenshots.length - 1]);
  }

  return selected.slice(0, 3);
}

// ─── Combined Evaluator ───────────────────────────────────────────

export async function evaluateProduction(recordingDir, cutId, opts = {}) {
  const absDir = resolve(recordingDir);

  // Load storyboard
  const storyboardPath = join(absDir, `storyboard-${cutId}.json`);
  if (!existsSync(storyboardPath)) {
    throw new Error(`Storyboard not found: ${storyboardPath}`);
  }
  const storyboard = JSON.parse(readFileSync(storyboardPath, 'utf8'));

  // Load action log
  const actionLogPath = join(absDir, 'action-log.json');
  if (!existsSync(actionLogPath)) {
    throw new Error(`Action log not found: ${actionLogPath}`);
  }
  const actionLog = JSON.parse(readFileSync(actionLogPath, 'utf8'));

  // Load attention plan if available
  let attentionPlan = null;
  const attentionPath = join(absDir, 'attention-plan.json');
  if (existsSync(attentionPath)) {
    attentionPlan = JSON.parse(readFileSync(attentionPath, 'utf8'));
  }

  // Determine platform from storyboard or creative brief
  const platform = storyboard.meta?.platform || opts.platform || 'youtube';

  // Gather screenshots
  const screenshotsDir = join(absDir, 'screenshots');
  let screenshotPaths = [];
  if (existsSync(screenshotsDir)) {
    screenshotPaths = readdirSync(screenshotsDir)
      .filter(f => f.endsWith('.png'))
      .sort()
      .map(f => join(screenshotsDir, f));
  }

  console.log(`\n  Evaluating: ${cutId} (${platform})`);
  console.log(`  Storyboard: ${storyboard.scenes?.length || 0} scenes, ${storyboard.meta?.duration_target || '?'}s target`);

  // Run heuristic evaluation
  console.log('  Running heuristic evaluation...');
  const heuristic = heuristicEvaluate(storyboard, actionLog, attentionPlan, platform);
  console.log(`  Heuristic score: ${heuristic.overall}/10`);

  // Run Claude evaluation
  let claude = null;
  if (!opts.skipClaude) {
    claude = await claudeEvaluate(storyboard, actionLog, platform, screenshotPaths);
    if (claude) {
      console.log(`  Claude score: ${claude.overall}/10`);
    }
  }

  // Merge evaluations
  const evaluation = mergeEvaluations(heuristic, claude);

  // Extract lessons from the evaluation
  const lessons = extractLessons(evaluation, storyboard, platform, cutId);

  // Record in memory
  const mem = getMemory();
  const productionId = recordProduction(mem, absDir, cutId, storyboard, evaluation, platform);
  addLessons(mem, lessons, productionId);
  updatePatterns(mem, storyboard, platform);
  saveMemory(mem);

  console.log(`  Production recorded: ${productionId}`);
  console.log(`  Lessons extracted: ${lessons.length}`);

  return { evaluation, lessons, productionId };
}

function mergeEvaluations(heuristic, claude) {
  if (!claude) {
    return {
      overall: heuristic.overall,
      breakdown: {
        pacing: heuristic.breakdown.pacing,
        storytelling: 5,  // unknown without Claude
        attention: heuristic.breakdown.attention,
        compression: heuristic.breakdown.compression,
        format: heuristic.breakdown.format,
        hook: heuristic.breakdown.hook,
      },
      strengths: [],
      improvements: [],
      lessons_learned: [],
      sources: ['heuristic'],
    };
  }

  // Average the overlapping dimensions
  const claudeScores = claude.scores || {};
  const breakdown = {
    pacing: avg(heuristic.breakdown.pacing, claudeScores.pacing),
    storytelling: claudeScores.storytelling || 5,
    attention: heuristic.breakdown.attention,
    compression: avg(heuristic.breakdown.compression, claudeScores.compression),
    format: heuristic.breakdown.format,
    hook: avg(heuristic.breakdown.hook, claudeScores.hook),
  };

  // Overall: weight Claude slightly more for subjective dimensions
  const overall = parseFloat((
    (heuristic.overall * 0.4 + (claude.overall || 5) * 0.6)
  ).toFixed(1));

  return {
    overall,
    breakdown,
    strengths: claude.strengths || [],
    improvements: claude.improvements || [],
    lessons_learned: claude.lessons_learned || [],
    sources: ['heuristic', 'claude'],
    heuristic_details: heuristic.details,
  };
}

function avg(...values) {
  const valid = values.filter(v => typeof v === 'number' && !isNaN(v));
  if (valid.length === 0) return 5;
  return parseFloat((valid.reduce((s, v) => s + v, 0) / valid.length).toFixed(1));
}

// ─── Lesson Extraction ────────────────────────────────────────────

function extractLessons(evaluation, storyboard, platform, cutId) {
  const lessons = [];
  const details = evaluation.heuristic_details || {};

  // From heuristic: pacing outliers — deterministic, based on captured data
  if (details.pacing?.outliers?.length > 0) {
    const norms = PLATFORM_NORMS[platform] || PLATFORM_NORMS.youtube;
    for (const o of details.pacing.outliers.slice(0, 2)) {
      lessons.push({
        category: 'pacing',
        insight: `Scene "${o.scene}" at ${o.duration}s is outside ${platform} pacing range (${o.expected}). Consider splitting or trimming.`,
        confidence: 0.6,
        source: 'heuristic',
        status: 'proposed',
      });
    }
  }

  // From heuristic: attention density
  if (details.attention?.density !== undefined) {
    const density = details.attention.density;
    if (density < 0.5) {
      lessons.push({
        category: 'attention',
        insight: `Attention effect density (${density.toFixed(1)} per 10s) is very low for ${platform}. Add more visual cues to key moments.`,
        confidence: 0.5,
        source: 'heuristic',
        status: 'proposed',
      });
    } else if (density > 4) {
      lessons.push({
        category: 'attention',
        insight: `Attention effect density (${density.toFixed(1)} per 10s) is very high. Reduce effects to avoid visual clutter.`,
        confidence: 0.5,
        source: 'heuristic',
        status: 'proposed',
      });
    }
  }

  // From heuristic: format issues
  if (details.format?.notes && !details.format.notes.includes('matches')) {
    lessons.push({
      category: 'platform',
      insight: details.format.notes,
      confidence: 0.8,
      source: 'heuristic',
      status: 'proposed',
    });
  }

  // From heuristic: hook issues
  if (details.hook && evaluation.breakdown.hook < 7) {
    lessons.push({
      category: 'storytelling',
      insight: `Hook scored ${evaluation.breakdown.hook}/10 for ${platform}. ${details.hook.notes}`,
      confidence: 0.5,
      source: 'heuristic',
      status: 'proposed',
    });
  }

  // From Claude evaluation — model judgments, not observed facts
  if (evaluation.lessons_learned) {
    for (const cl of evaluation.lessons_learned) {
      if (cl.confidence >= 0.3 && cl.insight && cl.insight.length > 20) {
        lessons.push({
          category: cl.category || 'storytelling',
          insight: cl.insight,
          confidence: Math.min(cl.confidence, 0.8),
          source: 'model_judgment',
          status: 'proposed',
        });
      }
    }
  }

  return lessons;
}

// ─── Memory Operations ────────────────────────────────────────────

function recordProduction(mem, absDir, cutId, storyboard, evaluation, platform) {
  const dirName = basename(absDir);
  const scenario = storyboard.meta?.scenario_id || dirName.replace(/-\d{4}-\d{2}-\d{2}T.*/, '');

  // Find or create production record for this directory
  let production = mem.productions.find(p => p.recording_dir === dirName);
  if (!production) {
    production = {
      id: generateId('production'),
      created: new Date().toISOString(),
      scenario,
      recording_dir: dirName,
      cuts: [],
      lessons_applied: [],
      user_feedback: null,
    };
    mem.productions.push(production);
  }

  // Add or update this cut's evaluation
  const scenes = storyboard.scenes || [];
  const attentionEvents = (() => {
    try {
      const ap = JSON.parse(readFileSync(join(resolve(absDir), 'attention-plan.json'), 'utf8'));
      const sceneIds = new Set(scenes.map(s => s.id));
      return (ap.attention_plan || []).filter(e => sceneIds.has(e.scene_id)).length;
    } catch {
      return 0;
    }
  })();

  const cutEntry = {
    name: cutId,
    platform,
    aspect: storyboard.meta?.aspect || 'unknown',
    duration: scenes[scenes.length - 1]?.end || 0,
    scenes: scenes.length,
    attention_events: attentionEvents,
    compression_ratio: storyboard.meta?.speed_factor || null,
    evaluation,
    evaluated_at: new Date().toISOString(),
  };

  const existingIdx = production.cuts.findIndex(c => c.name === cutId);
  if (existingIdx >= 0) {
    production.cuts[existingIdx] = cutEntry;
  } else {
    production.cuts.push(cutEntry);
  }

  return production.id;
}

function addLessons(mem, lessons, productionId) {
  for (const lesson of lessons) {
    // Check for duplicate/similar lessons
    const existing = mem.lessons.find(l =>
      l.category === lesson.category &&
      similarity(l.insight, lesson.insight) > 0.7
    );

    if (existing) {
      // Reinforce existing lesson
      existing.confidence = Math.min(1.0, existing.confidence + 0.1);
      existing.applications++;
      if (!existing.evidence.includes(productionId)) {
        existing.evidence.push(productionId);
      }
      existing.updated = new Date().toISOString();
    } else {
      mem.lessons.push({
        id: generateId('lesson'),
        created: new Date().toISOString(),
        updated: new Date().toISOString(),
        category: lesson.category,
        insight: lesson.insight,
        evidence: [productionId],
        confidence: lesson.confidence,
        applications: 1,
        successes: 0,
        source: lesson.source || 'evaluation',
        status: lesson.status || 'proposed',
      });
    }
  }
}

function similarity(a, b) {
  // Simple word-overlap similarity
  const wordsA = new Set(a.toLowerCase().split(/\s+/));
  const wordsB = new Set(b.toLowerCase().split(/\s+/));
  const intersection = [...wordsA].filter(w => wordsB.has(w));
  const union = new Set([...wordsA, ...wordsB]);
  return intersection.length / union.size;
}

function updatePatterns(mem, storyboard, platform) {
  const meta = storyboard.meta || {};
  const scenes = storyboard.scenes || [];

  // Zoom cx by platform
  for (const scene of scenes) {
    if (scene.zoom?.cx) {
      if (!mem.patterns.zoom_cx_by_platform[platform]) {
        mem.patterns.zoom_cx_by_platform[platform] = { mean: 0, samples: 0 };
      }
      const p = mem.patterns.zoom_cx_by_platform[platform];
      p.mean = (p.mean * p.samples + scene.zoom.cx) / (p.samples + 1);
      p.samples++;
    }
  }

  // Compression speed by state
  const regions = meta.compression_regions || meta.idle_regions || [];
  for (const r of regions) {
    const state = r.state || 'UNKNOWN';
    if (!mem.patterns.compression_speed_by_state[state]) {
      mem.patterns.compression_speed_by_state[state] = { mean: 0, samples: 0 };
    }
    const p = mem.patterns.compression_speed_by_state[state];
    p.mean = (p.mean * p.samples + (r.speed || 1)) / (p.samples + 1);
    p.mean = parseFloat(p.mean.toFixed(2));
    p.samples++;
  }

  // Scene duration by scene type/id
  for (const scene of scenes) {
    const sceneType = categorizeScene(scene.id);
    if (!mem.patterns.scene_duration_by_type[sceneType]) {
      mem.patterns.scene_duration_by_type[sceneType] = { mean: 0, samples: 0 };
    }
    const p = mem.patterns.scene_duration_by_type[sceneType];
    const dur = (scene.end || 0) - (scene.start || 0);
    p.mean = (p.mean * p.samples + dur) / (p.samples + 1);
    p.mean = parseFloat(p.mean.toFixed(2));
    p.samples++;
  }
}

function categorizeScene(sceneId) {
  if (sceneId.includes('type') || sceneId.includes('prompt') || sceneId.includes('input')) return 'hook';
  if (sceneId.includes('scan') || sceneId.includes('wait') || sceneId.includes('execute')) return 'action';
  if (sceneId.includes('result') || sceneId.includes('table') || sceneId.includes('scroll')) return 'results';
  if (sceneId.includes('environment') || sceneId.includes('worklog') || sceneId.includes('evidence')) return 'evidence';
  if (sceneId.includes('login') || sceneId.includes('open') || sceneId.includes('send')) return 'setup';
  if (sceneId.includes('final') || sceneId.includes('close')) return 'closing';
  return 'other';
}

// ─── User Feedback ────────────────────────────────────────────────

export function recordFeedback(recordingDir, cutId, score, notes) {
  const mem = getMemory();
  const dirName = basename(resolve(recordingDir));

  const production = mem.productions.find(p => p.recording_dir === dirName);
  if (!production) {
    throw new Error(`No production found for ${dirName}. Run evaluation first.`);
  }

  const cut = production.cuts.find(c => c.name === cutId);
  if (!cut) {
    throw new Error(`No cut "${cutId}" found in production ${dirName}. Available: ${production.cuts.map(c => c.name).join(', ')}`);
  }

  production.user_feedback = {
    cut: cutId,
    score: parseFloat(score),
    notes,
    recorded_at: new Date().toISOString(),
  };

  // Production score is feedback about the production, not approval of individual lessons.
  // High scores increment the success counter but do NOT promote lessons to approved.
  // Lessons can only be approved through explicit per-lesson review.
  if (score >= 7) {
    for (const lesson of mem.lessons) {
      if (lesson.evidence.includes(production.id)) {
        lesson.successes++;
        lesson.updated = new Date().toISOString();
      }
    }
  }

  if (notes && notes.length > 15) {
    addLessons(mem, [{
      category: inferCategory(notes),
      insight: notes,
      confidence: 0.8,
      source: 'user_feedback',
      status: 'proposed',
    }], production.id);
  }

  saveMemory(mem);
  return production;
}

function inferCategory(text) {
  const lower = text.toLowerCase();
  if (lower.includes('pace') || lower.includes('speed') || lower.includes('fast') || lower.includes('slow')) return 'pacing';
  if (lower.includes('zoom') || lower.includes('frame') || lower.includes('crop')) return 'framing';
  if (lower.includes('attention') || lower.includes('highlight') || lower.includes('spotlight')) return 'attention';
  if (lower.includes('compress') || lower.includes('skip')) return 'compression';
  if (lower.includes('hook') || lower.includes('story') || lower.includes('narrative')) return 'storytelling';
  if (lower.includes('tiktok') || lower.includes('youtube') || lower.includes('linkedin')) return 'platform';
  return 'storytelling'; // default
}

// ─── Creative Context ─────────────────────────────────────────────

export function getCreativeContext(scenario, platform) {
  const mem = getMemory();

  // Only use approved lessons for recommendations.
  // Proposed lessons are visible in the lessons list but don't influence future productions
  // until a human explicitly approves them.
  const relevantLessons = mem.lessons
    .filter(l => {
      if (l.status === 'rejected' || l.status === 'deprecated') return false;
      // Approved lessons always included if relevant
      if (l.status === 'approved') {
        if (l.category === 'platform' && l.insight.toLowerCase().includes(platform)) return true;
        return l.confidence >= 0.3;
      }
      // Proposed lessons included only at high confidence as suggestions, not directives
      if (l.confidence >= 0.7) return true;
      return false;
    })
    .map(l => ({
      ...l,
      directive_level: l.status === 'approved' ? 'approved_rule' : 'unapproved_suggestion',
    }))
    .sort((a, b) => {
      const rateA = a.applications > 0 ? a.successes / a.applications : 0.5;
      const rateB = b.applications > 0 ? b.successes / b.applications : 0.5;
      return (b.confidence * rateB) - (a.confidence * rateA);
    })
    .slice(0, 10);

  // Find past evaluations for similar productions
  const pastEvaluations = mem.productions
    .filter(p => {
      if (scenario && p.scenario !== scenario) return false;
      return p.cuts.some(c => c.evaluation);
    })
    .flatMap(p => p.cuts.filter(c => c.evaluation).map(c => ({
      production: p.id,
      scenario: p.scenario,
      cut: c.name,
      platform: c.platform,
      score: c.evaluation.overall,
      strengths: c.evaluation.strengths,
      improvements: c.evaluation.improvements,
    })))
    .slice(0, 5);

  // Platform norms
  const norms = PLATFORM_NORMS[platform] || PLATFORM_NORMS.youtube;

  // Build recommendations from lessons and patterns
  const recommendations = buildRecommendations(mem, platform, norms);

  return {
    relevant_lessons: relevantLessons,
    patterns: mem.patterns,
    past_evaluations: pastEvaluations,
    recommendations,
    platform_norms: norms,
  };
}

function buildRecommendations(mem, platform, norms) {
  const recs = [];

  // From patterns: recommend scene durations
  const sceneDurations = mem.patterns.scene_duration_by_type;
  for (const [type, stats] of Object.entries(sceneDurations)) {
    if (stats.samples >= 2) {
      const [minPace, maxPace] = norms.scenePacingRange;
      if (stats.mean < minPace) {
        recs.push(`${type} scenes average ${stats.mean.toFixed(1)}s — consider extending to at least ${minPace}s for ${platform}`);
      } else if (stats.mean > maxPace) {
        recs.push(`${type} scenes average ${stats.mean.toFixed(1)}s — consider trimming to under ${maxPace}s for ${platform}`);
      }
    }
  }

  // From patterns: recommend compression speeds
  const compressionSpeeds = mem.patterns.compression_speed_by_state;
  if (compressionSpeeds.TOOL_EXECUTING?.samples >= 1) {
    const speed = compressionSpeeds.TOOL_EXECUTING.mean;
    recs.push(`Tool execution typically compressed at ${speed.toFixed(0)}x — keep consistent`);
  }

  // From high-confidence lessons
  const topLessons = mem.lessons
    .filter(l => l.confidence >= 0.7 && l.successes > 0)
    .sort((a, b) => b.confidence - a.confidence)
    .slice(0, 3);

  for (const l of topLessons) {
    recs.push(`[${l.category}] ${l.insight}`);
  }

  // Platform-specific recommendations
  if (platform === 'tiktok' || platform === 'youtube_shorts') {
    recs.push(`Hook must land within ${norms.hookWindow}s — lead with the most dramatic visual`);
    recs.push(`Keep total duration under ${norms.maxDuration}s, ideally ${norms.idealDuration[0]}-${norms.idealDuration[1]}s`);
  }

  return recs;
}

// ─── CLI Interface ────────────────────────────────────────────────

async function main() {
  const args = process.argv.slice(2);
  const command = args[0];

  if (!command) {
    printUsage();
    process.exit(1);
  }

  switch (command) {
    case 'evaluate': {
      const dir = args[1];
      if (!dir || !existsSync(dir)) {
        console.error('Error: provide a valid recording directory');
        process.exit(1);
      }
      const cutId = getFlag(args, '--cut') || 'curiosity-hook';
      const skipClaude = args.includes('--skip-claude');

      console.log(`\n== Creative Memory: Evaluate ==`);
      const result = await evaluateProduction(dir, cutId, { skipClaude });

      console.log(`\n-- Evaluation Result --`);
      console.log(`  Overall: ${result.evaluation.overall}/10`);
      console.log(`  Breakdown:`);
      for (const [dim, score] of Object.entries(result.evaluation.breakdown)) {
        const bar = '#'.repeat(Math.round(score)) + '.'.repeat(10 - Math.round(score));
        console.log(`    ${dim.padEnd(14)} ${score.toFixed(1)} [${bar}]`);
      }
      if (result.evaluation.strengths?.length > 0) {
        console.log(`  Strengths:`);
        for (const s of result.evaluation.strengths) console.log(`    + ${s}`);
      }
      if (result.evaluation.improvements?.length > 0) {
        console.log(`  Improvements:`);
        for (const s of result.evaluation.improvements) console.log(`    - ${s}`);
      }
      if (result.lessons.length > 0) {
        console.log(`  Lessons extracted:`);
        for (const l of result.lessons) {
          console.log(`    [${l.category}] ${l.insight} (confidence: ${l.confidence})`);
        }
      }
      break;
    }

    case 'feedback': {
      const dir = args[1];
      if (!dir || !existsSync(dir)) {
        console.error('Error: provide a valid recording directory');
        process.exit(1);
      }
      const cutId = getFlag(args, '--cut');
      const score = getFlag(args, '--score');
      const notes = getFlag(args, '--notes');

      if (!cutId || !score) {
        console.error('Error: --cut and --score are required');
        process.exit(1);
      }

      console.log(`\n== Creative Memory: Feedback ==`);
      const production = recordFeedback(dir, cutId, parseFloat(score), notes || '');
      console.log(`  Recorded feedback for ${cutId}: ${score}/10`);
      if (notes) console.log(`  Notes: ${notes}`);
      console.log(`  Production: ${production.id}`);
      break;
    }

    case 'context': {
      const scenario = getFlag(args, '--scenario');
      const platform = getFlag(args, '--platform') || 'tiktok';

      console.log(`\n== Creative Memory: Context ==`);
      console.log(`  Scenario: ${scenario || 'all'}`);
      console.log(`  Platform: ${platform}`);

      const ctx = getCreativeContext(scenario, platform);

      console.log(`\n-- Relevant Lessons (${ctx.relevant_lessons.length}) --`);
      for (const l of ctx.relevant_lessons) {
        const rate = l.applications > 0 ? `${l.successes}/${l.applications}` : 'new';
        console.log(`  [${l.category}] ${l.insight}`);
        console.log(`    confidence: ${l.confidence.toFixed(2)}, success: ${rate}`);
      }

      console.log(`\n-- Past Evaluations (${ctx.past_evaluations.length}) --`);
      for (const e of ctx.past_evaluations) {
        console.log(`  ${e.scenario}/${e.cut} (${e.platform}): ${e.score}/10`);
      }

      console.log(`\n-- Patterns --`);
      for (const [group, data] of Object.entries(ctx.patterns)) {
        const entries = Object.entries(data).filter(([, v]) => v.samples > 0);
        if (entries.length > 0) {
          console.log(`  ${group}:`);
          for (const [key, stats] of entries) {
            console.log(`    ${key}: mean=${stats.mean.toFixed(2)}, samples=${stats.samples}`);
          }
        }
      }

      console.log(`\n-- Recommendations (${ctx.recommendations.length}) --`);
      for (const r of ctx.recommendations) {
        console.log(`  * ${r}`);
      }

      console.log(`\n-- Platform Norms (${platform}) --`);
      for (const [key, val] of Object.entries(ctx.platform_norms)) {
        console.log(`  ${key}: ${JSON.stringify(val)}`);
      }
      break;
    }

    case 'history': {
      const mem = getMemory();
      console.log(`\n== Creative Memory: Production History ==`);
      console.log(`  ${mem.productions.length} production(s)\n`);

      for (const p of mem.productions) {
        console.log(`  ${p.id} — ${p.scenario}`);
        console.log(`    Dir: ${p.recording_dir}`);
        console.log(`    Created: ${p.created}`);
        console.log(`    Cuts: ${p.cuts.length}`);
        for (const c of p.cuts) {
          const evalScore = c.evaluation?.overall ? ` (${c.evaluation.overall}/10)` : '';
          console.log(`      ${c.name} — ${c.platform}, ${c.aspect}, ${c.duration?.toFixed(1)}s, ${c.scenes} scenes${evalScore}`);
        }
        if (p.user_feedback) {
          console.log(`    Feedback: ${p.user_feedback.score}/10 — ${p.user_feedback.notes || 'no notes'}`);
        }
        console.log('');
      }
      break;
    }

    case 'lessons': {
      const mem = getMemory();
      console.log(`\n== Creative Memory: Lessons Learned ==`);
      console.log(`  ${mem.lessons.length} lesson(s)\n`);

      const byCategory = {};
      for (const l of mem.lessons) {
        if (!byCategory[l.category]) byCategory[l.category] = [];
        byCategory[l.category].push(l);
      }

      for (const [cat, lessons] of Object.entries(byCategory)) {
        console.log(`  [${cat}]`);
        for (const l of lessons.sort((a, b) => b.confidence - a.confidence)) {
          const rate = l.applications > 0 ? `${l.successes}/${l.applications}` : 'new';
          const statusTag = l.status === 'approved' ? ' ✓' : l.status === 'rejected' ? ' ✗' : ' ?';
          console.log(`    ${l.id}${statusTag}: ${l.insight}`);
          console.log(`      confidence: ${l.confidence.toFixed(2)}, applied: ${rate}, source: ${l.source}, status: ${l.status || 'proposed'}`);
        }
        console.log('');
      }
      break;
    }

    case 'approve': {
      const lessonId = args[1];
      if (!lessonId) { console.error('Usage: approve <lesson-id> [--actor <name>]'); process.exit(1); }
      const actorIdx = args.indexOf('--actor');
      const actor = actorIdx >= 0 ? args[actorIdx + 1] : (process.env.USER || 'unknown');
      const mem = getMemory();
      const lesson = mem.lessons.find(l => l.id === lessonId);
      if (!lesson) { console.error(`Lesson ${lessonId} not found`); process.exit(1); }
      const now = new Date().toISOString();
      const previousStatus = lesson.status;
      lesson.status = 'approved';
      lesson.updated = now;
      if (!lesson.status_history) lesson.status_history = [];
      lesson.status_history.push({
        from: previousStatus,
        to: 'approved',
        at: now,
        actor,
        lesson_version: JSON.parse(JSON.stringify({ insight: lesson.insight, confidence: lesson.confidence })),
        version: lesson.status_history.length + 1,
      });
      saveMemory(mem);
      console.log(`✓ Approved by ${actor}: ${lesson.insight} (was: ${previousStatus})`);
      break;
    }

    case 'reject': {
      const lessonId = args[1];
      if (!lessonId) { console.error('Usage: reject <lesson-id> [--actor <name>]'); process.exit(1); }
      const actorIdx = args.indexOf('--actor');
      const actor = actorIdx >= 0 ? args[actorIdx + 1] : (process.env.USER || 'unknown');
      const mem = getMemory();
      const lesson = mem.lessons.find(l => l.id === lessonId);
      if (!lesson) { console.error(`Lesson ${lessonId} not found`); process.exit(1); }
      const now = new Date().toISOString();
      const previousStatus = lesson.status;
      lesson.status = 'rejected';
      lesson.updated = now;
      if (!lesson.status_history) lesson.status_history = [];
      lesson.status_history.push({
        from: previousStatus,
        to: 'rejected',
        at: now,
        actor,
        lesson_version: JSON.parse(JSON.stringify({ insight: lesson.insight, confidence: lesson.confidence })),
        version: lesson.status_history.length + 1,
      });
      saveMemory(mem);
      console.log(`✗ Rejected by ${actor}: ${lesson.insight} (was: ${previousStatus})`);
      break;
    }

    case 'patterns': {
      const mem = getMemory();
      console.log(`\n== Creative Memory: Patterns ==\n`);

      for (const [group, data] of Object.entries(mem.patterns)) {
        const entries = Object.entries(data);
        if (entries.length === 0) {
          console.log(`  ${group}: (no data)`);
          continue;
        }
        console.log(`  ${group}:`);
        for (const [key, stats] of entries) {
          if (stats.samples > 0) {
            console.log(`    ${key.padEnd(20)} mean=${stats.mean.toFixed(2).padStart(7)}  samples=${stats.samples}`);
          }
        }
        console.log('');
      }
      break;
    }

    case 'reset': {
      if (!args.includes('--confirm')) {
        console.log('\n== Creative Memory: Reset ==');
        console.log('  This will delete all lessons, productions, and patterns.');
        console.log('  To confirm, run: node scripts/creative-memory.mjs reset --confirm');
        process.exit(0);
      }
      saveMemory(emptyMemory());
      console.log('  Memory reset to empty state.');
      break;
    }

    default:
      console.error(`Unknown command: ${command}`);
      printUsage();
      process.exit(1);
  }
}

function getFlag(args, flag) {
  const idx = args.indexOf(flag);
  if (idx < 0 || idx + 1 >= args.length) return null;
  return args[idx + 1];
}

function printUsage() {
  console.log(`
Creative Memory — Persistent Learning System for VeritySec Video Production

Commands:
  evaluate <dir> --cut <id>              Evaluate a production (heuristic + Claude)
  evaluate <dir> --cut <id> --skip-claude  Evaluate with heuristics only
  feedback <dir> --cut <id> --score <0-10> --notes "..."  Record user feedback
  context --scenario <id> --platform <p>   Get creative context for new production
  history                                  View production history
  lessons                                  View learned lessons
  patterns                                 View statistical patterns
  reset --confirm                          Reset all memory
`);
}

// Run CLI if invoked directly
const isMain = process.argv[1] && resolve(process.argv[1]) === resolve(fileURLToPath(import.meta.url));
if (isMain) {
  main().catch(err => {
    console.error(`Error: ${err.message}`);
    process.exit(1);
  });
}
