#!/usr/bin/env node
/**
 * generate-storyboard.mjs — AI storyboard generation from recording evidence
 *
 * Reads the action log, screenshots, and scenario from a recording session.
 * Generates a storyboard.json with captions, zoom targets, and timing.
 * Also produces captions.srt and captions.vtt files.
 *
 * Usage:
 *   node scripts/generate-storyboard.mjs output/academy-tour-2026-12-14.../
 *   node scripts/generate-storyboard.mjs output/academy-tour-2026-12-14.../ --style tutorial
 *   node scripts/generate-storyboard.mjs output/academy-tour-2026-12-14.../ --style investor
 *
 * Styles: general, technical, tutorial, investor
 */

import { readFileSync, writeFileSync, existsSync, readdirSync } from 'fs';
import { resolve, basename } from 'path';

const args = process.argv.slice(2);
const recordingDir = args.find(a => !a.startsWith('--'));

function getOpt(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
  const eq = args.find(a => a.startsWith(`--${name}=`));
  if (eq) return eq.split('=').slice(1).join('=');
  return fallback;
}

const style = getOpt('style', 'general');
const durationTarget = parseInt(getOpt('duration', '30'));

if (!recordingDir || !existsSync(recordingDir)) {
  console.log('Usage: node scripts/generate-storyboard.mjs <recording-dir> [--style <style>] [--duration <seconds>]');
  console.log('\nStyles: general, technical, tutorial, investor');
  process.exit(1);
}

// ─── Load evidence ────────────────────────────────────────────────────
const absDir = resolve(recordingDir);
const actionLog = JSON.parse(readFileSync(resolve(absDir, 'action-log.json'), 'utf8'));
const scenario = existsSync(resolve(absDir, 'scenario.json'))
  ? JSON.parse(readFileSync(resolve(absDir, 'scenario.json'), 'utf8'))
  : {};

const screenshots = existsSync(resolve(absDir, 'screenshots'))
  ? readdirSync(resolve(absDir, 'screenshots')).filter(f => f.endsWith('.png')).sort()
  : [];

console.log(`\n══ Storyboard Generation ══`);
console.log(`Recording: ${basename(absDir)}`);
console.log(`Style:     ${style}`);
console.log(`Duration:  ${actionLog.recording.duration_seconds.toFixed(1)}s recorded → ${durationTarget}s target`);
console.log(`Actions:   ${actionLog.actions.length}`);
console.log(`Screenshots: ${screenshots.length}`);

// ─── Identify scenes from action log ──────────────────────────────────
const scenes = [];
let currentScene = null;

for (const event of actionLog.actions) {
  if (event.type === 'scene_start') {
    currentScene = {
      id: event.id,
      startTime: parseFloat(event.time),
      actions: [],
      screenshots: [],
      errors: [],
    };
  } else if (event.type === 'scene_end' && currentScene) {
    currentScene.endTime = parseFloat(event.time);
    currentScene.duration = currentScene.endTime - currentScene.startTime;
    scenes.push(currentScene);
    currentScene = null;
  } else if (currentScene) {
    if (event.type === 'screenshot') {
      currentScene.screenshots.push(event.file);
    } else if (event.type === 'error') {
      currentScene.errors.push(event.message);
    } else if (event.type === 'page_state') {
      currentScene.pageTitle = event.title;
      currentScene.url = event.url;
    } else {
      currentScene.actions.push(event);
    }
  }
}

// ─── Style-specific caption generation ────────────────────────────────
const STYLE_GUIDANCE = {
  general: {
    tone: 'Clear and approachable. Explain the value of what\'s shown.',
    focus: 'What problem does this solve? Why does the viewer care?',
    maxWords: 12,
  },
  technical: {
    tone: 'Precise and professional. Name the technology and operation.',
    focus: 'What is the system doing technically? What architecture is at work?',
    maxWords: 15,
  },
  tutorial: {
    tone: 'Instructional. Guide the viewer through each step.',
    focus: 'What should the user do next? What should they notice?',
    maxWords: 18,
  },
  investor: {
    tone: 'Confident and focused on differentiation. Emphasize capability.',
    focus: 'What makes this different from alternatives? What\'s the market value?',
    maxWords: 12,
  },
};

const guidance = STYLE_GUIDANCE[style] || STYLE_GUIDANCE.general;

// ─── Generate captions for each scene ─────────────────────────────────
// This is deterministic caption generation based on action patterns.
// For AI-powered captions, pipe the action-log.json to your LLM.
function generateCaption(scene) {
  const actions = scene.actions || [];
  const actionTypes = actions.map(a => a.type);

  // Detect what happened in this scene
  const hasLogin = actionTypes.includes('login');
  const hasNavigation = actionTypes.includes('switchPage') || actionTypes.includes('navigate');
  const hasClick = actionTypes.includes('click');
  const hasErrors = scene.errors.length > 0;
  const targetPage = actions.find(a => a.type === 'switchPage')?.page;
  const clickTarget = actions.find(a => a.type === 'click')?.selector;

  // Map page names to descriptions
  const PAGE_DESCRIPTIONS = {
    dashboard: { general: 'Real-time security operations overview', technical: 'Dashboard aggregates findings, tool invocations, and engagement metrics', tutorial: 'The dashboard shows your security posture at a glance', investor: 'Unified security operations command center' },
    academy: { general: 'Structured security training with hands-on exercises', technical: 'Academy module with learning paths, courses, and Docker-isolated labs', tutorial: 'Navigate to the Academy to access your training courses', investor: 'Built-in workforce training platform' },
    projects: { general: 'Organize and track security engagements', technical: 'Project management with engagement scoping and evidence linking', tutorial: 'Projects group related security assessments together', investor: 'Enterprise engagement management' },
    vulnerabilities: { general: 'Track discovered vulnerabilities with full provenance', technical: 'Vulnerability database with CVSS scoring and evidence chain', tutorial: 'Review and manage all discovered vulnerabilities here', investor: 'Automated vulnerability lifecycle management' },
    'mitre-attack': { general: 'Map findings to the MITRE ATT&CK framework', technical: 'MITRE ATT&CK technique catalog with finding correlation', tutorial: 'The MITRE ATT&CK view maps your findings to known attack techniques', investor: 'Industry-standard threat intelligence mapping' },
  };

  // Tab descriptions
  const TAB_DESCRIPTIONS = {
    'enrollments': { general: 'Track course enrollment and completion', technical: 'Enrollment state machine with progress aggregation', tutorial: 'Check your enrolled courses and completion status', investor: 'Learning progress analytics' },
    'progress': { general: 'Detailed exercise progress and competency tracking', technical: 'Per-exercise attempt tracking with competency scoring', tutorial: 'Monitor your detailed progress across all exercises', investor: 'Evidence-based competency assessment' },
    'labs': { general: 'Live Docker lab environments for hands-on practice', technical: 'Docker-isolated lab instances with tool execution and evidence capture', tutorial: 'Labs provide real security tools in isolated environments', investor: 'Automated hands-on lab provisioning' },
  };

  if (hasLogin) {
    return { general: 'Sign in to the security workspace', technical: 'JWT authentication via local credentials', tutorial: 'Sign in with your credentials to access the platform', investor: 'Secure authentication and role-based access' }[style] || 'Sign in to the workspace';
  }

  if (targetPage && PAGE_DESCRIPTIONS[targetPage]) {
    return PAGE_DESCRIPTIONS[targetPage][style] || PAGE_DESCRIPTIONS[targetPage].general;
  }

  if (clickTarget) {
    const tabMatch = clickTarget.match(/data-tab=['"]([\w-]+)['"]/);
    if (tabMatch && TAB_DESCRIPTIONS[tabMatch[1]]) {
      return TAB_DESCRIPTIONS[tabMatch[1]][style] || TAB_DESCRIPTIONS[tabMatch[1]].general;
    }
  }

  if (hasErrors) return 'Interaction encountered an issue';

  return '';
}

// ─── Build storyboard ─────────────────────────────────────────────────
const totalDuration = actionLog.recording.duration_seconds;
const speedFactor = totalDuration / durationTarget;

const storyboard = {
  meta: {
    scenario_id: scenario.id || basename(absDir),
    title: scenario.title || 'VeritySec Demo',
    objective: scenario.objective || '',
    audience: scenario.audience || style,
    style,
    duration_target: durationTarget,
    duration_recorded: totalDuration,
    speed_factor: parseFloat(speedFactor.toFixed(2)),
    generated_at: new Date().toISOString(),
  },
  scenes: [],
};

for (const scene of scenes) {
  const caption = generateCaption(scene);
  if (!caption) continue;

  const startInVideo = scene.startTime / speedFactor;
  const endInVideo = scene.endTime / speedFactor;

  storyboard.scenes.push({
    id: scene.id,
    start: parseFloat(startInVideo.toFixed(2)),
    end: parseFloat(endInVideo.toFixed(2)),
    caption,
    screenshot: scene.screenshots[0] || null,
    zoom: null, // AI or human can fill in zoom targets
    errors: scene.errors.length > 0 ? scene.errors : undefined,
  });
}

// ─── Generate SRT captions ────────────────────────────────────────────
function formatSrtTime(seconds) {
  const h = Math.floor(seconds / 3600);
  const m = Math.floor((seconds % 3600) / 60);
  const s = Math.floor(seconds % 60);
  const ms = Math.round((seconds % 1) * 1000);
  return `${String(h).padStart(2, '0')}:${String(m).padStart(2, '0')}:${String(s).padStart(2, '0')},${String(ms).padStart(3, '0')}`;
}

let srt = '';
let vtt = 'WEBVTT\n\n';

storyboard.scenes.forEach((scene, i) => {
  const start = formatSrtTime(scene.start);
  const end = formatSrtTime(scene.end);

  srt += `${i + 1}\n${start} --> ${end}\n${scene.caption}\n\n`;
  vtt += `${i + 1}\n${start.replace(',', '.')} --> ${end.replace(',', '.')}\n${scene.caption}\n\n`;
});

// ─── Write outputs ────────────────────────────────────────────────────
writeFileSync(resolve(absDir, 'storyboard.json'), JSON.stringify(storyboard, null, 2));
writeFileSync(resolve(absDir, 'captions.srt'), srt);
writeFileSync(resolve(absDir, 'captions.vtt'), vtt);

console.log(`\n── Generated ──`);
console.log(`  storyboard.json  (${storyboard.scenes.length} scenes)`);
console.log(`  captions.srt`);
console.log(`  captions.vtt`);

console.log(`\nCaption preview:`);
storyboard.scenes.forEach((s, i) => {
  console.log(`  ${s.start.toFixed(1)}s–${s.end.toFixed(1)}s  ${s.caption}`);
});

console.log(`\nSpeed factor: ${speedFactor.toFixed(1)}x (${totalDuration.toFixed(0)}s → ${durationTarget}s target)`);
console.log(`\nNext: node scripts/render-video.mjs ${absDir}/`);

// ─── Print AI prompt for custom captions ──────────────────────────────
const aiPromptPath = resolve(absDir, 'caption-prompt.md');
const aiPrompt = `# Generate captions for this VeritySec demo

## Context
${scenario.title || 'VeritySec Demo'}: ${scenario.objective || 'Product demonstration'}

## Audience
${scenario.audience || style}

## Style guidance
Tone: ${guidance.tone}
Focus: ${guidance.focus}
Max words per caption: ${guidance.maxWords}

## Action log
The recording captured ${scenes.length} scenes over ${totalDuration.toFixed(0)} seconds.
Target video duration: ${durationTarget}s.

### Scenes
${scenes.map((s, i) => {
  const actions = s.actions.map(a => `  - ${a.type}${a.page ? `: ${a.page}` : ''}${a.selector ? `: ${a.selector}` : ''}`).join('\n');
  return `**Scene ${i + 1}: ${s.id}** (${s.startTime.toFixed(1)}s–${s.endTime.toFixed(1)}s)\n${actions}\nScreenshots: ${s.screenshots.join(', ') || 'none'}\nErrors: ${s.errors.length > 0 ? s.errors.join(', ') : 'none'}`;
}).join('\n\n')}

## Instructions
Write a caption for each scene. Each caption should:
- Explain what the viewer is seeing in terms of product value, not mouse movements
- Be ${guidance.maxWords} words or fewer
- Never claim a feature worked unless the evidence shows it
- Never expose credentials, tokens, or sensitive data
- Skip unimportant loading/transition moments

Output JSON array:
\`\`\`json
[
  { "scene_id": "...", "caption": "..." },
  ...
]
\`\`\`
`;

writeFileSync(aiPromptPath, aiPrompt);
console.log(`\nFor AI-generated captions: feed caption-prompt.md to your LLM`);
