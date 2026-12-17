#!/usr/bin/env node
/**
 * compose-production.mjs — YouTube-ready production pipeline
 *
 * Wraps rendered videos with intro, outro, and audio layers.
 * Generates intro/outro clips using FFmpeg filters (no ImageMagick).
 * Audio system: background music/ambient, narration, sound effects.
 *
 * Usage:
 *   # Generate intro only
 *   node scripts/compose-production.mjs --intro --title "CAN AI SCAN A NETWORK?" \
 *     --subtitle "AI-powered Nmap walkthrough" --format vertical
 *
 *   # Generate outro only
 *   node scripts/compose-production.mjs --outro --format vertical
 *
 *   # Compose full production
 *   node scripts/compose-production.mjs output/chat-nmap-scan-2026-12-15T04-59-59/ \
 *     --storyboard storyboard-curiosity-hook.json \
 *     --title "CAN AI SCAN A NETWORK?" \
 *     --subtitle "AI-powered Nmap walkthrough" \
 *     --music path/to/music.mp3 \
 *     --narration path/to/narration.wav
 *
 *   # Without external audio (uses generated ambient)
 *   node scripts/compose-production.mjs output/chat-nmap-scan-2026-12-15T04-59-59/ \
 *     --storyboard storyboard-curiosity-hook.json \
 *     --title "CAN AI SCAN A NETWORK?"
 */

import { execSync, spawnSync } from 'child_process';
import { existsSync, readFileSync, readdirSync, writeFileSync, mkdirSync, copyFileSync, unlinkSync } from 'fs';
import { resolve, basename, join, dirname } from 'path';
import { homedir } from 'os';

// ─── Constants ─────────────────────────────────────────────────────
const PROJECT_ROOT = resolve(dirname(new URL(import.meta.url).pathname), '..');
const ASSETS_DIR = join(PROJECT_ROOT, 'assets');
const DEMOS_DIR = join(homedir(), 'Downloads', 'VeritySec-Demos');
const LOGO_PATH = '/home/nevo/Personal_Projects/CyberStrikeAI/web/static/logo.png';

const FONT_REGULAR = '/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf';
const FONT_BOLD = '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf';
const FONT_LIGHT = '/usr/share/fonts/truetype/dejavu/DejaVuSans-ExtraLight.ttf';

// VeritySec dark theme colors
const BG_COLOR = '0x0a0e1a';
const ACCENT_COLOR = '0x00d4aa';
const TEXT_COLOR = '0xffffff';
const TEXT_SECONDARY = '0xcccccc';

const FPS = 25;

// ─── CLI parsing ───────────────────────────────────────────────────
const args = process.argv.slice(2);

function hasFlag(name) {
  return args.includes(`--${name}`);
}

function getOpt(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
  const eq = args.find(a => a.startsWith(`--${name}=`));
  if (eq) return eq.split('=').slice(1).join('=');
  return fallback;
}

const recordingDir = args.find(a => !a.startsWith('--'));
const title = getOpt('title', 'VERITYSEC');
const subtitle = getOpt('subtitle', '');
const format = getOpt('format', 'vertical');
const musicPath = getOpt('music', null);
const narrationPath = getOpt('narration', null);
const storyboardOpt = getOpt('storyboard', null);
const closingText = getOpt('closing', 'The future of cybersecurity is being built, tested and verified.');
const ctaText = getOpt('cta', 'Subscribe for more');
const introDuration = parseFloat(getOpt('intro-duration', '5'));
const outroDuration = parseFloat(getOpt('outro-duration', '6'));

const introOnly = hasFlag('intro');
const outroOnly = hasFlag('outro');
const skipIntro = hasFlag('no-intro');
const skipOutro = hasFlag('no-outro');
const skipAudio = hasFlag('no-audio');

// Format dimensions
function getDimensions(fmt) {
  switch (fmt) {
    case 'vertical': return { w: 1080, h: 1920 };
    case 'square': return { w: 1080, h: 1080 };
    default: return { w: 1920, h: 1080 };
  }
}

const dim = getDimensions(format);

// ─── Utility ───────────────────────────────────────────────────────
function run(cmd, opts = {}) {
  const result = spawnSync('bash', ['-c', cmd], {
    encoding: 'utf8',
    maxBuffer: 50 * 1024 * 1024,
    timeout: 600000,  // 10 minutes for heavy FFmpeg ops
    ...opts,
  });
  if (result.status !== 0) {
    const stderr = result.stderr || '';
    throw new Error(`Command failed (exit ${result.status}):\n${cmd}\n${stderr.split('\n').slice(-12).join('\n')}`);
  }
  return result.stdout;
}

function ffprobe(file) {
  const json = run(`ffprobe -v quiet -print_format json -show_format -show_streams "${file}"`);
  return JSON.parse(json);
}

function getVideoDuration(file) {
  const info = ffprobe(file);
  return parseFloat(info.format.duration);
}

function hasAudioStream(file) {
  const info = ffprobe(file);
  return info.streams.some(s => s.codec_type === 'audio');
}

function ensureDir(dir) {
  if (!existsSync(dir)) mkdirSync(dir, { recursive: true });
}

function tempFile(ext) {
  const id = `tmp_${Date.now()}_${Math.random().toString(36).slice(2, 8)}`;
  return join(ASSETS_DIR, `${id}.${ext}`);
}

function cleanup(...files) {
  for (const f of files) {
    try { if (existsSync(f)) unlinkSync(f); } catch {}
  }
}

// Escape text for FFmpeg drawtext (colon, backslash, single quote, semicolon)
function escapeText(text) {
  return text
    .replace(/\\/g, '\\\\\\\\')
    .replace(/'/g, "’")  // Replace apostrophe with right single quotation mark
    .replace(/:/g, '\\:')
    .replace(/;/g, '\\;')
    .replace(/%/g, '%%');
}

// ─── Sound Effects Generator ────────────────────────────────────────
function generateWhoosh(outputPath, duration = 0.6) {
  // A descending noise burst with fast fade — the classic whoosh
  const filter = [
    `anoisesrc=d=${duration}:c=pink:r=44100:a=0.3`,
    `afade=t=in:st=0:d=0.05`,
    `afade=t=out:st=${(duration * 0.3).toFixed(3)}:d=${(duration * 0.7).toFixed(3)}`,
    `highpass=f=800`,
    `lowpass=f=6000`,
    `asetrate=44100*1.5,aresample=44100`,  // pitch shift for sweep feel
    `volume=0.4`,
  ].join(',');
  run(`ffmpeg -y -f lavfi -i "${filter}" -c:a aac -b:a 128k "${outputPath}"`);
  return outputPath;
}

function generateTick(outputPath, duration = 0.08) {
  // Short sine burst — a soft click
  const filter = [
    `sine=frequency=2400:duration=${duration}`,
    `afade=t=in:st=0:d=0.01`,
    `afade=t=out:st=0.02:d=${(duration - 0.02).toFixed(3)}`,
    `volume=0.15`,
  ].join(',');
  run(`ffmpeg -y -f lavfi -i "${filter}" -c:a aac -b:a 128k "${outputPath}"`);
  return outputPath;
}

function generateAmbient(outputPath, duration = 10) {
  // Subtle low-frequency pad with warmth
  // Layer: deep sine drone + filtered pink noise, mixed and faded
  const filter = [
    `sine=frequency=65:duration=${duration}[drone]`,
    `anoisesrc=d=${duration}:c=pink:r=44100:a=0.02[noise]`,
    `[drone]volume=0.08[d]`,
    `[noise]lowpass=f=200,highpass=f=40,volume=0.05[n]`,
    `[d][n]amix=inputs=2:duration=longest,afade=t=in:st=0:d=2,afade=t=out:st=${(duration - 3).toFixed(1)}:d=3`,
  ].join(';');
  run(`ffmpeg -y -f lavfi -i "${filter}" -c:a aac -b:a 128k "${outputPath}"`);
  return outputPath;
}

// ─── Intro Generator ───────────────────────────────────────────────
function generateIntro({
  title: introTitle = 'VERITYSEC',
  subtitle: introSubtitle = '',
  duration = 5,
  width = 1080,
  height = 1920,
  outputPath,
} = {}) {
  console.log(`\n  Generating intro: ${width}x${height}, ${duration}s`);
  console.log(`  Title: "${introTitle}"`);
  if (introSubtitle) console.log(`  Subtitle: "${introSubtitle}"`);

  const isVertical = height > width;
  const isLandscape = width > height;

  // Scale logo — fit within width and height constraints
  // Logo source is 1536x1024 (3:2 aspect)
  const logoMaxW = isVertical ? Math.round(width * 0.55) : Math.round(width * 0.40);
  const logoMaxH = Math.round(height * 0.20); // never more than 20% of frame height
  const scaleByW = logoMaxW / 1536;
  const scaleByH = logoMaxH / 1024;
  const logoScale = Math.min(scaleByW, scaleByH);
  const logoTargetW = Math.round(1536 * logoScale);
  const logoTargetH = Math.round(1024 * logoScale);

  // Positioning — center horizontally, upper area vertically
  const logoX = Math.round((width - logoTargetW) / 2);
  const logoY = isVertical
    ? Math.round(height * 0.28 - logoTargetH / 2)
    : Math.round(height * 0.18 - logoTargetH / 2);

  // Line dimensions
  const lineW = Math.round(width * 0.50);
  const lineH = 3;
  const lineX = Math.round((width - lineW) / 2);
  const lineY = logoY + logoTargetH + Math.round(height * 0.02);

  // Font sizes — scale down for long titles to prevent clipping
  const baseTitleSize = isVertical ? Math.round(width * 0.052) : Math.round(width * 0.032);
  // Bold uppercase chars in DejaVu Sans are ~0.72 * fontSize pixels wide
  const approxTitleWidth = introTitle.length * baseTitleSize * 0.72;
  const maxTitleWidth = width * 0.88;
  const titleSize = approxTitleWidth > maxTitleWidth
    ? Math.round(baseTitleSize * (maxTitleWidth / approxTitleWidth))
    : baseTitleSize;
  const subtitleSize = isVertical ? Math.round(width * 0.035) : Math.round(width * 0.022);

  // Text positions
  const titleY = lineY + lineH + Math.round(height * 0.04);
  const subtitleY = titleY + titleSize + Math.round(height * 0.025);

  // Timing (all in seconds)
  const logoFadeIn = 0.3;
  const logoAppear = 0.5;
  const lineStart = 1.2;
  const lineDur = 0.8;
  const titleAppear = 1.8;
  const titleFadeIn = 0.5;
  const subtitleAppear = 2.4;
  const subtitleFadeIn = 0.5;
  const holdEnd = duration - 1.0;
  const fadeOutDur = 0.8;

  const escapedTitle = escapeText(introTitle);
  const escapedSubtitle = escapeText(introSubtitle);

  // Build filter_complex
  const filters = [];

  // [0] Background
  filters.push(`color=c=${BG_COLOR}:s=${width}x${height}:d=${duration}:r=${FPS}[bg]`);

  // [1] Logo overlay with scale and fade
  filters.push(`movie=${LOGO_PATH},scale=${logoTargetW}:${logoTargetH},format=rgba,` +
    `fade=t=in:st=${logoAppear}:d=${logoFadeIn}:alpha=1,` +
    `fade=t=out:st=${holdEnd}:d=${fadeOutDur}:alpha=1[logo]`);

  filters.push(`[bg][logo]overlay=x=${logoX}:y=${logoY}:enable='between(t,${logoAppear},${duration})'[v1]`);

  // Animated line sweep (drawbox expanding from center)
  // The line expands from center outward during lineDur, using expression-based width
  const lineExpr = `'if(between(t,${lineStart},${lineStart + lineDur}),` +
    `${lineW}*(t-${lineStart})/${lineDur},` +
    `if(gte(t,${lineStart + lineDur}),${lineW},0))'`;
  const lineXExpr = `'${Math.round(width / 2)}-${lineExpr}/2'`;

  // drawbox with animated width for the sweep
  filters.push(
    `[v1]drawbox=x=${lineX}:y=${lineY}:w=${lineExpr}:h=${lineH}:` +
    `c=${ACCENT_COLOR}@1.0:t=fill:` +
    `enable='between(t,${lineStart},${holdEnd + fadeOutDur})'[v2]`
  );

  // Title text with fade — use drawtext 'alpha' param (accepts expressions)
  const titleAlpha = `'if(between(t,${titleAppear},${titleAppear + titleFadeIn}),` +
    `(t-${titleAppear})/${titleFadeIn},` +
    `if(between(t,${holdEnd},${holdEnd + fadeOutDur}),` +
    `1-(t-${holdEnd})/${fadeOutDur},` +
    `if(gte(t,${titleAppear + titleFadeIn})*lt(t,${holdEnd}),1,0)))'`;

  filters.push(
    `[v2]drawtext=fontfile=${FONT_BOLD}:text='${escapedTitle}':` +
    `fontsize=${titleSize}:fontcolor=${TEXT_COLOR}:alpha=${titleAlpha}:` +
    `x=(w-text_w)/2:y=${titleY}[v3]`
  );

  // Subtitle text with fade (if provided)
  if (introSubtitle) {
    const subAlpha = `'if(between(t,${subtitleAppear},${subtitleAppear + subtitleFadeIn}),` +
      `(t-${subtitleAppear})/${subtitleFadeIn},` +
      `if(between(t,${holdEnd},${holdEnd + fadeOutDur}),` +
      `1-(t-${holdEnd})/${fadeOutDur},` +
      `if(gte(t,${subtitleAppear + subtitleFadeIn})*lt(t,${holdEnd}),1,0)))'`;

    filters.push(
      `[v3]drawtext=fontfile=${FONT_REGULAR}:text='${escapedSubtitle}':` +
      `fontsize=${subtitleSize}:fontcolor=${TEXT_SECONDARY}:alpha=${subAlpha}:` +
      `x=(w-text_w)/2:y=${subtitleY}[v4]`
    );
  }

  const lastVideoLabel = introSubtitle ? 'v4' : 'v3';

  // Final fade to black at the very end
  filters.push(`[${lastVideoLabel}]fade=t=out:st=${duration - 0.3}:d=0.3[vout]`);

  // Audio: whoosh at line sweep + subtle ambient
  const whooshPath = tempFile('wav');
  const ambientPath = tempFile('wav');
  generateWhoosh(whooshPath, 0.5);
  generateAmbient(ambientPath, duration);

  // Compose audio: ambient bed + whoosh at line start
  filters.push(`amovie=${ambientPath}[amb]`);
  filters.push(`amovie=${whooshPath}[sfx]`);
  // Delay whoosh to line start
  const whooshDelayMs = Math.round(lineStart * 1000);
  filters.push(`[sfx]adelay=${whooshDelayMs}|${whooshDelayMs},apad=whole_dur=${duration}[sfxd]`);
  filters.push(`[amb]apad=whole_dur=${duration}[ambd]`);
  filters.push(`[ambd][sfxd]amix=inputs=2:duration=first:normalize=0[aout]`);

  const filterStr = filters.join(';\n');
  const filterFile = tempFile('txt');
  writeFileSync(filterFile, filterStr);

  if (process.env.DEBUG) console.log('  Filter:\n' + filterStr);

  const cmd = [
    'ffmpeg -y',
    `-filter_complex_script "${filterFile}"`,
    `-map "[vout]" -map "[aout]"`,
    `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p`,
    `-c:a aac -b:a 192k -ar 44100`,
    `-r ${FPS} -t ${duration}`,
    `"${outputPath}"`,
  ].join(' ');

  try {
    run(cmd);
    console.log(`  Intro generated: ${outputPath}`);
  } finally {
    cleanup(filterFile, whooshPath, ambientPath);
  }

  return outputPath;
}

// ─── Outro Generator ───────────────────────────────────────────────
function generateOutro({
  closingText: outroClosing = 'The future of cybersecurity is being built, tested and verified.',
  ctaText: outroCTA = 'Subscribe for more',
  duration = 6,
  width = 1080,
  height = 1920,
  outputPath,
} = {}) {
  console.log(`\n  Generating outro: ${width}x${height}, ${duration}s`);

  const isVertical = height > width;

  // Logo smaller than intro — ~25% of frame width
  const logoTargetW = Math.round(width * 0.25);
  const logoScale = logoTargetW / 1536;
  const logoTargetH = Math.round(1024 * logoScale);
  const logoX = Math.round((width - logoTargetW) / 2);
  const logoY = isVertical
    ? Math.round(height * 0.25 - logoTargetH / 2)
    : Math.round(height * 0.22 - logoTargetH / 2);

  // Font sizes
  const closingSize = isVertical ? Math.round(width * 0.038) : Math.round(width * 0.024);
  const ctaSize = isVertical ? Math.round(width * 0.044) : Math.round(width * 0.028);

  // Positions
  const closingY = isVertical ? Math.round(height * 0.42) : Math.round(height * 0.50);
  const ctaY = closingY + closingSize * 2 + Math.round(height * 0.06);

  // Accent line under CTA
  const lineW = Math.round(width * 0.3);
  const lineH = 2;
  const lineY = ctaY + ctaSize + Math.round(height * 0.02);

  // Timing
  const fadeInStart = 0.3;
  const fadeInDur = 0.8;
  const closingAppear = 1.0;
  const closingFadeDur = 0.6;
  const ctaAppear = 2.0;
  const ctaFadeDur = 0.5;
  const holdEnd = duration - 1.5;
  const fadeOutDur = 1.2;

  const escapedClosing = escapeText(outroClosing);
  const escapedCTA = escapeText(outroCTA);

  const filters = [];

  // Background — subtle vertical gradient effect using overlay of two colors
  filters.push(`color=c=${BG_COLOR}:s=${width}x${height}:d=${duration}:r=${FPS}[bg]`);

  // A subtle lighter strip at the bottom for gradient feel
  const gradH = Math.round(height * 0.3);
  filters.push(
    `color=c=0x0d1225:s=${width}x${gradH}:d=${duration}:r=${FPS},` +
    `format=rgba,colorchannelmixer=aa=0.5[grad]`
  );
  filters.push(`[bg][grad]overlay=0:${height - gradH}[bg2]`);

  // Fade from black at start
  filters.push(`[bg2]fade=t=in:st=0:d=${fadeInDur}[bg3]`);

  // Logo
  filters.push(`movie=${LOGO_PATH},scale=${logoTargetW}:${logoTargetH},format=rgba,` +
    `fade=t=in:st=${fadeInStart}:d=${fadeInDur}:alpha=1,` +
    `fade=t=out:st=${holdEnd}:d=${fadeOutDur}:alpha=1[logo]`);
  filters.push(`[bg3][logo]overlay=x=${logoX}:y=${logoY}:enable='between(t,${fadeInStart},${duration})'[v1]`);

  // Closing text (may need word wrapping for long text)
  // For vertical, limit text width to ~85% of frame, using drawtext line breaks
  const maxCharsPerLine = isVertical ? 28 : 50;
  const wrappedClosing = wordWrap(outroClosing, maxCharsPerLine);
  const closingLines = wrappedClosing.split('\n');

  let currentLabel = 'v1';
  let labelIdx = 2;

  for (let i = 0; i < closingLines.length; i++) {
    const lineText = escapeText(closingLines[i].trim());
    const lineYPos = closingY + i * Math.round(closingSize * 1.5);
    const alpha = `'if(between(t,${closingAppear},${closingAppear + closingFadeDur}),` +
      `(t-${closingAppear})/${closingFadeDur},` +
      `if(between(t,${holdEnd},${holdEnd + fadeOutDur}),` +
      `1-(t-${holdEnd})/${fadeOutDur},` +
      `if(gte(t,${closingAppear + closingFadeDur})*lt(t,${holdEnd}),1,0)))'`;

    const nextLabel = `v${labelIdx}`;
    filters.push(
      `[${currentLabel}]drawtext=fontfile=${FONT_LIGHT}:text='${lineText}':` +
      `fontsize=${closingSize}:fontcolor=${TEXT_SECONDARY}:alpha=${alpha}:` +
      `x=(w-text_w)/2:y=${lineYPos}[${nextLabel}]`
    );
    currentLabel = nextLabel;
    labelIdx++;
  }

  // CTA text
  const ctaAlpha = `'if(between(t,${ctaAppear},${ctaAppear + ctaFadeDur}),` +
    `(t-${ctaAppear})/${ctaFadeDur},` +
    `if(between(t,${holdEnd},${holdEnd + fadeOutDur}),` +
    `1-(t-${holdEnd})/${fadeOutDur},` +
    `if(gte(t,${ctaAppear + ctaFadeDur})*lt(t,${holdEnd}),1,0)))'`;

  const ctaLabel = `v${labelIdx}`;
  filters.push(
    `[${currentLabel}]drawtext=fontfile=${FONT_BOLD}:text='${escapedCTA}':` +
    `fontsize=${ctaSize}:fontcolor=${ACCENT_COLOR}:alpha=${ctaAlpha}:` +
    `x=(w-text_w)/2:y=${ctaY}[${ctaLabel}]`
  );
  currentLabel = ctaLabel;
  labelIdx++;

  // Small accent line under CTA
  const lineLabel = `v${labelIdx}`;
  filters.push(
    `[${currentLabel}]drawbox=x=${Math.round((width - lineW) / 2)}:y=${lineY}:` +
    `w=${lineW}:h=${lineH}:c=${ACCENT_COLOR}@0.6:t=fill:` +
    `enable='gte(t,${ctaAppear + 0.3})*lt(t,${holdEnd + fadeOutDur})'[${lineLabel}]`
  );
  currentLabel = lineLabel;
  labelIdx++;

  // Fade to black at end
  const finalLabel = `v${labelIdx}`;
  filters.push(`[${currentLabel}]fade=t=out:st=${holdEnd + 0.2}:d=${fadeOutDur}[${finalLabel}]`);

  // Audio: soft ambient pad
  const ambientPath = tempFile('wav');
  generateAmbient(ambientPath, duration);
  filters.push(`amovie=${ambientPath},afade=t=out:st=${duration - 2}:d=2[aout]`);

  const filterStr = filters.join(';\n');
  const filterFile = tempFile('txt');
  writeFileSync(filterFile, filterStr);

  const cmd = [
    'ffmpeg -y',
    `-filter_complex_script "${filterFile}"`,
    `-map "[${finalLabel}]" -map "[aout]"`,
    `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p`,
    `-c:a aac -b:a 192k -ar 44100`,
    `-r ${FPS} -t ${duration}`,
    `"${outputPath}"`,
  ].join(' ');

  try {
    run(cmd);
    console.log(`  Outro generated: ${outputPath}`);
  } finally {
    cleanup(filterFile, ambientPath);
  }

  return outputPath;
}

function wordWrap(text, maxChars) {
  const words = text.split(' ');
  const lines = [];
  let current = '';
  for (const word of words) {
    if (current.length + word.length + 1 > maxChars && current.length > 0) {
      lines.push(current);
      current = word;
    } else {
      current = current ? current + ' ' + word : word;
    }
  }
  if (current) lines.push(current);
  return lines.join('\n');
}

// ─── Audio System ──────────────────────────────────────────────────

/**
 * Ensure a video has an audio stream. If it doesn't, add a silent one.
 */
function ensureAudio(videoPath, outputPath) {
  if (hasAudioStream(videoPath)) {
    // Already has audio, just copy
    if (videoPath !== outputPath) {
      run(`ffmpeg -y -i "${videoPath}" -c copy "${outputPath}"`);
    }
    return outputPath;
  }

  console.log('  Adding silent audio track to main video...');
  const dur = getVideoDuration(videoPath);
  run(
    `ffmpeg -y -i "${videoPath}" ` +
    `-f lavfi -i anullsrc=channel_layout=stereo:sample_rate=44100 ` +
    `-c:v copy -c:a aac -b:a 192k -shortest -t ${dur} ` +
    `"${outputPath}"`
  );
  return outputPath;
}

/**
 * Generate background music: either loop provided file or create ambient pad.
 */
function generateBackgroundMusic(outputPath, duration, musicFile = null) {
  if (musicFile && existsSync(musicFile)) {
    console.log(`  Looping music: ${basename(musicFile)} to ${duration}s`);
    // Loop and trim to exact duration, reduce volume
    run(
      `ffmpeg -y -stream_loop -1 -i "${musicFile}" ` +
      `-af "volume=0.15,afade=t=in:st=0:d=2,afade=t=out:st=${(duration - 3).toFixed(1)}:d=3" ` +
      `-t ${duration} -c:a aac -b:a 192k -ar 44100 "${outputPath}"`
    );
  } else {
    console.log(`  Generating ambient background (${duration}s)...`);
    // Extended ambient: layered drones at different frequencies
    const filter = [
      // Deep bass drone
      `sine=frequency=55:duration=${duration}`,
      `volume=0.06`,
      `aformat=sample_fmts=fltp:sample_rates=44100:channel_layouts=stereo`,
    ].join(',');
    const filter2 = [
      // Higher harmonic
      `sine=frequency=110:duration=${duration}`,
      `volume=0.03`,
      `aformat=sample_fmts=fltp:sample_rates=44100:channel_layouts=stereo`,
    ].join(',');
    const filter3 = [
      // Pink noise bed
      `anoisesrc=d=${duration}:c=pink:r=44100:a=0.015`,
      `lowpass=f=180`,
      `highpass=f=30`,
      `aformat=sample_fmts=fltp:sample_rates=44100:channel_layouts=stereo`,
    ].join(',');

    const fullFilter = [
      `${filter}[a1]`,
      `${filter2}[a2]`,
      `${filter3}[a3]`,
      `[a1][a2][a3]amix=inputs=3:duration=longest:normalize=0,afade=t=in:st=0:d=2,afade=t=out:st=${(duration - 3).toFixed(1)}:d=3`,
    ].join(';');

    run(
      `ffmpeg -y -f lavfi -i "${fullFilter}" ` +
      `-c:a aac -b:a 192k "${outputPath}"`
    );
  }
  return outputPath;
}

/**
 * Mix audio layers: background music, narration (with sidechain ducking), and video audio.
 */
function mixAudio({ bgMusicPath, narrationPath: narr, videoAudioPath, duration, outputPath }) {
  const inputs = [];
  const filterParts = [];

  // Background music is always present
  inputs.push(`-i "${bgMusicPath}"`);
  let bgLabel = '[0:a]';

  if (narr && existsSync(narr)) {
    console.log(`  Mixing narration: ${basename(narr)}`);
    inputs.push(`-i "${narr}"`);

    // Duck background music when narration plays (using sidechaincompress)
    filterParts.push(`[0:a][1:a]sidechaincompress=threshold=0.02:ratio=6:attack=100:release=500[bg_ducked]`);
    filterParts.push(`[bg_ducked][1:a]amix=inputs=2:duration=first:normalize=0[mixed]`);
    bgLabel = '[mixed]';

    if (videoAudioPath) {
      inputs.push(`-i "${videoAudioPath}"`);
      filterParts.push(`${bgLabel}[2:a]amix=inputs=2:duration=first:normalize=0[final]`);
      filterParts.push(`[final]loudnorm=I=-16:LRA=11:TP=-1.5[aout]`);
    } else {
      filterParts.push(`${bgLabel}loudnorm=I=-16:LRA=11:TP=-1.5[aout]`);
    }
  } else {
    if (videoAudioPath) {
      inputs.push(`-i "${videoAudioPath}"`);
      filterParts.push(`[0:a][1:a]amix=inputs=2:duration=first:normalize=0[mixed]`);
      filterParts.push(`[mixed]loudnorm=I=-16:LRA=11:TP=-1.5[aout]`);
    } else {
      filterParts.push(`[0:a]loudnorm=I=-16:LRA=11:TP=-1.5[aout]`);
    }
  }

  const cmd = [
    'ffmpeg -y',
    ...inputs,
    `-filter_complex "${filterParts.join(';')}"`,
    `-map "[aout]"`,
    `-c:a aac -b:a 192k -ar 44100`,
    `-t ${duration}`,
    `"${outputPath}"`,
  ].join(' ');

  run(cmd);
  return outputPath;
}

// ─── SRT Offset ────────────────────────────────────────────────────
function offsetSrt(srtPath, offsetSeconds, outputPath) {
  const srt = readFileSync(srtPath, 'utf8');
  const adjusted = srt.replace(/(\d{2}):(\d{2}):(\d{2}),(\d{3})/g, (match, h, m, s, ms) => {
    const totalMs = (parseInt(h) * 3600 + parseInt(m) * 60 + parseInt(s)) * 1000 + parseInt(ms);
    const shifted = totalMs + offsetSeconds * 1000;
    if (shifted < 0) return match;
    const aH = Math.floor(shifted / 3600000);
    const aM = Math.floor((shifted % 3600000) / 60000);
    const aS = Math.floor((shifted % 60000) / 1000);
    const aMs = Math.round(shifted % 1000);
    return `${String(aH).padStart(2, '0')}:${String(aM).padStart(2, '0')}:${String(aS).padStart(2, '0')},${String(aMs).padStart(3, '0')}`;
  });
  writeFileSync(outputPath, adjusted);
  return outputPath;
}

// ─── Full Composition ──────────────────────────────────────────────
function composeProduction({
  mainVideoPath,
  introPath = null,
  outroPath = null,
  bgMusicPath = null,
  narrationPath: narr = null,
  outputPath,
  mainSrtPath = null,
  introOffset = 0,
}) {
  console.log('\n  Composing final production...');

  const parts = [];
  const tempFiles = [];

  // Step 1: Ensure all parts have matching format (resolution, fps, audio)
  const mainInfo = ffprobe(mainVideoPath);
  const vs = mainInfo.streams.find(s => s.codec_type === 'video');
  const mainW = vs.width;
  const mainH = vs.height;
  const mainDur = parseFloat(mainInfo.format.duration);
  const mainFps = eval(vs.r_frame_rate) || FPS;

  console.log(`  Main video: ${mainW}x${mainH}, ${mainDur.toFixed(1)}s, ${mainFps}fps`);

  // Step 2: Normalize each part to same specs
  function normalizeClip(inputPath, label) {
    const normalized = tempFile('mp4');
    tempFiles.push(normalized);

    // Fix SAR to 1:1, ensure consistent codec, fps, pixel format, and audio
    const info = ffprobe(inputPath);
    const hasAudio = info.streams.some(s => s.codec_type === 'audio');
    const dur = parseFloat(info.format.duration);
    const bgHex = BG_COLOR.replace('0x', '#');

    const vf = `scale=${mainW}:${mainH}:force_original_aspect_ratio=decrease,` +
      `pad=${mainW}:${mainH}:(ow-iw)/2:(oh-ih)/2:color=${bgHex},setsar=1,fps=${FPS}`;

    if (hasAudio) {
      run(
        `ffmpeg -y -i "${inputPath}" ` +
        `-vf "${vf}" ` +
        `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p ` +
        `-c:a aac -b:a 192k -ar 44100 -ac 2 ` +
        `-t ${dur.toFixed(3)} "${normalized}"`
      );
    } else {
      run(
        `ffmpeg -y -i "${inputPath}" ` +
        `-f lavfi -i anullsrc=channel_layout=stereo:sample_rate=44100 ` +
        `-vf "${vf}" ` +
        `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p ` +
        `-c:a aac -b:a 192k -ar 44100 -ac 2 ` +
        `-t ${dur.toFixed(3)} "${normalized}"`
      );
    }

    console.log(`  Normalized ${label}: ${normalized}`);
    return normalized;
  }

  // Normalize intro
  let actualIntroDur = 0;
  if (introPath) {
    const normIntro = normalizeClip(introPath, 'intro');
    parts.push(normIntro);
    actualIntroDur = getVideoDuration(normIntro);
  }

  // Normalize main video
  const normMain = normalizeClip(mainVideoPath, 'main');
  parts.push(normMain);

  // Normalize outro
  if (outroPath) {
    const normOutro = normalizeClip(outroPath, 'outro');
    parts.push(normOutro);
  }

  // Step 3: Concatenate with crossfade transitions
  let concatResult;

  if (parts.length === 1) {
    concatResult = parts[0];
  } else if (parts.length >= 2) {
    // Use xfade for smooth video transitions and acrossfade for audio
    const crossfadeDur = 0.8; // seconds of crossfade

    if (parts.length === 2) {
      concatResult = tempFile('mp4');
      tempFiles.push(concatResult);

      const dur0 = getVideoDuration(parts[0]);
      const offset = (dur0 - crossfadeDur).toFixed(3);

      run(
        `ffmpeg -y -i "${parts[0]}" -i "${parts[1]}" ` +
        `-filter_complex "` +
        `[0:v][1:v]xfade=transition=fade:duration=${crossfadeDur}:offset=${offset}[vout];` +
        `[0:a][1:a]acrossfade=d=${crossfadeDur}:c1=tri:c2=tri[aout]` +
        `" ` +
        `-map "[vout]" -map "[aout]" ` +
        `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p ` +
        `-c:a aac -b:a 192k -ar 44100 ` +
        `"${concatResult}"`
      );
    } else {
      // 3 parts: intro + main + outro
      // First crossfade intro + main, then result + outro
      const intermediate = tempFile('mp4');
      tempFiles.push(intermediate);
      concatResult = tempFile('mp4');
      tempFiles.push(concatResult);

      const dur0 = getVideoDuration(parts[0]);
      const offset1 = (dur0 - crossfadeDur).toFixed(3);

      run(
        `ffmpeg -y -i "${parts[0]}" -i "${parts[1]}" ` +
        `-filter_complex "` +
        `[0:v][1:v]xfade=transition=fade:duration=${crossfadeDur}:offset=${offset1}[vout];` +
        `[0:a][1:a]acrossfade=d=${crossfadeDur}:c1=tri:c2=tri[aout]` +
        `" ` +
        `-map "[vout]" -map "[aout]" ` +
        `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p ` +
        `-c:a aac -b:a 192k -ar 44100 ` +
        `"${intermediate}"`
      );

      const durIntermediate = getVideoDuration(intermediate);
      const offset2 = (durIntermediate - crossfadeDur).toFixed(3);

      run(
        `ffmpeg -y -i "${intermediate}" -i "${parts[2]}" ` +
        `-filter_complex "` +
        `[0:v][1:v]xfade=transition=fade:duration=${crossfadeDur}:offset=${offset2}[vout];` +
        `[0:a][1:a]acrossfade=d=${crossfadeDur}:c1=tri:c2=tri[aout]` +
        `" ` +
        `-map "[vout]" -map "[aout]" ` +
        `-c:v libx264 -preset medium -crf 18 -pix_fmt yuv420p ` +
        `-c:a aac -b:a 192k -ar 44100 ` +
        `"${concatResult}"`
      );
    }
  }

  // Step 4: Mix background music across the full duration
  const totalDur = getVideoDuration(concatResult);
  console.log(`  Concatenated duration: ${totalDur.toFixed(1)}s`);

  if (!skipAudio) {
    const bgMusic = tempFile('aac');
    tempFiles.push(bgMusic);
    generateBackgroundMusic(bgMusic, totalDur, musicPath);

    // Extract video audio for mixing
    const videoAudio = tempFile('aac');
    tempFiles.push(videoAudio);
    run(
      `ffmpeg -y -i "${concatResult}" -vn -c:a aac -b:a 192k "${videoAudio}"`
    );

    // Mix all audio layers
    const mixedAudio = tempFile('aac');
    tempFiles.push(mixedAudio);
    mixAudio({
      bgMusicPath: bgMusic,
      narrationPath: narr,
      videoAudioPath: videoAudio,
      duration: totalDur,
      outputPath: mixedAudio,
    });

    // Replace audio in final video
    const finalWithAudio = tempFile('mp4');
    tempFiles.push(finalWithAudio);
    run(
      `ffmpeg -y -i "${concatResult}" -i "${mixedAudio}" ` +
      `-c:v copy -map 0:v:0 -map 1:a:0 ` +
      `-shortest "${finalWithAudio}"`
    );
    concatResult = finalWithAudio;
  }

  // Step 5: Final output
  run(`ffmpeg -y -i "${concatResult}" -c copy "${outputPath}"`);

  // Cleanup temp files
  for (const f of tempFiles) {
    cleanup(f);
  }

  return outputPath;
}

// ─── Find files in recording directory ────────────────────────────
function findVideo(dir) {
  if (storyboardOpt) {
    const cutName = basename(storyboardOpt, '.json').replace('storyboard-', '');
    const finalVideo = join(dir, `final-${cutName}.mp4`);
    if (existsSync(finalVideo)) return finalVideo;
  }
  const finals = readdirSync(dir).filter(f => f.startsWith('final-') && f.endsWith('.mp4'));
  if (finals.length > 0) return join(dir, finals[0]);
  const rec = join(dir, 'recording.mp4');
  if (existsSync(rec)) return rec;
  return null;
}

function findSrt(dir) {
  if (storyboardOpt) {
    const cutName = basename(storyboardOpt, '.json').replace('storyboard-', '');
    const srt = join(dir, `captions-${cutName}.srt`);
    if (existsSync(srt)) return srt;
  }
  const files = readdirSync(dir).filter(f => f.startsWith('captions-') && f.endsWith('.srt'));
  if (files.length > 0) return join(dir, files[0]);
  return null;
}

function detectVideoFormat(dir, mainVideo) {
  // Prefer the actual video dimensions over the action-log
  // (render-video may resize to a different aspect than the recording viewport)
  if (mainVideo) {
    try {
      const info = ffprobe(mainVideo);
      const vs = info.streams.find(s => s.codec_type === 'video');
      if (vs) {
        const w = vs.width, h = vs.height;
        if (h > w) return 'vertical';
        if (w > h) return 'landscape';
        return 'square';
      }
    } catch {}
  }
  // Fallback to storyboard meta
  if (storyboardOpt) {
    const sbPath = join(dir, storyboardOpt);
    if (existsSync(sbPath)) {
      try {
        const sb = JSON.parse(readFileSync(sbPath, 'utf8'));
        if (sb.meta?.format) return sb.meta.format;
      } catch {}
    }
  }
  // Fallback to action-log
  const actionLogPath = join(dir, 'action-log.json');
  if (existsSync(actionLogPath)) {
    const log = JSON.parse(readFileSync(actionLogPath, 'utf8'));
    if (log.recording?.format) return log.recording.format;
  }
  return format; // CLI default
}

// ─── Main ──────────────────────────────────────────────────────────
function main() {
  ensureDir(ASSETS_DIR);
  ensureDir(DEMOS_DIR);

  console.log('\n== VeritySec Production Pipeline ==');

  // ── Intro-only mode ──
  if (introOnly) {
    const outputPath = join(ASSETS_DIR, `intro-${format}-${dim.w}x${dim.h}.mp4`);
    generateIntro({
      title,
      subtitle,
      duration: introDuration,
      width: dim.w,
      height: dim.h,
      outputPath,
    });
    console.log(`\n  Done. Intro: ${outputPath}`);
    return;
  }

  // ── Outro-only mode ──
  if (outroOnly) {
    const outputPath = join(ASSETS_DIR, `outro-${format}-${dim.w}x${dim.h}.mp4`);
    generateOutro({
      closingText,
      ctaText,
      duration: outroDuration,
      width: dim.w,
      height: dim.h,
      outputPath,
    });
    console.log(`\n  Done. Outro: ${outputPath}`);
    return;
  }

  // ── Full composition mode ──
  if (!recordingDir || !existsSync(recordingDir)) {
    console.error('Usage: node scripts/compose-production.mjs <recording-dir> [options]');
    console.error('       node scripts/compose-production.mjs --intro [options]');
    console.error('       node scripts/compose-production.mjs --outro [options]');
    process.exit(1);
  }

  const absDir = resolve(recordingDir);
  const mainVideoPath = findVideo(absDir);
  if (!mainVideoPath) {
    console.error('No rendered video found. Run render-video.mjs first.');
    process.exit(1);
  }

  const videoFormat = detectVideoFormat(absDir, mainVideoPath);
  const videoDim = getDimensions(videoFormat);

  console.log(`  Recording: ${absDir}`);
  console.log(`  Main video: ${basename(mainVideoPath)}`);
  console.log(`  Format: ${videoFormat} (${videoDim.w}x${videoDim.h})`);

  // Generate intro
  let introPath = null;
  if (!skipIntro) {
    introPath = tempFile('mp4');
    generateIntro({
      title,
      subtitle,
      duration: introDuration,
      width: videoDim.w,
      height: videoDim.h,
      outputPath: introPath,
    });
  }

  // Generate outro
  let outroPath = null;
  if (!skipOutro) {
    outroPath = tempFile('mp4');
    generateOutro({
      closingText,
      ctaText,
      duration: outroDuration,
      width: videoDim.w,
      height: videoDim.h,
      outputPath: outroPath,
    });
  }

  // Determine output name
  const cutName = storyboardOpt
    ? basename(storyboardOpt, '.json').replace('storyboard-', '')
    : basename(mainVideoPath, '.mp4').replace('final-', '');
  const outputName = `production-${cutName}.mp4`;
  const outputPath = join(absDir, outputName);

  // Compose
  composeProduction({
    mainVideoPath,
    introPath,
    outroPath,
    bgMusicPath: musicPath,
    narrationPath: narrationPath,
    outputPath,
    mainSrtPath: findSrt(absDir),
    introOffset: skipIntro ? 0 : introDuration,
  });

  // Get final stats
  const finalInfo = ffprobe(outputPath);
  const finalVS = finalInfo.streams.find(s => s.codec_type === 'video');
  const finalAS = finalInfo.streams.find(s => s.codec_type === 'audio');
  const finalDur = parseFloat(finalInfo.format.duration);
  const finalSize = (parseInt(finalInfo.format.size) / (1024 * 1024)).toFixed(1);

  console.log(`\n== Production Complete ==`);
  console.log(`  Output:     ${outputPath}`);
  console.log(`  Duration:   ${finalDur.toFixed(1)}s`);
  console.log(`  Resolution: ${finalVS.width}x${finalVS.height}`);
  console.log(`  Video:      ${finalVS.codec_name} @ ${finalVS.bit_rate ? Math.round(finalVS.bit_rate / 1000) + 'kbps' : 'variable'}`);
  console.log(`  Audio:      ${finalAS ? finalAS.codec_name + ' @ ' + (finalAS.bit_rate ? Math.round(finalAS.bit_rate / 1000) + 'kbps' : 'variable') : 'NONE'}`);
  console.log(`  Size:       ${finalSize} MB`);

  // Copy to demos directory
  const demoDest = join(DEMOS_DIR, outputName);
  copyFileSync(outputPath, demoDest);
  console.log(`  Copied to:  ${demoDest}`);

  // Cleanup intro/outro temp files
  if (introPath) cleanup(introPath);
  if (outroPath) cleanup(outroPath);

  if (!finalAS) {
    console.error('\n  WARNING: Final video has no audio stream!');
    process.exit(1);
  }

  console.log('\n  YouTube-ready production with audio.');
}

main();
