#!/usr/bin/env node
/**
 * post-process.mjs — FFmpeg-based video post-processing
 *
 * Applies zoom effects, crops, speed adjustments, and generates
 * multiple output formats from a raw recording.
 *
 * Usage:
 *   node scripts/post-process.mjs output/academy-tour-2026-12-14T16-33-14/
 *   node scripts/post-process.mjs output/academy-tour-2026-12-14T16-33-14/ --speed 1.5
 *   node scripts/post-process.mjs output/academy-tour-2026-12-14T16-33-14/ --format vertical
 *   node scripts/post-process.mjs output/academy-tour-2026-12-14T16-33-14/ --trim 5-35
 */

import { execSync } from 'child_process';
import { existsSync, readFileSync, readdirSync } from 'fs';
import { resolve, dirname, basename, join } from 'path';
import { fileURLToPath } from 'url';

const __dirname = dirname(fileURLToPath(import.meta.url));

// ─── CLI Args ─────────────────────────────────────────────────────────
const args = process.argv.slice(2);
const outputDir = args.find(a => !a.startsWith('--'));

function getOpt(name, fallback) {
  const eqIdx = args.findIndex(a => a.startsWith(`--${name}=`));
  if (eqIdx >= 0) return args[eqIdx].split('=').slice(1).join('=');
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
  return fallback;
}

const speed = parseFloat(getOpt('speed', '1'));
const format = getOpt('format', 'landscape');
const trim = getOpt('trim', '');
const noAudio = args.includes('--no-audio');

if (!outputDir || !existsSync(outputDir)) {
  console.log('Usage: node scripts/post-process.mjs <output-dir> [options]');
  console.log('\nOptions:');
  console.log('  --speed <n>       Speed multiplier (default: 1)');
  console.log('  --format <type>   Output format: landscape, vertical, square (default: landscape)');
  console.log('  --trim <start-end>  Trim to time range in seconds (e.g., 5-35)');
  console.log('  --no-audio        Remove audio track');
  process.exit(1);
}

// ─── Find Source Video ────────────────────────────────────────────────
const absDir = resolve(outputDir);
let sourceVideo = '';

// Check for MP4 first, then webm in video/
const mp4s = readdirSync(absDir).filter(f => f.endsWith('.mp4'));
if (mp4s.length > 0) {
  sourceVideo = join(absDir, mp4s[0]);
} else {
  const videoDir = join(absDir, 'video');
  if (existsSync(videoDir)) {
    const webms = readdirSync(videoDir).filter(f => f.endsWith('.webm'));
    if (webms.length > 0) sourceVideo = join(videoDir, webms[0]);
  }
}

if (!sourceVideo) {
  console.error('No video file found in output directory');
  process.exit(1);
}

console.log(`\n── Post-Processing ──`);
console.log(`Source: ${basename(sourceVideo)}`);
console.log(`Speed:  ${speed}x`);
console.log(`Format: ${format}`);
if (trim) console.log(`Trim:   ${trim}s`);

// ─── Format Presets ───────────────────────────────────────────────────
const FORMATS = {
  landscape: {
    name: 'landscape',
    width: 1920,
    height: 1080,
    suffix: '',
    crop: null,
  },
  vertical: {
    name: 'vertical (9:16)',
    width: 1080,
    height: 1920,
    suffix: '-vertical',
    crop: 'crop=607:1080:656:0,scale=1080:1920',
  },
  square: {
    name: 'square (1:1)',
    width: 1080,
    height: 1080,
    suffix: '-square',
    crop: 'crop=1080:1080:420:0,scale=1080:1080',
  },
  short: {
    name: 'YouTube Short (9:16)',
    width: 1080,
    height: 1920,
    suffix: '-short',
    crop: 'crop=607:1080:656:0,scale=1080:1920',
  },
};

const fmt = FORMATS[format] || FORMATS.landscape;
console.log(`Output: ${fmt.name} (${fmt.width}x${fmt.height})`);

// ─── Build FFmpeg Command ─────────────────────────────────────────────
const filters = [];

// Speed adjustment
if (speed !== 1) {
  filters.push(`setpts=${(1 / speed).toFixed(4)}*PTS`);
}

// Format crop
if (fmt.crop) {
  filters.push(fmt.crop);
}

// Trim
let inputArgs = ['-i', sourceVideo];
if (trim) {
  const [start, end] = trim.split('-').map(Number);
  inputArgs = ['-ss', String(start), '-to', String(end), ...inputArgs];
}

// Output filename
const baseName = basename(sourceVideo, '.mp4').replace('.webm', '');
const outputFile = join(absDir, `${baseName}${fmt.suffix}${speed !== 1 ? `-${speed}x` : ''}-processed.mp4`);

const filterChain = filters.length > 0 ? ['-vf', filters.join(',')] : [];

const cmd = [
  'ffmpeg', '-y',
  ...inputArgs,
  ...filterChain,
  '-c:v', 'libx264',
  '-crf', '18',
  '-preset', 'medium',
  '-pix_fmt', 'yuv420p',
  '-movflags', '+faststart',
  ...(noAudio ? ['-an'] : []),
  outputFile,
].join(' ');

console.log(`\nRunning FFmpeg...`);
try {
  execSync(cmd, { stdio: 'pipe', timeout: 300000 });

  // Get output info
  const probeCmd = `ffprobe -v quiet -print_format json -show_format "${outputFile}"`;
  const probe = JSON.parse(execSync(probeCmd, { encoding: 'utf8' }));
  const duration = parseFloat(probe.format.duration).toFixed(1);
  const size = (parseInt(probe.format.size) / 1024 / 1024).toFixed(1);

  console.log(`\n✓ Output: ${basename(outputFile)}`);
  console.log(`  Duration: ${duration}s`);
  console.log(`  Size:     ${size} MB`);
  console.log(`  Path:     ${outputFile}`);
} catch (e) {
  console.error(`✗ FFmpeg failed: ${e.message}`);
  process.exit(1);
}

// ─── Generate Thumbnail ──────────────────────────────────────────────
const thumbPath = join(absDir, `thumbnail${fmt.suffix}.png`);
const thumbTime = trim ? String(Math.min(parseInt(trim.split('-')[0]) + 3, parseInt(trim.split('-')[1] || '999'))) : '5';
try {
  execSync(`ffmpeg -y -ss ${thumbTime} -i "${outputFile}" -vframes 1 -q:v 2 "${thumbPath}"`, { stdio: 'pipe' });
  console.log(`  Thumbnail: ${basename(thumbPath)}`);
} catch {}

console.log('\nDone.');
