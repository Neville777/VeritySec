#!/usr/bin/env node
/**
 * render-video.mjs — Renders final video from recording + storyboard
 *
 * Applies: speed adjustment, zoom effects, caption burn-in.
 * Format is auto-detected from the recording's viewport.
 *
 * Usage:
 *   node scripts/render-video.mjs output/academy-tour-2026.../
 *   node scripts/render-video.mjs output/academy-tour-2026.../ --captions captions-conversation.srt
 *   node scripts/render-video.mjs output/academy-tour-2026.../ --attention  (apply visual attention effects)
 */

import { execSync } from 'child_process';
import { existsSync, readFileSync, readdirSync, writeFileSync, copyFileSync, mkdirSync } from 'fs';
import { resolve, basename, join } from 'path';
import { homedir } from 'os';
import { loadAndBuildAttentionFilters } from './attention-engine.mjs';

const DEMOS_DIR = join(homedir(), 'Downloads', 'VeritySec-Demos');

const args = process.argv.slice(2);
const recordingDir = args.find(a => !a.startsWith('--'));

function getOpt(name, fallback) {
  const idx = args.indexOf(`--${name}`);
  if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
  const eq = args.find(a => a.startsWith(`--${name}=`));
  if (eq) return eq.split('=').slice(1).join('=');
  return fallback;
}

if (!recordingDir || !existsSync(recordingDir)) {
  console.log('Usage: node scripts/render-video.mjs <recording-dir> [--captions <file>]');
  process.exit(1);
}

const absDir = resolve(recordingDir);

// ─── Find source video ──────────────────────────────────────────────
let sourceVideo = '';
const mp4 = join(absDir, 'recording.mp4');
if (existsSync(mp4)) {
  sourceVideo = mp4;
} else {
  const videoDir = join(absDir, 'video');
  if (existsSync(videoDir)) {
    const webms = readdirSync(videoDir).filter(f => f.endsWith('.webm'));
    if (webms.length > 0) sourceVideo = join(videoDir, webms[0]);
  }
}

if (!sourceVideo) {
  console.error('No recording.mp4 or .webm found. Run demo-engine.mjs first.');
  process.exit(1);
}

// ─── Load storyboard(s) ─────────────────────────────────────────────
const allCuts = args.includes('--all-cuts');
const useAttention = args.includes('--attention');
const storyboardOpt = getOpt('storyboard', null);

function findStoryboards() {
  if (storyboardOpt) {
    const p = resolve(absDir, storyboardOpt);
    if (existsSync(p)) return [{ name: basename(storyboardOpt, '.json').replace('storyboard-', ''), path: p }];
    console.error(`Storyboard not found: ${storyboardOpt}`);
    process.exit(1);
  }
  if (allCuts) {
    return readdirSync(absDir)
      .filter(f => f.startsWith('storyboard-') && f.endsWith('.json'))
      .sort()
      .map(f => ({ name: f.replace('storyboard-', '').replace('.json', ''), path: join(absDir, f) }));
  }
  const convPath = join(absDir, 'storyboard-conversation.json');
  const plainPath = join(absDir, 'storyboard.json');
  if (existsSync(convPath)) return [{ name: 'conversation', path: convPath }];
  if (existsSync(plainPath)) return [{ name: 'default', path: plainPath }];
  return [];
}

const storyboardList = findStoryboards();
if (storyboardList.length === 0) {
  console.error('No storyboard found. Generate one first.');
  process.exit(1);
}

const storyboard = JSON.parse(readFileSync(storyboardList[0].path, 'utf8'));

// ─── Load camera storyboard ────────────────────────────────────────
const cameraPath = join(absDir, 'camera-storyboard.json');
const camera = existsSync(cameraPath)
  ? JSON.parse(readFileSync(cameraPath, 'utf8'))
  : null;

// Redaction is applied in-DOM during recording — no post-process manifest needed.

// ─── Find captions ──────────────────────────────────────────────────
const captionsOpt = getOpt('captions', null);
let srtPath = null;
if (captionsOpt) {
  const p = resolve(absDir, captionsOpt);
  if (existsSync(p)) srtPath = p;
  else if (existsSync(captionsOpt)) srtPath = resolve(captionsOpt);
}
if (!srtPath) {
  const convSrt = join(absDir, 'captions-conversation.srt');
  const plainSrt = join(absDir, 'captions.srt');
  if (existsSync(convSrt)) srtPath = convSrt;
  else if (existsSync(plainSrt)) srtPath = plainSrt;
}

// ─── Detect format and dimensions ───────────────────────────────────
function detectFormat() {
  const actionLogPath = join(absDir, 'action-log.json');
  if (existsSync(actionLogPath)) {
    const log = JSON.parse(readFileSync(actionLogPath, 'utf8'));
    if (log.recording?.format) return log.recording.format;
    const vp = log.recording?.viewport;
    if (vp) {
      if (vp.width > vp.height) return 'landscape';
      if (vp.height > vp.width) return 'vertical';
      return 'square';
    }
  }
  return 'landscape';
}

function getVideoDimensions() {
  try {
    const probe = JSON.parse(execSync(
      `ffprobe -v quiet -print_format json -show_streams "${sourceVideo}"`,
      { encoding: 'utf8' }
    ));
    const vs = probe.streams?.find(s => s.codec_type === 'video');
    if (vs) return { w: vs.width, h: vs.height };
  } catch {}
  return { w: 1920, h: 1080 };
}

const recordedFormat = detectFormat();
const videoDim = getVideoDimensions();
const speed = storyboard.meta.speed_factor || 1;

const FORMAT_LABELS = {
  landscape: '16:9 Landscape',
  vertical: '9:16 Vertical',
  square: '1:1 Square',
};

console.log(`\n══ Video Renderer ══`);
console.log(`Source:     ${basename(sourceVideo)} (${videoDim.w}x${videoDim.h})`);
console.log(`Format:     ${FORMAT_LABELS[recordedFormat] || recordedFormat}`);
console.log(`Cuts:       ${storyboardList.length} (${storyboardList.map(s => s.name).join(', ')})`);
console.log(`Speed:      ${speed}x`);
if (camera) console.log(`Camera:     ${camera.moves.length} move(s) (${camera.style})`);

// ─── Adjust SRT timing for speed ────────────────────────────────────
function adjustSrtTiming(srtFile, spd) {
  const srt = readFileSync(srtFile, 'utf8');
  return srt.replace(/(\d{2}):(\d{2}):(\d{2}),(\d{3})/g, (match, h, m, s, ms) => {
    const totalMs = (parseInt(h) * 3600 + parseInt(m) * 60 + parseInt(s)) * 1000 + parseInt(ms);
    const adjusted = totalMs / spd;
    const aH = Math.floor(adjusted / 3600000);
    const aM = Math.floor((adjusted % 3600000) / 60000);
    const aS = Math.floor((adjusted % 60000) / 1000);
    const aMs = Math.round(adjusted % 1000);
    return `${String(aH).padStart(2, '0')}:${String(aM).padStart(2, '0')}:${String(aS).padStart(2, '0')},${String(aMs).padStart(3, '0')}`;
  });
}

// ─── Smoothstep camera zoom (single-pass crop) ─────────────────────
function buildSmoothstepCrop(W, H, outputFile, srtForBurn, captionStyle, cameraOverlays, videoInput, cutSpeed, canvasOpts, attentionFilters, cutName) {
  const spd = cutSpeed || speed;

  const zoomParts = [];
  const cxParts = [];
  const cyParts = [];

  for (let i = 0; i < cameraOverlays.length; i++) {
    const o = cameraOverlays[i];
    const rampIn = o.rampIn || 1.0;
    const rampOut = o.rampOut || 1.0;
    const zoom = W / o.crop.width;
    const contribution = zoom - 1;

    if (contribution < 0.01) continue;

    const inStart = (o.startTime - rampIn * 0.5).toFixed(3);
    const inEnd = (o.startTime + rampIn * 0.5).toFixed(3);
    const outStart = (o.endTime - rampOut * 0.5).toFixed(3);
    const outEnd = (o.endTime + rampOut * 0.5).toFixed(3);

    const r0 = (i * 2) % 10;
    const r1 = (i * 2 + 1) % 10;

    const ssIn = `st(${r0},clip((time-${inStart})/(${inEnd}-${inStart}+0.001),0,1))*ld(${r0})*ld(${r0})*(3-2*ld(${r0}))`;
    const ssOut = `st(${r1},clip((time-${outStart})/(${outEnd}-${outStart}+0.001),0,1))*ld(${r1})*ld(${r1})*(3-2*ld(${r1}))`;

    const envelope = `(${ssIn})*(1-(${ssOut}))`;
    zoomParts.push(`${contribution.toFixed(4)}*${envelope}`);

    const tcx = (o.crop.x + o.crop.width / 2) / W;
    const tcy = (o.crop.y + o.crop.height / 2) / H;
    cxParts.push({ weight: envelope, cx: tcx.toFixed(4) });
    cyParts.push({ weight: envelope, cy: tcy.toFixed(4) });
  }

  if (zoomParts.length === 0) {
    const filters = [];
    if (spd > 1) filters.push(`setpts=${(1 / spd).toFixed(4)}*PTS`);
    if (canvasOpts) {
      filters.push(`scale=${canvasOpts.layout.scaledW}:${canvasOpts.layout.scaledH}:flags=lanczos`);
      filters.push(`pad=${canvasOpts.dim.w}:${canvasOpts.dim.h}:${canvasOpts.layout.padX}:${canvasOpts.layout.padY}:color=0x0a0e1a`);
    }
    // Attention effects: AFTER zoom/canvas, BEFORE captions
    if (attentionFilters) filters.push(attentionFilters);
    if (srtForBurn) {
      const ep = srtForBurn.replace(/\\/g, '\\\\').replace(/:/g, '\\:').replace(/'/g, "\\'");
      filters.push(
        `subtitles='${ep}':force_style='FontSize=${captionStyle.fontSize},FontName=Arial,PrimaryColour=&H00FFFFFF,OutlineColour=&H00000000,BorderStyle=4,BackColour=&H80000000,Outline=0,Shadow=0,MarginV=${captionStyle.marginV},MarginL=${captionStyle.marginL},MarginR=${captionStyle.marginR},Alignment=2,WrapStyle=0'`
      );
    }
    const parts = ['ffmpeg', '-y', '-i', `"${videoInput || sourceVideo}"`];
    if (filters.length > 0) {
      const ff = join(absDir, 'filter-cam.txt');
      writeFileSync(ff, filters.join(','));
      parts.push('-filter_script:v', `"${ff}"`);
    }
    parts.push('-c:v', 'libx264', '-crf', '18', '-preset', 'medium', '-pix_fmt', 'yuv420p', '-movflags', '+faststart', '-an', `"${outputFile}"`);
    return parts.join(' ');
  }

  const zoomExpr = `1+${zoomParts.join('+')}`;

  const cxOffsetParts = cxParts.map(p => `(${p.weight})*(${p.cx}-0.5)`);
  const cyOffsetParts = cyParts.map(p => `(${p.weight})*(${p.cy}-0.5)`);

  const cxNorm = `0.5+${cxOffsetParts.join('+') || '0'}`;
  const cyNorm = `0.5+${cyOffsetParts.join('+') || '0'}`;

  const zpX = `clip(iw*(${cxNorm})-iw/zoom/2,0,iw-iw/zoom)`;
  const zpY = `clip(ih*(${cyNorm})-ih/zoom/2,0,ih-ih/zoom)`;

  const inputFile = videoInput || sourceVideo;
  const fpsStr = execSync(`ffprobe -v quiet -select_streams v:0 -show_entries stream=r_frame_rate -of csv=p=0 "${inputFile}"`).toString().trim();
  const [fpsNum, fpsDen] = fpsStr.split('/').map(Number);
  const fps = Math.round(fpsNum / (fpsDen || 1));

  const filterParts = [];
  if (spd > 1) filterParts.push(`setpts=${(1 / spd).toFixed(4)}*PTS`);

  filterParts.push(`zoompan=z='${zoomExpr}':x='${zpX}':y='${zpY}':d=1:s=${W}x${H}:fps=${fps}`);
  if (canvasOpts) {
    filterParts.push(`scale=${canvasOpts.layout.scaledW}:${canvasOpts.layout.scaledH}:flags=lanczos`);
    filterParts.push(`pad=${canvasOpts.dim.w}:${canvasOpts.dim.h}:${canvasOpts.layout.padX}:${canvasOpts.layout.padY}:color=0x0a0e1a`);
  }

  // Attention effects: AFTER zoom/canvas, BEFORE captions
  if (attentionFilters) filterParts.push(attentionFilters);

  if (srtForBurn) {
    const ep = srtForBurn.replace(/\\/g, '\\\\').replace(/:/g, '\\:').replace(/'/g, "\\'");
    filterParts.push(
      `subtitles='${ep}':force_style='FontSize=${captionStyle.fontSize},FontName=Arial,PrimaryColour=&H00FFFFFF,OutlineColour=&H00000000,BorderStyle=4,BackColour=&H80000000,Outline=0,Shadow=0,MarginV=${captionStyle.marginV},MarginL=${captionStyle.marginL},MarginR=${captionStyle.marginR},Alignment=2,WrapStyle=0'`
    );
  }

  const filterGraph = filterParts.join(',');
  const filterFile = join(absDir, `filter-complex-${cutName || 'default'}.txt`);
  writeFileSync(filterFile, filterGraph);

  return [
    'ffmpeg', '-y', '-i', `"${videoInput || sourceVideo}"`,
    '-filter_script:v', `"${filterFile}"`,
    '-c:v', 'libx264', '-crf', '18', '-preset', 'medium',
    '-pix_fmt', 'yuv420p', '-movflags', '+faststart', '-an',
    `"${outputFile}"`,
  ].join(' ');
}

// ─── Extract segments for a segmented storyboard ──────────────────
// Supports sub-segments with per-region variable speed and execution overlays.
function extractSegments(cutStoryboard, cutName) {
  const scenes = cutStoryboard.scenes
    .filter(s => s.rawStart !== undefined && s.rawEnd !== undefined);

  if (scenes.length === 0) return null;

  const segDir = join(absDir, `segments-${cutName}`);
  mkdirSync(segDir, { recursive: true });

  // Expand scenes into flat segment list, splitting scenes with subSegments
  const flatSegments = [];
  for (const scene of scenes) {
    const targetDur = scene.end - scene.start;

    if (scene.subSegments && scene.subSegments.length > 1) {
      // Scene has variable-speed sub-segments from intelligent compression.
      // Compute the total compressed duration of all sub-segments,
      // then scale each proportionally to fit the allocated scene time.
      const totalCompressed = scene.subSegments.reduce((s, ss) => s + ss.compressedDuration, 0);
      const scaleFactor = totalCompressed > 0 ? targetDur / totalCompressed : 1;

      for (const ss of scene.subSegments) {
        const subTargetDur = ss.compressedDuration * scaleFactor;
        if (subTargetDur < 0.05) continue; // skip near-zero sub-segments
        flatSegments.push({
          rawStart: ss.rawStart,
          rawEnd: ss.rawEnd,
          targetDur: subTargetDur,
          state: ss.state,
          overlay: ss.overlay,
          speed: ss.speed,
          sceneId: scene.id,
        });
      }
    } else {
      // Simple scene — uniform speed
      flatSegments.push({
        rawStart: scene.rawStart,
        rawEnd: scene.rawEnd,
        targetDur: targetDur,
        state: null,
        overlay: null,
        speed: null,
        sceneId: scene.id,
      });
    }
  }

  const concatList = [];
  for (let i = 0; i < flatSegments.length; i++) {
    const seg = flatSegments[i];
    const rawDur = seg.rawEnd - seg.rawStart;
    const segSpeed = rawDur / seg.targetDur;
    const segFile = join(segDir, `seg-${String(i).padStart(3, '0')}.mp4`);

    const filters = [];
    if (segSpeed > 1.01) filters.push(`setpts=${(1 / segSpeed).toFixed(4)}*PTS`);

    // Add execution overlay for compressed tool execution segments
    if (seg.overlay && seg.speed > 1) {
      const escapedText = seg.overlay
        .replace(/\\/g, '\\\\\\\\')
        .replace(/'/g, "'\\\\\\''")
        .replace(/:/g, '\\:')
        .replace(/%/g, '%%');

      filters.push(
        `drawtext=text='${escapedText}'` +
        ':fontsize=24' +
        ':fontcolor=white@0.85' +
        ':borderw=2:bordercolor=black@0.3' +
        ':box=1:boxcolor=black@0.55:boxborderw=10' +
        ':x=(w-text_w)/2:y=h-80'
      );
    }

    const cmd = [
      'ffmpeg', '-y', '-ss', seg.rawStart.toFixed(3), '-to', seg.rawEnd.toFixed(3),
      '-i', `"${sourceVideo}"`,
      ...(filters.length > 0 ? ['-vf', `"${filters.join(',')}"` ] : []),
      '-c:v', 'libx264', '-crf', '18', '-preset', 'fast',
      '-pix_fmt', 'yuv420p', '-an',
      `"${segFile}"`,
    ].join(' ');

    try {
      execSync(cmd, { stdio: 'pipe', shell: true, timeout: 120000 });
      concatList.push(`file '${segFile}'`);
    } catch (e) {
      console.error(`  Warning: segment ${i} (${seg.sceneId}) failed: ${e.message?.slice(0, 100)}`);
    }
  }

  if (concatList.length === 0) return null;

  const listFile = join(segDir, 'concat.txt');
  writeFileSync(listFile, concatList.join('\n'));

  const concatFile = join(segDir, `concat-${cutName}.mp4`);
  execSync(
    `ffmpeg -y -f concat -safe 0 -i "${listFile}" -c copy "${concatFile}"`,
    { stdio: 'pipe', shell: true, timeout: 120000 }
  );

  return concatFile;
}

// ─── Render one cut ────────────────────────────────────────────────
function renderCut(cutStoryboard, cutName) {
  const isSegmented = cutStoryboard.meta.segmented === true;
  const cutSpeed = isSegmented ? 1 : (cutStoryboard.meta.speed_factor || speed);
  const cutZoomScenes = cutStoryboard.scenes.filter(s => s.zoom?.level > 1);
  const outputSuffix = cutName === 'conversation' || cutName === 'default' ? '' : `-${cutName}`;
  const outputFileName = `final${outputSuffix}.mp4`;
  const outputFile = join(absDir, outputFileName);

  const outputFormat = cutStoryboard.meta.format || recordedFormat;
  const outputDim = outputFormat === 'vertical' ? { w: 1080, h: 1920 }
    : outputFormat === 'square' ? { w: 1080, h: 1080 }
    : { w: videoDim.w, h: videoDim.h };
  const needsCanvas = outputFormat !== recordedFormat && (outputFormat === 'vertical' || outputFormat === 'square');
  if (needsCanvas) {
    console.log(`  Canvas: ${recordedFormat} → ${outputFormat} (${outputDim.w}x${outputDim.h})`);
  }

  // Report compression info if present
  const compressedScenes = cutStoryboard.scenes.filter(s => s.hasCompression);
  if (compressedScenes.length > 0) {
    const totalSubSegs = compressedScenes.reduce((s, sc) => s + (sc.subSegments?.length || 0), 0);
    console.log(`  Compression: ${compressedScenes.length} scene(s) with ${totalSubSegs} sub-segments`);
    for (const sc of compressedScenes) {
      const execSeg = sc.subSegments?.find(ss => ss.state === 'TOOL_EXECUTING');
      if (execSeg) {
        console.log(`    ${sc.id}: ${execSeg.rawDuration.toFixed(0)}s execution @ ${execSeg.speed}x -> ${execSeg.compressedDuration.toFixed(1)}s`);
      }
    }
  }
  const overlays = cutStoryboard.meta?.overlays || [];
  if (overlays.length > 0) {
    console.log(`  Overlays: ${overlays.map(o => '"' + o.shortText + '"').join(', ')}`);
  }

  // For segmented cuts, extract and concat segments first
  let inputVideo = sourceVideo;
  if (isSegmented) {
    try {
      const concatFile = extractSegments(cutStoryboard, cutName);
      if (concatFile) inputVideo = concatFile;
    } catch (e) {
      console.error(`  ⚠ Segment extraction failed, falling back to full video: ${e.message}`);
    }
  }

  // Find captions for this cut
  let cutSrtPath = null;
  const cutSrt = join(absDir, `captions-${cutName}.srt`);
  if (existsSync(cutSrt)) cutSrtPath = cutSrt;
  else if (cutName === 'conversation' || cutName === 'default') cutSrtPath = srtPath;

  // Captions from generate-creative-cuts.mjs and hand-written storyboards
  // are already in final-video time coordinates — don't adjust them.
  // Only adjust if the SRT was written in raw recording time.
  let srtForBurn = cutSrtPath;

  const W = videoDim.w;
  const H = videoDim.h;

  // Pre-compute canvas layout so subtitle positioning can use it
  let canvasLayout = null;
  if (needsCanvas) {
    const padPct = 0.04;
    const usableW = Math.round(outputDim.w * (1 - 2 * padPct));
    const usableH = Math.round(outputDim.h * (1 - 2 * padPct));
    const scaleF = Math.min(usableW / W, usableH / H);
    const scaledW = (Math.round(W * scaleF) >> 1) << 1;
    const scaledH = (Math.round(H * scaleF) >> 1) << 1;
    const rawPadY = Math.round(outputDim.h * 0.35) - Math.round(scaledH / 2);
    const clampedY = Math.max(
      Math.round(outputDim.h * padPct),
      Math.min(rawPadY, outputDim.h - scaledH - Math.round(outputDim.h * padPct))
    );
    canvasLayout = {
      scaledW, scaledH,
      padX: Math.round((outputDim.w - scaledW) / 2),
      padY: clampedY,
    };
  }

  let captionStyle;
  if (canvasLayout) {
    // Position subtitles centered in the dark space below the recording
    const recBottom = canvasLayout.padY + canvasLayout.scaledH;
    const darkBelow = outputDim.h - recBottom;
    const darkCenter = recBottom + darkBelow / 2;
    const fontSize = 18;
    const approxTextH = 2 * fontSize * outputDim.h / 288;
    const textBottom = darkCenter + approxTextH / 2;
    const pixelMarginV = Math.max(50, outputDim.h - textBottom);
    const assMarginV = Math.round(pixelMarginV * 288 / outputDim.h);
    captionStyle = { fontSize, marginV: assMarginV, marginL: 20, marginR: 20 };
  } else {
    captionStyle = {
      landscape: { fontSize: 22, marginV: 40, marginL: 60, marginR: 60 },
      vertical:  { fontSize: 18, marginV: 120, marginL: 20, marginR: 20 },
      square:    { fontSize: 20, marginV: 50, marginL: 20, marginR: 20 },
    }[outputFormat] || { fontSize: 22, marginV: 40, marginL: 60, marginR: 60 };
  }

  // Collect camera overlay segments
  const cameraOverlays = [];
  if (camera) {
    for (const m of camera.moves) {
      if (m.mode === 'overview') continue;
      cameraOverlays.push({
        startTime: m.startTime / cutSpeed,
        endTime: m.endTime / cutSpeed,
        crop: m.crop,
        rampIn: m.rampIn || (m.transition ? m.transition * 1.2 : 1.0),
        rampOut: m.rampOut || (m.transition ? m.transition * 1.2 : 1.0),
      });
    }
  }
  for (const s of cutZoomScenes) {
    const z = s.zoom.level;
    const cx = s.zoom.cx ?? 0.5;
    const cy = s.zoom.cy ?? 0.5;
    const cropW = Math.round(W / z) & ~1;
    const cropH = Math.round(H / z) & ~1;
    cameraOverlays.push({
      startTime: s.start / cutSpeed,
      endTime: (s.zoom.endAt ?? s.end) / cutSpeed,
      crop: {
        x: Math.min(Math.max(0, Math.round(cx * W - cropW / 2)), W - cropW),
        y: Math.min(Math.max(0, Math.round(cy * H - cropH / 2)), H - cropH),
        width: cropW,
        height: cropH,
      },
      rampIn: s.zoom.rampIn ?? 1.5,
      rampOut: s.zoom.rampOut ?? 0.5,
    });
  }

  // ─── Attention effects ──────────────────────────────────────────
  let attentionFilterChain = null;
  if (useAttention) {
    try {
      const attnResult = loadAndBuildAttentionFilters(absDir, cutStoryboard, W, H, cutSpeed);
      if (attnResult.filterChain) {
        attentionFilterChain = attnResult.filterChain;
        console.log(`  Attention: ${attnResult.stats.resolved}/${attnResult.stats.total} effects resolved`);
        if (attnResult.warnings?.length > 0) {
          for (const w of attnResult.warnings.slice(0, 3)) console.log(`    ! ${w}`);
        }
      } else if (attnResult.errors?.length > 0) {
        console.log(`  Attention: skipped (${attnResult.errors[0]})`);
      }
    } catch (e) {
      console.log(`  Attention: error (${e.message})`);
    }
  }

  let cmd;
  const canvasOpts = canvasLayout ? { layout: canvasLayout, dim: outputDim } : null;
  if (cameraOverlays.length > 0) {
    cmd = buildSmoothstepCrop(W, H, outputFile, srtForBurn, captionStyle, cameraOverlays, inputVideo, cutSpeed, canvasOpts, attentionFilterChain, cutName);
  } else {
    const filters = [];
    if (cutSpeed > 1) filters.push(`setpts=${(1 / cutSpeed).toFixed(4)}*PTS`);
    if (canvasLayout) {
      filters.push(`scale=${canvasLayout.scaledW}:${canvasLayout.scaledH}:flags=lanczos`);
      filters.push(`pad=${outputDim.w}:${outputDim.h}:${canvasLayout.padX}:${canvasLayout.padY}:color=0x0a0e1a`);
    }
    // Attention effects: AFTER zoom/canvas, BEFORE captions
    if (attentionFilterChain) filters.push(attentionFilterChain);
    if (srtForBurn) {
      const escapedPath = srtForBurn.replace(/\\/g, '\\\\').replace(/:/g, '\\:').replace(/'/g, "\\'");
      filters.push(
        `subtitles='${escapedPath}':force_style='FontSize=${captionStyle.fontSize},FontName=Arial,PrimaryColour=&H00FFFFFF,OutlineColour=&H00000000,BorderStyle=4,BackColour=&H80000000,Outline=0,Shadow=0,MarginV=${captionStyle.marginV},MarginL=${captionStyle.marginL},MarginR=${captionStyle.marginR},Alignment=2,WrapStyle=0'`
      );
    }
    const cmdParts = ['ffmpeg', '-y', '-i', `"${inputVideo}"`];
    if (filters.length > 0) {
      const filterFile = join(absDir, `filter-${cutName}.txt`);
      writeFileSync(filterFile, filters.join(','));
      cmdParts.push('-filter_script:v', `"${filterFile}"`);
    }
    cmdParts.push(
      '-c:v', 'libx264', '-crf', '18', '-preset', 'medium',
      '-pix_fmt', 'yuv420p', '-movflags', '+faststart', '-an',
      `"${outputFile}"`,
    );
    cmd = cmdParts.join(' ');
  }

  try {
    execSync(cmd, { stdio: 'pipe', shell: true, timeout: 300000 });

    const probe = JSON.parse(execSync(
      `ffprobe -v quiet -print_format json -show_format "${outputFile}"`,
      { encoding: 'utf8' }
    ));
    const duration = parseFloat(probe.format.duration).toFixed(1);
    const size = (parseInt(probe.format.size) / 1024 / 1024).toFixed(1);

    const durationTarget = cutStoryboard.meta.duration_target;
    console.log(`  ✓ ${outputFileName}`);
    if (durationTarget) {
      const drift = ((parseFloat(duration) - durationTarget) / durationTarget * 100).toFixed(0);
      const driftLabel = drift > 5 ? ` (${drift > 0 ? '+' : ''}${drift}% vs ${durationTarget}s target)` : ` (target: ${durationTarget}s)`;
      console.log(`    Duration: ${duration}s${driftLabel}`);
    } else {
      console.log(`    Duration: ${duration}s`);
    }
    console.log(`    Size:     ${size} MB`);

    try {
      const thumbFile = join(absDir, `thumbnail${outputSuffix}.png`);
      execSync(`ffmpeg -y -ss 3 -i "${outputFile}" -vframes 1 -q:v 2 "${thumbFile}"`, { stdio: 'pipe' });
      console.log(`    Thumb:    thumbnail${outputSuffix}.png`);
    } catch {}

    // Auto-save to ~/Downloads/VeritySec-Demos/
    mkdirSync(DEMOS_DIR, { recursive: true });
    const scenarioId = cutStoryboard.meta.scenario_id || 'demo';
    const formatSuffix = outputFormat === 'landscape' ? '' : `-${outputFormat}`;
    const demoName = `${scenarioId}${formatSuffix}${outputSuffix}`;

    const destVideo = join(DEMOS_DIR, `${demoName}.mp4`);
    copyFileSync(outputFile, destVideo);
    const thumbSrc = join(absDir, `thumbnail${outputSuffix}.png`);
    if (existsSync(thumbSrc)) copyFileSync(thumbSrc, join(DEMOS_DIR, `${demoName}-thumb.png`));

    // SRT/VTT are NOT copied next to the video — subtitles are burned in,
    // and media players auto-load matching .srt files, causing double captions.
    // Originals remain in the output directory if needed.

    const res = outputDim.w !== videoDim.w || outputDim.h !== videoDim.h
      ? `${outputDim.w}x${outputDim.h}` : `${videoDim.w}x${videoDim.h}`;
    return { name: cutName, file: outputFileName, duration, size, dest: destVideo, resolution: res, durationTarget: cutStoryboard.meta.duration_target };
  } catch (e) {
    console.error(`  ✗ Render failed: ${outputFileName}`);
    const stderr = e.stderr?.toString() || '';
    console.error(stderr.split('\n').slice(-8).join('\n'));
    return { name: cutName, file: outputFileName, error: true };
  }
}

// ─── Render all cuts ───────────────────────────────────────────────
const results = [];
for (const entry of storyboardList) {
  const sb = JSON.parse(readFileSync(entry.path, 'utf8'));
  console.log(`\n── Rendering: ${entry.name} (${sb.scenes.length} scenes, ${sb.meta.speed_factor || speed}x) ──`);
  results.push(renderCut(sb, entry.name));
}

console.log(`\n══ Summary ══`);
for (const r of results) {
  if (r.error) {
    console.log(`  ✗ ${r.name}: failed`);
  } else {
    const targetNote = r.durationTarget ? ` (target ${r.durationTarget}s)` : '';
    console.log(`  ${r.name}: ${r.duration}s${targetNote}, ${r.resolution}, ${r.size} MB → ${r.dest}`);
  }
}
console.log(`  Output:  ${absDir}/`);
