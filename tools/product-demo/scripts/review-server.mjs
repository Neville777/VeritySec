#!/usr/bin/env node
/**
 * VeritySec Video Production Review Server
 *
 * Serves a browser-based review interface for inspecting recording directories.
 *
 * Usage:
 *   node scripts/review-server.mjs output/chat-nmap-scan-2026-12-15T04-59-59/ --port 3456
 */

import { readFileSync, existsSync, readdirSync, statSync, createReadStream } from 'fs';
import { createServer } from 'http';
import { resolve, join, basename, extname } from 'path';
import { exec } from 'child_process';

// --- CLI args ---
const args = process.argv.slice(2);
let recordingDir = null;
let port = 3456;

for (let i = 0; i < args.length; i++) {
  if (args[i] === '--port' && args[i + 1]) {
    port = parseInt(args[i + 1], 10);
    i++;
  } else if (!args[i].startsWith('--')) {
    recordingDir = resolve(args[i]);
  }
}

if (!recordingDir || !existsSync(recordingDir)) {
  console.error('Usage: node scripts/review-server.mjs <recording-directory> [--port 3456]');
  console.error('  The recording directory must exist and contain recording artifacts.');
  process.exit(1);
}

// --- Helpers ---
function readJSON(filepath) {
  if (!existsSync(filepath)) return null;
  return JSON.parse(readFileSync(filepath, 'utf-8'));
}

function getMimeType(filepath) {
  const ext = extname(filepath).toLowerCase();
  const types = {
    '.html': 'text/html',
    '.css': 'text/css',
    '.js': 'application/javascript',
    '.json': 'application/json',
    '.png': 'image/png',
    '.jpg': 'image/jpeg',
    '.jpeg': 'image/jpeg',
    '.gif': 'image/gif',
    '.svg': 'image/svg+xml',
    '.mp4': 'video/mp4',
    '.webm': 'video/webm',
    '.mp3': 'audio/mpeg',
    '.wav': 'audio/wav',
    '.woff': 'font/woff',
    '.woff2': 'font/woff2',
    '.ttf': 'font/ttf',
    '.srt': 'text/plain',
    '.vtt': 'text/vtt',
  };
  return types[ext] || 'application/octet-stream';
}

function sendJSON(res, data, status = 200) {
  const body = JSON.stringify(data);
  res.writeHead(status, {
    'Content-Type': 'application/json',
    'Content-Length': Buffer.byteLength(body),
    'Access-Control-Allow-Origin': '*',
  });
  res.end(body);
}

function send404(res, msg = 'Not found') {
  res.writeHead(404, { 'Content-Type': 'text/plain' });
  res.end(msg);
}

function sendFile(res, filepath, mime) {
  if (!existsSync(filepath)) return send404(res);
  const stat = statSync(filepath);
  res.writeHead(200, {
    'Content-Type': mime,
    'Content-Length': stat.size,
    'Access-Control-Allow-Origin': '*',
  });
  createReadStream(filepath).pipe(res);
}

/** Serve video with HTTP Range support (critical for seeking) */
function sendVideo(req, res, filepath) {
  if (!existsSync(filepath)) return send404(res);
  const stat = statSync(filepath);
  const fileSize = stat.size;
  const mime = getMimeType(filepath);
  const range = req.headers.range;

  if (range) {
    const parts = range.replace(/bytes=/, '').split('-');
    const start = parseInt(parts[0], 10);
    const end = parts[1] ? parseInt(parts[1], 10) : fileSize - 1;
    const chunkSize = end - start + 1;

    res.writeHead(206, {
      'Content-Range': `bytes ${start}-${end}/${fileSize}`,
      'Accept-Ranges': 'bytes',
      'Content-Length': chunkSize,
      'Content-Type': mime,
      'Access-Control-Allow-Origin': '*',
    });
    createReadStream(filepath, { start, end }).pipe(res);
  } else {
    res.writeHead(200, {
      'Content-Length': fileSize,
      'Content-Type': mime,
      'Accept-Ranges': 'bytes',
      'Access-Control-Allow-Origin': '*',
    });
    createReadStream(filepath).pipe(res);
  }
}

// --- Load data ---
const actionLog = readJSON(join(recordingDir, 'action-log.json'));
const scenario = readJSON(join(recordingDir, 'scenario.json'));
const attentionPlan = readJSON(join(recordingDir, 'attention-plan.json'));

// Find storyboards
function getStoryboards() {
  const files = readdirSync(recordingDir).filter(f => f.startsWith('storyboard-') && f.endsWith('.json'));
  return files.map(f => {
    const name = f.replace('storyboard-', '').replace('.json', '');
    return { name, filename: f };
  });
}

// Find final videos
function getVideos() {
  return readdirSync(recordingDir).filter(f =>
    (f.startsWith('final-') || f.startsWith('production-') || f === 'recording.mp4') && f.endsWith('.mp4')
  );
}

// Find screenshots
function getScreenshots() {
  const ssDir = join(recordingDir, 'screenshots');
  if (!existsSync(ssDir)) return [];
  return readdirSync(ssDir).filter(f => f.endsWith('.png') || f.endsWith('.jpg'));
}

// --- HTML UI ---
function buildUI() {
  const dirName = basename(recordingDir);
  const storyboards = getStoryboards();
  const videos = getVideos();
  const screenshots = getScreenshots();

  return `<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Review: ${dirName}</title>
<style>
:root {
  --bg: #0a0e1a;
  --panel: #141922;
  --border: #1e2530;
  --accent: #00d4aa;
  --accent-dim: #00d4aa33;
  --accent-hover: #00f0c0;
  --text: #e0e4e8;
  --text-secondary: #8b929a;
  --text-dim: #5a6270;
  --danger: #ff6b6b;
  --warning: #ffd93d;
  --font: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, Oxygen, Ubuntu, sans-serif;
  --mono: 'SF Mono', 'Fira Code', 'Cascadia Code', Consolas, monospace;
}

* { margin: 0; padding: 0; box-sizing: border-box; }

body {
  background: var(--bg);
  color: var(--text);
  font-family: var(--font);
  font-size: 13px;
  line-height: 1.5;
  overflow: hidden;
  height: 100vh;
}

/* Layout */
#app {
  display: grid;
  grid-template-columns: 1fr 400px;
  grid-template-rows: 1fr auto;
  height: 100vh;
}

/* Video panel */
#video-panel {
  background: var(--panel);
  border-right: 1px solid var(--border);
  display: flex;
  flex-direction: column;
  min-width: 0;
}

#video-header {
  display: flex;
  align-items: center;
  gap: 12px;
  padding: 10px 16px;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}

#video-header h1 {
  font-size: 14px;
  font-weight: 600;
  color: var(--accent);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

#video-header select {
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 4px 8px;
  font-size: 12px;
  cursor: pointer;
}

#video-header select:focus {
  outline: 1px solid var(--accent);
}

#video-wrapper {
  flex: 1;
  display: flex;
  align-items: center;
  justify-content: center;
  background: #000;
  min-height: 0;
  position: relative;
}

#video-wrapper video {
  max-width: 100%;
  max-height: 100%;
  display: block;
}

#no-video-msg {
  color: var(--text-secondary);
  font-size: 14px;
  text-align: center;
  padding: 20px;
}

/* Playback controls */
#controls {
  display: flex;
  align-items: center;
  gap: 10px;
  padding: 8px 16px;
  border-top: 1px solid var(--border);
  flex-shrink: 0;
}

#controls button {
  background: none;
  border: 1px solid var(--border);
  color: var(--text);
  padding: 4px 10px;
  border-radius: 4px;
  cursor: pointer;
  font-size: 12px;
  font-family: var(--font);
  transition: border-color 0.15s;
}

#controls button:hover {
  border-color: var(--accent);
  color: var(--accent);
}

#controls button.active {
  border-color: var(--accent);
  color: var(--accent);
  background: var(--accent-dim);
}

#time-display {
  font-family: var(--mono);
  font-size: 12px;
  color: var(--text-secondary);
  min-width: 110px;
}

#speed-select {
  background: var(--bg);
  color: var(--text);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 3px 6px;
  font-size: 12px;
  cursor: pointer;
}

/* Timeline */
#timeline-panel {
  grid-column: 1 / -1;
  background: var(--panel);
  border-top: 1px solid var(--border);
  padding: 0;
  flex-shrink: 0;
  overflow: hidden;
}

#timeline-header {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 6px 16px;
  font-size: 11px;
  color: var(--text-secondary);
  border-bottom: 1px solid var(--border);
}

#timeline-header .legend-item {
  display: flex;
  align-items: center;
  gap: 4px;
}

#timeline-header .legend-swatch {
  width: 10px;
  height: 10px;
  border-radius: 2px;
}

#timeline-container {
  position: relative;
  height: 60px;
  margin: 8px 16px;
  cursor: pointer;
}

#timeline-scenes {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 32px;
  display: flex;
  gap: 1px;
}

.scene-block {
  height: 100%;
  border-radius: 3px;
  position: relative;
  transition: filter 0.15s;
  overflow: hidden;
}

.scene-block:hover {
  filter: brightness(1.3);
}

.scene-block .scene-label {
  position: absolute;
  bottom: 2px;
  left: 4px;
  font-size: 9px;
  color: rgba(255,255,255,0.8);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
  max-width: calc(100% - 8px);
  pointer-events: none;
}

/* Sub-segments */
.scene-block .sub-segments {
  position: absolute;
  top: 0;
  left: 0;
  right: 0;
  height: 100%;
  display: flex;
}

.sub-segment {
  height: 100%;
  position: relative;
  border-right: 1px solid rgba(0,0,0,0.3);
}

.sub-segment .speed-badge {
  position: absolute;
  top: 1px;
  right: 2px;
  font-size: 8px;
  color: var(--warning);
  font-weight: 600;
  pointer-events: none;
}

/* Attention markers */
#timeline-markers {
  position: absolute;
  top: 34px;
  left: 0;
  right: 0;
  height: 8px;
}

.attention-marker {
  position: absolute;
  top: 0;
  height: 8px;
  background: var(--accent);
  border-radius: 2px;
  opacity: 0.7;
  cursor: pointer;
}

.attention-marker:hover {
  opacity: 1;
}

/* Playhead */
#playhead {
  position: absolute;
  top: 0;
  bottom: 0;
  width: 2px;
  background: var(--accent);
  pointer-events: none;
  z-index: 10;
  transition: left 0.05s linear;
}

#playhead::after {
  content: '';
  position: absolute;
  top: -4px;
  left: -4px;
  width: 10px;
  height: 10px;
  background: var(--accent);
  border-radius: 50%;
}

/* Timeline tooltip */
#timeline-tooltip {
  position: absolute;
  bottom: 100%;
  margin-bottom: 8px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 4px 8px;
  font-size: 11px;
  color: var(--text);
  white-space: nowrap;
  pointer-events: none;
  display: none;
  z-index: 20;
}

/* Inspector panel */
#inspector {
  background: var(--panel);
  display: flex;
  flex-direction: column;
  min-width: 0;
  overflow: hidden;
}

#inspector-tabs {
  display: flex;
  border-bottom: 1px solid var(--border);
  flex-shrink: 0;
}

#inspector-tabs button {
  flex: 1;
  background: none;
  border: none;
  color: var(--text-secondary);
  padding: 10px 8px;
  font-size: 12px;
  font-family: var(--font);
  cursor: pointer;
  border-bottom: 2px solid transparent;
  transition: color 0.15s, border-color 0.15s;
}

#inspector-tabs button:hover {
  color: var(--text);
}

#inspector-tabs button.active {
  color: var(--accent);
  border-bottom-color: var(--accent);
}

#inspector-content {
  flex: 1;
  overflow-y: auto;
  padding: 0;
}

/* Inspector scrollbar */
#inspector-content::-webkit-scrollbar {
  width: 6px;
}
#inspector-content::-webkit-scrollbar-track {
  background: var(--bg);
}
#inspector-content::-webkit-scrollbar-thumb {
  background: var(--border);
  border-radius: 3px;
}

/* Tab content */
.tab-panel { display: none; padding: 12px; }
.tab-panel.active { display: block; }

/* Scene list */
.scene-item {
  display: flex;
  align-items: center;
  gap: 8px;
  padding: 8px 10px;
  border-radius: 4px;
  cursor: pointer;
  border: 1px solid transparent;
  margin-bottom: 4px;
  transition: background 0.15s, border-color 0.15s;
}

.scene-item:hover {
  background: var(--bg);
  border-color: var(--border);
}

.scene-item.current {
  background: var(--accent-dim);
  border-color: var(--accent);
}

.scene-item .scene-num {
  background: var(--bg);
  color: var(--accent);
  width: 24px;
  height: 24px;
  display: flex;
  align-items: center;
  justify-content: center;
  border-radius: 4px;
  font-size: 11px;
  font-weight: 600;
  flex-shrink: 0;
}

.scene-item .scene-info {
  flex: 1;
  min-width: 0;
}

.scene-item .scene-id {
  font-weight: 500;
  font-size: 12px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

.scene-item .scene-time {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-secondary);
}

.scene-item .scene-caption {
  font-size: 11px;
  color: var(--text-dim);
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Event list */
.event-item {
  padding: 6px 10px;
  border-radius: 4px;
  cursor: pointer;
  border-left: 3px solid transparent;
  margin-bottom: 2px;
  transition: background 0.15s;
}

.event-item:hover {
  background: var(--bg);
}

.event-item.current {
  background: var(--accent-dim);
  border-left-color: var(--accent);
}

.event-item .evt-header {
  display: flex;
  align-items: center;
  gap: 6px;
}

.event-item .evt-time {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-secondary);
  min-width: 50px;
}

.event-item .evt-type {
  font-size: 11px;
  font-weight: 500;
  color: var(--accent);
}

.event-item .evt-id {
  font-size: 10px;
  color: var(--text-dim);
  margin-left: auto;
}

.event-item .evt-detail {
  font-size: 11px;
  color: var(--text-dim);
  margin-top: 2px;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* Attention list */
.attention-item {
  padding: 10px;
  border-radius: 4px;
  border: 1px solid var(--border);
  margin-bottom: 8px;
  cursor: pointer;
  transition: border-color 0.15s;
}

.attention-item:hover {
  border-color: var(--accent);
}

.attention-item .attn-header {
  display: flex;
  justify-content: space-between;
  align-items: center;
  margin-bottom: 4px;
}

.attention-item .attn-effect {
  font-weight: 600;
  font-size: 12px;
  text-transform: uppercase;
  color: var(--accent);
}

.attention-item .attn-time {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--text-secondary);
}

.attention-item .attn-callout {
  font-size: 12px;
  color: var(--text);
  margin-bottom: 4px;
}

.attention-item .attn-box {
  font-family: var(--mono);
  font-size: 10px;
  color: var(--text-dim);
}

.attention-item .box-preview {
  width: 100%;
  height: 60px;
  margin-top: 6px;
  position: relative;
  background: var(--bg);
  border-radius: 3px;
  overflow: hidden;
  display: none;
}

.attention-item:hover .box-preview {
  display: block;
}

.box-preview .box-rect {
  position: absolute;
  border: 2px solid var(--accent);
  border-radius: 2px;
}

/* Compression tab */
.comp-scene {
  margin-bottom: 12px;
  padding: 10px;
  border: 1px solid var(--border);
  border-radius: 4px;
}

.comp-scene .comp-header {
  display: flex;
  justify-content: space-between;
  margin-bottom: 6px;
}

.comp-scene .comp-id {
  font-weight: 600;
  font-size: 12px;
}

.comp-scene .comp-ratio {
  font-family: var(--mono);
  font-size: 11px;
  color: var(--accent);
}

.comp-bar-row {
  display: flex;
  align-items: center;
  gap: 6px;
  margin-bottom: 4px;
}

.comp-bar-label {
  font-size: 10px;
  color: var(--text-secondary);
  width: 60px;
  flex-shrink: 0;
}

.comp-bar {
  flex: 1;
  height: 14px;
  background: var(--bg);
  border-radius: 2px;
  overflow: hidden;
}

.comp-bar-fill {
  height: 100%;
  border-radius: 2px;
}

.comp-bar-fill.original { background: var(--text-dim); }
.comp-bar-fill.compressed { background: var(--accent); }

.comp-segments {
  margin-top: 8px;
}

.comp-seg {
  display: flex;
  align-items: center;
  gap: 6px;
  padding: 3px 0;
  font-size: 11px;
}

.comp-seg .seg-state {
  padding: 1px 5px;
  border-radius: 3px;
  font-size: 10px;
  font-weight: 500;
  min-width: 70px;
  text-align: center;
}

.comp-seg .seg-speed {
  font-family: var(--mono);
  font-size: 11px;
  min-width: 32px;
  text-align: right;
}

.comp-seg .seg-label {
  color: var(--text-secondary);
  flex: 1;
  overflow: hidden;
  text-overflow: ellipsis;
  white-space: nowrap;
}

/* State colors */
.state-IDLE { background: #2d2d3d; color: #8b8ba0; }
.state-SETUP { background: #1a2a3d; color: #5b9bd5; }
.state-USER_ACTION { background: #1a3d2d; color: #5bd59b; }
.state-REASONING { background: #3d2d1a; color: #d5a85b; }
.state-AI_RESPONSE { background: #2d1a3d; color: #a85bd5; }
.state-TOOL_INVOCATION { background: #3d1a2d; color: #d55ba8; }
.state-TOOL_EXECUTING { background: #3d3d1a; color: #d5d55b; }
.state-RESULTS { background: #1a3d3d; color: #5bd5d5; }
.state-EVIDENCE { background: #0d2d2d; color: #00d4aa; }

/* Screenshot gallery */
.gallery-grid {
  display: grid;
  grid-template-columns: repeat(auto-fill, minmax(140px, 1fr));
  gap: 8px;
}

.gallery-thumb {
  position: relative;
  border-radius: 4px;
  overflow: hidden;
  border: 1px solid var(--border);
  cursor: pointer;
  transition: border-color 0.15s;
}

.gallery-thumb:hover {
  border-color: var(--accent);
}

.gallery-thumb img {
  width: 100%;
  display: block;
  aspect-ratio: 16/9;
  object-fit: cover;
}

.gallery-thumb .thumb-label {
  position: absolute;
  bottom: 0;
  left: 0;
  right: 0;
  background: rgba(10,14,26,0.85);
  padding: 3px 6px;
  font-size: 10px;
  color: var(--text-secondary);
  white-space: nowrap;
  overflow: hidden;
  text-overflow: ellipsis;
}

/* Lightbox */
#lightbox {
  display: none;
  position: fixed;
  top: 0;
  left: 0;
  right: 0;
  bottom: 0;
  background: rgba(0,0,0,0.9);
  z-index: 100;
  align-items: center;
  justify-content: center;
  cursor: pointer;
}

#lightbox.open {
  display: flex;
}

#lightbox img {
  max-width: 90vw;
  max-height: 90vh;
}

/* Keyboard hint */
#kbd-hint {
  position: fixed;
  bottom: 8px;
  right: 8px;
  background: var(--bg);
  border: 1px solid var(--border);
  border-radius: 4px;
  padding: 4px 8px;
  font-size: 10px;
  color: var(--text-dim);
  z-index: 50;
  opacity: 0.6;
}

#kbd-hint kbd {
  background: var(--panel);
  border: 1px solid var(--border);
  border-radius: 2px;
  padding: 0 3px;
  font-family: var(--mono);
  font-size: 10px;
}
</style>
</head>
<body>

<div id="app">
  <!-- Left: Video -->
  <div id="video-panel">
    <div id="video-header">
      <h1>${dirName}</h1>
      <select id="storyboard-select"></select>
      <select id="video-select"></select>
    </div>
    <div id="video-wrapper">
      <video id="player"></video>
      <div id="no-video-msg" style="display:none">No video file found for this storyboard</div>
    </div>
    <div id="controls">
      <button id="btn-play" title="Space">Play</button>
      <span id="time-display">0:00.0 / 0:00.0</span>
      <select id="speed-select">
        <option value="0.25">0.25x</option>
        <option value="0.5">0.5x</option>
        <option value="1" selected>1x</option>
        <option value="2">2x</option>
        <option value="4">4x</option>
        <option value="8">8x</option>
      </select>
      <span style="flex:1"></span>
      <span id="scene-indicator" style="font-size:11px;color:var(--text-secondary)"></span>
    </div>
  </div>

  <!-- Right: Inspector -->
  <div id="inspector">
    <div id="inspector-tabs">
      <button class="active" data-tab="scenes">Scenes</button>
      <button data-tab="events">Events</button>
      <button data-tab="attention">Attention</button>
      <button data-tab="compression">Compression</button>
      <button data-tab="screenshots">Screenshots</button>
    </div>
    <div id="inspector-content">
      <div id="tab-scenes" class="tab-panel active"></div>
      <div id="tab-events" class="tab-panel"></div>
      <div id="tab-attention" class="tab-panel"></div>
      <div id="tab-compression" class="tab-panel"></div>
      <div id="tab-screenshots" class="tab-panel"></div>
    </div>
  </div>

  <!-- Bottom: Timeline -->
  <div id="timeline-panel">
    <div id="timeline-header">
      <span>Timeline</span>
      <span class="legend-item"><span class="legend-swatch" style="background:#3a7c6e"></span> Normal</span>
      <span class="legend-item"><span class="legend-swatch" style="background:#d5a85b"></span> Compressed</span>
      <span class="legend-item"><span class="legend-swatch" style="background:#00d4aa"></span> Attention</span>
    </div>
    <div id="timeline-container">
      <div id="timeline-scenes"></div>
      <div id="timeline-markers"></div>
      <div id="playhead" style="left:0"></div>
      <div id="timeline-tooltip"></div>
    </div>
  </div>
</div>

<div id="lightbox"><img id="lightbox-img" src=""></div>

<div id="kbd-hint">
  <kbd>Space</kbd> play/pause
  <kbd>&#x2190;/&#x2192;</kbd> seek 5s
  <kbd>Shift+&#x2190;/&#x2192;</kbd> 1 frame
  <kbd>1-9</kbd> scene
  <kbd>Tab</kbd> tab
</div>

<script>
(function() {
  'use strict';

  // --- State ---
  let storyboards = [];
  let currentStoryboard = null;
  let currentStoryboardData = null;
  let attentionData = null;
  let actionLogData = null;
  let screenshotList = [];

  const player = document.getElementById('player');
  const playBtn = document.getElementById('btn-play');
  const timeDisplay = document.getElementById('time-display');
  const speedSelect = document.getElementById('speed-select');
  const storyboardSelect = document.getElementById('storyboard-select');
  const videoSelect = document.getElementById('video-select');
  const sceneIndicator = document.getElementById('scene-indicator');
  const timelineContainer = document.getElementById('timeline-container');
  const timelineScenes = document.getElementById('timeline-scenes');
  const timelineMarkers = document.getElementById('timeline-markers');
  const playhead = document.getElementById('playhead');
  const tooltip = document.getElementById('timeline-tooltip');
  const lightbox = document.getElementById('lightbox');
  const lightboxImg = document.getElementById('lightbox-img');

  // Scene color palette
  const sceneColors = [
    '#2d5a4e', '#4a3d6e', '#5a3d2d', '#2d4a5a', '#5a2d4a',
    '#3d5a2d', '#4a2d2d', '#2d3d5a', '#5a4a2d', '#3d2d5a',
    '#2d5a3d', '#5a2d3d', '#3d5a4a', '#4a5a2d', '#2d4a4a',
    '#4a3d3d',
  ];

  // --- Helpers ---
  function formatTime(s) {
    if (isNaN(s) || s < 0) s = 0;
    const m = Math.floor(s / 60);
    const sec = (s % 60).toFixed(1);
    return m + ':' + (sec < 10 ? '0' : '') + sec;
  }

  async function fetchJSON(url) {
    const r = await fetch(url);
    if (!r.ok) return null;
    return r.json();
  }

  // --- Init ---
  async function init() {
    // Load storyboards list
    storyboards = await fetchJSON('/api/storyboards') || [];
    if (storyboards.length) {
      storyboards.forEach(sb => {
        const opt = document.createElement('option');
        opt.value = sb.name;
        opt.textContent = sb.name.replace(/-/g, ' ');
        storyboardSelect.appendChild(opt);
      });
    }

    // Load videos
    const videos = await fetchJSON('/api/videos') || [];
    videos.forEach(v => {
      const opt = document.createElement('option');
      opt.value = v;
      opt.textContent = v;
      videoSelect.appendChild(opt);
    });

    // Load attention
    attentionData = await fetchJSON('/api/attention');

    // Load action log
    const recording = await fetchJSON('/api/recording');
    if (recording) {
      actionLogData = recording.actions || [];
    }

    // Load screenshots
    screenshotList = await fetchJSON('/api/screenshots') || [];

    // Select initial storyboard & video
    // Try to match storyboard to a video
    if (storyboards.length) {
      await selectStoryboard(storyboards[0].name);
    }
    if (videos.length) {
      // Prefer a final video matching the storyboard
      const matched = videos.find(v => currentStoryboard && v.includes(currentStoryboard));
      videoSelect.value = matched || videos[0];
      loadVideo(videoSelect.value);
    }

    renderScreenshots();
    renderEvents();
    renderAttention();
  }

  async function selectStoryboard(name) {
    currentStoryboard = name;
    storyboardSelect.value = name;
    currentStoryboardData = await fetchJSON('/api/storyboard/' + encodeURIComponent(name));
    renderScenes();
    renderTimeline();
    renderCompression();

    // Try to switch video to match
    const matchVideo = 'final-' + name + '.mp4';
    const opt = Array.from(videoSelect.options).find(o => o.value === matchVideo);
    if (opt) {
      videoSelect.value = matchVideo;
      loadVideo(matchVideo);
    }
  }

  function loadVideo(filename) {
    if (!filename) {
      player.style.display = 'none';
      document.getElementById('no-video-msg').style.display = 'block';
      return;
    }
    player.style.display = 'block';
    document.getElementById('no-video-msg').style.display = 'none';
    player.src = '/video/' + encodeURIComponent(filename);
    player.load();
  }

  // --- Scenes ---
  function renderScenes() {
    const container = document.getElementById('tab-scenes');
    if (!currentStoryboardData || !currentStoryboardData.scenes) {
      container.innerHTML = '<div style="color:var(--text-secondary);padding:16px">No scenes</div>';
      return;
    }
    const scenes = currentStoryboardData.scenes;
    container.innerHTML = scenes.map((s, i) => {
      const hasComp = s.hasCompression ? ' <span style="color:var(--warning);font-size:10px">compressed</span>' : '';
      const hasZoom = s.zoom ? ' <span style="color:#5b9bd5;font-size:10px">zoom ' + s.zoom.level + 'x</span>' : '';
      return '<div class="scene-item" data-index="' + i + '" data-start="' + s.start + '">' +
        '<div class="scene-num">' + (i + 1) + '</div>' +
        '<div class="scene-info">' +
          '<div class="scene-id">' + s.id + hasComp + hasZoom + '</div>' +
          '<div class="scene-time">' + formatTime(s.start) + ' - ' + formatTime(s.end) + '</div>' +
          '<div class="scene-caption">' + (s.caption || '') + '</div>' +
        '</div></div>';
    }).join('');

    container.querySelectorAll('.scene-item').forEach(el => {
      el.addEventListener('click', () => {
        const start = parseFloat(el.dataset.start);
        seekTo(start);
      });
    });
  }

  // --- Events ---
  function renderEvents() {
    const container = document.getElementById('tab-events');
    if (!actionLogData || !actionLogData.length) {
      container.innerHTML = '<div style="color:var(--text-secondary);padding:16px">No events</div>';
      return;
    }
    container.innerHTML = actionLogData.map((evt, i) => {
      const time = parseFloat(evt.time) || 0;
      const id = evt.id || ('evt_' + String(i).padStart(4, '0'));
      const detail = evt.selector || evt.label || evt.action || evt.user || evt.page || evt.scenario || '';
      return '<div class="event-item" data-index="' + i + '" data-time="' + time + '">' +
        '<div class="evt-header">' +
          '<span class="evt-time">' + formatTime(time) + '</span>' +
          '<span class="evt-type">' + (evt.type || '?') + '</span>' +
          '<span class="evt-id">' + id + '</span>' +
        '</div>' +
        (detail ? '<div class="evt-detail">' + detail + '</div>' : '') +
        '</div>';
    }).join('');

    container.querySelectorAll('.event-item').forEach(el => {
      el.addEventListener('click', () => {
        const time = parseFloat(el.dataset.time);
        seekToRaw(time);
      });
    });
  }

  // --- Attention ---
  function renderAttention() {
    const container = document.getElementById('tab-attention');
    const events = attentionData?.attention_plan || [];
    if (!events.length) {
      container.innerHTML = '<div style="color:var(--text-secondary);padding:16px">No attention events</div>';
      return;
    }
    container.innerHTML = events.map((a, i) => {
      const box = a.resolved_box;
      // Scale box to 192x108 preview (1920x1080 / 10)
      const bx = box ? (box.x / 1920 * 100).toFixed(1) : 0;
      const by = box ? (box.y / 1080 * 100).toFixed(1) : 0;
      const bw = box ? (box.width / 1920 * 100).toFixed(1) : 0;
      const bh = box ? (box.height / 1080 * 100).toFixed(1) : 0;
      return '<div class="attention-item" data-time="' + a.time + '">' +
        '<div class="attn-header">' +
          '<span class="attn-effect">' + a.effect + '</span>' +
          '<span class="attn-time">' + formatTime(a.time) + ' (' + a.duration + 's)</span>' +
        '</div>' +
        (a.callout ? '<div class="attn-callout">' + a.callout.text + '</div>' : '') +
        '<div class="attn-box">Scene: ' + a.scene_id + ' | ' +
          (box ? box.x + ',' + box.y + ' ' + box.width + 'x' + box.height : 'no box') +
        '</div>' +
        (box ? '<div class="box-preview"><div class="box-rect" style="left:' + bx + '%;top:' + by + '%;width:' + bw + '%;height:' + bh + '%"></div></div>' : '') +
        '</div>';
    }).join('');

    container.querySelectorAll('.attention-item').forEach(el => {
      el.addEventListener('click', () => {
        const time = parseFloat(el.dataset.time);
        seekToRaw(time);
      });
    });
  }

  // --- Compression ---
  function renderCompression() {
    const container = document.getElementById('tab-compression');
    if (!currentStoryboardData || !currentStoryboardData.scenes) {
      container.innerHTML = '<div style="color:var(--text-secondary);padding:16px">No compression data</div>';
      return;
    }
    const meta = currentStoryboardData.meta || {};
    const scenes = currentStoryboardData.scenes;

    // Overall stats
    const totalOriginal = meta.duration_recorded || 0;
    const totalCompressed = meta.duration_target || 0;
    const speedFactor = meta.speed_factor || 1;

    let html = '<div style="margin-bottom:16px;padding:10px;border:1px solid var(--border);border-radius:4px">' +
      '<div style="font-weight:600;margin-bottom:4px">Overall Compression</div>' +
      '<div style="font-size:11px;color:var(--text-secondary)">' +
        'Recorded: ' + formatTime(totalOriginal) + ' &rarr; Target: ' + formatTime(totalCompressed) +
        ' &nbsp;(' + speedFactor.toFixed(1) + 'x compression)' +
      '</div></div>';

    // Per scene
    scenes.forEach(s => {
      const rawDur = (s.rawEnd || 0) - (s.rawStart || 0);
      const compDur = (s.end || 0) - (s.start || 0);
      const ratio = rawDur > 0 ? (rawDur / compDur).toFixed(1) : '1.0';
      const maxDur = Math.max(rawDur, compDur, 1);

      html += '<div class="comp-scene">' +
        '<div class="comp-header">' +
          '<span class="comp-id">' + s.id + '</span>' +
          '<span class="comp-ratio">' + ratio + 'x</span>' +
        '</div>';

      html += '<div class="comp-bar-row">' +
        '<span class="comp-bar-label">Original</span>' +
        '<div class="comp-bar"><div class="comp-bar-fill original" style="width:' + (rawDur / maxDur * 100) + '%"></div></div>' +
        '<span style="font-family:var(--mono);font-size:10px;color:var(--text-secondary);min-width:40px;text-align:right">' + formatTime(rawDur) + '</span>' +
        '</div>';

      html += '<div class="comp-bar-row">' +
        '<span class="comp-bar-label">Compressed</span>' +
        '<div class="comp-bar"><div class="comp-bar-fill compressed" style="width:' + (compDur / maxDur * 100) + '%"></div></div>' +
        '<span style="font-family:var(--mono);font-size:10px;color:var(--text-secondary);min-width:40px;text-align:right">' + formatTime(compDur) + '</span>' +
        '</div>';

      // Sub-segments
      if (s.subSegments && s.subSegments.length) {
        html += '<div class="comp-segments">';
        s.subSegments.forEach(seg => {
          const stateClass = 'state-' + (seg.state || 'IDLE');
          const speedLabel = seg.speed > 1 ? seg.speed + 'x' : '1x';
          html += '<div class="comp-seg">' +
            '<span class="seg-state ' + stateClass + '">' + (seg.state || '?') + '</span>' +
            '<span class="seg-speed" style="color:' + (seg.speed > 1 ? 'var(--warning)' : 'var(--text-dim)') + '">' + speedLabel + '</span>' +
            '<span class="seg-label">' + (seg.label || '') + '</span>' +
            '</div>';
        });
        html += '</div>';
      }

      html += '</div>';
    });

    container.innerHTML = html;
  }

  // --- Screenshots ---
  function renderScreenshots() {
    const container = document.getElementById('tab-screenshots');
    if (!screenshotList.length) {
      container.innerHTML = '<div style="color:var(--text-secondary);padding:16px">No screenshots</div>';
      return;
    }
    container.innerHTML = '<div class="gallery-grid">' +
      screenshotList.map(name => {
        return '<div class="gallery-thumb" data-name="' + name + '">' +
          '<img src="/api/screenshots/' + encodeURIComponent(name) + '" loading="lazy" alt="' + name + '">' +
          '<div class="thumb-label">' + name + '</div>' +
          '</div>';
      }).join('') +
      '</div>';

    container.querySelectorAll('.gallery-thumb').forEach(el => {
      el.addEventListener('click', () => {
        lightboxImg.src = '/api/screenshots/' + encodeURIComponent(el.dataset.name);
        lightbox.classList.add('open');
      });
    });
  }

  // --- Timeline ---
  function renderTimeline() {
    timelineScenes.innerHTML = '';
    timelineMarkers.innerHTML = '';

    if (!currentStoryboardData || !currentStoryboardData.scenes) return;

    const scenes = currentStoryboardData.scenes;
    const totalDuration = scenes.length ? scenes[scenes.length - 1].end : 1;

    scenes.forEach((s, i) => {
      const duration = s.end - s.start;
      const widthPct = (duration / totalDuration) * 100;
      const color = sceneColors[i % sceneColors.length];

      const block = document.createElement('div');
      block.className = 'scene-block';
      block.style.width = widthPct + '%';
      block.style.background = color;
      block.dataset.index = i;
      block.dataset.start = s.start;
      block.dataset.end = s.end;
      block.title = s.id + ' (' + formatTime(s.start) + ' - ' + formatTime(s.end) + ')';

      // Sub-segments
      if (s.subSegments && s.subSegments.length) {
        const sceneDur = duration;
        const subContainer = document.createElement('div');
        subContainer.className = 'sub-segments';

        s.subSegments.forEach(sub => {
          const subDur = sub.compressedDuration || 0;
          const subPct = (subDur / sceneDur) * 100;
          const subEl = document.createElement('div');
          subEl.className = 'sub-segment';
          subEl.style.width = subPct + '%';

          // Color based on state
          const stateAlpha = sub.speed > 1 ? '0.5' : '0.2';
          const stateColor = getStateColor(sub.state);
          subEl.style.background = stateColor + (sub.speed > 1 ? '88' : '44');

          if (sub.speed > 1) {
            const badge = document.createElement('span');
            badge.className = 'speed-badge';
            badge.textContent = sub.speed + 'x';
            subEl.appendChild(badge);
          }

          subContainer.appendChild(subEl);
        });

        block.appendChild(subContainer);
      }

      // Zoom indicator
      if (s.zoom) {
        block.style.borderTop = '2px solid #5b9bd5';
      }

      const label = document.createElement('span');
      label.className = 'scene-label';
      label.textContent = s.id;
      block.appendChild(label);

      timelineScenes.appendChild(block);
    });

    // Attention markers
    if (attentionData?.attention_plan) {
      attentionData.attention_plan.forEach(a => {
        // Map raw time to compressed time
        const compTime = rawToCompressed(a.time);
        if (compTime === null) return;
        const leftPct = (compTime / totalDuration) * 100;
        const durComp = rawToCompressed(a.time + a.duration);
        const widthPct = durComp !== null ? ((durComp - compTime) / totalDuration) * 100 : 0.5;

        const marker = document.createElement('div');
        marker.className = 'attention-marker';
        marker.style.left = leftPct + '%';
        marker.style.width = Math.max(widthPct, 0.3) + '%';
        marker.title = a.effect + ': ' + (a.callout?.text || a.id);
        marker.dataset.time = compTime;
        marker.addEventListener('click', (e) => {
          e.stopPropagation();
          seekTo(compTime);
        });
        timelineMarkers.appendChild(marker);
      });
    }
  }

  function getStateColor(state) {
    const colors = {
      IDLE: '#4a4a6a',
      SETUP: '#2d5a7a',
      USER_ACTION: '#2d7a4a',
      REASONING: '#7a5a2d',
      AI_RESPONSE: '#5a2d7a',
      TOOL_INVOCATION: '#7a2d5a',
      TOOL_EXECUTING: '#7a7a2d',
      RESULTS: '#2d7a7a',
      EVIDENCE: '#1a5a5a',
    };
    return colors[state] || '#3a3a4a';
  }

  /** Convert raw recording time to compressed storyboard time */
  function rawToCompressed(rawTime) {
    if (!currentStoryboardData?.scenes) return null;
    for (const scene of currentStoryboardData.scenes) {
      if (rawTime >= scene.rawStart && rawTime <= scene.rawEnd) {
        if (scene.subSegments && scene.subSegments.length) {
          let accum = scene.start;
          for (const sub of scene.subSegments) {
            if (rawTime >= sub.rawStart && rawTime <= sub.rawEnd) {
              const frac = (rawTime - sub.rawStart) / (sub.rawEnd - sub.rawStart);
              return accum + frac * sub.compressedDuration;
            }
            accum += sub.compressedDuration;
          }
        }
        // Linear interpolation within scene
        const frac = (rawTime - scene.rawStart) / (scene.rawEnd - scene.rawStart);
        return scene.start + frac * (scene.end - scene.start);
      }
    }
    return null;
  }

  /** Convert compressed time to raw recording time */
  function compressedToRaw(compTime) {
    if (!currentStoryboardData?.scenes) return compTime;
    for (const scene of currentStoryboardData.scenes) {
      if (compTime >= scene.start && compTime <= scene.end) {
        if (scene.subSegments && scene.subSegments.length) {
          let accum = scene.start;
          for (const sub of scene.subSegments) {
            const subEnd = accum + sub.compressedDuration;
            if (compTime >= accum && compTime <= subEnd) {
              const frac = sub.compressedDuration > 0 ? (compTime - accum) / sub.compressedDuration : 0;
              return sub.rawStart + frac * (sub.rawEnd - sub.rawStart);
            }
            accum = subEnd;
          }
        }
        const frac = (scene.end - scene.start) > 0 ? (compTime - scene.start) / (scene.end - scene.start) : 0;
        return scene.rawStart + frac * (scene.rawEnd - scene.rawStart);
      }
    }
    return compTime;
  }

  // --- Playback ---
  function seekTo(compressedTime) {
    if (player.src && !isNaN(player.duration)) {
      player.currentTime = Math.max(0, Math.min(compressedTime, player.duration));
    }
  }

  function seekToRaw(rawTime) {
    const comp = rawToCompressed(rawTime);
    if (comp !== null) {
      seekTo(comp);
    }
  }

  // Play/pause
  playBtn.addEventListener('click', togglePlay);
  function togglePlay() {
    if (!player.src) return;
    if (player.paused) {
      player.play();
    } else {
      player.pause();
    }
  }

  player.addEventListener('play', () => { playBtn.textContent = 'Pause'; });
  player.addEventListener('pause', () => { playBtn.textContent = 'Play'; });

  // Speed
  speedSelect.addEventListener('change', () => {
    player.playbackRate = parseFloat(speedSelect.value);
  });

  // Storyboard change
  storyboardSelect.addEventListener('change', () => {
    selectStoryboard(storyboardSelect.value);
  });

  // Video change
  videoSelect.addEventListener('change', () => {
    loadVideo(videoSelect.value);
  });

  // Time update
  player.addEventListener('timeupdate', onTimeUpdate);
  player.addEventListener('loadedmetadata', onTimeUpdate);

  function onTimeUpdate() {
    const cur = player.currentTime || 0;
    const dur = player.duration || 0;
    timeDisplay.textContent = formatTime(cur) + ' / ' + formatTime(dur);

    // Update playhead
    if (currentStoryboardData?.scenes?.length) {
      const totalDur = currentStoryboardData.scenes[currentStoryboardData.scenes.length - 1].end;
      const pct = totalDur > 0 ? (cur / totalDur) * 100 : 0;
      playhead.style.left = Math.min(pct, 100) + '%';
    } else if (dur > 0) {
      playhead.style.left = (cur / dur * 100) + '%';
    }

    // Highlight current scene
    updateCurrentScene(cur);
    updateCurrentEvent(cur);
  }

  function updateCurrentScene(time) {
    if (!currentStoryboardData?.scenes) return;
    const scenes = currentStoryboardData.scenes;
    let currentIdx = -1;
    for (let i = 0; i < scenes.length; i++) {
      if (time >= scenes[i].start && time < scenes[i].end) {
        currentIdx = i;
        break;
      }
    }

    // Scene indicator
    if (currentIdx >= 0) {
      sceneIndicator.textContent = 'Scene ' + (currentIdx + 1) + ': ' + scenes[currentIdx].id;
    } else {
      sceneIndicator.textContent = '';
    }

    // Highlight scene items
    document.querySelectorAll('#tab-scenes .scene-item').forEach((el, i) => {
      el.classList.toggle('current', i === currentIdx);
    });

    // Auto-scroll scene into view
    if (currentIdx >= 0) {
      const el = document.querySelector('#tab-scenes .scene-item[data-index="' + currentIdx + '"]');
      if (el && document.querySelector('#tab-scenes').classList.contains('active')) {
        el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    }
  }

  function updateCurrentEvent(compTime) {
    if (!actionLogData) return;
    const rawTime = compressedToRaw(compTime);

    let closestIdx = -1;
    let closestDist = Infinity;
    for (let i = 0; i < actionLogData.length; i++) {
      const t = parseFloat(actionLogData[i].time) || 0;
      const dist = Math.abs(t - rawTime);
      if (dist < closestDist && t <= rawTime + 0.5) {
        closestDist = dist;
        closestIdx = i;
      }
    }

    document.querySelectorAll('#tab-events .event-item').forEach((el, i) => {
      el.classList.toggle('current', i === closestIdx);
    });

    // Auto-scroll
    if (closestIdx >= 0) {
      const el = document.querySelector('#tab-events .event-item[data-index="' + closestIdx + '"]');
      if (el && document.querySelector('#tab-events').classList.contains('active')) {
        el.scrollIntoView({ block: 'nearest', behavior: 'smooth' });
      }
    }
  }

  // --- Timeline click ---
  timelineContainer.addEventListener('click', (e) => {
    const rect = timelineContainer.getBoundingClientRect();
    const pct = (e.clientX - rect.left) / rect.width;
    if (currentStoryboardData?.scenes?.length) {
      const totalDur = currentStoryboardData.scenes[currentStoryboardData.scenes.length - 1].end;
      seekTo(pct * totalDur);
    } else if (player.duration) {
      seekTo(pct * player.duration);
    }
  });

  // Timeline hover tooltip
  timelineContainer.addEventListener('mousemove', (e) => {
    const rect = timelineContainer.getBoundingClientRect();
    const pct = (e.clientX - rect.left) / rect.width;
    let time = 0;
    if (currentStoryboardData?.scenes?.length) {
      const totalDur = currentStoryboardData.scenes[currentStoryboardData.scenes.length - 1].end;
      time = pct * totalDur;
    } else if (player.duration) {
      time = pct * player.duration;
    }

    // Find scene at this time
    let sceneLabel = '';
    if (currentStoryboardData?.scenes) {
      for (const s of currentStoryboardData.scenes) {
        if (time >= s.start && time < s.end) {
          sceneLabel = ' - ' + s.id;
          break;
        }
      }
    }

    tooltip.style.display = 'block';
    tooltip.style.left = (e.clientX - rect.left) + 'px';
    tooltip.textContent = formatTime(time) + sceneLabel;
  });

  timelineContainer.addEventListener('mouseleave', () => {
    tooltip.style.display = 'none';
  });

  // --- Tabs ---
  document.querySelectorAll('#inspector-tabs button').forEach(btn => {
    btn.addEventListener('click', () => {
      activateTab(btn.dataset.tab);
    });
  });

  function activateTab(tabName) {
    document.querySelectorAll('#inspector-tabs button').forEach(b => {
      b.classList.toggle('active', b.dataset.tab === tabName);
    });
    document.querySelectorAll('.tab-panel').forEach(p => {
      p.classList.toggle('active', p.id === 'tab-' + tabName);
    });
  }

  const tabOrder = ['scenes', 'events', 'attention', 'compression', 'screenshots'];
  function cycleTab() {
    const current = document.querySelector('#inspector-tabs button.active');
    const idx = tabOrder.indexOf(current?.dataset.tab);
    const next = tabOrder[(idx + 1) % tabOrder.length];
    activateTab(next);
  }

  // --- Lightbox ---
  lightbox.addEventListener('click', () => {
    lightbox.classList.remove('open');
  });

  // --- Keyboard shortcuts ---
  document.addEventListener('keydown', (e) => {
    // Don't capture when in select/input
    if (e.target.tagName === 'SELECT' || e.target.tagName === 'INPUT') return;

    switch (e.key) {
      case ' ':
        e.preventDefault();
        togglePlay();
        break;
      case 'ArrowLeft':
        e.preventDefault();
        if (e.shiftKey) {
          // 1 frame at 25fps
          player.currentTime = Math.max(0, player.currentTime - 1/25);
        } else {
          player.currentTime = Math.max(0, player.currentTime - 5);
        }
        break;
      case 'ArrowRight':
        e.preventDefault();
        if (e.shiftKey) {
          player.currentTime = Math.min(player.duration || 0, player.currentTime + 1/25);
        } else {
          player.currentTime = Math.min(player.duration || 0, player.currentTime + 5);
        }
        break;
      case 'Tab':
        e.preventDefault();
        cycleTab();
        break;
      case 't':
      case 'T':
        // Toggle timeline expansion (not implemented as fixed-size, ignore)
        break;
      case 'Escape':
        lightbox.classList.remove('open');
        break;
      default:
        // 1-9 jump to scene
        if (e.key >= '1' && e.key <= '9') {
          const idx = parseInt(e.key) - 1;
          if (currentStoryboardData?.scenes?.[idx]) {
            seekTo(currentStoryboardData.scenes[idx].start);
          }
        }
    }
  });

  // --- Start ---
  init().catch(err => console.error('Init failed:', err));
})();
</script>
</body>
</html>`;
}

// --- Server ---
const server = createServer((req, res) => {
  const url = new URL(req.url, `http://localhost:${port}`);
  const pathname = url.pathname;

  // CORS
  if (req.method === 'OPTIONS') {
    res.writeHead(204, {
      'Access-Control-Allow-Origin': '*',
      'Access-Control-Allow-Methods': 'GET, OPTIONS',
      'Access-Control-Allow-Headers': 'Range',
    });
    res.end();
    return;
  }

  // Routes
  if (pathname === '/') {
    const html = buildUI();
    res.writeHead(200, {
      'Content-Type': 'text/html; charset=utf-8',
      'Content-Length': Buffer.byteLength(html),
    });
    res.end(html);
    return;
  }

  if (pathname === '/api/recording') {
    sendJSON(res, actionLog || {});
    return;
  }

  if (pathname === '/api/storyboards') {
    sendJSON(res, getStoryboards());
    return;
  }

  if (pathname.startsWith('/api/storyboard/')) {
    const name = decodeURIComponent(pathname.replace('/api/storyboard/', ''));
    const filepath = join(recordingDir, `storyboard-${name}.json`);
    const data = readJSON(filepath);
    if (data) {
      sendJSON(res, data);
    } else {
      send404(res, 'Storyboard not found');
    }
    return;
  }

  if (pathname === '/api/attention') {
    sendJSON(res, attentionPlan || {});
    return;
  }

  if (pathname === '/api/videos') {
    sendJSON(res, getVideos());
    return;
  }

  if (pathname === '/api/screenshots') {
    sendJSON(res, getScreenshots());
    return;
  }

  if (pathname.startsWith('/api/screenshots/')) {
    const name = decodeURIComponent(pathname.replace('/api/screenshots/', ''));
    // Prevent path traversal
    if (name.includes('..') || name.includes('/')) {
      return send404(res);
    }
    const filepath = join(recordingDir, 'screenshots', name);
    sendFile(res, filepath, getMimeType(filepath));
    return;
  }

  if (pathname.startsWith('/video/')) {
    const filename = decodeURIComponent(pathname.replace('/video/', ''));
    // Prevent path traversal
    if (filename.includes('..') || filename.includes('/')) {
      return send404(res);
    }
    const filepath = join(recordingDir, filename);
    sendVideo(req, res, filepath);
    return;
  }

  send404(res);
});

server.listen(port, () => {
  const url = `http://localhost:${port}`;
  console.log(`\n  Review UI: ${url}\n`);
  console.log(`  Recording: ${recordingDir}`);
  console.log(`  Storyboards: ${getStoryboards().map(s => s.name).join(', ') || 'none'}`);
  console.log(`  Videos: ${getVideos().join(', ') || 'none'}`);
  console.log(`  Screenshots: ${getScreenshots().length} files`);
  console.log(`  Attention events: ${attentionPlan?.attention_plan?.length || 0}`);
  console.log(`  Action log entries: ${actionLog?.actions?.length || 0}\n`);

  // Auto-open browser
  const openCmd = process.platform === 'darwin' ? 'open' : 'xdg-open';
  exec(`${openCmd} ${url}`, (err) => {
    if (err) {
      // Silently ignore if xdg-open fails (e.g. no display)
    }
  });
});

server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`Port ${port} is already in use. Use --port to specify a different port.`);
    process.exit(1);
  }
  throw err;
});
