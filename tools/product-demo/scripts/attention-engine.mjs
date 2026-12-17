#!/usr/bin/env node
/**
 * attention-engine.mjs — Visual Attention Toolkit for VeritySec video production
 *
 * Generates and applies editorial attention effects (spotlight, highlight, callout,
 * pointer, magnifier, underline) to rendered videos. Effects are independent overlays
 * on top of the recording — they never modify the source footage.
 *
 * Trust layers (same as creative-director.mjs):
 *   - Every attention event must reference a real evt_XXXX event ID
 *   - Target coordinates come from recorded data (action_box, element-targets), never invented
 *   - Captured text is untrusted — callout text comes from the storyboard, not from recordings
 *
 * Exports:
 *   resolveTargets(attentionPlan, actionLog, elementTargets, viewport)  -> resolved coordinates
 *   buildAttentionFilters(resolvedPlan, videoWidth, videoHeight, speed) -> FFmpeg filter strings
 *   validateAttentionPlan(plan, eventCatalog, videoDuration)            -> validation result
 *   generateAttentionPlan(storyboard, eventCatalog, actionLog)          -> sample attention plan
 *
 * CLI Usage:
 *   node scripts/attention-engine.mjs output/chat-nmap-scan-2026.../ --storyboard storyboard-curiosity-hook.json
 *   node scripts/attention-engine.mjs output/chat-nmap-scan-2026.../ --plan attention-plan.json
 */

import { readFileSync, writeFileSync, existsSync } from 'fs';
import { resolve, basename, join } from 'path';
import { buildEventCatalog, mapScenesToEvents } from './creative-director.mjs';

// ─── 1. Attention Plan Schema ────────────────────────────────────────

/**
 * @typedef {Object} AttentionTarget
 * @property {'action_box'|'dom_element'|'screenshot_region'|'viewport_region'} type
 * @property {string} [selector]       - CSS selector for dom_element
 * @property {string} [element_id]     - Semantic element ID
 * @property {string} [event_ref]      - evt_XXXX ID whose action_box to use
 * @property {{x:number, y:number, width:number, height:number}} [region] - Explicit region (from recorded data only)
 */

/**
 * @typedef {Object} AttentionEvent
 * @property {string} id               - Unique attention event ID (attn_NNN)
 * @property {string} event_ref        - evt_XXXX from the event catalog
 * @property {string} scene_id         - Scene this effect belongs to
 * @property {number} time             - Start time in raw recording seconds
 * @property {number} duration         - Duration in seconds
 * @property {'spotlight'|'highlight'|'callout'|'pointer'|'magnifier'|'underline'} effect
 * @property {AttentionTarget} target
 * @property {Object} config           - Effect-specific configuration
 * @property {{text:string, position:'above'|'below'|'left'|'right'}} [callout]
 * @property {number} priority         - 1 = highest, lower wins conflicts
 */

// ─── 2. Target Resolver ─────────────────────────────────────────────

/**
 * Resolves semantic targets to pixel coordinates using recorded data.
 * REJECTS any target it cannot reliably locate — no invented coordinates.
 */
export function resolveTargets(attentionPlan, actionLog, elementTargets, viewport) {
  const resolved = [];
  const rejected = [];

  // Index action_box events by time for fast lookup
  const actionBoxes = new Map();
  for (const ev of actionLog.actions) {
    if (ev.type === 'action_box' && ev.box) {
      const key = ev.selector || ev.action;
      if (!actionBoxes.has(key)) actionBoxes.set(key, []);
      actionBoxes.get(key).push({
        time: parseFloat(ev.time),
        box: ev.box,
        selector: ev.selector,
        action: ev.action,
      });
    }
  }

  // Index all action_box events by time (for nearest-time lookup)
  const allBoxesByTime = actionLog.actions
    .filter(ev => ev.type === 'action_box' && ev.box)
    .map(ev => ({ time: parseFloat(ev.time), box: ev.box, selector: ev.selector }))
    .sort((a, b) => a.time - b.time);

  // Index element targets by elementId
  const elementMap = new Map();
  if (elementTargets) {
    for (const et of elementTargets) {
      if (et.visible && et.bounds?.width > 0) {
        if (!elementMap.has(et.elementId)) elementMap.set(et.elementId, []);
        elementMap.get(et.elementId).push(et);
      }
    }
  }

  for (const attn of attentionPlan) {
    const result = resolveOneTarget(attn, actionBoxes, allBoxesByTime, elementMap, viewport, actionLog);
    if (result.resolved) {
      resolved.push({ ...attn, resolved_box: result.box, resolve_method: result.method });
    } else {
      rejected.push({ ...attn, reject_reason: result.reason });
    }
  }

  return { resolved, rejected };
}

function resolveOneTarget(attn, actionBoxes, allBoxesByTime, elementMap, viewport, actionLog) {
  const target = attn.target;
  if (!target) return { resolved: false, reason: 'No target specified' };

  // Strategy 1: Use action_box from the referenced event
  if (target.type === 'action_box' || target.event_ref) {
    const refId = target.event_ref || attn.event_ref;
    if (refId) {
      // Find the action_box closest to this event's time
      const eventTime = attn.time;
      const box = findNearestActionBox(allBoxesByTime, eventTime, target.selector, 10.0);
      if (box) {
        return { resolved: true, box: clampBox(box, viewport), method: 'action_box_nearest' };
      }
    }
    // Try by selector
    if (target.selector && actionBoxes.has(target.selector)) {
      const entries = actionBoxes.get(target.selector);
      const nearest = findNearestByTime(entries, attn.time);
      if (nearest && Math.abs(nearest.time - attn.time) < 30) {
        return { resolved: true, box: clampBox(nearest.box, viewport), method: 'action_box_selector' };
      }
    }
  }

  // Strategy 2: Use element-targets.json
  if (target.type === 'dom_element' || target.element_id) {
    const eid = target.element_id;
    if (eid && elementMap.has(eid)) {
      const entries = elementMap.get(eid);
      const nearest = findNearestByTime(entries.map(e => ({ time: e.time, box: e.bounds })), attn.time);
      if (nearest) {
        return { resolved: true, box: clampBox(nearest.box, viewport), method: 'element_target' };
      }
    }
    // Try matching by selector in element targets
    if (target.selector) {
      for (const [, entries] of elementMap) {
        for (const et of entries) {
          if (et.selector === target.selector) {
            return { resolved: true, box: clampBox(et.bounds, viewport), method: 'element_target_selector' };
          }
        }
      }
    }
  }

  // Strategy 3: Use an explicit region from recorded data
  if (target.type === 'viewport_region' && target.region) {
    const r = target.region;
    if (r.x >= 0 && r.y >= 0 && r.width > 0 && r.height > 0 &&
        r.x + r.width <= viewport.width && r.y + r.height <= viewport.height) {
      return { resolved: true, box: r, method: 'explicit_region' };
    }
    return { resolved: false, reason: `Region out of viewport bounds: ${JSON.stringify(r)}` };
  }

  // Strategy 4: Use screenshot_region — find nearest action_box to time
  if (target.type === 'screenshot_region') {
    const box = findNearestActionBox(allBoxesByTime, attn.time, null, 15.0);
    if (box) {
      return { resolved: true, box: clampBox(box, viewport), method: 'screenshot_nearest' };
    }
  }

  // All strategies exhausted
  return { resolved: false, reason: `Cannot resolve target: type=${target.type}, selector=${target.selector}, element_id=${target.element_id}` };
}

function findNearestActionBox(allBoxes, targetTime, preferSelector, maxDelta) {
  let best = null;
  let bestDist = Infinity;

  for (const entry of allBoxes) {
    const dist = Math.abs(entry.time - targetTime);
    if (dist > maxDelta) continue;
    // Prefer matching selector
    if (preferSelector && entry.selector === preferSelector && dist < bestDist + 5) {
      best = entry.box;
      bestDist = dist;
    } else if (!best || dist < bestDist) {
      best = entry.box;
      bestDist = dist;
    }
  }
  return best;
}

function findNearestByTime(entries, targetTime) {
  let best = null;
  let bestDist = Infinity;
  for (const e of entries) {
    const dist = Math.abs(e.time - targetTime);
    if (dist < bestDist) {
      best = e;
      bestDist = dist;
    }
  }
  return best;
}

function clampBox(box, viewport) {
  const x = Math.max(0, Math.min(box.x, viewport.width - 1));
  const y = Math.max(0, Math.min(box.y, viewport.height - 1));
  const w = Math.min(box.width, viewport.width - x);
  const h = Math.min(box.height, viewport.height - y);
  return { x: Math.round(x), y: Math.round(y), width: Math.round(w), height: Math.round(h) };
}

// ─── 3. Validation ──────────────────────────────────────────────────

/**
 * Validates an attention plan against the event catalog.
 * Returns errors (hard failures) and warnings (soft issues).
 */
export function validateAttentionPlan(plan, eventCatalog, videoDuration) {
  const errors = [];
  const warnings = [];
  const seenIds = new Set();

  if (!Array.isArray(plan)) {
    errors.push('Attention plan must be an array');
    return { valid: false, errors, warnings };
  }

  const VALID_EFFECTS = ['spotlight', 'highlight', 'callout', 'pointer', 'magnifier', 'underline'];

  for (const attn of plan) {
    // Unique ID check
    if (!attn.id) {
      errors.push('Attention event missing id');
      continue;
    }
    if (seenIds.has(attn.id)) {
      errors.push(`Duplicate attention event id: ${attn.id}`);
    }
    seenIds.add(attn.id);

    // Event reference check
    if (!attn.event_ref) {
      errors.push(`${attn.id}: missing event_ref`);
    } else if (!eventCatalog.has(attn.event_ref)) {
      errors.push(`${attn.id}: references unknown event "${attn.event_ref}"`);
    }

    // Effect type check
    if (!attn.effect || !VALID_EFFECTS.includes(attn.effect)) {
      errors.push(`${attn.id}: invalid effect "${attn.effect}" (valid: ${VALID_EFFECTS.join(', ')})`);
    }

    // Time bounds check
    if (typeof attn.time !== 'number' || attn.time < 0) {
      errors.push(`${attn.id}: invalid time ${attn.time}`);
    } else if (videoDuration && attn.time > videoDuration) {
      errors.push(`${attn.id}: time ${attn.time}s exceeds video duration ${videoDuration}s`);
    }

    if (typeof attn.duration !== 'number' || attn.duration <= 0) {
      errors.push(`${attn.id}: invalid duration ${attn.duration}`);
    } else if (videoDuration && attn.time + attn.duration > videoDuration + 1) {
      warnings.push(`${attn.id}: extends beyond video end (${attn.time + attn.duration}s > ${videoDuration}s)`);
    }

    // Target presence check
    if (!attn.target) {
      errors.push(`${attn.id}: missing target`);
    }
  }

  // Check for overlapping effects at the same priority
  const sorted = [...plan].filter(a => a.time != null && a.duration != null).sort((a, b) => a.time - b.time);
  for (let i = 0; i < sorted.length; i++) {
    for (let j = i + 1; j < sorted.length; j++) {
      const a = sorted[i];
      const b = sorted[j];
      if (b.time >= a.time + a.duration) break;
      // They overlap
      if (a.priority === b.priority) {
        warnings.push(`Overlapping attention events at same priority: ${a.id} (${a.time}-${a.time + a.duration}s) and ${b.id} (${b.time}-${b.time + b.duration}s)`);
      }
    }
  }

  return { valid: errors.length === 0, errors, warnings };
}

// ─── 4. Attention Choreography ──────────────────────────────────────

/**
 * Resolves conflicts and orders attention events.
 * Lower priority number wins. Same-priority overlaps are shifted.
 */
export function choreographAttention(resolvedPlan) {
  // Sort by priority (ascending), then by time
  const sorted = [...resolvedPlan].sort((a, b) => {
    if ((a.priority || 99) !== (b.priority || 99)) return (a.priority || 99) - (b.priority || 99);
    return a.time - b.time;
  });

  const placed = [];
  const occupiedSlots = [];

  for (const attn of sorted) {
    const start = attn.time;
    const end = attn.time + attn.duration;

    // Check for conflicts with already-placed same-effect events
    const conflict = occupiedSlots.find(s =>
      s.effect === attn.effect && start < s.end && end > s.start
    );

    if (conflict) {
      // Shift this event to after the conflict (or drop if it would be too late)
      const shifted = { ...attn, time: conflict.end + 0.2 };
      if (shifted.time + shifted.duration <= (attn.time + attn.duration + 5)) {
        placed.push(shifted);
        occupiedSlots.push({ start: shifted.time, end: shifted.time + shifted.duration, effect: shifted.effect });
      }
      // else: dropped — too far shifted
    } else {
      placed.push(attn);
      occupiedSlots.push({ start, end, effect: attn.effect });
    }
  }

  return placed;
}

// ─── 5. FFmpeg Filter Builders ──────────────────────────────────────

/**
 * Builds FFmpeg filter expressions for attention effects.
 *
 * These filters are designed to be applied AFTER zoom but BEFORE captions,
 * and they use the -filter_complex syntax with named streams.
 *
 * @param {Array} resolvedPlan - Attention events with resolved_box
 * @param {number} W - Video width (after zoom, before canvas)
 * @param {number} H - Video height (after zoom, before canvas)
 * @param {number} speed - Playback speed factor
 * @param {Object} [opts] - { canvasLayout, outputDim } for vertical format
 * @returns {Object} { filterChain: string, preamble: string }
 */
export function buildAttentionFilters(resolvedPlan, W, H, speed, opts = {}) {
  if (!resolvedPlan || resolvedPlan.length === 0) {
    return { filterChain: '', preamble: '' };
  }

  // Choreograph to resolve conflicts
  const choreo = choreographAttention(resolvedPlan);

  // Build filter expressions for each effect
  const drawFilters = [];

  for (const attn of choreo) {
    const box = attn.resolved_box;
    if (!box) continue;

    // Convert raw recording time to video playback time
    const tStart = attn.time / speed;
    const tEnd = (attn.time + attn.duration) / speed;
    const fadeIn = 0.3;
    const fadeOut = 0.3;

    // Build alpha envelope: smoothstep fade in, hold, smoothstep fade out
    const alphaEnvelope = buildAlphaEnvelope(tStart, tEnd, fadeIn, fadeOut);

    switch (attn.effect) {
      case 'spotlight':
        drawFilters.push(buildSpotlightFilter(box, alphaEnvelope, attn.config || {}, W, H));
        break;
      case 'highlight':
        drawFilters.push(buildHighlightFilter(box, alphaEnvelope, attn.config || {}));
        break;
      case 'callout':
        drawFilters.push(...buildCalloutFilter(box, alphaEnvelope, attn.callout || {}, attn.config || {}, W, H));
        break;
      case 'pointer':
        drawFilters.push(buildPointerFilter(box, alphaEnvelope, attn.config || {}, W, H));
        break;
      case 'magnifier':
        drawFilters.push(buildMagnifierFilter(box, alphaEnvelope, attn.config || {}, W, H));
        break;
      case 'underline':
        drawFilters.push(buildUnderlineFilter(box, alphaEnvelope, attn.config || {}));
        break;
    }
  }

  if (drawFilters.length === 0) {
    return { filterChain: '', preamble: '' };
  }

  return { filterChain: drawFilters.join(','), preamble: '' };
}

/**
 * Builds a smoothstep alpha envelope expression for FFmpeg.
 * Returns an FFmpeg expression string that evaluates to 0..1.
 */
function buildAlphaEnvelope(tStart, tEnd, fadeIn, fadeOut) {
  // FFmpeg expression: smoothstep in * (1 - smoothstep out)
  // Using st()/ld() registers for intermediate values
  const inStart = (tStart).toFixed(3);
  const inEnd = (tStart + fadeIn).toFixed(3);
  const outStart = (tEnd - fadeOut).toFixed(3);
  const outEnd = (tEnd).toFixed(3);

  // Smoothstep: t^2 * (3 - 2t) where t = clamp((time - start) / (end - start))
  const ssIn = `st(8,clip((t-${inStart})/(${inEnd}-${inStart}+0.001),0,1))*ld(8)*ld(8)*(3-2*ld(8))`;
  const ssOut = `st(9,clip((t-${outStart})/(${outEnd}-${outStart}+0.001),0,1))*ld(9)*ld(9)*(3-2*ld(9))`;

  return `(${ssIn})*(1-(${ssOut}))`;
}

// ─── Effect Implementations ─────────────────────────────────────────

/**
 * SPOTLIGHT: Dims surrounding area, leaves target bright.
 * Uses drawbox with fill to create a dimming overlay around the target.
 */
function buildSpotlightFilter(box, alpha, config, W, H) {
  const dimOpacity = config.dim_opacity || 0.6;
  const borderColor = config.border_color || '#00d4aa';
  const borderWidth = config.border_width || 2;
  const pad = config.padding || 8;

  // Parse hex color to RGB
  const { r, g, b } = hexToRgb(borderColor);

  // Target region with padding
  const x = Math.max(0, box.x - pad);
  const y = Math.max(0, box.y - pad);
  const w = Math.min(box.width + 2 * pad, W - x);
  const h = Math.min(box.height + 2 * pad, H - y);

  // Build 4 dark overlays around the target region (top, bottom, left, right)
  // Using drawbox with fill to dim each surrounding area
  const dimAlpha = `${dimOpacity}*(${alpha})`;

  const filters = [
    // Top dark strip
    `drawbox=x=0:y=0:w=${W}:h=${y}:color=black@1.0:t=fill:enable='between(t,0,999)*${dimAlpha}'`,
    // Bottom dark strip
    `drawbox=x=0:y=${y + h}:w=${W}:h=${H - y - h}:color=black@1.0:t=fill:enable='between(t,0,999)*${dimAlpha}'`,
    // Left dark strip (between top and bottom)
    `drawbox=x=0:y=${y}:w=${x}:h=${h}:color=black@1.0:t=fill:enable='between(t,0,999)*${dimAlpha}'`,
    // Right dark strip (between top and bottom)
    `drawbox=x=${x + w}:y=${y}:w=${W - x - w}:h=${h}:color=black@1.0:t=fill:enable='between(t,0,999)*${dimAlpha}'`,
    // Border around target
    `drawbox=x=${x}:y=${y}:w=${w}:h=${h}:color=0x${toHexStr(r, g, b)}@1.0:t=${borderWidth}:enable='${alpha}'`,
  ];

  return filters.join(',');
}

/**
 * HIGHLIGHT: Draws a colored outline around the target element.
 * Animated fade-in/out using the alpha envelope.
 */
function buildHighlightFilter(box, alpha, config) {
  const color = config.border_color || '#00d4aa';
  const thickness = config.border_width || 3;
  const pad = config.padding || 4;

  const { r, g, b } = hexToRgb(color);

  const x = Math.max(0, box.x - pad);
  const y = Math.max(0, box.y - pad);
  const w = box.width + 2 * pad;
  const h = box.height + 2 * pad;

  return `drawbox=x=${x}:y=${y}:w=${w}:h=${h}:color=0x${toHexStr(r, g, b)}@1.0:t=${thickness}:enable='${alpha}'`;
}

/**
 * CALLOUT: Text label positioned near the target with background.
 * Uses drawtext with a box background and an arrow line.
 */
function buildCalloutFilter(box, alpha, callout, config, W, H) {
  const text = (callout.text || '').replace(/'/g, "\\'").replace(/:/g, '\\:').replace(/\\/g, '\\\\');
  if (!text) return [];

  const position = callout.position || 'above';
  const bgColor = config.bg_color || '#1a1a2e';
  const textColor = config.text_color || '#ffffff';
  const fontSize = config.font_size || 20;
  const fontName = config.font || 'Arial';

  const { r: bgR, g: bgG, b: bgB } = hexToRgb(bgColor);
  const { r: txR, g: txG, b: txB } = hexToRgb(textColor);

  // Calculate text position based on callout position
  let textX, textY;
  const textPadding = 12;
  const lineHeight = fontSize + 2 * textPadding;

  switch (position) {
    case 'above':
      textX = Math.max(10, box.x);
      textY = Math.max(10, box.y - lineHeight - 10);
      break;
    case 'below':
      textX = Math.max(10, box.x);
      textY = Math.min(H - lineHeight - 10, box.y + box.height + 10);
      break;
    case 'left':
      textX = Math.max(10, box.x - 300);
      textY = Math.max(10, box.y + box.height / 2 - lineHeight / 2);
      break;
    case 'right':
      textX = Math.min(W - 300, box.x + box.width + 10);
      textY = Math.max(10, box.y + box.height / 2 - lineHeight / 2);
      break;
    default:
      textX = box.x;
      textY = Math.max(10, box.y - lineHeight - 10);
  }

  const filters = [
    `drawtext=text='${text}':fontfile=:fontsize=${fontSize}:fontcolor=0x${toHexStr(txR, txG, txB)}:x=${textX}:y=${textY}:box=1:boxcolor=0x${toHexStr(bgR, bgG, bgB)}@0.85:boxborderw=${textPadding}:enable='${alpha}'`,
  ];

  // Add a small connecting line from callout to target
  const arrowColor = config.arrow_color || '#00d4aa';
  const { r: arR, g: arG, b: arB } = hexToRgb(arrowColor);

  // Draw a thin line connecting label to target using drawbox
  const targetCx = box.x + box.width / 2;
  const targetCy = box.y;
  const lineW = 2;

  if (position === 'above' && textY + lineHeight < box.y) {
    const lineH = box.y - (textY + lineHeight);
    filters.push(
      `drawbox=x=${targetCx - 1}:y=${textY + lineHeight}:w=${lineW}:h=${lineH}:color=0x${toHexStr(arR, arG, arB)}@1.0:t=fill:enable='${alpha}'`
    );
  } else if (position === 'below' && box.y + box.height < textY) {
    const lineH = textY - (box.y + box.height);
    filters.push(
      `drawbox=x=${targetCx - 1}:y=${box.y + box.height}:w=${lineW}:h=${lineH}:color=0x${toHexStr(arR, arG, arB)}@1.0:t=fill:enable='${alpha}'`
    );
  }

  return filters;
}

/**
 * POINTER: Animated arrow/indicator drawing attention to target.
 * Uses drawbox to create a triangular pointer shape.
 * Distinguished from recorded cursor by using a different color and shape.
 */
function buildPointerFilter(box, alpha, config, W, H) {
  const color = config.color || '#ff6b35';
  const size = config.size || 24;
  const { r, g, b } = hexToRgb(color);

  // Position the pointer to the left of the target, pointing right
  const ptrX = Math.max(0, box.x - size - 8);
  const ptrY = box.y + Math.round(box.height / 2) - Math.round(size / 2);

  // Build a pointer using multiple small drawbox elements forming an arrow
  const filters = [];
  // Arrow shaft (horizontal bar)
  filters.push(
    `drawbox=x=${ptrX}:y=${ptrY + Math.round(size / 2) - 2}:w=${size - 6}:h=4:color=0x${toHexStr(r, g, b)}@1.0:t=fill:enable='${alpha}'`
  );
  // Arrow head (3 stacked boxes getting narrower)
  for (let i = 0; i < 4; i++) {
    const hx = ptrX + size - 6 + i * 2;
    const hy = ptrY + i * 2;
    const hh = size - i * 4;
    if (hh > 0) {
      filters.push(
        `drawbox=x=${hx}:y=${hy}:w=3:h=${hh}:color=0x${toHexStr(r, g, b)}@1.0:t=fill:enable='${alpha}'`
      );
    }
  }

  return filters.join(',');
}

/**
 * MAGNIFIER: Crops target region, scales up, overlays in corner.
 * Uses FFmpeg crop -> scale -> overlay filter chain.
 *
 * NOTE: This effect requires filter_complex (multi-stream) rather than
 * a simple filter chain. We generate a simplified version using drawbox
 * to indicate the magnified region, since filter_complex would require
 * restructuring the entire render pipeline. The full magnifier would use:
 *   [0:v]crop=W:H:X:Y,scale=2*W:2*H[mag]; [base][mag]overlay=X:Y[out]
 *
 * For now, we draw a highlighted box around the target and a "zoom" indicator.
 */
function buildMagnifierFilter(box, alpha, config, W, H) {
  const color = config.border_color || '#00d4aa';
  const { r, g, b } = hexToRgb(color);
  const thickness = config.border_width || 3;

  // Draw a dashed-style border by using two boxes (outer + inner gap)
  const outerPad = 2;
  const filters = [
    // Outer glow
    `drawbox=x=${box.x - outerPad}:y=${box.y - outerPad}:w=${box.width + 2 * outerPad}:h=${box.height + 2 * outerPad}:color=0x${toHexStr(r, g, b)}@0.4:t=${thickness + 2}:enable='${alpha}'`,
    // Inner bright border
    `drawbox=x=${box.x}:y=${box.y}:w=${box.width}:h=${box.height}:color=0x${toHexStr(r, g, b)}@1.0:t=${thickness}:enable='${alpha}'`,
    // Corner brackets (top-left)
    `drawbox=x=${box.x}:y=${box.y}:w=12:h=2:color=white@1.0:t=fill:enable='${alpha}'`,
    `drawbox=x=${box.x}:y=${box.y}:w=2:h=12:color=white@1.0:t=fill:enable='${alpha}'`,
    // Corner brackets (top-right)
    `drawbox=x=${box.x + box.width - 12}:y=${box.y}:w=12:h=2:color=white@1.0:t=fill:enable='${alpha}'`,
    `drawbox=x=${box.x + box.width - 2}:y=${box.y}:w=2:h=12:color=white@1.0:t=fill:enable='${alpha}'`,
    // Corner brackets (bottom-left)
    `drawbox=x=${box.x}:y=${box.y + box.height - 2}:w=12:h=2:color=white@1.0:t=fill:enable='${alpha}'`,
    `drawbox=x=${box.x}:y=${box.y + box.height - 12}:w=2:h=12:color=white@1.0:t=fill:enable='${alpha}'`,
    // Corner brackets (bottom-right)
    `drawbox=x=${box.x + box.width - 12}:y=${box.y + box.height - 2}:w=12:h=2:color=white@1.0:t=fill:enable='${alpha}'`,
    `drawbox=x=${box.x + box.width - 2}:y=${box.y + box.height - 12}:w=2:h=12:color=white@1.0:t=fill:enable='${alpha}'`,
    // "Zoom" label above region
    `drawtext=text='DETAIL':fontsize=14:fontcolor=0x${toHexStr(r, g, b)}:x=${box.x + 4}:y=${Math.max(2, box.y - 18)}:enable='${alpha}'`,
  ];

  return filters.join(',');
}

/**
 * UNDERLINE: Thin colored bar under target text.
 */
function buildUnderlineFilter(box, alpha, config) {
  const color = config.color || '#00d4aa';
  const thickness = config.thickness || 3;
  const pad = config.padding || 2;
  const { r, g, b } = hexToRgb(color);

  const x = box.x;
  const y = box.y + box.height + pad;
  const w = box.width;

  return `drawbox=x=${x}:y=${y}:w=${w}:h=${thickness}:color=0x${toHexStr(r, g, b)}@1.0:t=fill:enable='${alpha}'`;
}

// ─── Color Utilities ────────────────────────────────────────────────

function hexToRgb(hex) {
  const clean = hex.replace('#', '');
  return {
    r: parseInt(clean.slice(0, 2), 16),
    g: parseInt(clean.slice(2, 4), 16),
    b: parseInt(clean.slice(4, 6), 16),
  };
}

function toHexStr(r, g, b) {
  return [r, g, b].map(c => c.toString(16).padStart(2, '0')).join('');
}

// ─── 6. Attention Plan Generator ────────────────────────────────────

/**
 * Generates a sample attention plan from a storyboard and event catalog.
 * This creates deterministic plans from recorded data — no AI needed.
 */
export function generateAttentionPlan(storyboard, eventCatalog, actionLog) {
  const plan = [];
  let counter = 0;
  const viewport = actionLog.recording?.viewport || { width: 1920, height: 1080 };

  // Index action_box events by time
  const actionBoxMap = new Map();
  for (const ev of actionLog.actions) {
    if (ev.type === 'action_box' && ev.box) {
      actionBoxMap.set(parseFloat(ev.time), {
        selector: ev.selector,
        action: ev.action,
        box: ev.box,
      });
    }
  }

  // Build scene event mapping
  const sceneEvents = mapScenesToEvents(eventCatalog);

  for (const scene of storyboard.scenes) {
    const sceneEvtIds = sceneEvents.get(scene.id) || [];

    // Find the most interesting event in this scene with an action_box
    let bestEvt = null;
    let bestBox = null;

    for (const evtId of sceneEvtIds) {
      const catalogEntry = eventCatalog.get(evtId);
      if (!catalogEntry) continue;

      // Look for action_box events near this event's time
      const evTime = catalogEntry.time;
      for (const [boxTime, boxData] of actionBoxMap) {
        if (Math.abs(boxTime - evTime) < 5) {
          if (!bestEvt || isPriorityType(catalogEntry.type) > isPriorityType(bestEvt.type)) {
            bestEvt = catalogEntry;
            bestBox = { ...boxData, time: boxTime };
          }
        }
      }
    }

    if (!bestEvt || !bestBox) continue;

    // Determine which effect to use based on scene category
    const effect = chooseEffect(scene, bestEvt);
    counter++;

    const attnEvent = {
      id: `attn_${String(counter).padStart(3, '0')}`,
      event_ref: bestEvt.event_id,
      scene_id: scene.id,
      time: bestEvt.time,
      duration: Math.min(scene.rawEnd - bestEvt.time, 4.0),
      effect,
      target: {
        type: 'action_box',
        selector: bestBox.selector,
        event_ref: bestEvt.event_id,
      },
      config: getDefaultConfig(effect),
      priority: effect === 'spotlight' ? 1 : effect === 'callout' ? 2 : 3,
    };

    // Add callout for high-interest scenes
    if (scene.caption && (effect === 'spotlight' || effect === 'highlight')) {
      attnEvent.callout = {
        text: scene.caption.slice(0, 60),
        position: bestBox.box.y < viewport.height / 2 ? 'below' : 'above',
      };
    }

    plan.push(attnEvent);
  }

  return plan;
}

function isPriorityType(type) {
  const priorities = {
    click: 3, typeText: 4, type: 4, action_box: 2,
    waitForText: 1, eval: 0, screenshot: 0, scene_start: 0,
  };
  return priorities[type] || 0;
}

function chooseEffect(scene, evt) {
  if (scene.id.includes('reasoning') || scene.id.includes('escalation')) return 'spotlight';
  if (scene.id.includes('type-prompt') || scene.id.includes('send-message')) return 'highlight';
  if (scene.id.includes('scroll-to-results') || scene.id.includes('table')) return 'spotlight';
  if (scene.id.includes('environment') || scene.id.includes('worklog')) return 'magnifier';
  if (scene.id.includes('wait-for-scan')) return 'underline';
  if (evt.type === 'click') return 'highlight';
  if (evt.type === 'typeText') return 'highlight';
  return 'highlight';
}

function getDefaultConfig(effect) {
  switch (effect) {
    case 'spotlight':
      return { dim_opacity: 0.55, border_color: '#00d4aa', border_width: 2, padding: 10 };
    case 'highlight':
      return { border_color: '#00d4aa', border_width: 3, padding: 6 };
    case 'callout':
      return { bg_color: '#1a1a2e', text_color: '#ffffff', font_size: 18, arrow_color: '#00d4aa' };
    case 'pointer':
      return { color: '#ff6b35', size: 20 };
    case 'magnifier':
      return { border_color: '#00d4aa', border_width: 3 };
    case 'underline':
      return { color: '#00d4aa', thickness: 3, padding: 2 };
    default:
      return {};
  }
}

// ─── 7. Integration Helper ──────────────────────────────────────────

/**
 * Loads an attention plan from a storyboard directory and generates filters.
 * This is the main entry point for render-video.mjs integration.
 *
 * @param {string} absDir - Recording directory
 * @param {Object} storyboard - Loaded storyboard
 * @param {number} W - Video width
 * @param {number} H - Video height
 * @param {number} speed - Playback speed
 * @returns {Object} { filterChain, stats, errors }
 */
export function loadAndBuildAttentionFilters(absDir, storyboard, W, H, speed) {
  const actionLog = JSON.parse(readFileSync(join(absDir, 'action-log.json'), 'utf8'));
  const viewport = actionLog.recording?.viewport || { width: W, height: H };
  const videoDuration = actionLog.recording?.duration_seconds || 0;

  // Load element targets if available
  const elemPath = join(absDir, 'element-targets.json');
  const elementTargets = existsSync(elemPath) ? JSON.parse(readFileSync(elemPath, 'utf8')) : null;

  // Check for an existing attention plan
  const planPath = join(absDir, 'attention-plan.json');
  let attentionPlan;

  if (existsSync(planPath)) {
    attentionPlan = JSON.parse(readFileSync(planPath, 'utf8'));
    if (attentionPlan.attention_plan) attentionPlan = attentionPlan.attention_plan;
  } else {
    // Generate a plan from the storyboard
    const eventCatalog = buildEventCatalog(actionLog);
    attentionPlan = generateAttentionPlan(storyboard, eventCatalog, actionLog);
  }

  if (!attentionPlan || attentionPlan.length === 0) {
    return { filterChain: '', stats: { total: 0, resolved: 0, rejected: 0 }, errors: [] };
  }

  // Validate
  const eventCatalog = buildEventCatalog(actionLog);
  const validation = validateAttentionPlan(attentionPlan, eventCatalog, videoDuration);
  if (!validation.valid) {
    return {
      filterChain: '',
      stats: { total: attentionPlan.length, resolved: 0, rejected: attentionPlan.length },
      errors: validation.errors,
    };
  }

  // Resolve targets
  const { resolved, rejected } = resolveTargets(attentionPlan, actionLog, elementTargets, viewport);

  // For segmented storyboards, convert raw recording times to video times.
  // When a scene has subSegments with variable speeds, we walk each sub-segment
  // to accumulate the correct compressed offset instead of linear interpolation.
  const isSegmented = storyboard.meta?.segmented === true;
  let mappedResolved = resolved;

  function mapRawToVideoTime(rawTime, scene) {
    if (!scene.subSegments || scene.subSegments.length === 0) {
      const rawRange = scene.rawEnd - scene.rawStart;
      const videoRange = scene.end - scene.start;
      const fraction = rawRange > 0 ? Math.min(1, Math.max(0, (rawTime - scene.rawStart) / rawRange)) : 0;
      return scene.start + fraction * videoRange;
    }
    const totalCompressed = scene.subSegments.reduce((s, ss) => s + ss.compressedDuration, 0);
    const videoRange = scene.end - scene.start;
    const scaleFactor = totalCompressed > 0 ? videoRange / totalCompressed : 1;
    let videoOffset = 0;
    for (const ss of scene.subSegments) {
      if (rawTime <= ss.rawStart) break;
      if (rawTime >= ss.rawEnd) {
        videoOffset += ss.compressedDuration * scaleFactor;
        continue;
      }
      const rawFrac = (rawTime - ss.rawStart) / Math.max(0.001, ss.rawEnd - ss.rawStart);
      videoOffset += rawFrac * ss.compressedDuration * scaleFactor;
      break;
    }
    return scene.start + Math.min(videoOffset, videoRange);
  }

  if (isSegmented && storyboard.scenes) {
    mappedResolved = resolved.map(attn => {
      const rawTime = attn.time;
      const scene = storyboard.scenes.find(s =>
        s.rawStart !== undefined && s.rawEnd !== undefined &&
        rawTime >= s.rawStart - 1 && rawTime <= s.rawEnd + 1
      ) || storyboard.scenes.find(s => s.id === attn.scene_id && s.rawStart !== undefined);

      if (!scene) return null;

      const videoTime = mapRawToVideoTime(rawTime, scene);
      const rawEndTime = rawTime + attn.duration;
      const videoEndTime = mapRawToVideoTime(Math.min(rawEndTime, scene.rawEnd), scene);
      const videoDur = Math.max(0.5, videoEndTime - videoTime);
      return { ...attn, time: videoTime, duration: videoDur, _rawTime: rawTime };
    }).filter(Boolean);
  }

  // Build filters — speed=1 for segmented (already time-mapped), or the original speed
  const effectiveSpeed = isSegmented ? 1 : speed;
  const { filterChain } = buildAttentionFilters(mappedResolved, W, H, effectiveSpeed);

  return {
    filterChain,
    stats: { total: attentionPlan.length, resolved: mappedResolved.length, rejected: rejected.length + (resolved.length - mappedResolved.length) },
    errors: validation.errors,
    warnings: [...(validation.warnings || []), ...rejected.map(r => `Rejected ${r.id}: ${r.reject_reason}`)],
    plan: mappedResolved,
  };
}

// ─── CLI ─────────────────────────────────────────────────────────────

const args = process.argv.slice(2);
const isMain = args.length > 0 && !args[0].startsWith('--') || args.includes('--help');

if (isMain || (typeof process !== 'undefined' && process.argv[1]?.endsWith('attention-engine.mjs') && args.length > 0)) {
  const recordingDir = args.find(a => !a.startsWith('--'));

  function getOpt(name, fallback) {
    const idx = args.indexOf(`--${name}`);
    if (idx >= 0 && idx + 1 < args.length && !args[idx + 1].startsWith('--')) return args[idx + 1];
    return fallback;
  }

  if (!recordingDir || !existsSync(recordingDir) || args.includes('--help')) {
    console.log('Usage: node scripts/attention-engine.mjs <recording-dir> [--storyboard <file>] [--plan <file>]');
    console.log('');
    console.log('Options:');
    console.log('  --storyboard <file>  Storyboard JSON to generate attention plan from');
    console.log('  --plan <file>        Pre-made attention plan JSON');
    console.log('  --generate-only      Generate plan but do not build filters');
    console.log('  --dry-run            Validate and resolve but do not write files');
    process.exit(recordingDir ? 0 : 1);
  }

  const absDir = resolve(recordingDir);
  const actionLog = JSON.parse(readFileSync(join(absDir, 'action-log.json'), 'utf8'));
  const viewport = actionLog.recording?.viewport || { width: 1920, height: 1080 };
  const videoDuration = actionLog.recording?.duration_seconds || 0;

  console.log(`\n== Attention Engine ==`);
  console.log(`Recording: ${basename(absDir)}`);
  console.log(`Duration:  ${videoDuration.toFixed(1)}s`);
  console.log(`Viewport:  ${viewport.width}x${viewport.height}`);

  // Load element targets
  const elemPath = join(absDir, 'element-targets.json');
  const elementTargets = existsSync(elemPath) ? JSON.parse(readFileSync(elemPath, 'utf8')) : null;
  console.log(`Elements:  ${elementTargets ? elementTargets.length + ' captures' : 'none'}`);

  // Build event catalog
  const eventCatalog = buildEventCatalog(actionLog);
  console.log(`Events:    ${eventCatalog.size} cataloged`);

  // Load or generate attention plan
  let attentionPlan;
  const planOpt = getOpt('plan', null);
  const storyboardOpt = getOpt('storyboard', null);

  if (planOpt) {
    const planPath = resolve(absDir, planOpt);
    const raw = JSON.parse(readFileSync(planPath, 'utf8'));
    attentionPlan = raw.attention_plan || raw;
    console.log(`\nLoaded attention plan: ${attentionPlan.length} events`);
  } else {
    // Load storyboard to generate plan
    let storyboard;
    if (storyboardOpt) {
      storyboard = JSON.parse(readFileSync(resolve(absDir, storyboardOpt), 'utf8'));
    } else {
      // Find first storyboard
      const files = ['storyboard-curiosity-hook.json', 'storyboard-conversation.json', 'storyboard.json'];
      for (const f of files) {
        if (existsSync(join(absDir, f))) {
          storyboard = JSON.parse(readFileSync(join(absDir, f), 'utf8'));
          break;
        }
      }
    }

    if (!storyboard) {
      console.error('No storyboard found. Use --storyboard or --plan.');
      process.exit(1);
    }

    console.log(`\nGenerating attention plan from storyboard (${storyboard.scenes.length} scenes)...`);
    attentionPlan = generateAttentionPlan(storyboard, eventCatalog, actionLog);
    console.log(`Generated ${attentionPlan.length} attention events`);
  }

  // Validate
  console.log(`\n-- Validation --`);
  const validation = validateAttentionPlan(attentionPlan, eventCatalog, videoDuration);
  if (validation.errors.length > 0) {
    console.log(`  Errors:`);
    for (const e of validation.errors) console.log(`    x ${e}`);
  }
  if (validation.warnings.length > 0) {
    console.log(`  Warnings:`);
    for (const w of validation.warnings) console.log(`    ! ${w}`);
  }
  if (validation.valid) {
    console.log(`  OK: ${attentionPlan.length} events validated`);
  } else {
    console.error(`  FAIL: validation failed`);
    process.exit(1);
  }

  // Resolve targets
  console.log(`\n-- Target Resolution --`);
  const { resolved, rejected } = resolveTargets(attentionPlan, actionLog, elementTargets, viewport);
  console.log(`  Resolved: ${resolved.length}/${attentionPlan.length}`);
  if (rejected.length > 0) {
    console.log(`  Rejected:`);
    for (const r of rejected) console.log(`    x ${r.id}: ${r.reject_reason}`);
  }

  for (const r of resolved) {
    const box = r.resolved_box;
    console.log(`  ${r.id} [${r.effect}] -> ${box.x},${box.y} ${box.width}x${box.height} (${r.resolve_method})`);
  }

  // Choreography
  console.log(`\n-- Choreography --`);
  const choreo = choreographAttention(resolved);
  for (const c of choreo) {
    const endT = c.time + c.duration;
    console.log(`  ${c.time.toFixed(1)}s-${endT.toFixed(1)}s  ${c.effect.padEnd(12)} ${c.id} (p${c.priority})`);
  }

  if (args.includes('--generate-only')) {
    // Write the plan
    const planOut = join(absDir, 'attention-plan.json');
    writeFileSync(planOut, JSON.stringify({ attention_plan: attentionPlan }, null, 2));
    console.log(`\nWrote: ${planOut}`);
    process.exit(0);
  }

  // Build filters
  console.log(`\n-- FFmpeg Filters --`);
  const speed = 1; // Filters are in raw recording time; speed is applied at render time
  const { filterChain } = buildAttentionFilters(resolved, viewport.width, viewport.height, speed);

  if (filterChain) {
    console.log(`  Filter chain (${filterChain.length} chars):`);
    // Print first 500 chars
    const preview = filterChain.slice(0, 500);
    console.log(`  ${preview}${filterChain.length > 500 ? '...' : ''}`);
  } else {
    console.log('  No filters generated (no resolved targets)');
  }

  if (!args.includes('--dry-run')) {
    // Write outputs
    const planOut = join(absDir, 'attention-plan.json');
    writeFileSync(planOut, JSON.stringify({
      attention_plan: resolved,
      rejected,
      stats: { total: attentionPlan.length, resolved: resolved.length, rejected: rejected.length },
    }, null, 2));
    console.log(`\nWrote: attention-plan.json`);

    if (filterChain) {
      const filterOut = join(absDir, 'attention-filters.txt');
      writeFileSync(filterOut, filterChain);
      console.log(`Wrote: attention-filters.txt`);
    }
  }

  console.log(`\nNext: node scripts/render-video.mjs ${absDir}/ --storyboard storyboard-curiosity-hook.json --attention`);
}
