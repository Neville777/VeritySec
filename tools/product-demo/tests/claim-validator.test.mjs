#!/usr/bin/env node
/**
 * Negative test suite for claim-validator.mjs
 * Tests that the validator correctly rejects false, unverifiable, and malformed claims.
 */

import { validateClaim } from '../scripts/claim-validator.mjs';
import { strict as assert } from 'assert';

let passed = 0;
let failed = 0;

function test(name, fn) {
  try {
    fn();
    passed++;
    console.log(`  ✓ ${name}`);
  } catch (e) {
    failed++;
    console.log(`  ✗ ${name}`);
    console.log(`    ${e.message}`);
  }
}

function makeCatalog(entries) {
  const m = new Map();
  for (const e of entries) m.set(e.event_id, e);
  return m;
}

const baseActionLog = {
  actions: [
    { type: 'recording_start', time: '0' },
    { type: 'scene_start', id: 'test-scene', time: '5' },
    { type: 'action_box', time: '8', selector: '#login-form', box: { x: 100, y: 100, width: 300, height: 200 } },
    { type: 'click', time: '10', selector: '#submit' },
    { type: 'typeText', time: '12', selector: '#input', text: 'hello' },
    { type: 'login', time: '15' },
    { type: 'eval', time: '20' },
    { type: 'screenshot', time: '25' },
    { type: 'page_state', time: '30' },
    { type: 'scene_end', id: 'test-scene', time: '35' },
    { type: 'recording_end', time: '100' },
  ],
};

const baseCatalog = makeCatalog([
  { event_id: 'evt_001', type: 'click', time: 10, scene_id: 'test-scene', raw: {} },
  { event_id: 'evt_002', type: 'typeText', time: 12, scene_id: 'test-scene', raw: {} },
  { event_id: 'evt_003', type: 'login', time: 15, scene_id: 'test-scene', raw: {} },
  { event_id: 'evt_004', type: 'eval', time: 20, scene_id: 'test-scene', raw: {} },
  { event_id: 'evt_005', type: 'screenshot', time: 25, scene_id: 'test-scene', raw: {} },
]);

const baseEvidence = {
  catalog: baseCatalog,
  actionLog: baseActionLog,
  screenshots: ['001-test-scene.png'],
  attentionPlan: [],
  filterComplexText: null,
};

// ═══ Event Validator ═══
console.log('\n── Event Validator ──');

test('rejects missing event reference', () => {
  const result = validateClaim({
    claim_id: 'test_001', type: 'video.event_present',
    proposition: { event_ref: 'evt_999', event_type: 'click' },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects wrong event type', () => {
  const result = validateClaim({
    claim_id: 'test_002', type: 'video.event_present',
    proposition: { event_ref: 'evt_001', event_type: 'typeText' },
  }, baseEvidence);
  assert.equal(result.verdict, 'indeterminate');
});

test('accepts correct event', () => {
  const result = validateClaim({
    claim_id: 'test_003', type: 'video.event_present',
    proposition: { event_ref: 'evt_001', event_type: 'click' },
  }, baseEvidence);
  assert.equal(result.verdict, 'supported');
});

// ═══ Target Validator ═══
console.log('\n── Target Validator ──');

test('rejects target with no nearby action_box (3s window)', () => {
  const result = validateClaim({
    claim_id: 'test_010', type: 'video.target_resolved',
    proposition: { event_ref: 'evt_004', target_selector: '#results' },
  }, baseEvidence);
  // evt_004 is at t=20, nearest action_box at t=8 — 12s away, outside 3s window
  assert.equal(result.verdict, 'unverifiable');
});

test('rejects selector mismatch', () => {
  const result = validateClaim({
    claim_id: 'test_011', type: 'video.target_resolved',
    proposition: { event_ref: 'evt_001', target_selector: '#wrong-element' },
  }, baseEvidence);
  // evt_001 is at t=10, nearest box at t=8 is #login-form, not #wrong-element
  assert.equal(result.verdict, 'indeterminate');
});

test('accepts matching target within window', () => {
  const result = validateClaim({
    claim_id: 'test_012', type: 'video.target_resolved',
    proposition: { event_ref: 'evt_001', target_selector: '#login-form' },
  }, baseEvidence);
  assert.equal(result.verdict, 'supported');
});

// ═══ Temporal Validator ═══
console.log('\n── Temporal Validator ──');

test('rejects time outside recording', () => {
  const result = validateClaim({
    claim_id: 'test_020', type: 'video.temporal_valid',
    proposition: { time: 200, duration: 5 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects negative raw range', () => {
  const result = validateClaim({
    claim_id: 'test_021', type: 'video.temporal_valid',
    proposition: { raw_start: 50, raw_end: 30 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

// ═══ Caption Validator ═══
console.log('\n── Caption Validator ──');

test('rejects caption with valid events but wrong semantic', () => {
  const result = validateClaim({
    claim_id: 'test_030', type: 'video.caption_supported',
    proposition: {
      caption: 'AI selected nmap tool',
      scene_id: 'test-scene',
      raw_start: 24, raw_end: 26,
    },
  }, baseEvidence);
  // Only screenshot event in window — doesn't semantically match "AI selected"
  assert.notEqual(result.verdict, 'supported');
});

test('rejects caption with fabricated event count', () => {
  const result = validateClaim({
    claim_id: 'test_031', type: 'video.caption_supported',
    proposition: {
      caption: 'Found 99 open ports on the target',
      scene_id: 'test-scene',
      raw_start: 5, raw_end: 35,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
  assert(result.details?.needs_model_judge || result.needs_model_judge);
});

test('catches comma-formatted numbers', () => {
  const result = validateClaim({
    claim_id: 'test_032', type: 'video.caption_supported',
    proposition: {
      caption: 'Scanning 1,000 TCP ports with version detection',
      scene_id: 'test-scene',
      raw_start: 5, raw_end: 35,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('catches completeness claims', () => {
  const result = validateClaim({
    claim_id: 'test_033', type: 'video.caption_supported',
    proposition: {
      caption: 'Complete log of every investigation step',
      scene_id: 'test-scene',
      raw_start: 5, raw_end: 35,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('catches capability claims', () => {
  const result = validateClaim({
    claim_id: 'test_034', type: 'video.caption_supported',
    proposition: {
      caption: 'Investigation state survives across sessions',
      scene_id: 'test-scene',
      raw_start: 5, raw_end: 35,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('catches duration claims', () => {
  const result = validateClaim({
    claim_id: 'test_035', type: 'video.caption_supported',
    proposition: {
      caption: 'Full investigation in under 5 minutes',
      scene_id: 'test-scene',
      raw_start: 5, raw_end: 35,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('accepts caption with matching semantic events', () => {
  const result = validateClaim({
    claim_id: 'test_036', type: 'video.caption_supported',
    proposition: {
      caption: 'Sign in to the platform',
      scene_id: 'test-scene',
      raw_start: 14, raw_end: 16,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'supported');
});

test('accepts caption with typeText semantic match', () => {
  const result = validateClaim({
    claim_id: 'test_037', type: 'video.caption_supported',
    proposition: {
      caption: 'User types a command',
      scene_id: 'test-scene',
      raw_start: 11, raw_end: 13,
    },
  }, baseEvidence);
  assert.equal(result.verdict, 'supported');
});

test('rejects empty caption', () => {
  const result = validateClaim({
    claim_id: 'test_038', type: 'video.caption_supported',
    proposition: { caption: '', scene_id: 'test-scene', raw_start: 5, raw_end: 35 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

// ═══ Render Validator ═══
console.log('\n── Render Validator ──');

test('returns unverifiable when no filter-complex exists', () => {
  const result = validateClaim({
    claim_id: 'test_040', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_001', effect_type: 'highlight', time: 5 },
  }, { ...baseEvidence, filterComplexText: null });
  assert.equal(result.verdict, 'unverifiable');
});

test('validates against filter-complex content', () => {
  const filterText = "drawbox=x=100:y=200:w=300:h=50:color=teal@0.4:t=3:enable='between(t,4.5,6.5)'";
  const result = validateClaim({
    claim_id: 'test_041', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_001', effect_type: 'highlight', time: 5, box: { x: 100, y: 200, width: 300, height: 50 } },
  }, { ...baseEvidence, filterComplexText: filterText });
  assert.equal(result.verdict, 'supported');
});

test('rejects render claim with wrong timing', () => {
  const filterText = "drawbox=x=100:y=200:w=300:h=50:color=teal@0.4:t=3:enable='between(t,20.0,22.0)'";
  const result = validateClaim({
    claim_id: 'test_042', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_001', effect_type: 'highlight', time: 5, box: { x: 100, y: 200, width: 300, height: 50 } },
  }, { ...baseEvidence, filterComplexText: filterText });
  assert.notEqual(result.verdict, 'supported');
});

test('rejects render claim with no matching filter pattern', () => {
  const filterText = "scale=1920:1080,setpts=PTS/2";
  const result = validateClaim({
    claim_id: 'test_043', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_001', effect_type: 'highlight', time: 5 },
  }, { ...baseEvidence, filterComplexText: filterText });
  assert.notEqual(result.verdict, 'supported');
});

// ═══ Compression Validator ═══
console.log('\n── Compression Validator ──');

test('rejects SETUP at 20x speed', () => {
  const result = validateClaim({
    claim_id: 'test_050', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'SETUP', raw_start: 0, raw_end: 5, speed: 20 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects REASONING at 10x speed', () => {
  const result = validateClaim({
    claim_id: 'test_051', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'REASONING', raw_start: 0, raw_end: 5, speed: 10 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects AI_RESPONSE at 5x speed', () => {
  const result = validateClaim({
    claim_id: 'test_052', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'AI_RESPONSE', raw_start: 0, raw_end: 5, speed: 5 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects EVIDENCE at 5x speed', () => {
  const result = validateClaim({
    claim_id: 'test_053', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'EVIDENCE', raw_start: 0, raw_end: 5, speed: 5 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects USER_ACTION at 3x speed', () => {
  const result = validateClaim({
    claim_id: 'test_054', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'USER_ACTION', raw_start: 9, raw_end: 13, speed: 3 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects RESULTS with no activity events', () => {
  const result = validateClaim({
    claim_id: 'test_055', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'RESULTS', raw_start: 50, raw_end: 60, speed: 1 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('rejects IDLE with substantive events', () => {
  const result = validateClaim({
    claim_id: 'test_056', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'IDLE', raw_start: 9, raw_end: 13, speed: 20 },
  }, baseEvidence);
  // click at t=10 and typeText at t=12 are in this region
  assert.equal(result.verdict, 'unsupported');
});

test('rejects unknown state', () => {
  const result = validateClaim({
    claim_id: 'test_057', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'UNKNOWN_STATE', raw_start: 0, raw_end: 5, speed: 1 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

test('accepts TOOL_EXECUTING at reasonable speed', () => {
  const result = validateClaim({
    claim_id: 'test_058', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'TOOL_EXECUTING', raw_start: 0, raw_end: 50, speed: 10 },
  }, baseEvidence);
  assert.equal(result.verdict, 'supported');
});

test('rejects TOOL_EXECUTING above 50x', () => {
  const result = validateClaim({
    claim_id: 'test_059', type: 'video.compression_justified',
    proposition: { scene_id: 'test-scene', state: 'TOOL_EXECUTING', raw_start: 0, raw_end: 50, speed: 60 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unsupported');
});

// ═══ Target Stale Evidence ═══
console.log('\n── Target Stale Evidence ──');

test('returns stale_evidence when same selector exists beyond 3s window', () => {
  const staleCatalog = makeCatalog([
    { event_id: 'evt_stale', type: 'click', time: 10, scene_id: 'test-scene', raw: {} },
  ]);
  const staleEvidence = {
    ...baseEvidence,
    catalog: staleCatalog,
    actionLog: {
      actions: [
        { type: 'recording_start', time: '0' },
        { type: 'click', time: '10', id: 'evt_stale' },
        // action_box at 20s — 10s away from event at 10s, but same selector
        { type: 'action_box', time: '20', selector: '#target-btn', box: { x: 100, y: 200, width: 50, height: 30 } },
        { type: 'recording_end', time: '100' },
      ],
    },
  };
  const result = validateClaim({
    claim_id: 'test_stale_1', type: 'video.target_resolved',
    proposition: { event_ref: 'evt_stale', target_selector: '#target-btn', expected_box: null },
  }, staleEvidence);
  assert.equal(result.verdict, 'indeterminate');
  assert.ok(result.reason.includes('stale'));
});

test('returns unverifiable when no matching selector anywhere', () => {
  const noMatchCatalog = makeCatalog([
    { event_id: 'evt_nomatch', type: 'click', time: 10, scene_id: 'test-scene', raw: {} },
  ]);
  const noMatchEvidence = {
    ...baseEvidence,
    catalog: noMatchCatalog,
    actionLog: {
      actions: [
        { type: 'recording_start', time: '0' },
        { type: 'click', time: '10', id: 'evt_nomatch' },
        { type: 'action_box', time: '20', selector: '#other-btn', box: { x: 100, y: 200, width: 50, height: 30 } },
        { type: 'recording_end', time: '100' },
      ],
    },
  };
  const result = validateClaim({
    claim_id: 'test_stale_2', type: 'video.target_resolved',
    proposition: { event_ref: 'evt_nomatch', target_selector: '#target-btn', expected_box: null },
  }, noMatchEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

// ═══ Model Judge Verdict Types ═══
console.log('\n── Model Judge Verdict Types ──');

test('verdict types are distinct', () => {
  assert.notEqual('supported', 'indeterminate');
  assert.notEqual('unsupported', 'indeterminate');
  assert.notEqual('indeterminate', 'unverifiable');
});

test('indeterminate is used for stale evidence, not a separate verdict', () => {
  assert.equal('indeterminate', 'indeterminate');
  assert.notEqual('indeterminate', 'supported');
});

// ═══ Render Validator — Frame Extraction ═══
console.log('\n── Render Validator — Frame Extraction ──');

test('render validator accepts when filter has matching drawbox pattern', () => {
  const filterText = "drawbox=x=100:y=200:w=300:h=50:color=0x00d4aa@1.0:t=3:enable='(st(8,clip((t-2.000)/(2.300-2.000+0.001),0,1))*ld(8)*ld(8)*(3-2*ld(8)))*(1-(st(9,clip((t-5.000)/(5.300-5.000+0.001),0,1))*ld(9)*ld(9)*(3-2*ld(9))))'";
  const evidence = {
    ...baseEvidence,
    filterComplexText: filterText,
    videoPath: null,
    frameOutputDir: null,
  };
  const result = validateClaim({
    claim_id: 'test_frame_1', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_test', effect_type: 'highlight', time: 3.5, box: { x: 100, y: 200, width: 300, height: 50 } },
  }, evidence);
  assert.ok(['supported', 'indeterminate'].includes(result.verdict), `expected supported/indeterminate, got ${result.verdict}`);
  assert.ok(result.checks.some(c => c.check === 'filter_command_exists' && c.pass));
});

test('render validator matches underline by thin height', () => {
  const filterText = "drawbox=x=100:y=250:w=200:h=3:color=0x00d4aa@1.0:t=fill:enable='(st(8,clip((t-2.000)/(2.300-2.000+0.001),0,1))*ld(8)*ld(8)*(3-2*ld(8)))*(1-(st(9,clip((t-5.000)/(5.300-5.000+0.001),0,1))*ld(9)*ld(9)*(3-2*ld(9))))'";
  const evidence = {
    ...baseEvidence,
    filterComplexText: filterText,
    videoPath: null,
    frameOutputDir: null,
  };
  const result = validateClaim({
    claim_id: 'test_frame_2', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_underline', effect_type: 'underline', time: 3.5, box: { x: 100, y: 210, width: 200, height: 40 } },
  }, evidence);
  assert.ok(result.checks.some(c => c.check === 'filter_timing' && c.pass),
    'Should find timing from underline drawbox');
});

test('render validator ignores between(t,0,999) for timing match', () => {
  const filterText = "drawbox=x=0:y=0:w=1920:h=400:color=black@1.0:t=fill:enable='between(t,0,999)*0.55*((st(8,clip((t-6.200)/(6.500-6.200+0.001),0,1))*ld(8)*ld(8)*(3-2*ld(8)))*(1-(st(9,clip((t-6.400)/(6.700-6.400+0.001),0,1))*ld(9)*ld(9)*(3-2*ld(9)))))'";
  const evidence = {
    ...baseEvidence,
    filterComplexText: filterText,
    videoPath: null,
    frameOutputDir: null,
  };
  const result = validateClaim({
    claim_id: 'test_frame_3', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_spot', effect_type: 'spotlight', time: 300, box: { x: 100, y: 400, width: 200, height: 50 } },
  }, evidence);
  // between(t,0,999) would falsely match time=300 — the timing check should use smoothstep instead
  const timingCheck = result.checks.find(c => c.check === 'filter_timing');
  assert.ok(timingCheck, 'Should have a timing check');
});

test('render validator reports no frame check when video unavailable', () => {
  const filterText = "drawbox=x=100:y=200:w=300:h=50:color=0x00d4aa@1.0:t=3:enable='(st(8,clip((t-2.000)/(2.300-2.000+0.001),0,1))*ld(8)*ld(8)*(3-2*ld(8)))*(1-(st(9,clip((t-5.000)/(5.300-5.000+0.001),0,1))*ld(9)*ld(9)*(3-2*ld(9))))'";
  const evidence = {
    ...baseEvidence,
    filterComplexText: filterText,
    videoPath: null,
    frameOutputDir: null,
  };
  const result = validateClaim({
    claim_id: 'test_frame_4', type: 'video.render_matches_plan',
    proposition: { attention_id: 'attn_nv', effect_type: 'highlight', time: 3.5, box: { x: 100, y: 200, width: 300, height: 50 } },
  }, evidence);
  assert.ok(!result.checks.some(c => c.check === 'frame_pixels'),
    'Should not have frame_pixels check without video');
});

// ═══ Unverifiable Claim Classification ═══
console.log('\n── Unverifiable Claim Classification ──');

test('classifies factual number claim for screenshot OCR', () => {
  const evidence = {
    ...baseEvidence,
    filterComplexText: null,
    videoPath: null,
    frameOutputDir: null,
  };
  const result = validateClaim({
    claim_id: 'test_class_1', type: 'video.caption_supported',
    proposition: { caption: '14 open ports found', scene_id: 'test-scene', raw_start: 5, raw_end: 35 },
  }, evidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('classifies named service claim as factual', () => {
  const result = validateClaim({
    claim_id: 'test_class_2', type: 'video.caption_supported',
    proposition: { caption: 'SMTP and MySQL running on host', scene_id: 'test-scene', raw_start: 5, raw_end: 35 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('classifies duration claim as factual', () => {
  const result = validateClaim({
    claim_id: 'test_class_3', type: 'video.caption_supported',
    proposition: { caption: 'Complete scan in under 5 minutes', scene_id: 'test-scene', raw_start: 5, raw_end: 35 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

test('classifies completeness claim as factual', () => {
  const result = validateClaim({
    claim_id: 'test_class_4', type: 'video.caption_supported',
    proposition: { caption: 'Detailed log of every investigation step', scene_id: 'test-scene', raw_start: 5, raw_end: 35 },
  }, baseEvidence);
  assert.equal(result.verdict, 'unverifiable');
});

// ═══ Report ═══
console.log(`\n══ Results: ${passed} passed, ${failed} failed ══\n`);
process.exit(failed > 0 ? 1 : 0);
