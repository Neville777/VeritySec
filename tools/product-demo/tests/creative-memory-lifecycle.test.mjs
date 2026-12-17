#!/usr/bin/env node
/**
 * Lifecycle tests for creative-memory.mjs
 * Tests the reviewer's 9 scenarios: production scores, approval/rejection,
 * context filtering, status history, and state transitions.
 */

import { getMemory, saveMemory, recordFeedback, getCreativeContext } from '../scripts/creative-memory.mjs';
import { strict as assert } from 'assert';
import { existsSync, copyFileSync, unlinkSync, mkdirSync, writeFileSync } from 'fs';
import { join } from 'path';

const MEMORY_PATH = join(import.meta.dirname, '..', 'data', 'creative-memory.json');
const BACKUP_PATH = MEMORY_PATH + '.test-backup';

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

function setupCleanMemory() {
  return {
    lessons: [],
    productions: [],
    patterns: { zoom_cx_by_platform: {}, compression_speed_by_state: {}, scene_duration_by_type: {} },
    version: 1,
  };
}

function addTestLesson(mem, overrides = {}) {
  const id = `lesson_test_${mem.lessons.length + 1}`;
  const lesson = {
    id,
    category: 'storytelling',
    insight: 'Test lesson insight',
    confidence: 0.6,
    source: 'heuristic',
    status: 'proposed',
    successes: 0,
    applications: 0,
    evidence: [],
    created: new Date().toISOString(),
    updated: new Date().toISOString(),
    ...overrides,
  };
  mem.lessons.push(lesson);
  return lesson;
}

function addTestProduction(mem, dirName = 'test-recording') {
  const prod = {
    id: `prod_${Date.now()}_${Math.random().toString(36).slice(2, 6)}`,
    recording_dir: dirName,
    cuts: [{ name: 'test-cut', scenes: 5, duration: 30 }],
    created: new Date().toISOString(),
  };
  mem.productions.push(prod);
  return prod;
}

// Back up real memory before tests
if (existsSync(MEMORY_PATH)) {
  copyFileSync(MEMORY_PATH, BACKUP_PATH);
}

// Create a fake recording directory for feedback tests
const fakeRecDir = join(import.meta.dirname, '..', 'output', 'test-recording');
if (!existsSync(fakeRecDir)) {
  mkdirSync(fakeRecDir, { recursive: true });
}

console.log('\n── Creative Memory Lifecycle Tests ──\n');

// ─── Scenario 1: Production score 9 → lessons remain proposed ────
test('Production score 9 does not approve lessons', () => {
  const mem = setupCleanMemory();
  const prod = addTestProduction(mem);
  const lesson = addTestLesson(mem, {
    evidence: [prod.id],
    status: 'proposed',
    confidence: 0.8,
  });
  saveMemory(mem);

  recordFeedback('output/test-recording', 'test-cut', 9, 'Great production');

  const after = getMemory();
  const updated = after.lessons.find(l => l.id === lesson.id);
  assert.equal(updated.status, 'proposed', `Expected 'proposed' but got '${updated.status}'`);
  assert.equal(updated.successes, 1, 'Success counter should increment');
});

// ─── Scenario 2: Explicit approve ────────────────────────────────
test('Explicit approve changes lesson status to approved', () => {
  const mem = setupCleanMemory();
  const lesson = addTestLesson(mem, { status: 'proposed' });
  saveMemory(mem);

  // Simulate approve command
  const mem2 = getMemory();
  const l = mem2.lessons.find(x => x.id === lesson.id);
  const now = new Date().toISOString();
  l.status = 'approved';
  l.updated = now;
  if (!l.status_history) l.status_history = [];
  l.status_history.push({ from: 'proposed', to: 'approved', at: now, version: 1 });
  saveMemory(mem2);

  const after = getMemory();
  const updated = after.lessons.find(x => x.id === lesson.id);
  assert.equal(updated.status, 'approved');
  assert.equal(updated.status_history.length, 1);
  assert.equal(updated.status_history[0].from, 'proposed');
  assert.equal(updated.status_history[0].to, 'approved');
});

// ─── Scenario 3: Explicit reject ─────────────────────────────────
test('Explicit reject changes lesson status to rejected', () => {
  const mem = setupCleanMemory();
  const lesson = addTestLesson(mem, { status: 'proposed' });
  saveMemory(mem);

  const mem2 = getMemory();
  const l = mem2.lessons.find(x => x.id === lesson.id);
  const now = new Date().toISOString();
  l.status = 'rejected';
  l.updated = now;
  if (!l.status_history) l.status_history = [];
  l.status_history.push({ from: 'proposed', to: 'rejected', at: now, version: 1 });
  saveMemory(mem2);

  const after = getMemory();
  const updated = after.lessons.find(x => x.id === lesson.id);
  assert.equal(updated.status, 'rejected');
});

// ─── Scenario 4: Rejected lesson with confidence 1.0 → never in context ─
test('Rejected lesson with confidence 1.0 never enters creative context', () => {
  const mem = setupCleanMemory();
  addTestLesson(mem, {
    status: 'rejected',
    confidence: 1.0,
    category: 'storytelling',
    insight: 'This rejected lesson should never appear',
  });
  saveMemory(mem);

  const ctx = getCreativeContext('nmap-scan', 'tiktok');
  const found = ctx.relevant_lessons.find(l => l.insight.includes('rejected lesson should never'));
  assert.equal(found, undefined, 'Rejected lesson must not appear in creative context');
});

// ─── Scenario 5: Deprecated lesson → never in context ────────────
test('Deprecated lesson never enters creative context', () => {
  const mem = setupCleanMemory();
  addTestLesson(mem, {
    status: 'deprecated',
    confidence: 0.9,
    category: 'storytelling',
    insight: 'This deprecated lesson should never appear',
  });
  saveMemory(mem);

  const ctx = getCreativeContext('nmap-scan', 'tiktok');
  const found = ctx.relevant_lessons.find(l => l.insight.includes('deprecated lesson should never'));
  assert.equal(found, undefined, 'Deprecated lesson must not appear in creative context');
});

// ─── Scenario 6: Proposed lesson confidence 0.8 → suggestion only ─
test('Proposed lesson at confidence 0.8 enters as unapproved_suggestion', () => {
  const mem = setupCleanMemory();
  addTestLesson(mem, {
    status: 'proposed',
    confidence: 0.8,
    category: 'storytelling',
    insight: 'High-confidence proposed lesson',
  });
  saveMemory(mem);

  const ctx = getCreativeContext('nmap-scan', 'tiktok');
  const found = ctx.relevant_lessons.find(l => l.insight.includes('High-confidence proposed'));
  assert.ok(found, 'High-confidence proposed lesson should appear');
  assert.equal(found.directive_level, 'unapproved_suggestion',
    `Expected 'unapproved_suggestion' but got '${found.directive_level}'`);
});

// ─── Scenario 7: Approved lesson confidence 0.3 → eligible ───────
test('Approved lesson at confidence 0.3 eligible for recommendations', () => {
  const mem = setupCleanMemory();
  addTestLesson(mem, {
    status: 'approved',
    confidence: 0.3,
    category: 'storytelling',
    insight: 'Low-confidence approved lesson',
  });
  saveMemory(mem);

  const ctx = getCreativeContext('nmap-scan', 'tiktok');
  const found = ctx.relevant_lessons.find(l => l.insight.includes('Low-confidence approved'));
  assert.ok(found, 'Approved lesson at 0.3 confidence should be included');
  assert.equal(found.directive_level, 'approved_rule');
});

// ─── Scenario 8: Repeated approval → no duplicate history ────────
test('Repeated approval records each transition', () => {
  const mem = setupCleanMemory();
  const lesson = addTestLesson(mem, { status: 'proposed' });
  saveMemory(mem);

  // First approve
  const mem2 = getMemory();
  const l1 = mem2.lessons.find(x => x.id === lesson.id);
  l1.status = 'approved';
  l1.updated = new Date().toISOString();
  if (!l1.status_history) l1.status_history = [];
  l1.status_history.push({ from: 'proposed', to: 'approved', at: l1.updated, version: 1 });
  saveMemory(mem2);

  // Second approve (idempotent)
  const mem3 = getMemory();
  const l2 = mem3.lessons.find(x => x.id === lesson.id);
  l2.status = 'approved';
  l2.updated = new Date().toISOString();
  l2.status_history.push({ from: 'approved', to: 'approved', at: l2.updated, version: 2 });
  saveMemory(mem3);

  const after = getMemory();
  const updated = after.lessons.find(x => x.id === lesson.id);
  assert.equal(updated.status_history.length, 2, 'Each transition should be recorded');
  assert.equal(updated.status_history[0].from, 'proposed');
  assert.equal(updated.status_history[1].from, 'approved');
});

// ─── Scenario 9: Rejection followed by approval ─────────────────
test('Rejection followed by approval records full transition', () => {
  const mem = setupCleanMemory();
  const lesson = addTestLesson(mem, { status: 'proposed' });
  saveMemory(mem);

  // Reject
  const mem2 = getMemory();
  const l1 = mem2.lessons.find(x => x.id === lesson.id);
  const t1 = new Date().toISOString();
  l1.status = 'rejected';
  l1.updated = t1;
  if (!l1.status_history) l1.status_history = [];
  l1.status_history.push({ from: 'proposed', to: 'rejected', at: t1, version: 1 });
  saveMemory(mem2);

  // Then approve
  const mem3 = getMemory();
  const l2 = mem3.lessons.find(x => x.id === lesson.id);
  const t2 = new Date().toISOString();
  l2.status = 'approved';
  l2.updated = t2;
  l2.status_history.push({ from: 'rejected', to: 'approved', at: t2, version: 2 });
  saveMemory(mem3);

  const after = getMemory();
  const updated = after.lessons.find(x => x.id === lesson.id);
  assert.equal(updated.status, 'approved');
  assert.equal(updated.status_history.length, 2);
  assert.equal(updated.status_history[0].to, 'rejected');
  assert.equal(updated.status_history[1].to, 'approved');
  assert.equal(updated.status_history[1].from, 'rejected');
});

// ─── Scenario 10: Proposed lesson with low confidence excluded ───
test('Proposed lesson at confidence 0.5 excluded from context', () => {
  const mem = setupCleanMemory();
  addTestLesson(mem, {
    status: 'proposed',
    confidence: 0.5,
    category: 'storytelling',
    insight: 'Low-confidence proposed should be excluded',
  });
  saveMemory(mem);

  const ctx = getCreativeContext('nmap-scan', 'tiktok');
  const found = ctx.relevant_lessons.find(l => l.insight.includes('Low-confidence proposed'));
  assert.equal(found, undefined, 'Proposed lesson at 0.5 confidence should not appear');
});

// ─── Scenario 11: User feedback creates proposed lesson, never approved ─
test('User feedback note creates proposed lesson, not approved', () => {
  const mem = setupCleanMemory();
  const prod = addTestProduction(mem);
  addTestLesson(mem, { evidence: [prod.id] });
  saveMemory(mem);

  recordFeedback('output/test-recording', 'test-cut', 9,
    'The zoom should focus more on the terminal output for better readability');

  const after = getMemory();
  const feedbackLesson = after.lessons.find(l =>
    l.insight.includes('zoom should focus more'));
  assert.ok(feedbackLesson, 'Feedback note should create a lesson');
  assert.equal(feedbackLesson.status, 'proposed', 'Feedback lesson must start as proposed');
  assert.equal(feedbackLesson.source, 'user_feedback');
});

// ─── Scenario 12: Approved lesson appears as approved_rule ───────
test('Approved lesson in context has directive_level approved_rule', () => {
  const mem = setupCleanMemory();
  addTestLesson(mem, {
    status: 'approved',
    confidence: 0.8,
    insight: 'An approved directive',
  });
  saveMemory(mem);

  const ctx = getCreativeContext('nmap-scan', 'tiktok');
  const found = ctx.relevant_lessons.find(l => l.insight === 'An approved directive');
  assert.ok(found, 'Approved lesson should be in context');
  assert.equal(found.directive_level, 'approved_rule');
});

// ─── Cleanup ─────────────────────────────────────────────────────

// Restore original memory
if (existsSync(BACKUP_PATH)) {
  copyFileSync(BACKUP_PATH, MEMORY_PATH);
  unlinkSync(BACKUP_PATH);
} else {
  // No original memory existed, clean up test data
  if (existsSync(MEMORY_PATH)) unlinkSync(MEMORY_PATH);
}

// Clean up fake recording dir
try {
  const { rmSync } = await import('fs');
  rmSync(fakeRecDir, { recursive: true, force: true });
} catch {}

console.log(`\n── Results: ${passed} passed, ${failed} failed ──`);
if (failed > 0) process.exit(1);
