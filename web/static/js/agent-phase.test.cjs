const test = require('node:test');
const assert = require('node:assert/strict');
const { agentPhaseIndicator, escalationOutcome, normalizePhase } = require('./agent-phase.js');

test('light conversation shows light chat and the start button', () => {
    const i = agentPhaseIndicator({ agentPhase: 'light', roleName: 'lightweight' });
    assert.equal(i.phase, 'light');
    assert.equal(i.text, 'Light chat');
    assert.equal(i.showStart, true);
    assert.notEqual(i.icon, '');
});
test('investigation shows the role and no start button', () => {
    const i = agentPhaseIndicator({ agentPhase: 'investigation', roleName: 'penetration-testing' });
    assert.equal(i.text, 'Investigation agent · penetration-testing');
    assert.equal(i.showStart, false);
});
test('missing phase is a legacy investigation conversation', () => {
    assert.equal(agentPhaseIndicator({ roleName: 'default' }).phase, 'investigation');
    assert.equal(agentPhaseIndicator(null).phase, 'investigation');
    assert.equal(agentPhaseIndicator({ agent_phase: 'LIGHT' }).phase, 'light');
    assert.equal(normalizePhase('bogus'), 'investigation');
});
test('investigation without a role omits the separator', () => {
    assert.equal(agentPhaseIndicator({ agentPhase: 'investigation' }).text, 'Investigation agent');
});
test('allowed outcomes distinguish a real transition from an idempotent one', () => {
    assert.deepEqual([escalationOutcome({ allowed: true, changed: true }).changed, escalationOutcome({ allowed: true, reason: 'already_investigation' }).changed], [true, false]);
});
test('provider_policy_restricted is an explicit non-blocking warning', () => {
    const o = escalationOutcome({ allowed: false, reason: 'provider_policy_restricted' });
    assert.equal(o.ok, false);
    assert.equal(o.severity, 'warn');
    assert.equal(o.messageKey, 'chat.escalationProviderPolicy');
    assert.match(o.message, /provider refused/);
});
test('unknown refusal falls back to the server detail', () => {
    const o = escalationOutcome({ allowed: false, reason: 'weird', detail: 'because' });
    assert.equal(o.message, 'because');
    assert.equal(o.messageKey, '');
});
