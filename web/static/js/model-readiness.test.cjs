const test = require('node:test');
const assert = require('node:assert/strict');
const { modelReadinessBadge } = require('./model-readiness.js');

const ok = { status: 'ready', reason: 'ok' };
const nc = { status: 'not_checked', reason: 'not_checked' };
const rep = (o) => Object.assign({ connectivity: ok, capability: ok, compatibility: nc, overall: 'unverified', ready: false, compatibility_verified: false }, o);

test('ready + verified is compatible', () => {
    const b = modelReadinessBadge(rep({ compatibility: ok, overall: 'ready', ready: true, compatibility_verified: true }));
    assert.equal(b.state, 'compatible');
    assert.equal(b.severity, 'ok');
    assert.equal(b.compatTested, true);
});
test('ready flag without verification is never compatible', () => {
    assert.notEqual(modelReadinessBadge(rep({ overall: 'ready', ready: true })).state, 'compatible');
});
test('unverified is available and untested', () => {
    const b = modelReadinessBadge(rep({}));
    assert.equal(b.state, 'available');
    assert.equal(b.compatTested, false);
    assert.equal(b.severity, 'info');
});
test('connectivity only is connected', () => {
    assert.equal(modelReadinessBadge(rep({ capability: nc })).state, 'connected');
});
test('policy_restricted warns', () => {
    const b = modelReadinessBadge(rep({ compatibility: { status: 'policy_restricted', reason: 'policy_refusal' }, overall: 'policy_restricted' }));
    assert.equal(b.state, 'policy_restricted');
    assert.equal(b.severity, 'warn');
    assert.equal(b.reason, 'policy_refusal');
});
for (const [reason, text] of [['quota_or_billing', 'quota or billing'], ['rate_limited', 'rate limited'], ['auth_failed', 'auth failed'], ['network_error', 'network error']]) {
    test('unavailable ' + reason, () => {
        const b = modelReadinessBadge(rep({ connectivity: { status: 'unavailable', reason, detail: 'x' }, capability: nc, overall: 'unavailable' }));
        assert.equal(b.state, 'unavailable');
        assert.equal(b.severity, 'error');
        assert.equal(b.reason, reason);
        assert.equal(b.reasonText, text);
    });
}
test('not_checked / missing report is not tested', () => {
    assert.equal(modelReadinessBadge(null).state, 'not_tested');
    assert.equal(modelReadinessBadge({}).state, 'not_tested');
    assert.equal(modelReadinessBadge(rep({ connectivity: nc, capability: nc })).state, 'not_tested');
});
