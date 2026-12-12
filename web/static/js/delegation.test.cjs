const fs = require('node:fs');
const path = require('node:path');
const test = require('node:test');
const assert = require('node:assert/strict');
const D = require('./delegation.js');

const row = (o) => Object.assign({ id: 'd1', status: 'pending_approval', requestedByMessageId: 'm1', createdAt: '2026-12-12T10:00:00Z' }, o);

test('every server status maps to a state with label, icon and severity', () => {
    D.SERVER_STATUSES.forEach((s) => {
        const m = D.stateMeta({ status: s });
        assert.ok(m.key && m.fallback && m.icon && m.severity, s);
    });
    assert.equal(D.displayState({ status: 'denied', denialCode: 'approval_denied' }), 'rejected');
    assert.equal(D.displayState({ status: 'failed', denialCode: 'timeout' }), 'timed_out');
    assert.equal(D.displayState({ status: 'failed', denialCode: 'provider_refusal' }), 'refused');
    assert.equal(D.displayState({ status: 'expired' }), 'expired');
    assert.equal(D.displayState({}), 'requested');
});

test('stepper: active flow and terminal variants', () => {
    const st = (d) => D.stepModel(d).map((s) => s.state).join(',');
    assert.equal(st({ status: 'requested' }), 'current,pending,pending,pending');
    assert.equal(st({ status: 'pending_approval' }), 'done,current,pending,pending');
    assert.equal(st({ status: 'running' }), 'done,done,current,pending');
    assert.equal(st({ status: 'completed' }), 'done,done,done,done');
    assert.equal(st({ status: 'denied', denialCode: 'approval_denied' }), 'done,stopped,skipped,skipped');
    assert.equal(st({ status: 'expired', denialCode: 'approval_timeout' }), 'done,stopped,skipped,skipped');
    assert.equal(st({ status: 'expired', denialCode: 'approval_stale' }), 'done,stopped,skipped,skipped');
    assert.equal(st({ status: 'failed', startedAt: 'x' }), 'done,done,stopped,skipped');
    assert.equal(st({ status: 'failed', denialCode: 'budget_exceeded' }), 'done,stopped,skipped,skipped,skipped');
    assert.equal(st({ status: 'cancelled' }), 'done,stopped,skipped,skipped');
    assert.equal(st({ status: 'cancelled', startedAt: 'x' }), 'done,done,stopped,skipped');
});

test('denied: only approval_denied is Rejected; policy denials are Not allowed and stop at validation', () => {
    const pre = ['delegation_not_permitted', 'target_unavailable', 'target_unknown', 'budget_exceeded', 'depth_exceeded', 'limit_exceeded', 'evidence_not_in_environment', 'invalid_request'];
    pre.forEach((c) => {
        const d = { status: 'denied', denialCode: c };
        assert.equal(D.displayState(d), 'not_allowed', c);
        assert.equal(D.stateMeta(d).fallback, 'Not allowed');
        const steps = D.stepModel(d);
        assert.deepEqual(steps.map((x) => x.id), ['requested', 'checked', 'awaiting_approval', 'running', 'completed']);
        assert.deepEqual(steps.map((x) => x.state), ['done', 'stopped', 'skipped', 'skipped', 'skipped'], c);
        assert.ok(D.reasonFor(d).key.endsWith(c));
        assert.match(D.codeMessage(c).fallback, /nothing was sent/i);
    });
    assert.equal(D.displayState({ status: 'denied', denialCode: 'approval_denied' }), 'rejected');
    assert.equal(D.codeMessage('approval_denied').fallback, 'You declined this request; nothing was sent.');
    assert.equal(D.displayState({ status: 'denied', denialCode: 'approval_timeout' }), 'expired');
    assert.equal(D.displayState({ status: 'expired', denialCode: 'approval_stale' }), 'approval_expired');
    assert.equal(D.displayState({ status: 'denied', denialCode: 'approval_stale' }), 'approval_expired');
    assert.equal(D.stateMeta({ status: 'expired', denialCode: 'approval_stale' }).fallback, 'Approval expired: the request changed after you approved it');
    assert.equal(D.stepModel({ status: 'denied', denialCode: 'approval_denied' }).map((x) => x.id).join(), 'requested,awaiting_approval,running,completed');
});

test('every denial/failure code has a message key, approval_stale text is exact', () => {
    ['delegation_not_permitted', 'target_unknown', 'target_unavailable', 'budget_exceeded', 'depth_exceeded', 'limit_exceeded',
        'evidence_not_in_environment', 'approval_denied', 'approval_timeout', 'approval_stale', 'provider_refusal', 'timeout', 'invalid_request']
        .forEach((c) => assert.ok(D.codeMessage(c), c));
    assert.equal(D.codeMessage('approval_stale').fallback, 'The request changed after you approved it; approval was cleared.');
    assert.equal(D.codeMessage('nope'), null);
    assert.equal(D.reasonFor({ status: 'refused', refusal: { explanation: 'Policy' } }).text, 'Policy');
    assert.equal(D.reasonFor({ status: 'refused', denialCode: 'provider_refusal' }).key, 'delegation.code.provider_refusal');
    assert.equal(D.reasonFor({ status: 'cancelled' }).key, 'delegation.cancelledInterrupted');
    assert.equal(D.reasonFor({ status: 'completed' }), null);
});

test('cancel eligibility and request', () => {
    D.SERVER_STATUSES.forEach((s) => assert.equal(D.canCancel({ status: s }), s === 'pending_approval' || s === 'running', s));
    const r = D.buildCancelRequest('a/b');
    assert.equal(r.url, '/api/delegations/a%2Fb/cancel');
    assert.equal(r.method, 'POST');
});

test('cost, tokens and evidence formatting', () => {
    assert.equal(D.formatCost(0.0123), '$0.0123');
    assert.equal(D.formatCost(null), '');
    assert.equal(D.formatTokens(12345), '12,345');
    assert.equal(D.formatTokens({ input: 100, output: 50 }), '150');
    assert.equal(D.formatTokens(null), '');
    const s = D.summariseEvidence(['a', 'b', { type: 'finding', id: 'F-1' }, 'd', 'e'], 3);
    assert.equal(s.count, 5);
    assert.equal(s.hidden, 2);
    assert.equal(s.shown[2], 'finding: F-1');
    assert.equal(D.summariseEvidence('["x","y"]').count, 2);
    assert.equal(D.summariseEvidence(null).count, 0);
    assert.ok(D.evidenceLabel('x'.repeat(500)).length <= 80);
});

test('SSE merge is idempotent and never regresses a terminal state', () => {
    const p = { delegationId: 'd1', conversationId: 'c', targetModel: 'sonnet', requestedByMessageId: 'm1' };
    let v = D.mergeSse(null, 'delegation_requested', p);
    assert.equal(v.status, 'requested');
    v = D.mergeSse(v, 'delegation_pending_approval', Object.assign({ approvalId: 'i1', sameProvider: true }, p));
    assert.equal(v.status, 'pending_approval');
    assert.equal(v.interruptId, 'i1');
    const again = D.mergeSse(v, 'delegation_pending_approval', Object.assign({ approvalId: 'i1' }, p));
    assert.deepEqual(again, v);
    v = D.mergeSse(v, 'delegation_started', p);
    assert.equal(v.status, 'running');
    v = D.mergeSse(v, 'delegation_pending_approval', p); // late duplicate
    assert.equal(v.status, 'running');
    v = D.mergeSse(v, 'delegation_result', Object.assign({ status: 'completed', resultMessageId: 'r1', costUsd: 0.01 }, p));
    assert.equal(v.status, 'completed');
    assert.equal(v.resultMessageId, 'r1');
    const dup = D.mergeSse(v, 'delegation_started', p);
    assert.equal(dup.status, 'completed');
    const late = D.mergeSse(v, 'delegation_result', { delegationId: 'd1', status: 'failed' });
    assert.equal(late.status, 'completed');
    assert.equal(D.mergeSse(null, 'delegation_started', {}), null);
});

test('REST row merge: authoritative terminal wins, stale non-terminal does not regress', () => {
    let v = D.mergeSse(null, 'delegation_started', { delegationId: 'd1' });
    v = D.mergeRow(v, row({ status: 'cancelled', denialCode: '' }));
    assert.equal(v.status, 'cancelled');
    v = D.mergeRow(v, row({ status: 'running' }));
    assert.equal(v.status, 'cancelled');
    assert.equal(D.mergeRow(null, {}), null);
});

test('ordering and anchoring: grouped per delegator message in request order', () => {
    const list = [
        row({ id: 'b', createdAt: '2026-12-12T10:00:05Z', resultMessageId: 'rb' }),
        row({ id: 'a', createdAt: '2026-12-12T10:00:01Z', resultMessageId: 'ra' }),
        row({ id: 'c', requestedByMessageId: 'm2', createdAt: '2026-12-12T10:00:03Z' }),
    ];
    const g = D.groupByAnchor(list);
    assert.deepEqual(g.map((x) => x.anchorId), ['m1', 'm2'].sort((x, y) => (x === 'm1' ? -1 : 1)));
    assert.deepEqual(g.find((x) => x.anchorId === 'm1').items.map((d) => d.id), ['a', 'b']);
    assert.deepEqual(D.placementSequence(g[0].items), [
        { type: 'card', id: 'a' }, { type: 'message', id: 'ra', delegationId: 'a' },
        { type: 'card', id: 'b' }, { type: 'message', id: 'rb', delegationId: 'b' }]);
    // no createdAt (live): arrival order
    const x1 = D.mergeSse(null, 'delegation_requested', { delegationId: 'z9' });
    const x2 = D.mergeSse(null, 'delegation_requested', { delegationId: 'a1' });
    assert.deepEqual(D.sortDelegations([x2, x1]).map((d) => d.id), ['z9', 'a1']);
    assert.equal(D.groupByAnchor([row({ requestedByMessageId: '' })])[0].anchorId, '');
});

test('hitl variant detection and view model', () => {
    assert.equal(D.isDelegationHitl({ kind: 'delegation' }), true);
    assert.equal(D.isDelegationHitl({ payload: { kind: 'delegation' } }), true);
    assert.equal(D.isDelegationHitl({ toolName: 'x' }), false);
    const v = D.hitlViewModel({ kind: 'delegation', egressNotice: 'N', dataEgress: { provider: 'anthropic', model: 'sonnet', evidenceRefs: ['e1', 'e2'] }, payload: { argumentsObj: { objective: 'Do it' } } });
    assert.equal(v.provider, 'anthropic');
    assert.equal(v.objective, 'Do it');
    assert.deepEqual(v.evidence, ['e1', 'e2']);
    assert.equal(v.notice, 'N');
    assert.deepEqual(D.hitlViewModel({}).evidence, []);
});

test('i18n keys exist in all locales and the UI only uses known keys', () => {
    const dir = path.join(__dirname, '..', 'i18n');
    const used = new Set(D.allKeys());
    const ui = fs.readFileSync(path.join(__dirname, 'delegation-ui.js'), 'utf8');
    for (const m of ui.matchAll(/tr\('(delegation\.[\w.]+)'/g)) used.add(m[1]);
    for (const loc of ['en-US', 'ru-RU', 'ar-SA']) {
        const json = JSON.parse(fs.readFileSync(path.join(dir, loc + '.json'), 'utf8'));
        for (const key of used) {
            const v = key.split('.').reduce((o, k) => (o == null ? o : o[k]), json);
            assert.equal(typeof v, 'string', loc + ' missing ' + key);
            assert.ok(v.trim(), loc + ' empty ' + key);
        }
    }
});

test('placeholders agree across locales', () => {
    const dir = path.join(__dirname, '..', 'i18n');
    const flat = (o, p, out) => { for (const k in o) { typeof o[k] === 'object' ? flat(o[k], p + k + '.', out) : (out[p + k] = o[k]); } return out; };
    const l = (n) => flat(JSON.parse(fs.readFileSync(path.join(dir, n + '.json'), 'utf8')).delegation, '', {});
    const en = l('en-US');
    for (const loc of ['ru-RU', 'ar-SA']) {
        const o = l(loc);
        assert.deepEqual(Object.keys(o).sort(), Object.keys(en).sort());
        for (const k in en) assert.deepEqual((o[k].match(/\{\{\w+\}\}/g) || []).sort(), (en[k].match(/\{\{\w+\}\}/g) || []).sort(), k);
    }
});
