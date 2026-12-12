const fs = require('node:fs');
const test = require('node:test');
const assert = require('node:assert/strict');
const MS = require('./model-switch.js');

const asst = (o) => Object.assign({ id: 'm1', role: 'assistant' }, o);
const cand = (o) => Object.assign({
    channelId: 'c', channelName: 'C', provider: 'p', model: 'm', isCurrent: false, isDefault: false,
    readiness: { overall: 'ready', reason: null, checkedAt: null },
    pricing: { priceKnown: false, free: false, inputUsdPerMillion: null, outputUsdPerMillion: null },
    roleAfterSwitch: 'default', blockedReason: null
}, o);

test('offer: refused / failed / incomplete / manual', () => {
    const ctx = { mode: 'eino_single', isLast: true };
    assert.deepEqual(MS.shouldOfferSwitch(asst({ completionStatus: 'refused' }), ctx), { offer: true, trigger: 'refused' });
    assert.deepEqual(MS.shouldOfferSwitch(asst({ refusal: { reason: 'provider_policy_refusal' } }), ctx), { offer: true, trigger: 'refused' });
    assert.equal(MS.shouldOfferSwitch(asst({ completionStatus: 'failed', completionReason: 'provider_error' }), ctx).trigger, 'failed');
    assert.equal(MS.shouldOfferSwitch(asst({ completionStatus: 'failed', completionReason: 'user_cancelled' }), ctx).trigger, 'manual');
    assert.equal(MS.shouldOfferSwitch(asst({ completionStatus: 'incomplete' }), ctx).trigger, 'incomplete');
    assert.equal(MS.shouldOfferSwitch(asst({}), Object.assign({ finalized: false }, ctx)).trigger, 'incomplete');
    assert.equal(MS.shouldOfferSwitch(asst({ completionStatus: 'completed' }), ctx).trigger, 'manual');
    assert.equal(MS.shouldOfferSwitch(asst({}), ctx).trigger, 'manual'); // legacy row
});
test('offer: hidden for multi-agent, user, superseded, non-last, no id', () => {
    for (const mode of ['deep', 'plan_execute', 'supervisor', 'plan-execute']) {
        assert.equal(MS.shouldOfferSwitch(asst({ completionStatus: 'refused' }), { mode, isLast: true }).offer, false, mode);
    }
    assert.equal(MS.shouldOfferSwitch({ id: 'u', role: 'user' }, { mode: 'eino_single', isLast: true }).offer, false);
    assert.equal(MS.shouldOfferSwitch(asst({ supersededBy: 'm2' }), { mode: 'eino_single', isLast: true }).offer, false);
    assert.equal(MS.shouldOfferSwitch(asst({}), { mode: 'eino_single', isLast: false }).offer, false);
    assert.equal(MS.shouldOfferSwitch(asst({ id: '' }), { mode: 'eino_single', isLast: true }).offer, false);
    assert.equal(MS.shouldOfferSwitch(null, {}).offer, false);
    assert.equal(MS.isRetrySupportedMode('EINO-single'), true);
    assert.equal(MS.isRetrySupportedMode(''), true);
});
test('refusal reason is never hidden', () => {
    assert.equal(MS.refusalReason(asst({ refusal: { reason: 'provider_policy_refusal', category: 'cyber_misuse', explanation: 'Cannot help.' } })).text, 'Cannot help.');
    assert.equal(MS.refusalReason(asst({ refusal: { category: 'cyber_misuse' } })).text, 'cyber misuse');
    const none = MS.refusalReason(asst({ completionStatus: 'refused' }));
    assert.equal(none.hasDetail, false);
    assert.equal(MS.reasonLine(asst({ completionStatus: 'refused' }), 'refused').key, 'modelSwitch.reasonRefusedNoDetail');
    assert.equal(MS.reasonLine(asst({ refusal: { explanation: 'x' } }), 'refused').params.reason, 'x');
    assert.equal(MS.reasonLine(asst({ completionStatus: 'incomplete', missingChecks: ['a', 'b'] }), 'incomplete').params.detail, 'a; b');
    assert.equal(MS.reasonLine(asst({}), 'manual').key, 'modelSwitch.reasonManual');
    assert.equal(MS.completionState(asst({})), '');
});
test('candidate ranking: ready, unverified, degraded, current, blocked last', () => {
    const v = MS.rankCandidates([
        cand({ channelId: 'blocked', blockedReason: 'no_api_key' }),
        cand({ channelId: 'deg', readiness: { overall: 'degraded' } }),
        cand({ channelId: 'cur', isCurrent: true }),
        cand({ channelId: 'unv', readiness: { overall: 'unverified' } }),
        cand({ channelId: 'ok' }),
        cand({ channelId: 'nc', readiness: { overall: 'not_checked' } }),
        cand({ channelId: 'pol', readiness: { overall: 'policy_restricted', reason: 'policy' } }),
        null, { channelName: 'no id' }
    ]);
    assert.deepEqual(v.map((x) => x.channelId), ['ok', 'unv', 'nc', 'deg', 'cur', 'blocked', 'pol']);
    const by = Object.fromEntries(v.map((x) => [x.channelId, x]));
    assert.equal(by.cur.selectable, false);
    assert.equal(by.blocked.selectable, false);
    assert.equal(by.blocked.disabledReason, 'no_api_key');
    assert.equal(by.pol.disabledReason, 'policy');
    assert.equal(by.deg.selectable, true);
    assert.equal(MS.defaultSelection, undefined); // nothing is ever preselected
    assert.equal(MS.rankCandidates([cand({ isCurrent: true })], { allowCurrent: true })[0].selectable, true);
});
test('candidate edge cases: none, all blocked, only current', () => {
    assert.deepEqual(MS.rankCandidates(undefined), []);
    assert.equal(MS.candidatesState([]), 'empty');
    const blocked = MS.rankCandidates([cand({ channelId: 'a', blockedReason: 'provider_policy_restricted' }), cand({ channelId: 'b', blockedReason: 'no_api_key' })]);
    assert.equal(MS.candidatesState(blocked), 'none_selectable');
    const onlyCurrent = MS.rankCandidates([cand({ isCurrent: true })]);
    assert.equal(MS.candidatesState(onlyCurrent), 'none_selectable');
});
test('price hints', () => {
    assert.equal(MS.priceHint(null).kind, 'unknown');
    assert.equal(MS.priceHint({ priceKnown: false, free: true }).kind, 'unknown'); // never claim free without a known price
    assert.equal(MS.priceHint({ priceKnown: true, free: true }).kind, 'free');
    const k = MS.priceHint({ priceKnown: true, free: false, inputUsdPerMillion: 3, outputUsdPerMillion: 15.5 });
    assert.equal(k.kind, 'known');
    assert.deepEqual(k.params, { input: '$3', output: '$15.5' });
    assert.equal(MS.priceHint({ priceKnown: true, free: false, inputUsdPerMillion: null, outputUsdPerMillion: null }).kind, 'unknown');
    assert.equal(MS.interpolate(k.fallback, k.params), '$3 in / $15.5 out per 1M tokens');
});
test('retry body', () => {
    const b = MS.buildRetryBody({ message: 'hi', conversationId: 'c1', role: 'r', attachments: [{ a: 1 }] }, { retryOfMessageId: 'm9', aiChannelId: 'ch' });
    assert.deepEqual(b, { message: 'hi', conversationId: 'c1', role: 'r', retryOfMessageId: 'm9', aiChannelId: 'ch' });
    assert.throws(() => MS.buildRetryBody({}, { retryOfMessageId: 'm9', aiChannelId: ' ' }), /aiChannelId/);
    assert.throws(() => MS.buildRetryBody({}, { aiChannelId: 'x' }), /retryOfMessageId/);
    assert.equal(MS.retryEndpoint(true), '/api/eino-agent/stream');
    assert.equal(MS.retryEndpoint(false), '/api/eino-agent');
});
test('error codes map to copy keys', () => {
    for (const c of ['unknown_ai_channel', 'channel_not_permitted', 'provider_policy_restricted', 'retry_target_invalid', 'conversation_busy', 'retry_not_supported']) {
        assert.match(MS.describeError(c, '').key, /^modelSwitch\.err/);
    }
    assert.equal(MS.describeError('weird', 'server text').key, '');
    assert.equal(MS.describeError('weird', 'server text').message, 'server text');
});
test('participant identity', () => {
    assert.equal(MS.colorToken(0), 1);
    assert.equal(MS.colorToken(7), 8);
    assert.equal(MS.colorToken(8), 1);
    assert.equal(MS.colorToken(19), 4);
    assert.equal(MS.colorToken(-1), 1);
    assert.equal(MS.colorToken('x'), 1);
    assert.equal(MS.colorTokenName(2), '--participant-3');
    const a = { channelName: 'Claude Opus 5.5', provider: 'anthropic', model: 'claude-opus-5-5', roleName: 'default', colorIndex: 1 };
    assert.equal(MS.participantLabel(a), 'Claude Opus 5.5 · anthropic');
    assert.equal(MS.participantLabel({ model: 'm' }), 'm');
    assert.equal(MS.participantLabel({ channelName: 'X', provider: 'x' }), 'X');
    assert.equal(MS.participantInitial(a), 'O');
    assert.equal(MS.participantInitial({}), '?');
    assert.equal(MS.participantShortName(a), 'claude-opus-5-5');
    assert.equal(MS.hasAuthor(asst({})), false); // legacy
    assert.equal(MS.hasAuthor(asst({ author: null })), false);
    assert.equal(MS.hasAuthor(asst({ author: a })), true);
});

// ---- CSS tokens: contrast >= 4.5:1 -----------------------------------------
function lum(h) {
    const c = [1, 3, 5].map((i) => parseInt(h.slice(i, i + 2), 16) / 255).map((v) => (v <= 0.03928 ? v / 12.92 : Math.pow((v + 0.055) / 1.055, 2.4)));
    return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2];
}
const ratio = (a, b) => { const x = lum(a); const y = lum(b); return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05); };
test('participant tokens defined for light and dark with enough contrast', () => {
    const css = fs.readFileSync('web/static/css/style.css', 'utf8');
    const i = css.indexOf('--participant-1: #1d4ed8');
    assert.notEqual(i, -1);
    const block = css.slice(i, i + 900);
    const light = [...block.slice(0, block.indexOf('}')).matchAll(/--participant-(\d): (#[0-9a-f]{6})/g)];
    const rest = block.slice(block.indexOf('}'));
    const dark = [...rest.slice(0, rest.indexOf('}', 5)).matchAll(/--participant-(\d): (#[0-9a-f]{6})/g)];
    assert.equal(light.length, MS.PALETTE_SIZE);
    assert.equal(dark.length, MS.PALETTE_SIZE);
    light.forEach((m) => { assert.ok(ratio(m[2], '#ffffff') >= 4.5, m[2]); assert.ok(ratio(m[2], '#f8f9fa') >= 4.5, m[2]); });
    dark.forEach((m) => { assert.ok(ratio(m[2], '#111827') >= 4.5, m[2]); assert.ok(ratio(m[2], '#0a0a0f') >= 4.5, m[2]); });
});

// ---- i18n -------------------------------------------------------------------
test('all modelSwitch.* / participant.* keys used in code exist in en-US, ru-RU and ar-SA', () => {
    const src = fs.readFileSync('web/static/js/model-switch-ui.js', 'utf8') + fs.readFileSync('web/static/js/model-switch.js', 'utf8');
    const keys = new Set([...src.matchAll(/'((?:modelSwitch|participant)\.\w+)'/g)].map((m) => m[1]));
    assert.ok(keys.size > 40);
    for (const loc of ['en-US', 'ru-RU', 'ar-SA']) {
        const j = JSON.parse(fs.readFileSync(`web/static/i18n/${loc}.json`, 'utf8'));
        for (const k of keys) {
            const [ns, leaf] = k.split('.');
            assert.ok(j[ns] && typeof j[ns][leaf] === 'string' && j[ns][leaf].trim(), `${loc} missing ${k}`);
        }
        assert.equal(Object.keys(j.modelSwitch).length, Object.keys(JSON.parse(fs.readFileSync('web/static/i18n/en-US.json', 'utf8')).modelSwitch).length);
    }
});
test('placeholders preserved across locales', () => {
    const en = JSON.parse(fs.readFileSync('web/static/i18n/en-US.json', 'utf8')).modelSwitch;
    for (const loc of ['ru-RU', 'ar-SA']) {
        const j = JSON.parse(fs.readFileSync(`web/static/i18n/${loc}.json`, 'utf8')).modelSwitch;
        for (const k of Object.keys(en)) {
            const ph = (s) => (s.match(/\{\{\w+\}\}/g) || []).sort().join();
            assert.equal(ph(j[k]), ph(en[k]), `${loc} ${k}`);
        }
    }
});
test('script order: model-switch.js before chat.js, ui after', () => {
    const h = fs.readFileSync('web/templates/index.html', 'utf8');
    const a = h.indexOf('model-switch.js'); const b = h.indexOf('/js/chat.js'); const c = h.indexOf('model-switch-ui.js');
    assert.ok(a > 0 && a < b && b < c);
});

// ---- double escaping / injection ------------------------------------------
const NASTY = 'Use https://support.claude.com/en/articles/1?a=1&b=2, see <script>alert("x")</script> it\'s "quoted" & more.';
test('linkSegments: text stays raw (never entity-escaped), https links only', () => {
    const segs = MS.linkSegments(NASTY);
    assert.equal(segs.map((s) => s.text).join(''), NASTY);
    const links = segs.filter((s) => s.type === 'link');
    assert.equal(links.length, 1);
    assert.equal(links[0].href, 'https://support.claude.com/en/articles/1?a=1&b=2');
    assert.equal(links[0].text, 'https://support.claude.com/en/articles/1?a=1&b=2'); // trailing comma excluded
    for (const s of segs) assert.ok(!/&#x2F;|&amp;|&lt;|&quot;|&#39;/.test(s.text), s.text);
    assert.ok(segs.some((s) => s.type === 'text' && s.text.includes('<script>')), 'script stays inert text, not a link');
});
test('linkSegments: rejects non-https, credentials and javascript: urls', () => {
    for (const bad of ['http://a.example/x', 'javascript:alert(1)', 'https://user:pw@evil.example/', 'data:text/html,hi', 'ftp://x.example/']) {
        assert.equal(MS.linkSegments(bad).filter((s) => s.type === 'link').length, 0, bad);
    }
    assert.deepEqual(MS.linkSegments(''), []);
    assert.deepEqual(MS.linkSegments(null), []);
    assert.equal(MS.linkSegments('(see https://a.example/p).').find((s) => s.type === 'link').text, 'https://a.example/p');
});
test('reasonLine/interpolate keep the explanation byte-for-byte', () => {
    const line = MS.reasonLine(asst({ refusal: { explanation: NASTY } }), 'refused', 'm');
    assert.equal(MS.interpolate(line.fallback, line.params), 'This model refused the request: ' + NASTY);
    assert.equal(MS.refusalReason(asst({ refusal: { explanation: NASTY } })).text, NASTY);
    assert.equal(MS.reasonText('quota_or_billing'), 'quota or billing');
});
test('UI never writes provider text through innerHTML and neutralises i18next escaping', () => {
    const ui = fs.readFileSync('web/static/js/model-switch-ui.js', 'utf8');
    assert.ok(!/innerHTML|insertAdjacentHTML|outerHTML/.test(ui.replace(/\/\/.*$/gm, '')));
    assert.match(ui, /keep\[k\] = '\{\{' \+ k \+ '\}\}'/); // values are substituted by us, not by i18next
    assert.match(ui, /rel = 'noopener noreferrer'/);
});

// ---- availability ------------------------------------------------------------
const layer = (status, reason) => ({ status, reason: reason || '', checked_at: '2026-01-01T00:00:00Z' });
test('readinessFromReport maps layers conservatively', () => {
    assert.equal(MS.readinessFromReport(null).overall, 'not_checked');
    assert.equal(MS.readinessFromReport({}).overall, 'not_checked');
    assert.equal(MS.readinessFromReport({ overall: 'ready', connectivity: layer('ready'), capability: layer('ready'), compatibility: layer('ready') }).overall, 'ready');
    assert.equal(MS.readinessFromReport({ overall: 'unverified', connectivity: layer('ready'), capability: layer('ready'), compatibility: layer('not_checked') }).overall, 'unverified');
    assert.equal(MS.readinessFromReport({ connectivity: layer('ready'), capability: layer('ready'), compatibility: layer('not_checked') }).overall, 'unverified');
    assert.equal(MS.readinessFromReport({ connectivity: layer('ready'), capability: layer('not_checked') }).overall, 'unverified');
    const q = MS.readinessFromReport({ overall: 'unavailable', connectivity: layer('ready'), capability: layer('unavailable', 'quota_or_billing') });
    assert.deepEqual([q.overall, q.reason], ['unavailable', 'quota_or_billing']);
    const a = MS.readinessFromReport({ connectivity: layer('unavailable', 'auth_failed'), capability: layer('not_checked') });
    assert.deepEqual([a.overall, a.reason], ['unavailable', 'auth_failed']);
    assert.equal(MS.readinessFromReport({ connectivity: layer('ready'), capability: layer('degraded', 'rate_limited') }).overall, 'degraded');
    const p = MS.readinessFromReport({ overall: 'policy_restricted', connectivity: layer('ready'), capability: layer('policy_restricted', 'policy_refusal') });
    assert.deepEqual([p.overall, p.reason], ['policy_restricted', 'policy_refusal']);
    // a failed layer never reads as ready even if overall claims it
    assert.equal(MS.readinessFromReport({ overall: 'ready', connectivity: layer('ready'), capability: layer('unavailable', 'network_error') }).overall, 'unavailable');
});
test('mergeReadiness keeps cached value when the report says nothing; does not mutate', () => {
    const c = cand({ channelId: 'x', readiness: { overall: 'not_checked' } });
    assert.equal(MS.mergeReadiness(c, null).readiness.overall, 'not_checked');
    const m = MS.mergeReadiness(c, { connectivity: layer('unavailable', 'quota_or_billing'), capability: layer('not_checked') });
    assert.equal(m.readiness.overall, 'unavailable');
    assert.equal(c.readiness.overall, 'not_checked');
});
test('unavailable rows: disabled with reason, overridable only when not policy/blocked', () => {
    const list = [
        cand({ channelId: 'q', readiness: { overall: 'unavailable', reason: 'quota_or_billing' } }),
        cand({ channelId: 'pol', readiness: { overall: 'policy_restricted', reason: 'policy_refusal' } }),
        cand({ channelId: 'blk', blockedReason: 'no_api_key' }),
        cand({ channelId: 'ok' })
    ];
    let v = Object.fromEntries(MS.rankCandidates(list).map((x) => [x.channelId, x]));
    assert.equal(v.q.selectable, false); assert.equal(v.q.overridable, true); assert.equal(v.q.disabledReason, 'quota_or_billing');
    assert.equal(v.pol.overridable, false); assert.equal(v.blk.overridable, false); assert.equal(v.ok.selectable, true);
    v = Object.fromEntries(MS.rankCandidates(list, { overrides: ['q', 'pol', 'blk'] }).map((x) => [x.channelId, x]));
    assert.equal(v.q.selectable, true);
    assert.equal(v.pol.selectable, false);
    assert.equal(v.blk.selectable, false);
});
test('ranking after checks: ready, unverified, degraded, current, unavailable, blocked/policy last', () => {
    const ids = MS.rankCandidates([
        cand({ channelId: 'blk', blockedReason: 'x' }),
        cand({ channelId: 'un', readiness: { overall: 'unavailable', reason: 'auth_failed' } }),
        cand({ channelId: 'cur', isCurrent: true }),
        cand({ channelId: 'deg', readiness: { overall: 'degraded' } }),
        cand({ channelId: 'unv', readiness: { overall: 'unverified' } }),
        cand({ channelId: 'ok' }),
        cand({ channelId: 'pol', readiness: { overall: 'policy_restricted' } })
    ]).map((x) => x.channelId);
    assert.deepEqual(ids, ['ok', 'unv', 'deg', 'cur', 'un', 'blk', 'pol']);
});
test('checkTargets skips blocked and current; canConfirm needs an explicit selectable choice', () => {
    const list = [cand({ channelId: 'a' }), cand({ channelId: 'b', isCurrent: true }), cand({ channelId: 'c', blockedReason: 'x' }), { channelName: 'no id' }];
    assert.deepEqual(MS.checkTargets(list), ['a']);
    assert.deepEqual(MS.checkTargets(null), []);
    const views = MS.rankCandidates([cand({ channelId: 'a' }), cand({ channelId: 'u', readiness: { overall: 'unavailable', reason: 'r' } })]);
    assert.equal(MS.canConfirm(views, null, false), false); // nothing preselected
    assert.equal(MS.canConfirm(views, 'a', false), true);
    assert.equal(MS.canConfirm(views, 'a', true), false);
    assert.equal(MS.canConfirm(views, 'u', false), false);
    assert.equal(MS.canConfirm(views, 'nope', false), false);
});
test('cache freshness is 5 minutes', () => {
    const ttl = 5 * 60 * 1000;
    assert.equal(MS.isFreshEntry({ fetchedAt: 1000 }, 1000 + ttl - 1, ttl), true);
    assert.equal(MS.isFreshEntry({ fetchedAt: 1000 }, 1000 + ttl, ttl), false);
    assert.equal(MS.isFreshEntry(null, 5, ttl), false);
});
test('availability query: cheap endpoint without compat, two in flight', () => {
    const ui = fs.readFileSync('web/static/js/model-switch-ui.js', 'utf8');
    assert.match(ui, /model-readiness\?channel_id=.*&orchestration=single/);
    assert.ok(!/compat/.test(ui.match(/model-readiness[^\n]*/)[0]));
    assert.match(ui, /MAX_IN_FLIGHT = 2/);
});

test('participant initial comes from the model name', () => {
    const ini = (model, extra) => MS.participantInitial(Object.assign({ channelName: 'Anthropic Claude', model, colorIndex: 2 }, extra));
    assert.equal(ini('claude-opus-5-5'), 'O');
    assert.equal(ini('claude-sonnet-5-5'), 'S');
    assert.equal(ini('DeepSeek V4.1 Flash'), 'F');
    assert.equal(ini('glm-5.3-flash-uncensored'), 'F');
    // empty after skipping generic words -> colorIndex + 1
    assert.equal(ini('gpt-5'), '3');
    // collision with a peer that has a different model -> digit
    const peers = [{ model: 'glm-5.3-flash-uncensored' }, { model: 'claude-opus-5-5' }];
    assert.equal(MS.participantInitial({ model: 'DeepSeek V4.1 Flash', colorIndex: 0 }, peers), '1');
    assert.equal(MS.participantInitial({ model: 'claude-opus-5-5', colorIndex: 0 }, [{ model: 'claude-opus-5-5' }]), 'O');
    assert.equal(MS.participantInitial({ model: 'claude-sonnet-5-5', colorIndex: 0 }, peers), 'S');
});

test('an unverified report never produces the Ready label', () => {
    const reports = [
        { overall: 'unverified', connectivity: layer('ready'), capability: layer('ready'), compatibility: layer('not_checked') },
        { connectivity: layer('ready'), capability: layer('ready') },
        { overall: 'ready', connectivity: layer('ready'), capability: layer('ready'), compatibility: layer('not_checked') }
    ];
    for (const r of reports) {
        const m = MS.mergeReadiness(cand({ channelId: 'x' }), r);
        const view = MS.rankCandidates([m])[0];
        assert.notEqual(view.readiness.overall, 'ready');
        assert.equal(view.readiness.meta.fallback, 'Available');
        assert.notEqual(view.readiness.meta.icon, '✓');
    }
    assert.equal(MS.readinessMeta('ready').fallback, 'Ready');
    const ids = MS.rankCandidates([cand({ channelId: 'a', readiness: { overall: 'unverified' } }), cand({ channelId: 'r', readiness: { overall: 'ready' } })]).map((x) => x.channelId);
    assert.deepEqual(ids, ['r', 'a']);
});
