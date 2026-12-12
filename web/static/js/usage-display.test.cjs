const test = require('node:test');
const assert = require('node:assert/strict');
const { usageDisplay, fmtUSD, fmtKSh } = require('./usage-display.js');

const win = (o) => Object.assign({ total_usd: 0, partial: false, unpriced_models: [], estimated: false, groups: [] }, o);

test('USD and KSh are separate values', () => {
    const d = usageDisplay({ rate_set: true, kes_per_usd: 129, windows: { since_start: win({ total_usd: 0.0123 }) } });
    assert.equal(d.usdText, '$0.0123');
    assert.equal(d.kshText, 'KSh 1.59');
    assert.equal(d.partial, false);
});
test('partial adds a lower-bound marker to both and lists unpriced models', () => {
    const d = usageDisplay({ rate_set: true, kes_per_usd: 100, windows: { since_start: win({ total_usd: 2, partial: true, unpriced_models: ['glm'] }) } });
    assert.equal(d.usdText, '≥ $2.0000');
    assert.equal(d.kshText, '≥ KSh 200.00');
    assert.deepEqual(d.unpricedModels, ['glm']);
});
test('no rate: USD still shown, KSh null', () => {
    const d = usageDisplay({ rate_set: false, windows: { since_start: win({ total_usd: 1.5 }) } });
    assert.equal(d.usdText, '$1.5000');
    assert.equal(d.kshText, null);
    assert.equal(d.rateSet, false);
});
test('legacy payload without windows still works', () => {
    const d = usageDisplay({ total_usd: 0.5, rate_set: true, kes_per_usd: 10, partial: true });
    assert.equal(d.usdText, '≥ $0.5000');
    assert.equal(d.kshText, '≥ KSh 5.00');
});
test('empty payload is a clean zero', () => {
    const d = usageDisplay(null);
    assert.equal(d.usdText, '$0.0000');
    assert.equal(d.kshText, null);
});
test('formatting and today/all', () => {
    assert.equal(fmtUSD(1234.5), '$1,234.50');
    assert.equal(fmtKSh(1234567.891), 'KSh 1,234,567.89');
    const d = usageDisplay({ windows: { since_start: win({ total_usd: 1 }), all: win({ total_usd: 3, partial: true }), today: win({ total_usd: 0.2 }) } });
    assert.equal(d.allUSD, 3);
    assert.equal(d.allPartial, true);
    assert.equal(d.todayUSD, 0.2);
});
