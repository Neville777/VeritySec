'use strict';
// Guards the locale blocks added for agent phase/readiness, usage/KSh cost,
// delegation, model switch and participant chips: key parity, placeholder
// parity and "not left untranslated" across en-US / ru-RU / ar-SA.
const test = require('node:test');
const assert = require('node:assert');
const fs = require('fs');
const path = require('path');

const dir = path.join(__dirname, '..', 'i18n');
function flat(o, p, out) {
    out = out || {}; p = p || '';
    Object.keys(o).forEach(function (k) {
        if (o[k] && typeof o[k] === 'object') flat(o[k], p + k + '.', out);
        else out[p + k] = o[k];
    });
    return out;
}
const L = {};
['en-US', 'ru-RU', 'ar-SA'].forEach(function (l) {
    L[l] = flat(JSON.parse(fs.readFileSync(path.join(dir, l + '.json'), 'utf8')));
});

const ADDED = /^(header\.(usageTitle|cost|kshRate)|chat\.(phase|startInvestigation|startingInvestigation|investigationStarted|investigationAlready|escalation)|delegation\.|modelSwitch\.|participant\.)/;
// Values that legitimately equal the English text (technical identifiers / units).
const ALLOW_IDENTICAL = new Set(['header.costRate']);

function keysOf(l) { return Object.keys(L[l]).filter(function (k) { return ADDED.test(k); }).sort(); }
function tokens(s) { return (String(s).match(/\{\{\w+\}\}|\{\w+\}|%s/g) || []).sort(); }

test('added blocks exist in en-US', function () {
    assert.ok(keysOf('en-US').length >= 170, 'expected the added blocks in en-US');
});

['ru-RU', 'ar-SA'].forEach(function (loc) {
    test(loc + ': key parity with en-US for added blocks', function () {
        const en = keysOf('en-US'), got = keysOf(loc);
        assert.deepStrictEqual(en.filter(function (k) { return !(k in L[loc]); }), [], 'missing keys');
        assert.deepStrictEqual(got.filter(function (k) { return !(k in L['en-US']); }), [], 'extra keys');
    });
    test(loc + ': placeholder parity per key', function () {
        keysOf('en-US').forEach(function (k) {
            assert.deepStrictEqual(tokens(L[loc][k]), tokens(L['en-US'][k]), k);
        });
    });
    test(loc + ': values are non-empty strings and not left in English', function () {
        keysOf('en-US').forEach(function (k) {
            const v = L[loc][k];
            assert.ok(typeof v === 'string' && v.trim() !== '', k + ' empty');
            if (!ALLOW_IDENTICAL.has(k)) assert.notStrictEqual(v, L['en-US'][k], k + ' identical to en-US');
        });
    });
});

test('en-US: no placeholder-less duplicates of broken punctuation', function () {
    keysOf('en-US').forEach(function (k) {
        const v = L['en-US'][k];
        assert.ok(!/\s{2,}/.test(v) && v === v.trim(), k + ' has stray whitespace');
    });
});
