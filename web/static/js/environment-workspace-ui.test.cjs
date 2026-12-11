const fs = require('node:fs');
const test = require('node:test');
const assert = require('node:assert/strict');

const html = fs.readFileSync('web/templates/index.html', 'utf8');
const js = fs.readFileSync('web/static/js/environment.js', 'utf8');
const css = fs.readFileSync('web/static/css/style.css', 'utf8');
const panelCSS = css.slice(css.indexOf('.environment-panel {'), css.indexOf('@keyframes environment-value-pop'));

function section(html, id) {
    const start = html.indexOf(`id="${id}"`);
    assert.ok(start >= 0, `missing ${id}`);
    const next = html.indexOf('<details id="environment-section-', start + 10);
    return html.slice(start, next === -1 ? html.length : next);
}

test('workspace panel groups state into five numbered domains', () => {
    const labels = [...html.matchAll(/<span class="environment-domain-label">([^<]+)<\/span>/g)].map(m => m[1]);
    assert.deepEqual(labels, ['Work memory', 'Knowledge memory', 'System memory', 'Capabilities', 'Governance']);
    const indexes = [...html.matchAll(/<span class="environment-domain-index">(\d\d)<\/span>/g)].map(m => m[1]);
    assert.deepEqual(indexes, ['01', '02', '03', '04', '05']);
});

test('every domain card jump target exists', () => {
    const targets = [...html.matchAll(/data-jump="([^"]+)"/g)].map(m => m[1]);
    assert.equal(targets.length, 5);
    for (const target of targets) {
        assert.ok(html.includes(`id="${target}"`), `unresolved jump target ${target}`);
    }
});

test('facts live in system memory and not in knowledge memory', () => {
    const knowledge = section(html, 'environment-section-knowledge');
    const system = section(html, 'environment-section-system');
    assert.doesNotMatch(knowledge, /environment-facts-list/);
    assert.match(system, /environment-facts-list/);
    assert.match(system, /System memory/);
});

test('panel is theme-token driven rather than hardcoded light colors', () => {
    assert.match(panelCSS, /background:\s*var\(--bg-primary\)/);
    assert.match(panelCSS, /color:\s*var\(--text-primary\)/);
    assert.match(panelCSS, /border-left:\s*1px solid var\(--border-color\)/);
    assert.doesNotMatch(panelCSS, /background:\s*#(fff|f5f7fa|ffffff)\b/i);
    assert.doesNotMatch(panelCSS, /color:\s*#(1a1a1a|000|000000)\b/i);
});

test('opening the panel pushes the chat left instead of covering it', () => {
    assert.match(css, /@media \(min-width: 901px\) \{\s*\.chat-container\.environment-open \{ padding-right: 400px; \}/);
    assert.match(css, /\.chat-container \{ transition: padding-right/);
    assert.match(js, /shell\.classList\.add\('environment-open'\)/);
    assert.match(js, /shell\.classList\.remove\('environment-open'\)/);
});

test('panel updates are animated and respect reduced motion', () => {
    for (const hook of ['is-new', 'is-changed', 'is-spinning', 'is-fresh', 'is-active']) {
        assert.ok(js.includes(hook) && css.includes(hook), `missing animation hook ${hook}`);
    }
    assert.match(css, /@media \(prefers-reduced-motion: reduce\)/);
    assert.match(js, /function stampUpdated\(\)/);
    assert.match(html, /id="environment-panel-updated"/);
});

test('populated sections open on first render and stay under user control', () => {
    assert.match(js, /function primeExpandedSections\(/);
    assert.match(js, /if \(primedEnvID === lastEnvironment\.id\) return;/);
    assert.match(js, /section\.open = true;/);
    assert.match(js, /primedEnvID = '';/);
});

test('domain counts shown in cards are backed by summary fields', () => {
    assert.match(js, /setCount\('env-work-open'[\s\S]*open_work_items/);
    assert.match(js, /setCount\('env-facts', summary\.fact_count/);
    assert.match(js, /setCount\('env-chain', summary\.attack_chain_nodes/);
    assert.match(js, /setCount\('env-engagements', summary\.open_engagements/);
    assert.match(js, /setCount\('env-capabilities'/);
    assert.match(js, /\/attack-chain'/);
    assert.match(js, /\/members'/);
});

test('streamed artifacts are visible in knowledge memory and open the durable content route', () => {
    const knowledge = section(html, 'environment-section-knowledge');
    assert.match(knowledge, /environment-artifacts-list/);
    assert.match(knowledge, /Streamed artifacts/);
    assert.match(js, /function renderArtifacts\(/);
    assert.match(js, /\/artifacts\?limit=10/);
    assert.match(js, /\/artifacts\/' \+ encodeURIComponent\(a\.id\) \+ '\/content/);
    assert.match(js, /a\.state === 'streaming' \? 'Open received' : 'Open'/);
});
