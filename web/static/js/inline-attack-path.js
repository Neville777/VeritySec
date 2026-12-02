/* Inline attack-path card (rich mode): stage flow graph built from completed tools. */
(function () {
    'use strict';
    if (window.inlineAttackPath) return;
    var NS = 'http://www.w3.org/2000/svg';

    var STAGES = [
        { id: 'recon', label: 'Recon', icon: '◎', re: /whois|\bdig\b|dns|nslookup|subdomain|subfinder|amass|osint|theharvester|shodan|recon/ },
        { id: 'scan', label: 'Scanning', icon: '◉', re: /nmap|port_?scan|network_?scan|masscan|rustscan|vuln(erability)?_?scan|nuclei|nikto|zap/ },
        { id: 'enum', label: 'Enumeration', icon: '☰', re: /crawler|directory|dir_?brute|gobuster|ffuf|feroxbuster|dirsearch|smb_?enum|enum4linux|ldap|enum/ },
        { id: 'exploit', label: 'Exploitation', icon: '⚡', re: /exploit|metasploit|msf|sqlmap|xss|hydra|brute|commix|searchsploit/ },
        { id: 'post', label: 'Post-Exploit', icon: '⚑', re: /privilege_?escalation|privesc|lateral|credential_?dump|mimikatz|persist|linpeas|winpeas|secretsdump/ },
        { id: 'report', label: 'Reporting', icon: '☷', re: /report|summary/ }
    ];
    var W = 118, H = 44, GAP = 34, PAD = 10, TOP = 14;
    var VB_W = PAD * 2 + STAGES.length * W + (STAGES.length - 1) * GAP;
    var DOT_ROW = TOP + H + 18;

    var state = null, card = null, svgHost = null;

    function isRich() { return document.body && document.body.classList.contains('rich-mode'); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function s(tag, attrs, text) {
        var e = document.createElementNS(NS, tag);
        for (var k in attrs) e.setAttribute(k, attrs[k]);
        if (text != null) e.textContent = text;
        return e;
    }
    function stageOf(name) {
        var n = String(name || '').toLowerCase();
        for (var i = 0; i < STAGES.length; i++) if (STAGES[i].re.test(n)) return i;
        return -1;
    }
    function reset(cid) {
        state = { cid: cid, tools: [], running: {}, done: 0 };
        if (card && card.parentNode) card.parentNode.removeChild(card);
        card = null;
    }
    function ensure(ev) {
        var cid = ev.conversationId || null;
        if (!state || state.cid !== cid) reset(cid);
    }
    function findHost() {
        var tls = document.querySelectorAll('.progress-timeline');
        if (tls.length) return tls[tls.length - 1];
        return document.getElementById('progress-timeline') || document.getElementById('chat-messages');
    }
    function activeStage() {
        var best = -1;
        for (var k in state.running) if (state.running[k] > best) best = state.running[k];
        return best;
    }
    function render() {
        if (!isRich() || !state || state.done < 2) return;
        var host = findHost();
        if (!host) return;
        if (!card) {
            card = el('div', 'iap-card rich-only');
            card.appendChild(el('div', 'iap-title', 'Attack Path'));
            svgHost = el('div', 'iap-svg-wrap');
            card.appendChild(svgHost);
        }
        if (card.parentNode !== host || host.lastElementChild !== card) host.appendChild(card);

        var byStage = STAGES.map(function () { return []; });
        var reached = -1;
        state.tools.forEach(function (t) { byStage[t.stage].push(t); if (t.stage > reached) reached = t.stage; });
        var active = activeStage();

        var maxDots = 0;
        byStage.forEach(function (a) { maxDots = Math.max(maxDots, Math.min(a.length, 6)); });
        var vbH = DOT_ROW + 14;
        var svg = s('svg', { viewBox: '0 0 ' + VB_W + ' ' + vbH, class: 'iap-svg', role: 'img', 'aria-label': 'Attack path progression' });
        var defs = s('defs', {});
        var mk = s('marker', { id: 'iap-arrow', viewBox: '0 0 8 8', refX: '7', refY: '4', markerWidth: '6', markerHeight: '6', orient: 'auto' });
        mk.appendChild(s('path', { d: 'M0,0 L8,4 L0,8 z', class: 'iap-arrow-head' }));
        defs.appendChild(mk);
        svg.appendChild(defs);

        STAGES.forEach(function (st, i) {
            var x = PAD + i * (W + GAP);
            var tools = byStage[i];
            var cls = 'iap-stage';
            var isActive = i === active;
            var isDone = tools.length > 0 && !isActive;
            cls += isActive ? ' iap-active' : isDone ? ' iap-done' : ' iap-future';
            var g = s('g', { class: cls });
            if (i < STAGES.length - 1) {
                var lit = i < reached || (tools.length > 0 && byStage[i + 1].length > 0);
                svg.appendChild(s('line', { x1: x + W + 2, y1: TOP + H / 2, x2: x + W + GAP - 3, y2: TOP + H / 2, class: 'iap-edge' + (lit ? ' iap-edge-lit' : ''), 'marker-end': 'url(#iap-arrow)' }));
            }
            g.appendChild(s('rect', { x: x, y: TOP, width: W, height: H, rx: 10, class: 'iap-box' }));
            g.appendChild(s('text', { x: x + 16, y: TOP + H / 2 + 5, class: 'iap-icon', 'text-anchor': 'middle' }, st.icon));
            g.appendChild(s('text', { x: x + 30, y: TOP + H / 2 + 4, class: 'iap-label' }, st.label));
            if (isDone) {
                g.appendChild(s('circle', { cx: x + W - 4, cy: TOP + 2, r: 8, class: 'iap-check-bg' }));
                g.appendChild(s('path', { d: 'M' + (x + W - 8) + ',' + (TOP + 2) + ' l3,3 l5,-6', class: 'iap-check' }));
            }
            tools.slice(-6).forEach(function (t, j) {
                var dot = s('circle', { cx: x + 10 + j * 14, cy: DOT_ROW, r: 5, class: 'iap-dot' + (t.ok ? '' : ' iap-dot-fail') });
                dot.appendChild(s('title', {}, t.name + (t.ok ? '' : ' (failed)')));
                g.appendChild(dot);
            });
            if (tools.length > 6) g.appendChild(s('text', { x: x + 10 + 6 * 14, y: DOT_ROW + 4, class: 'iap-more' }, '+' + (tools.length - 6)));
            svg.appendChild(g);
        });
        while (svgHost.firstChild) svgHost.removeChild(svgHost.firstChild);
        svgHost.appendChild(svg);
    }
    function start(ev) {
        ensure(ev);
        var st = stageOf(ev.toolName);
        if (st < 0) return;
        state.running[ev.toolCallId || ev.toolName] = st;
        render();
    }
    function finish(ok) {
        return function (ev) {
            ensure(ev);
            delete state.running[ev.toolCallId || ev.toolName];
            var st = stageOf(ev.toolName);
            if (st < 0) { render(); return; }
            state.tools.push({ name: ev.toolName, stage: st, ok: ok });
            state.done++;
            render();
        };
    }
    function init() {
        if (!window.chatEventBus) return false;
        chatEventBus.subscribe('tool:started', start);
        chatEventBus.subscribe('tool:completed', finish(true));
        chatEventBus.subscribe('tool:failed', finish(false));
        chatEventBus.subscribe('task:completed', function () { if (state) { state.running = {}; render(); } });
        window.addEventListener('veritysec:rich-mode-change', function () {
            if (card && !isRich() && card.parentNode) card.parentNode.removeChild(card);
            else render();
        });
        return true;
    }
    window.inlineAttackPath = { stageOf: stageOf, stages: STAGES.map(function (x) { return x.id; }), reset: function () { reset(null); } };
    if (!init()) window.addEventListener('DOMContentLoaded', init, { once: true });
})();
