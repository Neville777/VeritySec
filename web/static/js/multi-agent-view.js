/* Multi-agent view: agent status bar, sub-agent reply bubbles, plan checklist.
 * Active only in rich mode with >1 distinct einoAgent seen in the conversation. */
(function () {
    'use strict';
    if (window.multiAgentView) return;

    var AGENT_COLORS = ['#00e5a0', '#7c5cfc', '#00b4d8', '#ff6b6b', '#ffd93d', '#ff8fab'];
    var EVT = 'veritysec:stream-event';

    var agents = new Map();     // name -> {name, role, color, status, tools:Set, failed, collapsed}
    var order = [];
    var filter = null;          // agent name or null (All)
    var convId = null;
    var streams = new Map();    // streamId -> {bubble, body, agent, text}
    var plan = null;            // [{text,status}]
    var bar = null, planCard = null;

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    }
    function container() { return document.getElementById('chat-messages'); }
    function multi() { return order.length > 1 && document.body.classList.contains('rich-mode'); }

    function curConv() {
        return window.currentConversationId ||
            (typeof currentConversationId !== 'undefined' ? currentConversationId : null) || null;
    }

    function reset() {
        agents.clear(); order = []; filter = null; streams.clear(); plan = null;
        if (bar) { bar.remove(); bar = null; }
        if (planCard) { planCard.remove(); planCard = null; }
        applyFilter();
    }

    function checkConv() {
        var c = curConv();
        if (c !== convId) { convId = c; reset(); }
    }

    function getAgent(name, role) {
        var a = agents.get(name);
        if (!a) {
            a = { name: name, role: role || null, color: AGENT_COLORS[order.length % AGENT_COLORS.length],
                  status: 'active', tools: new Set(), failed: false, collapsed: false };
            agents.set(name, a); order.push(name);
        } else if (role) a.role = role;
        return a;
    }

    function stateOf(a) {
        if (a.failed) return 'failed';
        if (a.tools.size) return 'working';
        return a.status === 'idle' ? 'idle' : 'active';
    }

    /* ---------- status bar ---------- */
    function ensureBar() {
        var c = container();
        if (!c) return null;
        if (!bar) {
            bar = el('div', 'mav-bar rich-only');
            bar.setAttribute('role', 'toolbar');
            bar.setAttribute('aria-label', 'Agents');
        }
        if (bar.parentNode !== c) {
            var summary = c.querySelector('.assessment-summary, #assessment-summary');
            if (summary && summary.parentNode === c) summary.insertAdjacentElement('afterend', bar);
            else c.insertBefore(bar, c.firstChild);
        }
        if (planCard && planCard.parentNode !== c && plan) bar.insertAdjacentElement('afterend', planCard);
        return bar;
    }

    function chip(label, state, color, count, active, onClick) {
        var b = el('button', 'mav-chip mav-' + state + (active ? ' mav-selected' : ''));
        b.type = 'button';
        b.style.setProperty('--mav-color', color);
        b.appendChild(el('span', 'mav-dot'));
        b.appendChild(el('span', 'mav-name', label));
        if (count) b.appendChild(el('span', 'mav-count', '(' + count + (count === 1 ? ' tool)' : ' tools)')));
        b.addEventListener('click', onClick);
        return b;
    }

    function render() {
        checkConv();
        if (!multi()) {
            if (bar) bar.style.display = 'none';
            if (planCard) planCard.style.display = 'none';
            applyFilter();
            return;
        }
        var b = ensureBar();
        if (!b) return;
        b.style.display = '';
        b.textContent = '';
        b.appendChild(chip('All', 'all', 'var(--accent-color, #00e5a0)', 0, filter === null, function () { setFilter(null); }));
        order.forEach(function (n) {
            var a = agents.get(n);
            b.appendChild(chip(a.name, stateOf(a), a.color, a.tools.size, filter === n, function () {
                setFilter(filter === n ? null : n);
            }));
        });
        renderPlan();
        applyFilter();
    }

    function setFilter(n) { filter = n; render(); }

    function applyFilter() {
        var c = container();
        if (!c) return;
        var on = multi() && filter;
        c.classList.toggle('mav-filtering', !!on);
        c.querySelectorAll('[data-eino-agent], .mav-msg').forEach(function (n) {
            var who = n.classList.contains('mav-msg') ? n.dataset.mavAgent : n.dataset.einoAgent;
            n.classList.toggle('mav-hidden', !!(on && who !== filter));
        });
    }

    /* ---------- sub-agent messages ---------- */
    function makeBubble(a, streamId) {
        var c = container();
        if (!c) return null;
        var wrap = el('div', 'message assistant mav-msg rich-only');
        wrap.dataset.mavAgent = a.name;
        wrap.style.setProperty('--mav-color', a.color);
        var badge = el('button', 'mav-badge', a.name);
        badge.type = 'button';
        badge.title = 'Collapse / expand messages from ' + a.name;
        badge.addEventListener('click', function () {
            a.collapsed = !a.collapsed;
            c.querySelectorAll('.mav-msg').forEach(function (m) {
                if (m.dataset.mavAgent === a.name) m.classList.toggle('mav-collapsed', a.collapsed);
            });
        });
        var body = el('div', 'mav-body');
        wrap.appendChild(badge); wrap.appendChild(body);
        if (a.collapsed) wrap.classList.add('mav-collapsed');
        c.appendChild(wrap);
        if (streamId) wrap.dataset.streamId = streamId;
        applyFilter();
        return { bubble: wrap, body: body, agent: a, text: '' };
    }

    function onRaw(raw) {
        var d = raw.data || {};
        var t = raw.type;
        if (t === 'eino_agent_reply_stream_start' || t === 'eino_agent_reply_stream_delta' ||
            t === 'eino_agent_reply_stream_end' || t === 'eino_agent_reply') {
            if (!d.einoAgent || !multi()) {
                if (d.einoAgent) getAgent(d.einoAgent, d.einoRole);
                if (!multi()) return;
            }
            var a = getAgent(d.einoAgent || 'agent', d.einoRole);
            var id = d.streamId || null;
            var s = id ? streams.get(id) : null;
            if (t === 'eino_agent_reply_stream_start') {
                if (!id) return;
                s = makeBubble(a, id);
                if (s) { s.bubble.classList.add('mav-streaming'); streams.set(id, s); }
            } else if (t === 'eino_agent_reply_stream_delta') {
                if (!id) return;
                if (!s) { s = makeBubble(a, id); if (!s) return; s.bubble.classList.add('mav-streaming'); streams.set(id, s); }
                var delta = raw.message || d.delta || '';
                s.text += delta;
                s.body.textContent = s.text;
            } else if (t === 'eino_agent_reply_stream_end') {
                if (s) {
                    if (raw.message && !s.text) { s.text = raw.message; s.body.textContent = s.text; }
                    s.bubble.classList.remove('mav-streaming');
                    streams.delete(id);
                }
            } else {
                if (id && streams.has(id)) return;
                var ns = makeBubble(a, id);
                if (ns) { ns.body.textContent = raw.message || ''; }
            }
            var c = container();
            if (c && c.scrollHeight - c.scrollTop - c.clientHeight < 200) c.scrollTop = c.scrollHeight;
            return;
        }
        if (t === 'progress') extractPlan(raw);
    }

    /* ---------- plan / coordination ---------- */
    function normStatus(s) {
        s = String(s || '').toLowerCase();
        if (/done|complete|success|finish/.test(s)) return 'done';
        if (/progress|running|active|doing|current/.test(s)) return 'active';
        return 'pending';
    }

    function extractPlan(raw) {
        var d = raw.data || {};
        var arr = d.plan || d.steps || d.planSteps || (d.plan && d.plan.steps);
        if (arr && !Array.isArray(arr) && Array.isArray(arr.steps)) arr = arr.steps;
        var out = null;
        if (Array.isArray(arr) && arr.length) {
            out = arr.map(function (s, i) {
                if (typeof s === 'string') return { text: s, status: 'pending' };
                var cur = d.currentStep != null && (d.currentStep === i || d.currentStep === i + 1);
                var st = normStatus(s.status || s.state);
                return { text: String(s.title || s.step || s.description || s.content || s.name || ''),
                         status: (st === 'pending' && cur) ? 'active' : st };
            });
        } else if (raw.message) {
            var lines = String(raw.message).split('\n'), found = [];
            lines.forEach(function (l) {
                var m = /^\s*(?:[-*]\s*)?\[([ xX~>])\]\s+(.+)$/.exec(l) ||
                        /^\s*(?:[-*]\s*)?(✅|🔄|⬜)\s*(.+)$/.exec(l);
                if (m) {
                    var k = m[1];
                    found.push({ text: m[2], status: (k === 'x' || k === 'X' || k === '✅') ? 'done' :
                        (k === '~' || k === '>' || k === '🔄') ? 'active' : 'pending' });
                }
            });
            if (found.length) out = found;
        }
        if (out) { plan = out; render(); }
    }

    function renderPlan() {
        if (!plan || !plan.length) { if (planCard) planCard.style.display = 'none'; return; }
        if (!planCard) planCard = el('div', 'mav-plan rich-only');
        planCard.style.display = '';
        planCard.textContent = '';
        planCard.appendChild(el('div', 'mav-plan-title', 'Plan'));
        var ul = el('ul', 'mav-plan-list');
        var icons = { done: '✅', active: '🔄', pending: '⬜' };
        plan.forEach(function (s) {
            var li = el('li', 'mav-step mav-step-' + s.status);
            li.appendChild(el('span', 'mav-step-icon', icons[s.status]));
            li.appendChild(el('span', 'mav-step-text', s.text));
            ul.appendChild(li);
        });
        planCard.appendChild(ul);
        if (bar && planCard.previousSibling !== bar) bar.insertAdjacentElement('afterend', planCard);
    }

    /* ---------- wiring ---------- */
    function wire() {
        var bus = window.chatEventBus;
        if (bus) {
            bus.subscribe('agent:active', function (ev) {
                checkConv();
                if (!ev.agentName) return;
                var a = getAgent(ev.agentName, ev.agentRole);
                a.status = 'active'; a.failed = false;
                render();
            });
            bus.subscribe('agent:idle', function (ev) {
                var a = ev.agentName && agents.get(ev.agentName);
                if (a) { a.status = 'idle'; render(); }
            });
            bus.subscribe('agent:completed', function (ev) {
                var a = ev.agentName && agents.get(ev.agentName);
                if (a) { a.status = 'idle'; a.tools.clear(); render(); }
            });
            bus.subscribe('tool:started', function (ev) {
                var a = ev.agentName && agents.get(ev.agentName);
                if (a) { a.tools.add(ev.toolCallId || ('t' + Date.now() + Math.random())); a.failed = false; render(); }
            });
            ['tool:completed', 'tool:failed', 'tool:blocked'].forEach(function (type) {
                bus.subscribe(type, function (ev) {
                    var a = ev.agentName && agents.get(ev.agentName);
                    if (!a) return;
                    if (ev.toolCallId) a.tools.delete(ev.toolCallId);
                    else if (a.tools.size) a.tools.delete(a.tools.values().next().value);
                    if (type === 'tool:failed') a.failed = true;
                    render();
                });
            });
            bus.subscribe('task:completed', function () { agents.forEach(function (a) { a.tools.clear(); }); render(); });
        }
        window.addEventListener(EVT, function (e) {
            var raw = e.detail && e.detail.__raw;
            if (!raw) return;
            try { checkConv(); onRaw(raw); } catch (err) { console.error('[multiAgentView]', err); }
        });
        new MutationObserver(function () { render(); })
            .observe(document.body, { attributes: true, attributeFilter: ['class'] });
        window.addEventListener('conversationChanged', function () { checkConv(); render(); });
    }

    window.multiAgentView = {
        getAgents: function () { return order.map(function (n) { return agents.get(n); }); },
        setFilter: setFilter,
        render: render
    };
    wire();
})();
