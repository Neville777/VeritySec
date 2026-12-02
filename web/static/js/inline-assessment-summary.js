/* Inline Assessment Summary: live risk gauge + counters, prepended to
 * #chat-messages (rich mode only). */
(function () {
    'use strict';
    if (window.inlineAssessmentSummary) return;
    var WEIGHTS = { critical: 40, high: 20, medium: 8, low: 3, info: 0 };
    var SEVS = ['critical', 'high', 'medium', 'low', 'info'];
    var CIRC = 2 * Math.PI * 34;
    var NS = 'http://www.w3.org/2000/svg';

    var st, card, refs, timer = null;
    var cache = (window.__inlineResultCache = window.__inlineResultCache || Object.create(null));

    function fresh(cid) {
        return { cid: cid, start: Date.now(), tools: Object.create(null), sev: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
                 completed: 0, failed: 0, status: 'active', endTime: null, counted: Object.create(null) };
    }
    st = fresh(null);

    function isRich() { return !!(document.body && document.body.classList.contains('rich-mode')); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function stringify(v) { if (v == null) return ''; if (typeof v === 'string') return v; try { return JSON.stringify(v); } catch (e) { return String(v); } }
    function fetchJSON(url) {
        var p = (typeof window.apiFetch === 'function') ? window.apiFetch(url) : fetch(url, { credentials: 'include' });
        return Promise.resolve(p).then(function (r) { return r.json(); });
    }
    function getResultText(ev) {
        var d = (ev.raw && ev.raw.data) || {};
        var fallback = (d.result != null ? stringify(d.result) : '') || stringify(d.resultPreview);
        var pid = d.processDetailId;
        if (!pid) return Promise.resolve(fallback);
        if (!cache[pid]) {
            cache[pid] = fetchJSON('/api/process-details/' + encodeURIComponent(pid)).then(function (j) {
                var pd = j && (j.processDetail || j), data = pd && pd.data;
                if (data && typeof data === 'object') {
                    var r = data.result != null ? data.result : (data.resultPreview != null ? data.resultPreview : data.error);
                    if (r != null) return stringify(r);
                }
                return fallback;
            }).catch(function () { return fallback; });
        }
        return cache[pid].then(function (t) { return t || fallback; });
    }
    function inferSeverity(text) {
        var t = text.toLowerCase();
        if (/\bcritical\b|remote code execution|\brce\b|cvss[: ]*(9|10)\b|unauthenticated (admin|access)|root shell/.test(t)) return 'critical';
        if (/\bhigh\b(?! ?(performance|availability|level))|\bvulnerable\b|exploit(able|ed)?\b|sql injection|\bsqli\b|command injection|cvss[: ]*[78]\b|default credentials|weak password|authentication bypass/.test(t)) return 'high';
        if (/\bmedium\b|\bmoderate\b|\bxss\b|cross-site|csrf|misconfigur|outdated|deprecated|expired|self-signed|directory listing|cvss[: ]*[456]\b/.test(t)) return 'medium';
        if (/\blow\b|information disclosure|banner|missing header|cvss[: ]*[123]\b/.test(t)) return 'low';
        if (/\bopen\b|discovered|found|detected|identified|\bports?\b|subdomain|version/.test(t)) return 'info';
        return null;
    }
    function score() {
        var s = 0;
        SEVS.forEach(function (k) { s += st.sev[k] * WEIGHTS[k]; });
        return Math.min(100, s);
    }
    function fmtElapsed(ms) {
        var s = Math.max(0, Math.floor(ms / 1000)), h = Math.floor(s / 3600), m = Math.floor((s % 3600) / 60);
        s = s % 60;
        return (h ? h + 'h ' : '') + (h || m ? m + 'm ' : '') + s + 's';
    }

    /* build */
    function build() {
        card = el('section', 'inline-assessment-summary rich-only');
        card.setAttribute('aria-label', 'Assessment summary');
        refs = {};
        var gw = el('div', 'ias-gauge');
        var svg = document.createElementNS(NS, 'svg');
        svg.setAttribute('viewBox', '0 0 80 80'); svg.setAttribute('class', 'ias-gauge-svg');
        var bg = document.createElementNS(NS, 'circle');
        [['cx', 40], ['cy', 40], ['r', 34]].forEach(function (a) { bg.setAttribute(a[0], a[1]); });
        bg.setAttribute('class', 'ias-gauge-bg');
        var fg = document.createElementNS(NS, 'circle');
        [['cx', 40], ['cy', 40], ['r', 34]].forEach(function (a) { fg.setAttribute(a[0], a[1]); });
        fg.setAttribute('class', 'ias-gauge-fg');
        fg.setAttribute('stroke-dasharray', String(CIRC)); fg.setAttribute('stroke-dashoffset', String(CIRC));
        fg.setAttribute('transform', 'rotate(-90 40 40)');
        svg.appendChild(bg); svg.appendChild(fg);
        gw.appendChild(svg);
        refs.fg = fg;
        refs.score = el('span', 'ias-score', '0');
        gw.appendChild(refs.score);
        refs.risk = el('span', 'ias-risk-label', 'Risk');
        gw.appendChild(refs.risk);
        card.appendChild(gw);

        var main = el('div', 'ias-main');
        var top = el('div', 'ias-top');
        top.appendChild(el('span', 'ias-title', 'Assessment Summary'));
        refs.status = el('span', 'ias-status ias-status-active', 'Active');
        top.appendChild(refs.status);
        main.appendChild(top);
        refs.sev = {};
        var sevRow = el('div', 'ias-sevs');
        SEVS.forEach(function (k) {
            var c = el('span', 'ias-sev ias-sev-' + k);
            refs.sev[k] = el('b', null, '0');
            c.appendChild(refs.sev[k]);
            c.appendChild(document.createTextNode(' ' + k.charAt(0).toUpperCase() + k.slice(1)));
            sevRow.appendChild(c);
        });
        main.appendChild(sevRow);
        var stats = el('div', 'ias-stats');
        function stat(key, label) {
            var s = el('span', 'ias-stat');
            s.appendChild(el('span', 'ias-stat-label', label));
            refs[key] = el('b', 'ias-stat-val', '0');
            s.appendChild(refs[key]);
            stats.appendChild(s);
        }
        stat('used', 'Tools used'); stat('done', 'Completed'); stat('fail', 'Failed'); stat('time', 'Elapsed');
        main.appendChild(stats);
        card.appendChild(main);
    }
    function paint() {
        if (!card) return;
        var sc = score();
        refs.fg.setAttribute('stroke-dashoffset', String(CIRC * (1 - sc / 100)));
        refs.score.textContent = String(sc);
        var lvl = sc >= 75 ? 'critical' : sc >= 50 ? 'high' : sc >= 25 ? 'medium' : 'low';
        card.setAttribute('data-risk', lvl);
        refs.risk.textContent = lvl.charAt(0).toUpperCase() + lvl.slice(1) + ' risk';
        SEVS.forEach(function (k) { refs.sev[k].textContent = String(st.sev[k]); });
        refs.used.textContent = String(Object.keys(st.tools).length);
        refs.done.textContent = String(st.completed);
        refs.fail.textContent = String(st.failed);
        refs.time.textContent = fmtElapsed((st.endTime || Date.now()) - st.start);
        refs.status.textContent = st.status.charAt(0).toUpperCase() + st.status.slice(1);
        refs.status.className = 'ias-status ias-status-' + st.status;
    }
    function attach() {
        var root = document.getElementById('chat-messages');
        if (!root || !isRich()) return false;
        if (!card) build();
        if (root.firstChild !== card) root.insertBefore(card, root.firstChild);
        paint();
        ensureTimer();
        return true;
    }
    function ensureTimer() {
        if (timer || st.status !== 'active') return;
        timer = setInterval(function () {
            if (st.status !== 'active') { clearInterval(timer); timer = null; }
            if (card && card.isConnected && isRich()) paint();
        }, 1000);
    }

    function reset(cid) {
        if (cid === st.cid) return;
        st = fresh(cid);
        if (card && card.parentNode) card.parentNode.removeChild(card);
        card = null;
    }
    function track(ev) { // guard against cross-conversation leakage
        if (ev.conversationId && st.cid && ev.conversationId !== st.cid) reset(ev.conversationId);
        else if (ev.conversationId && !st.cid) st.cid = ev.conversationId;
    }

    function onEvent(ev) {
        var type = ev.type;
        if (type.indexOf('tool:') !== 0 && type.indexOf('task:') !== 0) return;
        track(ev);
        if (type === 'task:started') {
            if (st.status !== 'active' || st.completed || Object.keys(st.tools).length) { var cid = st.cid; st = fresh(cid); if (card) { card.parentNode && card.parentNode.removeChild(card); card = null; } }
            st.status = 'active';
        } else if (type === 'task:completed') { st.status = 'completed'; st.endTime = Date.now(); }
        else if (type === 'task:failed') { st.status = 'failed'; st.endTime = Date.now(); }
        else if (type === 'task:cancelled') { st.status = 'failed'; st.endTime = Date.now(); }
        else if (ev.toolCallId || ev.toolName) {
            var key = ev.toolCallId || (ev.toolName + ':' + ev.timestamp);
            if (type === 'tool:started' || type === 'tool:queued') st.tools[key] = ev.toolName || 'tool';
            else if (type === 'tool:completed' || type === 'tool:failed') {
                st.tools[key] = ev.toolName || st.tools[key] || 'tool';
                if (!st.counted[key]) {
                    st.counted[key] = 1;
                    if (type === 'tool:completed') {
                        st.completed++;
                        var snapshot = st;
                        getResultText(ev).then(function (text) {
                            var sev = text && inferSeverity(text);
                            if (sev && snapshot === st) { st.sev[sev]++; paint(); }
                        });
                    } else st.failed++;
                }
            }
        }
        if (isRich()) attach();
    }

    window.inlineAssessmentSummary = { getState: function () { return st; }, score: score };
    if (window.chatEventBus) {
        window.chatEventBus.subscribeAll(onEvent);
        // when rich mode toggles on mid-conversation, show current state
        var mo = new MutationObserver(function () { if (isRich() && (st.completed || st.failed || Object.keys(st.tools).length)) attach(); });
        if (document.body) mo.observe(document.body, { attributes: true, attributeFilter: ['class'] });
    }
})();
