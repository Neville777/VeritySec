/* Inline Evidence Chain: vertical timeline of findings built as tools complete.
 * Rendered as a persistent card near the top of #chat-messages (rich mode only). */
(function () {
    'use strict';
    if (window.inlineEvidenceChain) return;
    var MAX_ITEMS = 100, PREVIEW = 160;
    var SEV_ORDER = ['critical', 'high', 'medium', 'low', 'info'];
    var SEV_LABEL = { critical: 'Critical', high: 'High', medium: 'Medium', low: 'Low', info: 'Info' };

    var convId = null, items = [], card = null, listEl = null, countEl = null, collapsed = false;
    var cache = (window.__inlineResultCache = window.__inlineResultCache || Object.create(null));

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

    /* severity inference from keywords */
    function inferSeverity(text) {
        var t = text.toLowerCase();
        if (/\bcritical\b|remote code execution|\brce\b|cvss[: ]*(9|10)\b|unauthenticated (admin|access)|root shell|sql injection confirmed/.test(t)) return 'critical';
        if (/\bhigh\b(?! ?(performance|availability|level))|\bvulnerable\b|exploit(able|ed)?\b|sql injection|\bsqli\b|command injection|cvss[: ]*[78]\b|default credentials|weak password|login successful|authentication bypass/.test(t)) return 'high';
        if (/\bmedium\b|\bmoderate\b|\bxss\b|cross-site|csrf|misconfigur|outdated|deprecated|expired|self-signed|directory listing|cvss[: ]*[456]\b/.test(t)) return 'medium';
        if (/\blow\b|information disclosure|banner|missing header|cookie without|cvss[: ]*[123]\b/.test(t)) return 'low';
        if (/\bopen\b|discovered|found|detected|identified|\bports?\b|subdomain|version/.test(t)) return 'info';
        return null;
    }
    function briefFinding(text) {
        var lines = text.split(/\r?\n/).map(function (l) { return l.trim(); }).filter(Boolean);
        var pick = null, re = /critical|high|medium|low|vulnerab|exploit|injection|xss|open|found|discovered|detected|expired|self-signed/i;
        for (var i = 0; i < lines.length; i++) { if (re.test(lines[i])) { pick = lines[i]; break; } }
        if (!pick) pick = lines[0] || '';
        return pick.length > PREVIEW ? pick.slice(0, PREVIEW) + '…' : pick;
    }
    function fmtTime(ts) {
        var d = new Date(ts);
        return ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2) + ':' + ('0' + d.getSeconds()).slice(-2);
    }

    /* card management */
    function chatRoot() { return document.getElementById('chat-messages'); }
    function ensureCard() {
        var root = chatRoot();
        if (!root) return false;
        if (card && card.parentNode === root) return true;
        if (!card) {
            card = el('aside', 'inline-evidence-chain rich-only');
            card.setAttribute('aria-label', 'Evidence chain');
            var head = el('button', 'iec-header');
            head.type = 'button';
            head.appendChild(el('span', 'iec-title', 'Evidence Chain'));
            countEl = el('span', 'iec-count', '0');
            head.appendChild(countEl);
            head.appendChild(el('span', 'iec-chevron', '▾'));
            head.setAttribute('aria-expanded', 'true');
            head.addEventListener('click', function () {
                collapsed = !collapsed;
                card.classList.toggle('iec-collapsed', collapsed);
                head.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
            });
            card.appendChild(head);
            listEl = el('ol', 'iec-list');
            card.appendChild(listEl);
        }
        var summary = root.querySelector(':scope > .inline-assessment-summary');
        if (summary && summary.nextSibling) root.insertBefore(card, summary.nextSibling);
        else if (summary) root.appendChild(card);
        else root.insertBefore(card, root.firstChild);
        return true;
    }
    function rebuild() {
        if (!listEl) return;
        listEl.textContent = '';
        items.forEach(function (it) { listEl.appendChild(buildItem(it)); });
        countEl.textContent = String(items.length);
    }
    function buildItem(it) {
        var li = el('li', 'iec-item iec-sev-' + it.severity);
        li.appendChild(el('span', 'iec-dot'));
        var body = el('div', 'iec-body');
        var top = el('div', 'iec-top');
        top.appendChild(el('span', 'iec-time', fmtTime(it.ts)));
        top.appendChild(el('span', 'iec-tool', it.tool));
        top.appendChild(el('span', 'iec-badge iec-badge-' + it.severity, SEV_LABEL[it.severity]));
        body.appendChild(top);
        body.appendChild(el('div', 'iec-finding', it.brief));
        var full = el('pre', 'iec-full');
        full.hidden = true;
        full.textContent = it.text.length > 6000 ? it.text.slice(0, 6000) + '\n… (truncated)' : it.text;
        var btn = el('button', 'iec-expand', 'Show full output');
        btn.type = 'button';
        btn.addEventListener('click', function () {
            full.hidden = !full.hidden;
            btn.textContent = full.hidden ? 'Show full output' : 'Hide full output';
        });
        body.appendChild(btn);
        body.appendChild(full);
        li.appendChild(body);
        return li;
    }
    function resetFor(cid) {
        if (cid === convId) return;
        convId = cid; items = [];
        if (card && card.parentNode) card.parentNode.removeChild(card);
        if (listEl) listEl.textContent = '';
        if (countEl) countEl.textContent = '0';
    }

    function onCompleted(ev) {
        resetFor(ev.conversationId || null);
        if (!isRich()) return;
        getResultText(ev).then(function (text) {
            if (!text) return;
            var sev = inferSeverity(text);
            if (!sev) return;
            if (convId !== (ev.conversationId || null)) return;
            items.push({ ts: ev.timestamp || Date.now(), tool: ev.toolName || 'tool', severity: sev, brief: briefFinding(text), text: text });
            if (items.length > MAX_ITEMS) items.shift();
            if (!isRich() || !ensureCard()) return;
            var shownBefore = listEl.children.length;
            if (shownBefore !== items.length - 1) rebuild();
            else { listEl.appendChild(buildItem(items[items.length - 1])); countEl.textContent = String(items.length); }
            card.classList.add('iec-pulse');
            setTimeout(function () { card && card.classList.remove('iec-pulse'); }, 600);
        });
    }

    window.inlineEvidenceChain = { inferSeverity: inferSeverity, getItems: function () { return items.slice(); }, severities: SEV_ORDER };
    if (window.chatEventBus) {
        window.chatEventBus.subscribe('tool:completed', onCompleted);
        // re-attach after rich mode toggles back on or the chat DOM is rebuilt
        window.chatEventBus.subscribe('task:started', function (ev) { resetFor(ev.conversationId || null); });
    }
    document.addEventListener('DOMContentLoaded', function () { /* card is created lazily */ });
})();
