// DOM side of delegation between AI participants: the delegation card, the contribution bubble decoration,
// the approval-card variant and the SSE / loadConversation wiring. Loaded after chat.js; it only calls
// chat.js / monitor.js globals at runtime. All decisions live in delegation.js (pure).
// Provider/model/objective text is only ever written as text nodes (or escaped exactly once for the HITL
// HTML string); never innerHTML with server text.
(function () {
    'use strict';
    var D = window.VeritySecDelegation;
    if (!D) return;
    var MS = window.VeritySecModelSwitch || null;

    var views = {};      // id -> view-model
    var ui = {};         // id -> { open, evOpen, objOpen, detail, detailStatus, busy, error, cancelMsg }
    var cards = {};      // id -> element
    var state = { convId: '', authors: {} };
    var observer = null;
    var observed = null;
    var placeQueued = false;

    // Same i18next-escaping workaround as model-switch-ui.js: ask for the raw template, substitute ourselves.
    function tr(key, fallback, params) {
        var out = '';
        if (typeof window.t === 'function') {
            try {
                var keep = {};
                Object.keys(params || {}).forEach(function (k) { keep[k] = '{{' + k + '}}'; });
                var v = window.t(key, keep);
                if (v && v !== key) out = String(v);
            } catch (e) { /* fall through */ }
        }
        return D.interpolate(out || fallback, params);
    }

    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function esc(s) {
        return String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
    }

    function uiState(id) {
        if (!ui[id]) ui[id] = { open: false, evOpen: false, objOpen: false, detail: null, detailStatus: '', busy: false, error: '', cancelMsg: '' };
        return ui[id];
    }

    function messagesRoot() { return document.getElementById('chat-messages'); }

    function findMessageEl(backendId) {
        if (!backendId) return null;
        var root = messagesRoot();
        if (!root) return null;
        var nodes = root.querySelectorAll('.message[data-backend-message-id]');
        for (var i = 0; i < nodes.length; i++) {
            if (nodes[i].dataset.backendMessageId === String(backendId)) return nodes[i];
        }
        return null;
    }

    // ---------------------------------------------------------------- participants

    function slotFromIndex(ci) {
        return MS && typeof MS.colorToken === 'function' ? MS.colorToken(ci) : ((Number(ci) || 0) % 8) + 1;
    }

    function hashSlot(s) {
        var h = 0;
        for (var i = 0; i < s.length; i++) h = (h * 31 + s.charCodeAt(i)) >>> 0;
        return (h % 8) + 1;
    }

    function requesterInfo(vm) {
        var m = state.authors[vm.requestedByMessageId];
        if (m && m.author && MS && MS.hasAuthor(m.author)) {
            return { label: MS.participantLabel(m.author), slot: slotFromIndex(m.author.colorIndex) };
        }
        var node = findMessageEl(vm.requestedByMessageId);
        if (node) {
            var lab = node.querySelector('.message-author-chip .message-author-label');
            var chip = node.querySelector('.message-author-chip');
            if (lab && lab.textContent) return { label: lab.textContent, slot: Number(chip && chip.getAttribute('data-pc')) || 1 };
        }
        return { label: tr('delegation.headerUnknownRequester', 'The assistant'), slot: 1 };
    }

    function targetInfo(vm) {
        var name = String(vm.targetChannelName || '').trim() || String(vm.targetModel || '').trim() || String(vm.targetChannelId || '').trim() || '?';
        var slot = 0;
        var node = findMessageEl(vm.resultMessageId);
        if (node && node.getAttribute('data-participant-color')) slot = Number(node.getAttribute('data-participant-color')) || 0;
        if (!slot && state.authors[vm.resultMessageId] && state.authors[vm.resultMessageId].author) {
            slot = slotFromIndex(state.authors[vm.resultMessageId].author.colorIndex);
        }
        if (!slot) slot = hashSlot(String(vm.targetChannelId || name));
        return { label: name, slot: slot };
    }

    function chipSpan(info) {
        var c = el('span', 'delegation-who');
        c.setAttribute('data-pc', String(info.slot));
        c.setAttribute('dir', 'auto');
        c.textContent = info.label;
        return c;
    }

    // Build "{{from}} asked {{to}}" as nodes so the chips keep their own colour and direction.
    function templateNodes(key, fallback, nodes) {
        var keep = {};
        Object.keys(nodes).forEach(function (k) { keep[k] = '{{' + k + '}}'; });
        var tpl = tr(key, fallback, keep);
        var frag = document.createDocumentFragment();
        var re = /\{\{\s*(\w+)\s*\}\}/g, last = 0, m;
        while ((m = re.exec(tpl))) {
            if (m.index > last) frag.appendChild(document.createTextNode(tpl.slice(last, m.index)));
            if (nodes[m[1]]) frag.appendChild(nodes[m[1]]);
            last = m.index + m[0].length;
        }
        if (last < tpl.length) frag.appendChild(document.createTextNode(tpl.slice(last)));
        return frag;
    }

    // ---------------------------------------------------------------- card

    function stateLabel(meta) { return tr(meta.key, meta.fallback); }

    function renderSummary(vm, box) {
        var u = uiState(vm.id);
        var meta = D.stateMeta(vm);
        box.textContent = '';
        var req = requesterInfo(vm);
        var tgt = targetInfo(vm);

        var head = el('div', 'delegation-card-head');
        var icon = el('span', 'delegation-card-icon', '⇄');
        icon.setAttribute('aria-hidden', 'true');
        var title = el('span', 'delegation-card-title');
        title.appendChild(templateNodes('delegation.header', '{{from}} asked {{to}}', { from: chipSpan(req), to: chipSpan(tgt) }));
        var pill = el('span', 'delegation-state-pill');
        pill.setAttribute('data-severity', meta.severity);
        pill.setAttribute('role', 'status');
        pill.setAttribute('aria-live', 'polite');
        var pIcon = el('span', 'delegation-state-icon', meta.icon);
        pIcon.setAttribute('aria-hidden', 'true');
        pill.appendChild(pIcon);
        pill.appendChild(el('span', 'delegation-state-text', stateLabel(meta)));
        head.appendChild(icon);
        head.appendChild(title);
        head.appendChild(pill);
        box.appendChild(head);

        if (vm.objective) {
            var p = el('p', 'delegation-objective');
            p.setAttribute('dir', 'auto');
            var text = String(vm.objective);
            var long = text.length > 280;
            p.textContent = long && !u.objOpen ? text.slice(0, 280) + '…' : text;
            box.appendChild(el('span', 'delegation-label', tr('delegation.objective', 'Task')));
            box.appendChild(p);
            if (long) {
                var more = el('button', 'delegation-link-btn', u.objOpen ? tr('delegation.lessText', 'Show less') : tr('delegation.moreText', 'Show more'));
                more.type = 'button';
                more.setAttribute('aria-expanded', u.objOpen ? 'true' : 'false');
                more.addEventListener('click', function () { u.objOpen = !u.objOpen; render(vm.id); });
                box.appendChild(more);
            }
        }

        var steps = el('ol', 'delegation-steps');
        steps.setAttribute('aria-label', tr('delegation.progressLabel', 'Delegation progress'));
        D.stepModel(vm).forEach(function (s) {
            var li = el('li', 'delegation-step');
            li.setAttribute('data-step-state', s.state);
            var mark = { done: '✓', current: '●', stopped: '■', pending: '○', skipped: '–' }[s.state] || '○';
            var mk = el('span', 'delegation-step-mark', mark);
            mk.setAttribute('aria-hidden', 'true');
            li.appendChild(mk);
            var label = tr(s.labelKey, s.fallback);
            li.appendChild(el('span', 'delegation-step-label', label));
            if (s.state === 'current') li.setAttribute('aria-current', 'step');
            if (s.state === 'stopped') li.appendChild(el('span', 'delegation-sr-only', ' (' + tr('delegation.stepStopped', 'stopped here') + ')'));
            steps.appendChild(li);
        });
        box.appendChild(steps);

        var reason = meta.state !== 'completed' ? D.reasonFor(vm) : null;
        if (reason) {
            var rp = el('p', 'delegation-reason');
            rp.setAttribute('role', 'note');
            rp.setAttribute('dir', 'auto');
            rp.textContent = reason.text || tr(reason.key, reason.fallback);
            rp.setAttribute('data-severity', meta.severity);
            box.appendChild(rp);
        }

        var ev = D.summariseEvidence(vm.evidenceRefs, u.evOpen ? 100000 : 3);
        var evBox = el('div', 'delegation-evidence');
        var provider = vm.targetProvider || tr('delegation.hitl.unknownProvider', 'an external provider');
        var line;
        if (ev.count === 0) line = tr('delegation.evidenceNone', 'No evidence items are shared');
        else if (ev.count === 1) line = tr('delegation.evidenceOne', 'Shares 1 evidence item with {{provider}}', { provider: provider });
        else line = tr('delegation.evidenceMany', 'Shares {{count}} evidence items with {{provider}}', { count: ev.count, provider: provider });
        var evLine = el('span', 'delegation-evidence-line', line);
        evLine.setAttribute('dir', 'auto');
        evBox.appendChild(evLine);
        if (ev.shown.length) {
            var ul = el('ul', 'delegation-evidence-list');
            ev.shown.forEach(function (r) { var li = el('li', null, r); li.setAttribute('dir', 'auto'); ul.appendChild(li); });
            evBox.appendChild(ul);
            if (ev.hidden > 0 || u.evOpen) {
                var tog = el('button', 'delegation-link-btn', u.evOpen ? tr('delegation.showLessEvidence', 'Show fewer') : tr('delegation.showAllEvidence', 'Show all ({{count}})', { count: ev.count }));
                tog.type = 'button';
                tog.setAttribute('aria-expanded', u.evOpen ? 'true' : 'false');
                tog.addEventListener('click', function () { u.evOpen = !u.evOpen; render(vm.id); });
                evBox.appendChild(tog);
            }
        }
        box.appendChild(evBox);

        var cost = D.formatCost(vm.costUsd);
        var tok = D.formatTokens(vm.tokens);
        if (cost || tok) {
            var parts = [];
            if (cost) parts.push(tr('delegation.cost', 'Cost') + ': ' + cost);
            if (tok) parts.push(tr('delegation.tokens', '{{count}} tokens', { count: tok }));
            box.appendChild(el('p', 'delegation-usage', parts.join(' · ')));
        }

        var actions = el('div', 'delegation-actions');
        var insp = el('button', 'btn-secondary delegation-inspect-btn', u.open ? tr('delegation.inspectHide', 'Hide details') : tr('delegation.inspect', 'Inspect'));
        insp.type = 'button';
        insp.setAttribute('aria-expanded', u.open ? 'true' : 'false');
        insp.setAttribute('aria-controls', 'delegation-detail-' + vm.id);
        insp.addEventListener('click', function () { toggleDetail(vm.id); });
        actions.appendChild(insp);
        if (D.canCancel(vm)) {
            var cb = el('button', 'btn-secondary delegation-cancel-btn', u.busy ? tr('delegation.cancelling', 'Cancelling…') : tr('delegation.cancel', 'Cancel'));
            cb.type = 'button';
            cb.disabled = !!u.busy;
            cb.setAttribute('data-require-permission', 'chat:write');
            cb.addEventListener('click', function () { cancelDelegation(vm.id); });
            actions.appendChild(cb);
        }
        if (u.cancelMsg) {
            var cm = el('span', 'delegation-cancel-msg', u.cancelMsg);
            cm.setAttribute('role', 'alert');
            actions.appendChild(cm);
        }
        box.appendChild(actions);
    }

    function contributionText(c) {
        if (c == null) return '';
        if (typeof c === 'string') return c;
        if (typeof c === 'object') return String(c.content || c.text || c.message || '');
        return String(c);
    }

    function unverifiedBadge() {
        var b = el('span', 'delegation-unverified-badge');
        var tip = tr('delegation.unverifiedHint', 'This is a claim made by another model. It has not been verified; check it against the stored evidence before relying on it.');
        b.setAttribute('title', tip);
        b.setAttribute('aria-label', tr('delegation.unverified', 'Unverified contribution') + '. ' + tip);
        b.tabIndex = 0;
        var i = el('span', 'delegation-unverified-icon', '⚠');
        i.setAttribute('aria-hidden', 'true');
        b.appendChild(i);
        b.appendChild(el('span', null, tr('delegation.unverified', 'Unverified contribution')));
        return b;
    }

    function renderDetail(vm, box) {
        var u = uiState(vm.id);
        box.textContent = '';
        box.hidden = !u.open;
        if (!u.open) return;
        if (u.error) {
            var er = el('p', 'delegation-detail-error', u.error);
            er.setAttribute('role', 'alert');
            box.appendChild(er);
        }
        if (!u.detail) {
            if (!u.error) box.appendChild(el('p', 'delegation-detail-loading', tr('delegation.loading', 'Loading…')));
            return;
        }
        var d = u.detail;
        var sent = el('section', 'delegation-detail-section');
        sent.appendChild(el('h4', null, tr('delegation.sentTitle', 'Sent to the delegate (exact package)')));
        var ctxText = '';
        if (d.context != null) {
            ctxText = typeof d.context === 'string' ? d.context : JSON.stringify(d.context, null, 2);
        }
        var pre = el('pre', 'delegation-pre', ctxText);
        pre.setAttribute('tabindex', '0');
        pre.setAttribute('dir', 'auto');
        pre.setAttribute('aria-label', tr('delegation.sentTitle', 'Sent to the delegate (exact package)'));
        sent.appendChild(pre);
        sent.appendChild(el('p', 'delegation-note', tr('delegation.sentNote', 'Secrets are redacted in this package.')));
        box.appendChild(sent);

        var ret = el('section', 'delegation-detail-section');
        ret.appendChild(el('h4', null, tr('delegation.returnedTitle', 'Contribution received')));
        var text = contributionText(d.contribution);
        if (text) {
            ret.appendChild(unverifiedBadge());
            var body = el('div', 'delegation-contribution-text', text);
            body.setAttribute('dir', 'auto');
            ret.appendChild(body);
        } else {
            ret.appendChild(el('p', 'delegation-note', tr('delegation.noContribution', 'No contribution was returned.')));
        }
        box.appendChild(ret);
        var usage = d.usage || {};
        var bits = [];
        if (usage.costUsd != null && D.formatCost(usage.costUsd)) bits.push(tr('delegation.cost', 'Cost') + ': ' + D.formatCost(usage.costUsd));
        if (usage.tokens != null && D.formatTokens(usage.tokens)) bits.push(tr('delegation.tokens', '{{count}} tokens', { count: D.formatTokens(usage.tokens) }));
        if (usage.model) bits.push(String(usage.model));
        if (bits.length) box.appendChild(el('p', 'delegation-usage', bits.join(' · ')));
    }

    function buildCard(id) {
        var card = el('section', 'delegation-card');
        card.setAttribute('data-delegation-id', id);
        card.setAttribute('role', 'group');
        card.setAttribute('aria-label', tr('delegation.cardLabel', 'Delegation to another model'));
        card.appendChild(el('div', 'delegation-summary'));
        var det = el('div', 'delegation-detail');
        det.id = 'delegation-detail-' + id;
        det.hidden = true;
        card.appendChild(det);
        return card;
    }

    function render(id) {
        var vm = views[id];
        if (!vm) return null;
        var card = cards[id];
        if (!card || !card.isConnected) {
            var existing = document.querySelector('.delegation-card[data-delegation-id="' + (window.CSS && CSS.escape ? CSS.escape(id) : id) + '"]');
            card = existing || buildCard(id);
            cards[id] = card;
        }
        card.setAttribute('data-state', D.displayState(vm));
        renderSummary(vm, card.querySelector('.delegation-summary'));
        renderDetail(vm, card.querySelector('.delegation-detail'));
        decorateContributionFor(vm);
        return card;
    }

    // ---------------------------------------------------------------- placement

    function lastAssistantEl() {
        var root = messagesRoot();
        if (!root) return null;
        var all = root.querySelectorAll('.message.assistant');
        return all.length ? all[all.length - 1] : null;
    }

    function place() {
        placeQueued = false;
        var root = messagesRoot();
        if (!root) return;
        stopObserving();
        try {
            D.groupByAnchor(Object.keys(views).map(function (k) { return views[k]; })).forEach(function (g) {
                var anchor = findMessageEl(g.anchorId);
                if (!anchor) {
                    var firstResult = g.items.map(function (d) { return findMessageEl(d.resultMessageId); }).filter(Boolean)[0];
                    anchor = firstResult ? firstResult.previousElementSibling : lastAssistantEl();
                }
                var cursor = anchor;
                D.placementSequence(g.items).forEach(function (s) {
                    var node = s.type === 'card' ? render(s.id) : findMessageEl(s.id);
                    if (!node || node === anchor) return;
                    if (!cursor) {
                        if (node.parentNode !== root) root.appendChild(node);
                    } else if (cursor.nextElementSibling !== node) {
                        cursor.parentNode.insertBefore(node, cursor.nextSibling);
                    }
                    cursor = node;
                });
            });
        } finally {
            startObserving();
        }
    }

    function schedulePlace() {
        if (placeQueued) return;
        placeQueued = true;
        (window.requestAnimationFrame || function (f) { return setTimeout(f, 16); })(place);
    }

    function startObserving() {
        var root = messagesRoot();
        if (!root || typeof MutationObserver === 'undefined') return;
        if (!observer) observer = new MutationObserver(function () { schedulePlace(); });
        if (observed !== root) { observer.disconnect(); observed = root; }
        observer.observe(root, { childList: true });
    }

    function stopObserving() { if (observer) observer.disconnect(); }

    // ---------------------------------------------------------------- contribution bubble

    function decorateContributionFor(vm) {
        if (!vm.resultMessageId) return;
        var node = findMessageEl(vm.resultMessageId);
        if (!node) return;
        decorateContribution(node, vm);
    }

    function decorateContribution(messageEl, vm) {
        var content = messageEl.querySelector('.message-content');
        if (!content) return;
        messageEl.querySelectorAll('[data-dl-added="1"]').forEach(function (n) { n.remove(); });
        messageEl.classList.add('delegation-contribution');
        messageEl.setAttribute('data-delegation-id', vm.id);
        var bubble = content.querySelector('.message-bubble');
        var empty = !bubble || !String(bubble.textContent || '').trim();
        messageEl.classList.toggle('delegation-contribution-empty', empty);
        if (empty) return;
        var row = el('div', 'delegation-contrib-row');
        row.setAttribute('data-dl-added', '1');
        row.appendChild(unverifiedBadge());
        var collapsed = messageEl.classList.contains('delegation-contribution-collapsed');
        var tog = el('button', 'btn-secondary delegation-collapse-btn', collapsed ? tr('delegation.expand', 'Expand') : tr('delegation.collapse', 'Collapse'));
        tog.type = 'button';
        tog.setAttribute('aria-expanded', collapsed ? 'false' : 'true');
        tog.addEventListener('click', function () {
            var c = messageEl.classList.toggle('delegation-contribution-collapsed');
            tog.setAttribute('aria-expanded', c ? 'false' : 'true');
            tog.textContent = c ? tr('delegation.expand', 'Expand') : tr('delegation.collapse', 'Collapse');
        });
        row.appendChild(tog);
        var chip = content.querySelector('.message-author-chip');
        content.insertBefore(row, chip ? chip.nextSibling : (bubble || content.firstChild));
    }

    // ---------------------------------------------------------------- data

    async function fetchJson(url, opts) {
        var res = await window.apiFetch(url, opts);
        var body = null;
        try { body = await res.json(); } catch (e) { body = null; }
        return { ok: !!res.ok, status: res.status, body: body };
    }

    async function toggleDetail(id) {
        var u = uiState(id);
        u.open = !u.open;
        render(id);
        if (u.open) await ensureDetail(id, false);
    }

    async function ensureDetail(id, force) {
        var u = uiState(id);
        var vm = views[id];
        if (!vm) return;
        if (!force && u.detail && u.detailStatus === vm.status) return;
        u.error = '';
        try {
            var r = await fetchJson('/api/delegations/' + encodeURIComponent(id));
            if (!r.ok || !r.body) throw new Error(r.body && r.body.error ? String(r.body.error) : 'http ' + r.status);
            u.detail = r.body;
            u.detailStatus = r.body.delegation && r.body.delegation.status ? r.body.delegation.status : vm.status;
            if (r.body.delegation) views[id] = D.mergeRow(views[id], r.body.delegation);
        } catch (e) {
            u.error = tr('delegation.loadFailed', 'Could not load the delegation details.');
        }
        render(id);
        schedulePlace();
    }

    async function refreshRow(id) {
        try {
            var r = await fetchJson('/api/delegations/' + encodeURIComponent(id));
            if (r.ok && r.body && r.body.delegation) {
                views[id] = D.mergeRow(views[id], r.body.delegation);
                var u = uiState(id);
                u.detail = r.body;
                u.detailStatus = r.body.delegation.status || '';
                render(id);
                schedulePlace();
            }
        } catch (e) { /* the card keeps what the stream told us */ }
    }

    async function cancelDelegation(id) {
        var u = uiState(id);
        if (u.busy) return;
        var req = D.buildCancelRequest(id);
        u.busy = true;
        u.cancelMsg = '';
        render(id);
        try {
            var r = await fetchJson(req.url, { method: req.method, headers: { 'Content-Type': 'application/json' }, body: req.body });
            if (r.status === 409) u.cancelMsg = tr('delegation.cancelAlready', 'This delegation has already finished.');
            else if (!r.ok) u.cancelMsg = tr('delegation.cancelFailed', 'Could not cancel the delegation.');
        } catch (e) {
            u.cancelMsg = tr('delegation.cancelFailed', 'Could not cancel the delegation.');
        }
        u.busy = false;
        await refreshRow(id);
        render(id);
    }

    function sameConversation(data) {
        var cid = data && data.conversationId ? String(data.conversationId) : '';
        var cur = typeof window.currentConversationId === 'string' ? window.currentConversationId : '';
        return !(cid && cur && cid !== cur);
    }

    // monitor.js: delegation_requested / _pending_approval / _started / _result
    function handleStreamEvent(type, data) {
        if (!data || !sameConversation(data)) return;
        var prev = views[String(data.delegationId || '')] || null;
        var next = D.mergeSse(prev, type, data);
        if (!next) return;
        views[next.id] = next;
        if (data.conversationId) state.convId = String(data.conversationId);
        render(next.id);
        schedulePlace();
        if (type === 'delegation_result') {
            // the stream carries a truncated objective and no refusal text: fetch the authoritative row
            setTimeout(function () { refreshRow(next.id); }, 150);
        }
    }

    // chat.js loadConversation: after messages render.
    async function loadForConversation(conversationId, conversation) {
        if (!conversationId || typeof window.apiFetch !== 'function') return;
        if (state.convId !== conversationId) {
            views = {}; ui = {}; cards = {};
            state.convId = conversationId;
        }
        state.authors = {};
        ((conversation && conversation.messages) || []).forEach(function (m) { if (m && m.id) state.authors[m.id] = m; });
        var r;
        try { r = await fetchJson('/api/conversations/' + encodeURIComponent(conversationId) + '/delegations'); }
        catch (e) { return; }
        if (window.currentConversationId && window.currentConversationId !== conversationId) return;
        if (!r.ok || !r.body || !Array.isArray(r.body.delegations)) return;
        r.body.delegations.forEach(function (row) {
            if (row && row.id) views[row.id] = D.mergeRow(views[row.id] || null, row);
        });
        Object.keys(views).forEach(function (id) { render(id); });
        place();
    }

    // ---------------------------------------------------------------- HITL approval variant

    // Returns the HTML for the pending approval panel when kind === 'delegation' (same class hooks as the generic card:
    // .hitl-inline-reject / .hitl-inline-approve / .hitl-inline-comment / .hitl-inline-status).
    function buildHitlHtml(data, countdownHtml) {
        var v = D.hitlViewModel(data);
        var provider = v.provider || tr('delegation.hitl.unknownProvider', 'an external provider');
        var target = v.target || v.model || '?';
        var notice = v.notice || (v.sameProvider
            ? tr('delegation.hitl.egressSame', 'This sends the task and the evidence listed below to another model of the same provider. Nothing else leaves this conversation.')
            : tr('delegation.hitl.egressDefault', 'This sends the task and the evidence listed below to a different provider, outside this conversation. Nothing else is sent.'));
        var targetText = v.model && v.model !== target ? target + ' (' + v.model + ')' : target;
        var question = tr('delegation.hitl.question', 'Send this task to {{target}} ({{provider}})?', { target: targetText, provider: provider });
        var evidence = v.evidence.length
            ? '<ul class="hitl-delegation-evidence">' + v.evidence.map(function (r) { return '<li dir="auto">' + esc(D.evidenceLabel(r, 160)) + '</li>'; }).join('') + '</ul>'
            : '<p class="hitl-delegation-none">' + esc(tr('delegation.hitl.noEvidence', 'No evidence items are shared.')) + '</p>';
        var objective = v.objective
            ? '<p class="hitl-delegation-objective" dir="auto">' + esc(v.objective) + '</p>'
            : '';
        return '' +
            '<div class="hitl-delegation-approval" role="group" aria-label="' + esc(tr('delegation.hitl.title', 'Delegation approval')) + '">' +
            '<div class="hitl-approval-heading">' +
            '<span class="hitl-approval-eyebrow">' + esc(tr('delegation.hitl.eyebrow', 'Approval needed: data leaves this conversation')) + '</span>' +
            '<h3 dir="auto">' + esc(question) + '</h3></div>' +
            '<p class="hitl-delegation-egress" role="note"><span aria-hidden="true">⚠ </span><span dir="auto">' + esc(notice) + '</span></p>' +
            '<dl class="hitl-delegation-facts">' +
            '<dt>' + esc(tr('delegation.hitl.target', 'Target model')) + '</dt><dd dir="auto">' + esc(targetText) + '</dd>' +
            '<dt>' + esc(tr('delegation.hitl.provider', 'Provider')) + '</dt><dd dir="auto">' + esc(provider) + '</dd>' +
            '</dl>' +
            (objective ? '<div class="hitl-delegation-block"><strong>' + esc(tr('delegation.hitl.objective', 'Task')) + '</strong>' + objective + '</div>' : '') +
            '<div class="hitl-delegation-block"><strong>' + esc(tr('delegation.hitl.evidence', 'Evidence that will be sent')) + '</strong>' + evidence + '</div>' +
            (countdownHtml || '') +
            '<div class="hitl-inline-body"><details class="hitl-approval-details hitl-approval-comment-details"><summary>' + esc(tr('delegation.hitl.note', 'Add approval note (optional)')) + '</summary>' +
            '<input class="hitl-config-input hitl-inline-comment" type="text" placeholder="' + esc(tr('delegation.hitl.notePlaceholder', 'e.g.: send only the listed evidence')) + '"></details></div>' +
            '<div class="hitl-pending-actions hitl-inline-actions">' +
            '<div class="hitl-input-help hitl-inline-status" aria-live="polite"></div>' +
            '<button type="button" class="btn-secondary hitl-inline-reject">' + esc(tr('delegation.hitl.reject', 'Reject')) + ' <kbd>Esc</kbd></button>' +
            '<button type="button" class="btn-primary hitl-inline-approve">' + esc(tr('delegation.hitl.approve', 'Approve and send')) + ' <kbd>↵</kbd></button>' +
            '</div></div>';
    }

    document.addEventListener('languagechange', function () {
        Object.keys(views).forEach(function (id) { render(id); });
    });

    window.VeritySecDelegationUI = {
        handleStreamEvent: handleStreamEvent,
        loadForConversation: loadForConversation,
        buildHitlHtml: buildHitlHtml,
        isDelegationHitl: D.isDelegationHitl,
        decorateContribution: decorateContribution,
        render: render
    };
})();
