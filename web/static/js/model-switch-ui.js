// DOM side of "switch model": participant chips, refusal/superseded banners, the switch popup and the
// retry sender. Loaded after chat.js; it only calls chat.js / monitor.js globals at runtime.
// All decisions live in model-switch.js (pure). Nothing here opens the popup or runs a retry by itself:
// every switch starts from a button the user presses and confirms.
(function () {
    'use strict';
    var MS = window.VeritySecModelSwitch;
    if (!MS) return;

    var MODAL_ID = 'model-switch-modal';
    var messageData = new WeakMap();
    var modalState = null;

    // Translate WITHOUT letting i18next substitute the values: i18next HTML-escapes interpolated values by
    // default ("/" becomes "&#x2F;"), and every text here is written with textContent, so the escaped entity
    // would be shown literally. We ask i18next for the raw template (each placeholder maps to itself) and
    // substitute the real values ourselves in MS.interpolate. Values are then escaped exactly zero times and
    // are only ever written as text nodes.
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
        return MS.interpolate(out || fallback, params);
    }

    // Writes provider-supplied text as text nodes; https URLs become safe anchors. Never innerHTML.
    function setRichText(node, text) {
        node.textContent = '';
        MS.linkSegments(text).forEach(function (seg) {
            if (seg.type === 'link') {
                var a = document.createElement('a');
                a.href = seg.href;
                a.target = '_blank';
                a.rel = 'noopener noreferrer';
                a.className = 'model-switch-link';
                a.textContent = seg.text;
                node.appendChild(a);
            } else {
                node.appendChild(document.createTextNode(seg.text));
            }
        });
    }

    function el(tag, cls, text) {
        var n = document.createElement(tag);
        if (cls) n.className = cls;
        if (text != null) n.textContent = text;
        return n;
    }

    function currentMode(convMode) {
        var m = String(convMode || '').trim();
        if (m) return m;
        var sel = document.getElementById('agent-mode-select');
        return sel ? sel.value : '';
    }

    // ---------------------------------------------------------------- chips and banners

    function clearAdded(messageEl) {
        messageEl.querySelectorAll('[data-ms-added="1"]').forEach(function (n) { n.remove(); });
    }

    function peerAuthors(byId) {
        return Object.keys(byId || {}).map(function (k) { return byId[k] && byId[k].author; }).filter(Boolean);
    }

    function buildChip(author, peers) {
        var slot = MS.colorToken(author.colorIndex);
        var chip = el('div', 'message-author-chip');
        chip.setAttribute('data-pc', String(slot));
        chip.setAttribute('data-ms-added', '1');
        var parts = MS.participantAriaParts(author);
        var aria = [];
        if (parts.channel) aria.push(tr('participant.channel', 'Channel') + ': ' + parts.channel);
        if (parts.model) aria.push(tr('participant.model', 'Model') + ': ' + parts.model);
        if (parts.provider) aria.push(tr('participant.provider', 'Provider') + ': ' + parts.provider);
        if (parts.role) aria.push(tr('participant.role', 'Role') + ': ' + parts.role);
        chip.setAttribute('role', 'group');
        chip.setAttribute('aria-label', tr('participant.ariaPrefix', 'AI participant') + ' — ' + aria.join(', '));
        var dot = el('span', 'message-author-initial', MS.participantInitial(author, peers));
        dot.setAttribute('aria-hidden', 'true');
        chip.appendChild(dot);
        chip.appendChild(el('span', 'message-author-label', MS.participantLabel(author)));
        if (author.roleName) chip.appendChild(el('span', 'message-author-role', author.roleName));
        return chip;
    }

    function banner(state, icon, text) {
        var b = el('div', 'message-state-banner');
        b.setAttribute('data-state', state);
        b.setAttribute('data-ms-added', '1');
        b.setAttribute('role', 'note');
        var ic = el('span', 'message-state-icon', icon);
        ic.setAttribute('aria-hidden', 'true');
        b.appendChild(ic);
        var t = el('span', 'message-state-text');
        t.setAttribute('dir', 'auto');
        setRichText(t, text);
        b.appendChild(t);
        return b;
    }

    function switchButton(messageEl, trigger, labelKey, labelFallback) {
        var btn = el('button', 'btn-secondary message-switch-model-btn', tr(labelKey, labelFallback));
        btn.type = 'button';
        btn.setAttribute('data-ms-added', '1');
        btn.setAttribute('data-require-permission', 'chat:write');
        btn.addEventListener('click', function () { openPopup(messageEl, trigger, btn); });
        return btn;
    }

    // ctx: { mode, isLast, byId (map backend id -> message) }
    function decorateMessage(messageEl, msg, ctx) {
        if (!messageEl || !msg || msg.role === 'user') return;
        ctx = ctx || {};
        clearAdded(messageEl);
        messageData.set(messageEl, msg);
        var content = messageEl.querySelector('.message-content');
        if (!content) return;
        var bubble = content.querySelector('.message-bubble');
        var anchor = content.firstChild;

        if (MS.hasAuthor(msg)) {
            messageEl.setAttribute('data-participant-color', String(MS.colorToken(msg.author.colorIndex)));
            content.insertBefore(buildChip(msg.author, peerAuthors(ctx.byId)), anchor);
        } else {
            messageEl.removeAttribute('data-participant-color');
        }

        if (ctx.isLast) {
            // only the last assistant turn can be redone: drop stale actions from earlier replies
            document.querySelectorAll('#chat-messages .message.assistant .message-switch-model-btn').forEach(function (b) {
                if (!messageEl.contains(b)) b.remove();
            });
        }
        var state = MS.completionState(msg);
        var offer = MS.shouldOfferSwitch(msg, { mode: currentMode(ctx.mode), isLast: ctx.isLast, finalized: ctx.finalized });
        var footer = typeof window.ensureMessageMetaFooter === 'function' ? window.ensureMessageMetaFooter(content) : null;
        var stateClasses = ['assistant-refused', 'assistant-superseded', 'assistant-excluded'];
        stateClasses.forEach(function (c) { messageEl.classList.remove(c); });

        if (state === 'refused') {
            messageEl.classList.add('assistant-refused');
            messageEl.classList.remove('assistant-not-finalized');
            var who = MS.participantShortName(msg.author) || tr('modelSwitch.refusedUnknownModel', 'the model');
            var rr = MS.refusalReason(msg);
            var text = rr.hasDetail
                ? tr('modelSwitch.refusedBy', 'Refused by {{model}}: {{reason}}', { model: who, reason: rr.text })
                : tr('modelSwitch.refusedByNoReason', 'Refused by {{model}} (no reason was given)', { model: who });
            var b = banner('refused', '⛔', text);
            if (offer.offer) b.appendChild(switchButton(messageEl, 'refused', 'modelSwitch.buttonSwitch', 'Switch model'));
            content.insertBefore(b, bubble || null);
        } else if (offer.offer && (offer.trigger === 'incomplete' || offer.trigger === 'failed')) {
            if (footer) footer.appendChild(switchButton(messageEl, offer.trigger, 'modelSwitch.buttonTryAnother', 'Try another model'));
        } else if (offer.offer && footer) {
            footer.appendChild(switchButton(messageEl, 'manual', 'modelSwitch.buttonAsk', 'Ask another model'));
        }

        if (str(msg.supersededBy)) {
            messageEl.classList.add('assistant-superseded');
            markSupersededEl(messageEl, supersededLabel(msg.supersededBy, ctx.byId));
        }
        if (msg.excludedFromContext === true) {
            messageEl.classList.add('assistant-excluded');
            content.insertBefore(banner('excluded', '⊘', tr('modelSwitch.excluded', 'Not included in the context of later turns')), bubble || null);
        }
    }

    function str(v) { return v == null ? '' : String(v).trim(); }

    function supersededLabel(newId, byId) {
        var m = byId && byId[newId];
        if (m && MS.hasAuthor(m)) return MS.participantLabel(m.author);
        return '';
    }

    function markSupersededEl(messageEl, label) {
        var content = messageEl.querySelector('.message-content');
        if (!content) return;
        messageEl.classList.add('assistant-superseded');
        content.querySelectorAll('.message-state-banner[data-state="superseded"]').forEach(function (n) { n.remove(); });
        var text = label
            ? tr('modelSwitch.supersededBy', 'Superseded by {{label}}', { label: label })
            : tr('modelSwitch.supersededByUnknown', 'Superseded by a newer reply');
        var b = banner('superseded', '↻', text);
        var bubble = content.querySelector('.message-bubble');
        var toggle = el('button', 'btn-secondary message-superseded-toggle', tr('modelSwitch.showSuperseded', 'Show'));
        toggle.type = 'button';
        toggle.setAttribute('aria-expanded', 'false');
        toggle.addEventListener('click', function () {
            var open = messageEl.classList.toggle('assistant-superseded-open');
            toggle.setAttribute('aria-expanded', open ? 'true' : 'false');
            toggle.textContent = open ? tr('modelSwitch.hideSuperseded', 'Hide') : tr('modelSwitch.showSuperseded', 'Show');
        });
        b.appendChild(toggle);
        content.insertBefore(b, content.querySelector('.message-author-chip') ? content.querySelector('.message-author-chip').nextSibling : (content.firstChild));
        // action buttons on a superseded reply no longer apply
        content.querySelectorAll('.message-switch-model-btn').forEach(function (n) { n.remove(); });
        if (bubble) bubble.setAttribute('data-ms-collapsible', '1');
    }

    function markSuperseded(oldBackendId, newMsgOrData) {
        if (!oldBackendId) return;
        var nodes = document.querySelectorAll('#chat-messages .message.assistant');
        for (var i = 0; i < nodes.length; i++) {
            if (nodes[i].dataset.backendMessageId === String(oldBackendId)) {
                var label = newMsgOrData && MS.hasAuthor(newMsgOrData) ? MS.participantLabel(newMsgOrData.author) : '';
                markSupersededEl(nodes[i], label);
                return;
            }
        }
    }

    // Live stream: called from markAssistantFinalizationState with the `response` payload.
    function decorateStreamResponse(messageEl, data) {
        if (!messageEl || !data) return;
        var msg = {
            id: data.messageId || messageEl.dataset.backendMessageId || '',
            role: 'assistant',
            author: data.author || null,
            completionStatus: data.completionStatus,
            completionReason: data.completionReason,
            missingChecks: data.missingChecks,
            refusal: data.refusal || null,
            excludedFromContext: data.excludedFromContext === true,
            retryOfMessageId: data.retryOfMessageId || null,
            supersededBy: data.supersededBy || null
        };
        var finalized = typeof window.isFinalizedResponseData === 'function' ? window.isFinalizedResponseData(data) : undefined;
        decorateMessage(messageEl, msg, { isLast: true, finalized: finalized });
        if (msg.retryOfMessageId) markSuperseded(msg.retryOfMessageId, msg);
    }

    // loadConversation: decorate every rendered assistant message.
    function decorateLoaded(messageEl, msg, conversation, lastAssistantBackendId) {
        if (!messageEl || !msg || msg.role !== 'assistant') return;
        var byId = decorateLoaded._byId;
        if (!byId || decorateLoaded._conv !== conversation) {
            byId = {};
            (conversation && conversation.messages || []).forEach(function (m) { if (m && m.id) byId[m.id] = m; });
            decorateLoaded._byId = byId;
            decorateLoaded._conv = conversation;
        }
        decorateMessage(messageEl, msg, {
            mode: conversation && (conversation.agentMode || conversation.agent_mode),
            isLast: !!msg.id && msg.id === lastAssistantBackendId,
            byId: byId
        });
    }

    // ---------------------------------------------------------------- popup

    function buildModal() {
        var m = document.getElementById(MODAL_ID);
        if (m) return m;
        m = el('div', 'modal model-switch-modal');
        m.id = MODAL_ID;
        m.style.display = 'none';
        m.setAttribute('role', 'dialog');
        m.setAttribute('aria-modal', 'true');
        m.setAttribute('aria-labelledby', 'model-switch-title');
        m.setAttribute('aria-describedby', 'model-switch-reason');
        var content = el('div', 'modal-content model-switch-content');
        var header = el('div', 'modal-header');
        var h = el('h3', null, tr('modelSwitch.title', 'Switch model'));
        h.id = 'model-switch-title';
        h.tabIndex = -1;
        h.setAttribute('data-i18n', 'modelSwitch.title');
        var close = el('button', 'modal-close', '×');
        close.type = 'button';
        close.setAttribute('aria-label', tr('common.close', 'Close'));
        close.addEventListener('click', closePopup);
        header.appendChild(h);
        header.appendChild(close);
        var body = el('div', 'modal-body model-switch-body');
        var reason = el('p', 'model-switch-reason');
        reason.id = 'model-switch-reason';
        reason.setAttribute('dir', 'auto');
        var toolbar = el('div', 'model-switch-toolbar');
        var check = el('button', 'btn-secondary model-switch-check', tr('modelSwitch.checkAvailability', 'Check availability'));
        check.type = 'button';
        check.id = 'model-switch-check';
        check.disabled = true;
        check.addEventListener('click', function () { runChecks(true); });
        var checkStatus = el('span', 'model-switch-check-status');
        checkStatus.id = 'model-switch-check-status';
        checkStatus.setAttribute('role', 'status');
        checkStatus.setAttribute('aria-live', 'polite');
        toolbar.appendChild(check);
        toolbar.appendChild(checkStatus);
        var list = el('div', 'model-switch-list');
        list.id = 'model-switch-list';
        var err = el('div', 'model-switch-error');
        err.id = 'model-switch-error';
        err.setAttribute('role', 'alert');
        err.hidden = true;
        var note = el('p', 'model-switch-note', tr('modelSwitch.note', 'You are choosing this model yourself. Permissions, scope and tool limits are enforced by VeritySec and do not change with the model.'));
        note.id = 'model-switch-note';
        note.setAttribute('data-i18n', 'modelSwitch.note');
        var hint = el('p', 'model-switch-hint', tr('modelSwitch.chooseModel', 'Choose a model'));
        hint.id = 'model-switch-hint';
        var actions = el('div', 'model-switch-actions');
        var cancel = el('button', 'btn-secondary', tr('modelSwitch.cancel', 'Cancel'));
        cancel.type = 'button';
        cancel.id = 'model-switch-cancel';
        cancel.addEventListener('click', closePopup);
        var ok = el('button', 'btn-primary', tr('modelSwitch.confirm', 'Switch and run'));
        ok.type = 'button';
        ok.id = 'model-switch-confirm';
        ok.disabled = true;
        ok.setAttribute('aria-describedby', 'model-switch-hint');
        ok.addEventListener('click', confirmSwitch);
        actions.appendChild(cancel);
        actions.appendChild(ok);
        body.appendChild(reason);
        body.appendChild(toolbar);
        body.appendChild(list);
        body.appendChild(err);
        body.appendChild(note);
        body.appendChild(hint);
        body.appendChild(actions);
        content.appendChild(header);
        content.appendChild(body);
        m.appendChild(content);
        m.addEventListener('mousedown', function (e) { if (e.target === m) closePopup(); });
        m.addEventListener('keydown', onModalKeydown);
        document.body.appendChild(m);
        return m;
    }

    function onModalKeydown(e) {
        if (e.key === 'Escape') {
            e.stopPropagation();
            e.preventDefault();
            closePopup();
            return;
        }
        if (e.key !== 'Tab') return;
        var m = document.getElementById(MODAL_ID);
        var f = Array.prototype.filter.call(
            m.querySelectorAll('button, input, [href], select, textarea, [tabindex]:not([tabindex="-1"])'),
            function (n) { return !n.disabled && !n.hidden && n.offsetParent !== null; }
        );
        if (!f.length) return;
        var first = f[0];
        var last = f[f.length - 1];
        if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus(); }
        else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus(); }
    }

    function showError(text) {
        var err = document.getElementById('model-switch-error');
        if (!err) return;
        err.textContent = text || '';
        err.hidden = !text;
    }

    function setConfirmEnabled() {
        var ok = document.getElementById('model-switch-confirm');
        if (!ok || !modalState) return;
        ok.disabled = !MS.canConfirm(modalState.views, modalState.selected, modalState.busy);
        var hint = document.getElementById('model-switch-hint');
        if (hint) hint.hidden = !ok.disabled || modalState.busy || !modalState.views.some(function (v) { return v.selectable; });
    }

    function closePopup() {
        var m = document.getElementById(MODAL_ID);
        if (!m) return;
        if (typeof window.closeAppModal === 'function') window.closeAppModal(m); else m.style.display = 'none';
        var opener = modalState && modalState.opener;
        if (modalState && modalState.abort) { try { modalState.abort.abort(); } catch (e) { /* ignore */ } }
        modalState = null;
        if (opener && document.contains(opener)) { try { opener.focus(); } catch (e) { /* ignore */ } }
    }

    function openPopup(messageEl, trigger, opener) {
        var msg = messageData.get(messageEl) || {};
        var backendId = messageEl.dataset.backendMessageId || msg.id || '';
        var convId = typeof currentConversationId !== 'undefined' ? currentConversationId : '';
        var m = buildModal();
        modalState = {
            messageEl: messageEl, msg: msg, trigger: trigger, backendId: backendId, convId: convId,
            opener: opener || document.activeElement, views: [], selected: null, allowCurrent: false, busy: false, seq: 0,
            overrides: {}, checking: {}, checkErr: {}, order: null, abort: typeof AbortController === 'function' ? new AbortController() : null, checkRun: 0
        };
        var line = MS.reasonLine(msg, trigger, MS.participantShortName(msg.author));
        setRichText(document.getElementById('model-switch-reason'), tr(line.key, line.fallback, line.params));
        document.getElementById('model-switch-check-status').textContent = '';
        showError('');
        var confirm = document.getElementById('model-switch-confirm');
        confirm.textContent = tr('modelSwitch.confirm', 'Switch and run');
        confirm.disabled = true;
        if (typeof window.openAppModal === 'function') {
            window.openAppModal(m, { display: 'block', focusEl: document.getElementById('model-switch-title') });
        } else {
            m.style.display = 'block';
            document.getElementById('model-switch-title').focus();
        }
        if (!backendId) { showError(tr('modelSwitch.errNoMessage', 'This reply has no saved id yet. Reload the conversation and try again.')); }
        loadCandidates();
    }

    function setListMessage(text, withReload) {
        var list = document.getElementById('model-switch-list');
        list.textContent = '';
        var p = el('p', 'model-switch-status', text);
        list.appendChild(p);
        if (withReload) {
            var b = el('button', 'btn-secondary', tr('modelSwitch.reload', 'Reload list'));
            b.type = 'button';
            b.addEventListener('click', loadCandidates);
            list.appendChild(b);
        }
    }

    async function loadCandidates() {
        var st = modalState;
        if (!st) return;
        var seq = ++st.seq;
        st.selected = null;
        st.order = null;
        st.views = [];
        setConfirmEnabled();
        if (!st.convId) { setListMessage(tr('modelSwitch.errNoConversation', 'Open a saved conversation first.'), false); return; }
        setListMessage(tr('modelSwitch.loading', 'Loading available models…'), false);
        try {
            var res = await apiFetch('/api/conversations/' + encodeURIComponent(st.convId) + '/switch-candidates');
            var data = await res.json().catch(function () { return {}; });
            if (!res.ok) {
                var d = MS.describeError(data && data.code, data && data.error);
                throw new Error(d.message || (d.key ? tr(d.key, d.fallback) : 'HTTP ' + res.status));
            }
            if (modalState !== st || st.seq !== seq) return;
            st.data = data;
            renderCandidates();
            runChecks(false);
        } catch (e) {
            if (modalState !== st || st.seq !== seq) return;
            setListMessage(tr('modelSwitch.loadError', 'Could not load the model list: {{detail}}', { detail: e && e.message ? e.message : String(e) }), true);
        }
    }

    // ---------------------------------------------------------------- availability checks

    var READINESS_TTL_MS = 5 * 60 * 1000;
    var MAX_IN_FLIGHT = 2;
    var readinessCache = new Map(); // channel id -> { report, fetchedAt }

    async function fetchReadiness(channelId, signal) {
        var res = await apiFetch('/api/config/model-readiness?channel_id=' + encodeURIComponent(channelId) + '&orchestration=single', { signal: signal });
        if (!res.ok) {
            var d = await res.json().catch(function () { return {}; });
            throw new Error((d && d.error) || ('HTTP ' + res.status));
        }
        return res.json();
    }

    function applyReport(st, channelId, report) {
        var list = st.data && st.data.candidates;
        if (!Array.isArray(list)) return;
        for (var i = 0; i < list.length; i++) {
            if (list[i] && String(list[i].channelId) === channelId) { list[i] = MS.mergeReadiness(list[i], report); return; }
        }
    }

    function setCheckStatus(st, done, total, running) {
        var node = document.getElementById('model-switch-check-status');
        var btn = document.getElementById('model-switch-check');
        if (btn) btn.disabled = running || !(st.data && MS.checkTargets(st.data.candidates).length);
        if (!node) return;
        if (running) node.textContent = tr('modelSwitch.checkingProgress', 'Checking availability… {{done}} of {{total}}', { done: done, total: total });
        else if (total > 0) node.textContent = tr('modelSwitch.checkDone', 'Availability checked');
        else node.textContent = '';
    }

    // Checks every non-blocked, non-current candidate, at most MAX_IN_FLIGHT at once. force bypasses the 5 min cache.
    async function runChecks(force) {
        var st = modalState;
        if (!st || !st.data) return;
        var ids = MS.checkTargets(st.data.candidates);
        var run = ++st.checkRun;
        var stale = function () { return modalState !== st || st.checkRun !== run; };
        var now = Date.now();
        var todo = [];
        ids.forEach(function (id) {
            var hit = readinessCache.get(id);
            delete st.checkErr[id];
            if (!force && MS.isFreshEntry(hit, now, READINESS_TTL_MS)) applyReport(st, id, hit.report);
            else todo.push(id);
        });
        renderCandidates({ freeze: true });
        if (!todo.length) { setCheckStatus(st, ids.length, ids.length, false); finishChecks(st); return; }
        var done = ids.length - todo.length;
        todo.forEach(function (id) { st.checking[id] = true; });
        setCheckStatus(st, done, ids.length, true);
        renderCandidates({ freeze: true });
        var queue = todo.slice();
        var worker = async function () {
            while (queue.length && !stale()) {
                var id = queue.shift();
                try {
                    var report = await fetchReadiness(id, st.abort ? st.abort.signal : undefined);
                    if (stale()) return;
                    readinessCache.set(id, { report: report, fetchedAt: Date.now() });
                    applyReport(st, id, report);
                } catch (e) {
                    if (stale()) return;
                    st.checkErr[id] = e && e.message ? e.message : String(e);
                }
                delete st.checking[id];
                done++;
                setCheckStatus(st, done, ids.length, done < ids.length);
                renderCandidates({ freeze: true });
            }
        };
        var workers = [];
        for (var w = 0; w < Math.min(MAX_IN_FLIGHT, todo.length); w++) workers.push(worker());
        await Promise.all(workers);
        if (stale()) return;
        finishChecks(st);
    }

    // After all checks: sort by the fresh readiness and drop a selection that is no longer possible.
    function finishChecks(st) {
        st.order = null;
        setCheckStatus(st, 1, 1, false);
        renderCandidates({});
    }

    // ---------------------------------------------------------------- candidate list

    function renderCandidates(opts) {
        var st = modalState;
        if (!st) return;
        opts = opts || {};
        var activeKey = '';
        var ae = document.activeElement;
        var listEl = document.getElementById('model-switch-list');
        if (ae && listEl && listEl.contains(ae) && ae.getAttribute) activeKey = (ae.getAttribute('data-ms-kind') || '') + '|' + (ae.getAttribute('data-ms-id') || '');
        var views = MS.rankCandidates(st.data && st.data.candidates, { allowCurrent: st.allowCurrent, overrides: st.overrides });
        if (opts.freeze && st.order) {
            var pos = {};
            st.order.forEach(function (id, i) { pos[id] = i; });
            views.sort(function (a, b) { return (pos[a.channelId] == null ? 1e6 : pos[a.channelId]) - (pos[b.channelId] == null ? 1e6 : pos[b.channelId]); });
        } else {
            st.order = views.map(function (v) { return v.channelId; });
        }
        st.views = views;
        var state = MS.candidatesState(views);
        var list = listEl;
        list.textContent = '';
        if (state === 'empty') {
            setListMessage(tr('modelSwitch.empty', 'No other models are available.'), true);
            st.selected = null;
            setConfirmEnabled();
            return;
        }
        // Nothing is preselected. Drop a selection that stopped being possible (e.g. the check found no credit).
        if (st.selected && !views.some(function (v) { return v.channelId === st.selected && v.selectable; })) st.selected = null;
        if (state === 'none_selectable') {
            list.appendChild(el('p', 'model-switch-status', tr('modelSwitch.noneSelectable', 'No model can be selected right now. The reasons are listed below.')));
        }
        var fs = el('fieldset', 'model-switch-fieldset');
        fs.appendChild(el('legend', 'model-switch-legend', tr('modelSwitch.candidatesLegend', 'Available models')));
        views.forEach(function (v) { fs.appendChild(candidateRow(v)); });
        list.appendChild(fs);
        var allow = el('label', 'model-switch-allow-current');
        var cb = document.createElement('input');
        cb.type = 'checkbox';
        cb.checked = st.allowCurrent;
        cb.setAttribute('data-ms-kind', 'allow');
        cb.setAttribute('data-ms-id', '');
        cb.addEventListener('change', function () { st.allowCurrent = cb.checked; renderCandidates({ freeze: true }); });
        allow.appendChild(cb);
        allow.appendChild(el('span', null, tr('modelSwitch.allowCurrent', 'Also allow redoing with the current model')));
        list.appendChild(allow);
        setConfirmEnabled();
        if (activeKey && activeKey !== '|') {
            var parts = activeKey.split('|');
            var cand = list.querySelectorAll('[data-ms-kind]');
            for (var i = 0; i < cand.length; i++) {
                if (cand[i].getAttribute('data-ms-kind') === parts[0] && cand[i].getAttribute('data-ms-id') === parts[1] && !cand[i].disabled) { cand[i].focus(); break; }
            }
        }
    }

    function candidateRow(v) {
        var st = modalState;
        var row = el('div', 'model-switch-row');
        if (!v.selectable) row.classList.add('is-disabled');
        if (st.selected === v.channelId) row.classList.add('is-selected');
        var label = el('label', 'model-switch-row-label');
        var radio = document.createElement('input');
        radio.type = 'radio';
        radio.name = 'model-switch-candidate';
        radio.value = v.channelId;
        radio.setAttribute('data-ms-kind', 'radio');
        radio.setAttribute('data-ms-id', v.channelId);
        radio.disabled = !v.selectable;
        radio.checked = st.selected === v.channelId;
        radio.addEventListener('change', function () {
            st.selected = v.channelId;
            list_select(row);
            setConfirmEnabled();
        });
        var main = el('span', 'model-switch-row-main');
        var title = el('span', 'model-switch-row-title');
        var nameEl = el('strong', null, v.channelName || v.model || v.channelId);
        nameEl.setAttribute('dir', 'auto');
        title.appendChild(nameEl);
        if (v.isCurrent) title.appendChild(el('span', 'model-switch-tag', tr('modelSwitch.current', 'Current')));
        if (v.isDefault) title.appendChild(el('span', 'model-switch-tag', tr('modelSwitch.default', 'Default')));
        main.appendChild(title);
        var sub = [v.provider, v.model].filter(Boolean).join(' / ');
        if (sub) { var subEl = el('span', 'model-switch-row-sub', sub); subEl.setAttribute('dir', 'auto'); main.appendChild(subEl); }
        var meta = el('span', 'model-switch-row-meta');
        var checking = st.checking[v.channelId] === true;
        var badge = el('span', 'chat-readiness-badge');
        if (checking) {
            badge.setAttribute('data-severity', 'neutral');
            badge.setAttribute('data-checking', '1');
            var sp = el('span', 'model-switch-spinner', '↻');
            sp.setAttribute('aria-hidden', 'true');
            badge.appendChild(sp);
            badge.appendChild(el('span', null, tr('modelSwitch.checking', 'Checking…')));
        } else {
            badge.setAttribute('data-severity', v.readiness.meta.severity);
            var ic = el('span', null, v.readiness.meta.icon);
            ic.setAttribute('aria-hidden', 'true');
            badge.appendChild(ic);
            badge.appendChild(el('span', null, tr(v.readiness.meta.key, v.readiness.meta.fallback)));
            if (v.readiness.reason) badge.title = MS.reasonText(v.readiness.reason);
        }
        meta.appendChild(badge);
        if (!checking && v.readiness.overall === 'unverified') meta.appendChild(el('span', 'model-switch-untested', tr('modelSwitch.notTestedForRole', 'Not tested for this role')));
        var price = MS.priceHint(v.pricing);
        meta.appendChild(el('span', 'model-switch-price', tr(price.key, price.fallback, price.params)));
        if (v.roleAfterSwitch) meta.appendChild(el('span', 'model-switch-role', tr('modelSwitch.roleAfterSwitch', 'Role: {{role}}', { role: v.roleAfterSwitch })));
        main.appendChild(meta);
        if (v.disabledReason) {
            var br = el('span', 'model-switch-blocked', tr('modelSwitch.blockedReason', 'Not available: {{reason}}', { reason: MS.reasonText(v.disabledReason) }));
            br.setAttribute('dir', 'auto');
            main.appendChild(br);
        }
        var errText = st.checkErr[v.channelId];
        if (errText) {
            var er = el('span', 'model-switch-check-error', tr('modelSwitch.checkFailed', 'Could not check: {{detail}}', { detail: errText }));
            er.setAttribute('dir', 'auto');
            main.appendChild(er);
        }
        label.appendChild(radio);
        label.appendChild(main);
        row.appendChild(label);
        if (v.overridable) {
            var any = el('label', 'model-switch-override');
            var cb = document.createElement('input');
            cb.type = 'checkbox';
            cb.checked = v.overridden;
            cb.setAttribute('data-ms-kind', 'override');
            cb.setAttribute('data-ms-id', v.channelId);
            cb.addEventListener('change', function () {
                if (cb.checked) st.overrides[v.channelId] = true; else delete st.overrides[v.channelId];
                if (!cb.checked && st.selected === v.channelId) st.selected = null;
                renderCandidates({ freeze: true });
            });
            any.appendChild(cb);
            any.appendChild(el('span', null, tr('modelSwitch.selectAnyway', 'Select anyway')));
            row.appendChild(any);
        }
        return row;
    }

    function list_select(row) {
        var rows = document.querySelectorAll('#model-switch-list .model-switch-row');
        rows.forEach(function (r) { r.classList.remove('is-selected'); });
        row.classList.add('is-selected');
    }

    async function confirmSwitch() {
        var st = modalState;
        if (!st || st.busy) return;
        if (!st.selected) { showError(tr('modelSwitch.noSelection', 'Choose a model first.')); return; }
        st.busy = true;
        showError('');
        var ok = document.getElementById('model-switch-confirm');
        ok.disabled = true;
        ok.textContent = tr('modelSwitch.running', 'Starting…');
        try {
            var run = await startRetry({
                conversationId: st.convId,
                messageEl: st.messageEl,
                retryOfMessageId: st.backendId,
                channelId: st.selected
            });
            // Accepted by the server: the stream now runs in the normal chat pipeline.
            var opener = st.opener;
            st.opener = null;
            closePopup();
            if (opener && !document.contains(opener)) {
                var input = document.getElementById('chat-input');
                if (input) { try { input.focus(); } catch (e) { /* ignore */ } }
            }
            run.done.catch(function () { /* surfaced through the stream's own error handling */ });
        } catch (e) {
            if (modalState === st) {
                st.busy = false;
                var d = MS.describeError(e && e.code, e && e.serverMessage);
                var text = d.message || (d.key ? tr(d.key, d.fallback) : (e && e.message ? e.message : String(e)));
                showError(tr('modelSwitch.retryFailed', 'Switch failed: {{detail}}', { detail: text }));
                ok.textContent = tr('modelSwitch.confirm', 'Switch and run');
                setConfirmEnabled();
            }
        }
    }

    // ---------------------------------------------------------------- retry sender

    function findUserText(messageEl) {
        var n = messageEl.previousElementSibling;
        while (n) {
            if (n.classList && n.classList.contains('message') && n.classList.contains('user')) {
                return n.dataset.originalContent || '';
            }
            n = n.previousElementSibling;
        }
        return '';
    }

    function failure(message, code, serverMessage) {
        var e = new Error(message);
        e.code = code || '';
        e.serverMessage = serverMessage || '';
        return e;
    }

    // Sends the retry. Rejects (before any UI change) when the server refuses; resolves {done} once accepted.
    // No user bubble is added: the server reuses the existing user message.
    async function startRetry(opts) {
        if (!MS.isRetrySupportedMode(currentMode(''))) throw failure('', 'retry_not_supported');
        if (!opts.retryOfMessageId) throw failure('', 'retry_target_invalid', tr('modelSwitch.errNoMessage', 'This reply has no saved id yet. Reload the conversation and try again.'));
        if (typeof isCurrentChatTaskActive === 'function' && isCurrentChatTaskActive()) throw failure('', 'conversation_busy');
        var userText = findUserText(opts.messageEl);
        if (!userText) throw failure('', 'retry_target_invalid', tr('modelSwitch.errNoUser', 'The original request could not be found.'));

        var base = {
            message: userText,
            conversationId: opts.conversationId,
            role: typeof getCurrentRole === 'function' ? getCurrentRole() : ''
        };
        try {
            if (typeof readHitlConfigFromForm === 'function') {
                var cfg = readHitlConfigFromForm();
                if (normalizeHitlMode(cfg.mode) !== HITL_MODE_OFF) {
                    base.hitl = {
                        enabled: true,
                        mode: normalizeHitlMode(cfg.mode),
                        reviewer: normalizeHitlReviewer(cfg.reviewer),
                        sensitiveTools: hitlToolsSplitToArray(cfg.sensitiveTools || ''),
                        timeoutSeconds: normalizeHitlTimeoutForChat(cfg.timeoutSeconds, DEFAULT_HITL_TIMEOUT_SECONDS)
                    };
                }
            }
            if (typeof buildReasoningRequestPayload === 'function') {
                var rp = buildReasoningRequestPayload();
                if (rp) base.reasoning = rp;
            }
        } catch (e) { /* optional request extras */ }

        var body = MS.buildRetryBody(base, { retryOfMessageId: opts.retryOfMessageId, aiChannelId: opts.channelId });
        var controller = new AbortController();
        var response = await apiFetch(MS.retryEndpoint(true), {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body),
            signal: controller.signal
        });
        if (!response.ok) {
            var data = await response.json().catch(function () { return {}; });
            throw failure((data && data.error) || ('HTTP ' + response.status), data && data.code, data && data.error);
        }
        return { done: consumeRetryStream(response, controller, opts) };
    }

    async function consumeRetryStream(response, controller, opts) {
        var conversationId = String(opts.conversationId);
        var navSeq = typeof chatConversationNavigationSeq !== 'undefined' ? chatConversationNavigationSeq : 0;
        var progressId = addProgressMessage();
        if (window.VeritySecChatScroll) {
            window.VeritySecChatScroll.markProgressStreaming(true, progressId);
            window.VeritySecChatScroll.onUserSendMessage();
        }
        var progressElement = document.getElementById(progressId);
        registerProgressTask(progressId, conversationId);
        var live = {
            active: true, conversationId: conversationId, progressId: progressId,
            abortController: controller, detached: false, navigationSeq: navSeq
        };
        window.__csAgentLiveStream = live;
        if (typeof window.notifyConversationTaskStarted === 'function') window.notifyConversationTaskStarted(conversationId);
        if (typeof updateChatPrimaryActionState === 'function') updateChatPrimaryActionState();
        if (typeof loadActiveTasks === 'function') loadActiveTasks();

        var assistantMessageId = null;
        var mcpExecutionIds = [];
        var visible = function () { return !!document.getElementById(progressId) && currentConversationId === conversationId; };
        var sawDone = false;
        var superseded = false;

        var dispatch = function (eventData) {
            if (eventData && eventData.type === 'done') sawDone = true;
            var evConv = eventData && eventData.data && eventData.data.conversationId ? String(eventData.data.conversationId) : '';
            if (evConv && evConv !== conversationId) return;
            if (shouldIgnoreLiveChatStreamEvent(live)) {
                if (evConv) updateProgressConversation(progressId, evConv);
                return;
            }
            if (!visible()) return;
            handleStreamEvent(eventData, progressElement, progressId,
                function () { return assistantMessageId; }, function (id) { assistantMessageId = id; },
                function () { return mcpExecutionIds; }, function (ids) { mcpExecutionIds = ids; },
                { conversationId: conversationId });
            if (!superseded && eventData && eventData.type === 'response' && eventData.data && eventData.data.messageId) {
                superseded = true;
                markSuperseded(opts.retryOfMessageId, eventData.data);
            }
        };
        var processLines = typeof processSseDataLinesYielding === 'function'
            ? processSseDataLinesYielding
            : async function (lines, onEvent) {
                for (var i = 0; i < lines.length; i++) {
                    if (lines[i].indexOf('data: ') === 0) {
                        try { onEvent(JSON.parse(lines[i].slice(6))); } catch (e) { console.error('Failed to parse event data:', e); }
                    }
                }
            };
        try {
            var reader = response.body.getReader();
            var decoder = new TextDecoder();
            var buffer = '';
            for (;;) {
                var r = await reader.read();
                if (r.done) break;
                buffer += decoder.decode(r.value, { stream: true });
                var lines = buffer.split('\n');
                buffer = lines.pop();
                await processLines(lines, dispatch);
            }
            buffer += decoder.decode();
            if (buffer.trim()) await processLines(buffer.split('\n'), dispatch);
            if (!sawDone && visible()) {
                if (typeof loadActiveTasks === 'function') loadActiveTasks();
                addMessage('system', tr('chat.streamEndedWithoutDone', 'The connection ended early without a task-completion signal. The task may still be running on the backend; check the running tasks at the top or refresh the current conversation.'));
            }
        } catch (error) {
            if (!live.detached && visible()) {
                removeMessage(progressId);
                addMessage('system', 'Error: ' + (error && error.message != null ? error.message : String(error)));
            }
            if (typeof loadActiveTasks === 'function') loadActiveTasks();
        } finally {
            if (typeof clearLiveChatStreamIfOwned === 'function') {
                var cleared = clearLiveChatStreamIfOwned(live);
                if (cleared && !live.detached && window.VeritySecChatScroll) window.VeritySecChatScroll.onStreamEnd();
            }
        }
    }

    window.VeritySecModelSwitchUI = {
        decorateMessage: decorateMessage,
        decorateStreamResponse: decorateStreamResponse,
        decorateLoaded: decorateLoaded,
        markSuperseded: markSuperseded,
        openPopup: openPopup,
        closePopup: closePopup,
        startRetry: startRetry
    };
})();
