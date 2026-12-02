/* ============================================================
   Rich Tool Cards
   Replaces plain tool_call / tool_result timeline entries with
   animated cards when body.rich-mode is active. Chains on top of
   window.addTimelineItem (wrapped last, after vuln-cards/agent-tabs).
   ============================================================ */
(function () {
    'use strict';

    var STATES = ['queued', 'running', 'succeeded', 'failed', 'blocked', 'cancelled', 'partial', 'unverified'];
    var PREVIEW_LEN = 200;
    var AGENT_COLORS = ['#06b6d4', '#8b5cf6', '#f59e0b', '#10b981', '#ec4899', '#3b82f6', '#f97316', '#14b8a6'];

    var cards = {};          // toolCallId -> card element
    var runningTimers = [];  // card elements with an active timer
    var rafId = 0;
    var dock = null;
    var dockTimer = 0;
    var staggerCount = 0;
    var staggerReset = 0;

    function isRich() {
        return !!(document.body && document.body.classList.contains('rich-mode'));
    }

    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    }

    function t(key, fallback) {
        try {
            if (typeof window.t === 'function') {
                var v = window.t(key);
                if (v && v !== key) return v;
            }
        } catch (e) { /* ignore */ }
        return fallback;
    }

    function stringify(v) {
        if (v == null) return '';
        if (typeof v === 'string') return v;
        try { return JSON.stringify(v, null, 2); } catch (e) { return String(v); }
    }

    function hashColor(name) {
        var h = 0;
        for (var i = 0; i < name.length; i++) h = (h * 31 + name.charCodeAt(i)) >>> 0;
        return AGENT_COLORS[h % AGENT_COLORS.length];
    }

    function formatTime(ms) {
        var s = ms / 1000;
        if (s < 60) return s.toFixed(1) + 's';
        var m = Math.floor(s / 60);
        return m + 'm ' + Math.floor(s % 60) + 's';
    }

    // ---------- Argument summarisation ----------
    function argsObject(data) {
        if (data.argumentsObj && typeof data.argumentsObj === 'object') return data.argumentsObj;
        if (typeof data.arguments === 'string' && data.arguments) {
            try {
                var o = JSON.parse(data.arguments);
                if (o && typeof o === 'object') return o;
            } catch (e) { /* ignore */ }
        }
        if (data.arguments && typeof data.arguments === 'object') return data.arguments;
        return null;
    }

    function argsPreview(obj, raw) {
        if (obj) {
            var parts = [];
            Object.keys(obj).forEach(function (k) {
                var v = obj[k];
                if (v == null || v === '') return;
                parts.push(typeof v === 'object' ? k + '=' + JSON.stringify(v) : (parts.length === 0 && Object.keys(obj).length === 1 ? String(v) : k + '=' + v));
            });
            return parts.join(' ');
        }
        return String(raw || '');
    }

    function describe(toolName, obj) {
        if (!obj) return '';
        var target = obj.target || obj.host || obj.url || obj.domain || obj.ip || obj.targets || obj.query || obj.command || obj.cmd;
        if (target == null) return '';
        var s = typeof target === 'string' ? target : stringify(target);
        s = s.replace(/\s+/g, ' ');
        if (s.length > 90) s = s.slice(0, 90) + '…';
        return s;
    }

    // ---------- Status mapping ----------
    function resolveStatus(data, options) {
        var raw = String((options && options.toolStatus) || data.status || '').toLowerCase();
        if (raw === 'canceled') raw = 'cancelled';
        if (STATES.indexOf(raw) !== -1) return raw;
        if (raw === 'completed' || raw === 'success' || raw === 'ok') return 'succeeded';
        if (raw === 'error' || raw === 'failure') return 'failed';
        if (raw === 'background_running') return 'running';
        if (raw === 'result_missing') return 'unverified';
        if (data.blocked === true) return 'blocked';
        if (data.isError === true || data.success === false) return 'failed';
        if (data.success === true) return 'succeeded';
        return 'succeeded';
    }

    var STATE_LABEL = {
        queued: 'Queued', running: 'Running', succeeded: 'Succeeded', failed: 'Failed',
        blocked: 'Blocked', cancelled: 'Cancelled', partial: 'Partial', unverified: 'Unverified'
    };

    // ---------- Timer (single rAF loop) ----------
    function tick() {
        rafId = 0;
        var now = performance.now();
        for (var i = runningTimers.length - 1; i >= 0; i--) {
            var c = runningTimers[i];
            if (!c.isConnected) { runningTimers.splice(i, 1); continue; }
            var tm = c.querySelector('.rtc-timer');
            if (tm) tm.textContent = formatTime(now - Number(c.__rtcStart));
        }
        if (runningTimers.length) rafId = requestAnimationFrame(tick);
    }

    function startTimer(card) {
        card.__rtcStart = performance.now();
        if (runningTimers.indexOf(card) === -1) runningTimers.push(card);
        if (!rafId) rafId = requestAnimationFrame(tick);
    }

    function stopTimer(card) {
        var i = runningTimers.indexOf(card);
        if (i !== -1) runningTimers.splice(i, 1);
        if (card.__rtcStart != null) {
            var tm = card.querySelector('.rtc-timer');
            if (tm) tm.textContent = formatTime(performance.now() - Number(card.__rtcStart));
        }
    }

    // ---------- Card construction ----------
    function setIconState(card, state) {
        var icon = card.querySelector('.rtc-icon .tool-icon');
        if (icon && window.toolIcons && window.toolIcons.setState) {
            var m = { running: 'running', succeeded: 'done', partial: 'done', failed: 'failed', blocked: 'failed', queued: 'idle', cancelled: 'idle', unverified: 'idle' };
            window.toolIcons.setState(icon, m[state] || 'idle');
        }
    }

    function setStatus(card, state) {
        card.setAttribute('data-status', state);
        var ind = card.querySelector('.rtc-status-indicator');
        if (ind) {
            ind.className = 'rtc-status-indicator ' + state;
            ind.title = STATE_LABEL[state] || state;
            ind.textContent = state === 'unverified' ? '?' : '';
        }
        setIconState(card, state);
        var fill = card.querySelector('.rtc-progress-fill');
        if (fill) {
            fill.style.width = state === 'partial' ? '60%' : (state === 'queued' ? '0%' : (state === 'running' ? '' : '100%'));
        }
        if (state === 'running') {
            if (card.__rtcStart == null) startTimer(card);
        } else {
            stopTimer(card);
            if (state === 'queued') {
                var tm = card.querySelector('.rtc-timer');
                if (tm) tm.textContent = '';
            }
        }
        scheduleDock();
    }

    function buildIcon(toolName) {
        var wrap = el('div', 'rtc-icon');
        try {
            if (window.toolIcons && window.toolIcons.getIconWithState) {
                wrap.appendChild(window.toolIcons.getIconWithState(toolName, 'running', 22));
            } else if (window.toolIcons && window.toolIcons.getIcon) {
                var ic = window.toolIcons.getIcon(toolName, 22);
                window.toolIcons.setState(ic, 'running');
                wrap.appendChild(ic);
            }
        } catch (e) { /* icon is decorative */ }
        return wrap;
    }

    function toggleCard(card) {
        var open = card.getAttribute('data-expanded') === 'true';
        card.setAttribute('data-expanded', open ? 'false' : 'true');
        var a = card.querySelector('.rtc-args');
        if (a) a.setAttribute('data-collapsed', open ? 'true' : 'false');
        var full = card.querySelector('.rtc-args-full');
        if (full) full.hidden = open;
    }

    function buildCard(data, options) {
        var toolName = data.toolName != null && data.toolName !== '' ? String(data.toolName) : 'tool';
        var card = el('div', 'rich-tool-card');
        card.setAttribute('data-tool-call-id', data.toolCallId != null ? String(data.toolCallId) : '');
        card.setAttribute('data-status', 'running');
        card.setAttribute('data-expanded', 'false');
        card.setAttribute('data-tool-name', toolName);
        if (options && options.processDetailId) card.dataset.callDetailId = String(options.processDetailId);

        var obj = argsObject(data);
        var rawArgs = typeof data.arguments === 'string' ? data.arguments : stringify(data.arguments);

        // header
        var header = el('div', 'rtc-header');
        header.setAttribute('role', 'button');
        header.tabIndex = 0;
        header.appendChild(buildIcon(toolName));

        var info = el('div', 'rtc-info');
        var nameRow = el('div', 'rtc-name-row');
        nameRow.appendChild(el('div', 'rtc-name', toolName));
        var agent = data.einoAgent != null ? String(data.einoAgent).trim() : '';
        if (agent) {
            var chip = el('span', 'rtc-agent-badge', agent);
            chip.style.setProperty('--rtc-agent', hashColor(agent));
            if (data.einoRole) chip.title = String(data.einoRole);
            nameRow.appendChild(chip);
        }
        if (data.index != null && data.total != null && Number(data.total) > 1) {
            nameRow.appendChild(el('span', 'rtc-index', data.index + '/' + data.total));
        }
        info.appendChild(nameRow);
        info.appendChild(el('div', 'rtc-desc', describe(toolName, obj)));
        header.appendChild(info);

        var status = el('div', 'rtc-status');
        status.appendChild(el('span', 'rtc-timer', '0.0s'));
        status.appendChild(el('span', 'rtc-status-indicator running'));
        header.appendChild(status);
        card.appendChild(header);

        // args
        var args = el('div', 'rtc-args rtc-collapsible');
        args.setAttribute('data-collapsed', 'true');
        var prev = argsPreview(obj, rawArgs);
        args.appendChild(el('div', 'rtc-args-preview', prev || t('timeline.noArguments', '(no arguments)')));
        var full = el('div', 'rtc-args-full', obj ? stringify(obj) : rawArgs);
        full.hidden = true;
        args.appendChild(full);
        card.appendChild(args);

        // progress
        var bar = el('div', 'rtc-progress-bar');
        bar.appendChild(el('div', 'rtc-progress-fill'));
        card.appendChild(bar);

        header.addEventListener('click', function () { toggleCard(card); });
        header.addEventListener('keydown', function (e) {
            if (e.key === 'Enter' || e.key === ' ') { e.preventDefault(); toggleCard(card); }
        });

        // stagger for simultaneous cards
        var now = Date.now();
        if (now - staggerReset > 600) staggerCount = 0;
        staggerReset = now;
        card.style.setProperty('--rtc-stagger', (Math.min(staggerCount++, 6) * 60) + 'ms');

        startTimer(card);
        return card;
    }

    // ---------- Result section ----------
    function extractResultText(data) {
        var r = data.resultPreview != null ? data.resultPreview
            : (data.result != null ? data.result : (data.error != null ? data.error : ''));
        return stringify(r);
    }

    function fullTextFromDetail(json) {
        var d = json && (json.processDetail || json);
        var data = d && d.data;
        if (data && typeof data === 'object') {
            var r = data.result != null ? data.result : (data.error != null ? data.error : (data.resultPreview != null ? data.resultPreview : null));
            if (r != null) return stringify(r);
        }
        return stringify(data != null ? data : (d && d.message) || '');
    }

    function addResultSection(card, data, options) {
        var old = card.querySelector('.rtc-result');
        if (old) old.remove();
        var text = extractResultText(data);
        var sec = el('div', 'rtc-result');
        var pre = el('pre', 'rtc-result-text');
        var truncated = text.length > PREVIEW_LEN;
        pre.textContent = truncated ? text.slice(0, PREVIEW_LEN) + '…' : (text || t('timeline.noResult', 'No result'));
        sec.appendChild(pre);

        var detailId = (options && options.processDetailId) || data.processDetailId || '';
        if (detailId && (truncated || data.resultTruncated !== false)) {
            var btn = el('button', 'rtc-show-full', t('timeline.showFullResult', 'Show full result'));
            btn.type = 'button';
            var loaded = false, shown = false, fullText = '';
            btn.addEventListener('click', function (e) {
                e.stopPropagation();
                if (shown) {
                    pre.textContent = truncated ? text.slice(0, PREVIEW_LEN) + '…' : text;
                    pre.classList.remove('rtc-terminal');
                    btn.textContent = t('timeline.showFullResult', 'Show full result');
                    shown = false;
                    return;
                }
                var apply = function () {
                    pre.textContent = fullText;
                    pre.classList.add('rtc-terminal');
                    btn.textContent = t('timeline.collapseResult', 'Collapse');
                    btn.disabled = false;
                    shown = true;
                };
                if (loaded) { apply(); return; }
                btn.disabled = true;
                btn.textContent = t('common.loading', 'Loading…');
                var fetcher = (typeof window.apiFetch === 'function') ? window.apiFetch : window.fetch.bind(window);
                fetcher('/api/process-details/' + encodeURIComponent(String(detailId)))
                    .then(function (r) { if (!r.ok) throw new Error('HTTP ' + r.status); return r.json(); })
                    .then(function (j) { fullText = fullTextFromDetail(j) || text; loaded = true; apply(); })
                    .catch(function () {
                        btn.disabled = false;
                        btn.textContent = t('timeline.loadFailed', 'Failed to load – retry');
                    });
            });
            sec.appendChild(btn);
        }
        card.appendChild(sec);
    }

    // ---------- Timeline integration ----------
    function hideOriginal(id) {
        var item = id ? document.getElementById(id) : null;
        if (item) item.classList.add('rtc-replaced');
        return item;
    }

    function finish(card, data, options, status) {
        setStatus(card, status);
        addResultSection(card, data, options);
        if (status === 'failed') {
            card.classList.remove('rtc-shake');
            void card.offsetWidth;
            card.classList.add('rtc-shake');
        }
        if (data.executionId) card.dataset.executionId = String(data.executionId);
    }

    function handleToolCall(timeline, itemId, data, options) {
        var origItem = hideOriginal(itemId);
        var id = data.toolCallId != null ? String(data.toolCallId).trim() : '';
        var existing = id && cards[id];
        if (existing && existing.isConnected) return;

        var card = buildCard(data, options);
        if (origItem && origItem.parentNode) {
            origItem.parentNode.insertBefore(card, origItem);
        } else if (timeline && timeline.appendChild) {
            timeline.appendChild(card);
        } else {
            return;
        }
        if (id) cards[id] = card;

        var merged = (options && options.mergedResult) || data._mergedResult;
        var ts = String((options && options.toolStatus) || '').toLowerCase();
        if (merged) {
            var md = Object.assign({}, merged);
            finish(card, md, { processDetailId: data._mergedResultDetailId || (options && options.processDetailId) }, resolveStatus(md, options));
            card.querySelector('.rtc-timer').textContent = '';
        } else if (ts && ts !== 'running' && ts !== 'background_running') {
            finish(card, data, options, resolveStatus(data, options));
            card.querySelector('.rtc-timer').textContent = '';
        } else {
            setStatus(card, 'running');
        }
    }

    function handleToolResult(timeline, itemId, data, options) {
        var id = data.toolCallId != null ? String(data.toolCallId).trim() : '';
        var card = id ? cards[id] : null;
        if (!card || !card.isConnected) {
            if (id) {
                try { card = document.querySelector('.rich-tool-card[data-tool-call-id="' + (window.CSS && CSS.escape ? CSS.escape(id) : id) + '"]'); } catch (e) { card = null; }
            }
        }
        if (!card) return; // leave the plain item visible
        hideOriginal(itemId);
        var status = resolveStatus(data, options);
        if (status === 'succeeded' && /partial/i.test(String(data.status || ''))) status = 'partial';
        finish(card, data, options, status);
    }

    // ---------- Dock ----------
    function ensureDock() {
        if (dock && dock.isConnected) return dock;
        var host = document.querySelector('#conversation-header .conversation-header-content');
        if (!host) return null;
        dock = el('button', 'rtc-dock');
        dock.type = 'button';
        dock.hidden = true;
        dock.title = t('timeline.toolActivity', 'Tool activity');
        ['running', 'succeeded', 'failed'].forEach(function (k) {
            var s = el('span', 'rtc-dock-stat rtc-dock-' + k);
            if (k === 'running') {
                var spin = el('span', 'rtc-dock-spinner');
                s.appendChild(spin);
            } else {
                s.appendChild(el('span', 'rtc-dock-dot'));
            }
            s.appendChild(el('span', 'rtc-dock-count', '0'));
            dock.appendChild(s);
        });
        dock.addEventListener('click', function () {
            var all = document.querySelectorAll('.rich-tool-card');
            var last = all[all.length - 1];
            if (last) {
                last.scrollIntoView({ behavior: 'smooth', block: 'center' });
                last.classList.remove('rtc-flash');
                void last.offsetWidth;
                last.classList.add('rtc-flash');
            }
        });
        host.appendChild(dock);
        return dock;
    }

    function updateDock() {
        dockTimer = 0;
        var all = document.querySelectorAll('.rich-tool-card');
        var d = ensureDock();
        if (!d) return;
        if (!isRich() || all.length === 0) { d.hidden = true; return; }
        var n = { running: 0, succeeded: 0, failed: 0 };
        for (var i = 0; i < all.length; i++) {
            var s = all[i].getAttribute('data-status');
            if (s === 'running') n.running++;
            else if (s === 'succeeded' || s === 'partial') n.succeeded++;
            else if (s === 'failed' || s === 'blocked') n.failed++;
        }
        Object.keys(n).forEach(function (k) {
            var c = d.querySelector('.rtc-dock-' + k + ' .rtc-dock-count');
            if (c) c.textContent = String(n[k]);
        });
        d.classList.toggle('has-running', n.running > 0);
        d.hidden = false;
    }

    function scheduleDock() {
        if (dockTimer) return;
        dockTimer = setTimeout(updateDock, 50);
    }

    // ---------- Wrap addTimelineItem ----------
    function hook() {
        var orig = window.addTimelineItem;
        if (typeof orig !== 'function') {
            setTimeout(hook, 500);
            return;
        }
        if (orig.__richToolCardsPatched) return;

        window.addTimelineItem = function (timeline, type, options) {
            var itemId = orig.apply(this, arguments);
            if (!isRich() || (type !== 'tool_call' && type !== 'tool_result')) return itemId;
            try {
                var data = (options && options.data) || {};
                if (type === 'tool_call') handleToolCall(timeline, itemId, data, options || {});
                else handleToolResult(timeline, itemId, data, options || {});
            } catch (e) {
                if (window.console) console.warn('[rich-tool-cards]', e);
            }
            return itemId;
        };
        window.addTimelineItem.__richToolCardsPatched = true;
    }

    function resetAll() {
        cards = {};
        runningTimers.length = 0;
        scheduleDock();
    }

    function init() {
        hook();
        window.addEventListener('conversation-switched', resetAll);
        // Only watch body class (rich-mode toggle); no subtree observer on #chat-messages
        // — the dock is updated from handleToolCall/handleToolResult via scheduleDock().
        if (window.MutationObserver && document.body) {
            new MutationObserver(scheduleDock).observe(document.body, { attributes: true, attributeFilter: ['class'] });
        }
        scheduleDock();
    }

    window.richToolCards = { update: updateDock, getCards: function () { return cards; } };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();
