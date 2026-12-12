// Pure logic for "switch model" (user-chosen retry on another AI channel) and for
// per-participant identity in a multi-model conversation. No DOM access here.
//
// Hard rules encoded by this module:
//  - A switch is always an explicit user choice; nothing here triggers one.
//  - A refusal keeps its reason visible (refusalReason never returns an empty object for a refusal).
//  - Nothing implies authorization: the server enforces permissions; blocked candidates are only
//    disabled with the server's own reason.
(function (root) {
    'use strict';

    var PALETTE_SIZE = 8;
    var RETRY_MODE = 'eino_single';

    // Failure causes where another model cannot help (the user, policy or a human stopped the run).
    var NON_SWITCHABLE_FAILURES = ['user_cancelled', 'cancelled_by_user', 'permission_denied', 'scope_violation', 'hitl_rejected', 'approval_rejected'];

    var ERROR_CODE_KEYS = {
        unknown_ai_channel: ['modelSwitch.errUnknownChannel', 'The selected model channel does not exist any more. Reload the list and choose again.'],
        channel_not_permitted: ['modelSwitch.errNotPermitted', 'You are not permitted to use that model channel.'],
        provider_policy_restricted: ['modelSwitch.errPolicyRestricted', 'That provider is restricted by policy for this request.'],
        retry_target_invalid: ['modelSwitch.errRetryTarget', 'This reply can no longer be redone. Reload the conversation.'],
        retry_not_supported: ['modelSwitch.errRetryNotSupported', 'Retry is not supported in multi-agent modes.'],
        conversation_busy: ['modelSwitch.errBusy', 'A task is already running in this conversation. Wait for it to finish or stop it first.']
    };

    var READINESS_META = {
        ready: { severity: 'ok', icon: '✓', key: 'modelSwitch.readyReady', fallback: 'Ready', rank: 0 },
        unverified: { severity: 'neutral', icon: '●', key: 'modelSwitch.readyUnverified', fallback: 'Available', rank: 1 },
        not_checked: { severity: 'neutral', icon: '?', key: 'modelSwitch.readyNotChecked', fallback: 'Not tested', rank: 1 },
        degraded: { severity: 'warn', icon: '!', key: 'modelSwitch.readyDegraded', fallback: 'Degraded', rank: 2 },
        policy_restricted: { severity: 'warn', icon: '!', key: 'modelSwitch.readyPolicy', fallback: 'Policy restricted', rank: 3 },
        unavailable: { severity: 'error', icon: '✕', key: 'modelSwitch.readyUnavailable', fallback: 'Unavailable', rank: 4 }
    };

    function str(v) { return v == null ? '' : String(v).trim(); }

    function interpolate(template, params) {
        return String(template).replace(/\{\{\s*(\w+)\s*\}\}/g, function (m, k) {
            return params && params[k] != null ? String(params[k]) : '';
        });
    }

    function normalizeMode(mode) {
        return str(mode).toLowerCase().replace(/-/g, '_');
    }

    // Retry is only supported by the single-agent Eino mode. Unknown (empty) mode is treated as the default
    // single mode; the server answers 400 retry_not_supported otherwise and the popup shows that message.
    function isRetrySupportedMode(mode) {
        var m = normalizeMode(mode);
        return m === '' || m === RETRY_MODE;
    }

    // ---- completion state -------------------------------------------------

    function isRefused(msg) {
        if (!msg || typeof msg !== 'object') return false;
        return msg.completionStatus === 'refused' || !!(msg.refusal && typeof msg.refusal === 'object');
    }

    // -> 'refused' | 'failed' | 'incomplete' | 'cancelled' | 'completed' | ''  ('' = legacy, no information)
    function completionState(msg) {
        if (!msg || typeof msg !== 'object') return '';
        if (isRefused(msg)) return 'refused';
        var s = str(msg.completionStatus);
        if (s === 'failed' || s === 'incomplete' || s === 'cancelled' || s === 'completed') return s;
        return '';
    }

    // Reason details for a refusal. Never hides the refusal: returns text even when the server sent no explanation.
    function refusalReason(msg) {
        var r = msg && msg.refusal && typeof msg.refusal === 'object' ? msg.refusal : {};
        var explanation = str(r.explanation);
        var category = str(r.category);
        return {
            explanation: explanation,
            category: category,
            text: explanation || (category ? category.replace(/_/g, ' ') : ''),
            hasDetail: !!(explanation || category)
        };
    }

    // -> {key, fallback, params} for the one-line reason at the top of the popup.
    function reasonLine(msg, trigger, modelLabel) {
        var model = str(modelLabel);
        if (trigger === 'refused') {
            var rr = refusalReason(msg);
            return rr.hasDetail
                ? { key: 'modelSwitch.reasonRefused', fallback: 'This model refused the request: {{reason}}', params: { reason: rr.text, model: model } }
                : { key: 'modelSwitch.reasonRefusedNoDetail', fallback: 'This model refused the request (no reason was given).', params: { model: model } };
        }
        if (trigger === 'failed' || trigger === 'incomplete') {
            var detail = str(msg && (msg.completionReason || msg.completionDetail));
            var missing = msg && Array.isArray(msg.missingChecks) ? msg.missingChecks.map(str).filter(Boolean).slice(0, 3).join('; ') : '';
            var d = [detail && detail.replace(/_/g, ' '), missing].filter(Boolean).join('; ');
            return d
                ? { key: 'modelSwitch.reasonIncomplete', fallback: 'This model could not complete the investigation: {{detail}}', params: { detail: d, model: model } }
                : { key: 'modelSwitch.reasonIncompleteNoDetail', fallback: 'This model could not complete the investigation.', params: { model: model } };
        }
        return { key: 'modelSwitch.reasonManual', fallback: 'Ask another model to redo or continue this turn.', params: { model: model } };
    }

    // ---- when to offer ----------------------------------------------------

    // ctx: { mode, isLast, finalized }  -> { offer, trigger }  trigger: refused|failed|incomplete|manual|null
    // The offer is a visible button only; it never opens or runs anything by itself.
    function shouldOfferSwitch(msg, ctx) {
        var none = { offer: false, trigger: null };
        ctx = ctx || {};
        if (!msg || typeof msg !== 'object' || msg.role === 'user' || !str(msg.id)) return none;
        if (msg.role && msg.role !== 'assistant') return none;
        if (!isRetrySupportedMode(ctx.mode)) return none;
        if (str(msg.supersededBy)) return none;
        if (ctx.isLast === false) return none;
        var state = completionState(msg);
        if (state === 'refused') return { offer: true, trigger: 'refused' };
        if (state === 'failed') {
            var cause = str(msg.completionReason).toLowerCase();
            if (NON_SWITCHABLE_FAILURES.indexOf(cause) >= 0) return { offer: true, trigger: 'manual' };
            return { offer: true, trigger: 'failed' };
        }
        if (state === 'incomplete' || (state !== 'completed' && ctx.finalized === false)) return { offer: true, trigger: 'incomplete' };
        return { offer: true, trigger: 'manual' };
    }

    // ---- candidates -------------------------------------------------------

    function readinessMeta(overall) {
        return READINESS_META[str(overall)] || READINESS_META.not_checked;
    }

    function blockedText(c) {
        return str(c && c.blockedReason);
    }

    function idSet(v) {
        var set = {};
        if (Array.isArray(v)) v.forEach(function (x) { set[str(x)] = true; });
        else if (v && typeof v === 'object') Object.keys(v).forEach(function (k) { if (v[k]) set[k] = true; });
        return set;
    }

    // Returns view models in display order. opts.allowCurrent: let the user redo with the current channel/model.
    // opts.overrides: channel ids (array or {id:true}) the user chose to "select anyway" although the check says
    // unavailable. Policy-restricted and server-blocked candidates can never be overridden.
    // Groups: 0 ready/unverified, 1 degraded, 2 current, 3 unavailable (overridable), 4 blocked/policy.
    // Within a group the server order is kept (stable).
    function rankCandidates(candidates, opts) {
        opts = opts || {};
        var overrides = idSet(opts.overrides);
        var list = Array.isArray(candidates) ? candidates.filter(function (c) { return c && typeof c === 'object' && str(c.channelId); }) : [];
        var views = list.map(function (c, i) {
            var readiness = c.readiness && typeof c.readiness === 'object' ? c.readiness : {};
            var meta = readinessMeta(readiness.overall);
            var blocked = blockedText(c);
            var policy = readiness.overall === 'policy_restricted';
            var unavailable = readiness.overall === 'unavailable';
            var disabledReason = blocked || ((policy || unavailable) ? (str(readiness.reason) || readiness.overall) : '');
            var overridable = !!disabledReason && !blocked && unavailable;
            var overridden = overridable && overrides[str(c.channelId)] === true;
            var isCurrent = c.isCurrent === true;
            var selectable = (!disabledReason || overridden) && (!isCurrent || opts.allowCurrent === true);
            var group = disabledReason ? (overridable ? 3 : 4) : (isCurrent ? 2 : meta.rank >= 2 ? 1 : 0);
            if (isCurrent && !disabledReason) group = 2;
            return {
                channelId: str(c.channelId),
                channelName: str(c.channelName),
                provider: str(c.provider),
                model: str(c.model),
                isCurrent: isCurrent,
                isDefault: c.isDefault === true,
                readiness: { overall: str(readiness.overall) || 'not_checked', reason: str(readiness.reason), checkedAt: str(readiness.checkedAt), meta: meta },
                pricing: c.pricing || null,
                roleAfterSwitch: str(c.roleAfterSwitch),
                blockedReason: blocked,
                disabledReason: disabledReason,
                overridable: overridable,
                overridden: overridden,
                selectable: selectable,
                group: group,
                _i: i
            };
        });
        views.sort(function (a, b) {
            if (a.group !== b.group) return a.group - b.group;
            if (a.group === 0 || a.group === 1) {
                if (a.readiness.meta.rank !== b.readiness.meta.rank) return a.readiness.meta.rank - b.readiness.meta.rank;
            }
            return a._i - b._i;
        });
        return views;
    }

    // Channel ids worth a live availability check: not blocked by the server, not the current model.
    function checkTargets(candidates) {
        var list = Array.isArray(candidates) ? candidates : [];
        return list.filter(function (c) {
            return c && typeof c === 'object' && str(c.channelId) && !blockedText(c) && c.isCurrent !== true;
        }).map(function (c) { return str(c.channelId); });
    }

    // Maps a /api/config/model-readiness report (cheap, no compat) to {overall, reason, checkedAt}.
    // Unknown/missing report -> not_checked. Never claims "ready" unless connectivity AND capability are ready.
    function readinessFromReport(report) {
        var none = { overall: 'not_checked', reason: '', checkedAt: '' };
        if (!report || typeof report !== 'object') return none;
        var layers = [report.connectivity, report.capability];
        var status = function (l) { return l && typeof l === 'object' ? str(l.status) : ''; };
        var checkedAt = '';
        layers.forEach(function (l) { if (l && !checkedAt) checkedAt = str(l.checked_at); });
        var worst = function (st) {
            for (var i = 0; i < layers.length; i++) if (status(layers[i]) === st) return layers[i];
            return null;
        };
        var reasonOf = function (l) { return l ? (str(l.reason) || str(l.detail)) : ''; };
        var pol = worst('policy_restricted');
        if (report.overall === 'policy_restricted' || pol) return { overall: 'policy_restricted', reason: reasonOf(pol) || 'policy_refusal', checkedAt: checkedAt };
        var bad = worst('unavailable');
        if (report.overall === 'unavailable' || bad) return { overall: 'unavailable', reason: reasonOf(bad) || 'unavailable', checkedAt: checkedAt };
        var deg = worst('degraded');
        if (report.overall === 'degraded' || deg) return { overall: 'degraded', reason: reasonOf(deg), checkedAt: checkedAt };
        var connOk = status(report.connectivity) === 'ready';
        var capOk = status(report.capability) === 'ready';
        // "ready" only when the server itself says the workload (compatibility) was verified; a cheap
        // connectivity + probe check is only "unverified" (shown as "Available", not tested for this role).
        if (connOk && capOk && report.overall === 'ready' && status(report.compatibility) === 'ready') return { overall: 'ready', reason: '', checkedAt: checkedAt };
        if (connOk) return { overall: 'unverified', reason: '', checkedAt: checkedAt };
        return none;
    }

    // Returns a copy of the candidate with its readiness replaced by the one derived from the report.
    function mergeReadiness(candidate, report) {
        var out = {};
        Object.keys(candidate || {}).forEach(function (k) { out[k] = candidate[k]; });
        var r = readinessFromReport(report);
        if (r.overall === 'not_checked') return out; // keep whatever the server cached
        out.readiness = { overall: r.overall, reason: r.reason || null, checkedAt: r.checkedAt || null };
        return out;
    }

    // Confirm button rule: only an explicitly chosen, selectable candidate enables it.
    function canConfirm(views, selectedId, busy) {
        if (busy || !selectedId) return false;
        return (views || []).some(function (v) { return v.channelId === selectedId && v.selectable; });
    }

    function isFreshEntry(entry, now, ttlMs) {
        return !!entry && typeof entry.fetchedAt === 'number' && (now - entry.fetchedAt) < ttlMs && (now - entry.fetchedAt) >= 0;
    }

    // ---- safe text -> segments --------------------------------------------

    // Splits provider text into plain-text and https link segments. The DOM layer creates text nodes and anchors
    // from these; the text is never parsed as HTML, so nothing needs (or gets) entity escaping.
    function linkSegments(text) {
        var s = text == null ? '' : String(text);
        var out = [];
        var re = /https:\/\/[^\s<>"'`\\]+/g;
        var last = 0;
        var m;
        while ((m = re.exec(s)) !== null) {
            var raw = m[0];
            var trimmed = raw.replace(/[.,;:!?)\]}>]+$/, '');
            var href = '';
            try {
                var u = new URL(trimmed);
                if (u.protocol === 'https:' && !u.username && !u.password && u.hostname) href = u.href;
            } catch (e) { href = ''; }
            if (!href) continue;
            if (m.index > last) out.push({ type: 'text', text: s.slice(last, m.index) });
            out.push({ type: 'link', text: trimmed, href: href });
            last = m.index + trimmed.length;
            re.lastIndex = last;
        }
        if (last < s.length) out.push({ type: 'text', text: s.slice(last) });
        return out;
    }

    // Plain-text form of an enum-like reason code ("quota_or_billing" -> "quota or billing").
    function reasonText(code) { return str(code).replace(/_/g, ' '); }

    // -> 'ok' | 'empty' | 'none_selectable'
    function candidatesState(views) {
        if (!views || !views.length) return 'empty';
        return views.some(function (v) { return v.selectable; }) ? 'ok' : 'none_selectable';
    }

    // Price hint. kind: free | known | unknown. Free is only claimed when the server says price is known AND free.
    function priceHint(pricing) {
        var p = pricing && typeof pricing === 'object' ? pricing : {};
        if (p.priceKnown !== true) return { kind: 'unknown', key: 'modelSwitch.priceUnknown', fallback: 'Price unknown', params: {} };
        if (p.free === true) return { kind: 'free', key: 'modelSwitch.priceFree', fallback: 'Free', params: {} };
        var fmt = function (n) {
            if (typeof n !== 'number' || !isFinite(n)) return '?';
            return '$' + String(Math.round(n * 100) / 100);
        };
        var inp = fmt(p.inputUsdPerMillion);
        var out = fmt(p.outputUsdPerMillion);
        if (inp === '?' && out === '?') return { kind: 'unknown', key: 'modelSwitch.priceUnknown', fallback: 'Price unknown', params: {} };
        return { kind: 'known', key: 'modelSwitch.priceKnown', fallback: '{{input}} in / {{output}} out per 1M tokens', params: { input: inp, output: out } };
    }

    // ---- retry request ----------------------------------------------------

    // base: the usual chat body (message, conversationId, role, hitl, reasoning ...). The server reuses the
    // existing user message; aiChannelId is mandatory so a retry can never silently fall back to a default.
    function buildRetryBody(base, opts) {
        opts = opts || {};
        var retryOf = str(opts.retryOfMessageId);
        var channel = str(opts.aiChannelId);
        if (!retryOf) throw new Error('retryOfMessageId is required');
        if (!channel) throw new Error('aiChannelId is required');
        var body = {};
        Object.keys(base || {}).forEach(function (k) {
            if (k === 'attachments') return; // attachments belong to the original user message
            body[k] = base[k];
        });
        body.retryOfMessageId = retryOf;
        body.aiChannelId = channel;
        return body;
    }

    function retryEndpoint(stream) {
        return stream === false ? '/api/eino-agent' : '/api/eino-agent/stream';
    }

    // -> {code, key, fallback, message}; message is the server text when present.
    function describeError(code, serverMessage) {
        var c = str(code);
        var known = ERROR_CODE_KEYS[c];
        return {
            code: c,
            key: known ? known[0] : '',
            fallback: known ? known[1] : '',
            message: str(serverMessage)
        };
    }

    // ---- participant identity ---------------------------------------------

    // Stable 0-based palette slot for a server colorIndex; invalid values map to slot 0.
    function colorSlot(colorIndex) {
        var n = Number(colorIndex);
        if (!isFinite(n) || n < 0) return 0;
        return Math.floor(n) % PALETTE_SIZE;
    }

    // CSS token index (1..PALETTE_SIZE): --participant-N
    function colorToken(colorIndex) { return colorSlot(colorIndex) + 1; }
    function colorTokenName(colorIndex) { return '--participant-' + colorToken(colorIndex); }

    function hasAuthor(msg) {
        var a = msg && msg.author;
        return !!(a && typeof a === 'object' && (str(a.model) || str(a.channelName) || str(a.channelId)));
    }

    // 'Claude Opus 5.5 · anthropic' (channel name, falling back to model; provider appended when known)
    function participantLabel(author) {
        var a = author || {};
        var name = str(a.channelName) || str(a.model) || str(a.channelId);
        var provider = str(a.provider);
        return provider && provider.toLowerCase() !== name.toLowerCase() ? name + ' · ' + provider : name;
    }

    // Short identity used in "Refused by X" / "Superseded by X": the model when known, else the channel name.
    function participantShortName(author) {
        var a = author || {};
        return str(a.model) || str(a.channelName) || str(a.channelId);
    }

    var GENERIC_WORDS = ['claude', 'gpt', 'deepseek', 'glm', 'model', 'anthropic', 'openai', 'google', 'gemini', 'llama', 'mistral', 'qwen', 'grok', 'chat', 'the'];

    // First distinctive word of the model name ("claude-opus-5-5" -> "O"); '' when there is none.
    function modelInitial(author) {
        var name = str(author && author.model);
        var words = name.split(/[^A-Za-z0-9À-￿]+/).filter(Boolean);
        for (var i = 0; i < words.length; i++) {
            var w = words[i];
            if (GENERIC_WORDS.indexOf(w.toLowerCase()) >= 0) continue;
            if (/^v?\d/i.test(w)) continue; // version numbers: 5, 5.3, v4
            return w.charAt(0).toUpperCase();
        }
        return '';
    }

    // Text-only initial for the chip: from the model name; colorIndex+1 as a digit when empty or when a peer
    // participant with a different model would get the same letter.
    function participantInitial(author, peers) {
        var a = author || {};
        var fallback = String(colorSlot(a.colorIndex) + 1);
        var ini = modelInitial(a);
        if (!ini) {
            if (str(a.model)) return fallback;
            var name = str(a.channelName || a.channelId);
            var m = name.match(/[A-Za-z0-9À-￿]/);
            return m ? m[0].toUpperCase() : (str(a.colorIndex) !== '' ? fallback : '?');
        }
        var list = Array.isArray(peers) ? peers : [];
        for (var i = 0; i < list.length; i++) {
            var p = list[i];
            if (p && str(p.model) && str(p.model) !== str(a.model) && modelInitial(p) === ini) return fallback;
        }
        return ini;
    }

    // Full text for aria-label: channel, model, provider, role.
    function participantAriaParts(author) {
        var a = author || {};
        return {
            channel: str(a.channelName), model: str(a.model), provider: str(a.provider), role: str(a.roleName)
        };
    }

    var api = {
        PALETTE_SIZE: PALETTE_SIZE,
        interpolate: interpolate,
        normalizeMode: normalizeMode,
        isRetrySupportedMode: isRetrySupportedMode,
        isRefused: isRefused,
        completionState: completionState,
        refusalReason: refusalReason,
        reasonLine: reasonLine,
        shouldOfferSwitch: shouldOfferSwitch,
        readinessMeta: readinessMeta,
        rankCandidates: rankCandidates,
        checkTargets: checkTargets,
        readinessFromReport: readinessFromReport,
        mergeReadiness: mergeReadiness,
        canConfirm: canConfirm,
        isFreshEntry: isFreshEntry,
        linkSegments: linkSegments,
        reasonText: reasonText,
        candidatesState: candidatesState,
        priceHint: priceHint,
        buildRetryBody: buildRetryBody,
        retryEndpoint: retryEndpoint,
        describeError: describeError,
        colorSlot: colorSlot,
        colorToken: colorToken,
        colorTokenName: colorTokenName,
        hasAuthor: hasAuthor,
        participantLabel: participantLabel,
        participantShortName: participantShortName,
        participantInitial: participantInitial,
        modelInitial: modelInitial,
        participantAriaParts: participantAriaParts
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.VeritySecModelSwitch = api;
})(typeof window !== 'undefined' ? window : globalThis);
