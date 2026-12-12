// Pure logic for delegation between AI participants (one participant asks another for a bounded,
// read-only contribution). No DOM access here; delegation-ui.js does the rendering.
//
// Rules encoded here:
//  - Status is never conveyed by colour alone: every state has a label key, an icon and a severity.
//  - A terminal state is never overwritten by a late or duplicated event (merges are idempotent and monotonic).
//  - A contribution is always UNVERIFIED; nothing in this module marks it verified.
//  - Cancel is only offered while the server can still act on it (pending_approval / running).
(function (root) {
    'use strict';

    var STEPS = ['requested', 'awaiting_approval', 'running', 'completed'];
    var STEP_KEYS = {
        requested: ['delegation.step.requested', 'Requested'],
        checked: ['delegation.step.checked', 'Checked'],
        awaiting_approval: ['delegation.step.awaiting', 'Awaiting approval'],
        running: ['delegation.step.running', 'Running'],
        completed: ['delegation.step.completed', 'Completed']
    };

    // Display states. `step` is the index in STEPS where the flow currently is / stopped.
    var STATE_META = {
        requested: { icon: '→', severity: 'neutral', terminal: false, key: 'delegation.state.requested', fallback: 'Requested' },
        pending_approval: { icon: '⏸', severity: 'warn', terminal: false, key: 'delegation.state.pending_approval', fallback: 'Awaiting approval' },
        approved: { icon: '✓', severity: 'neutral', terminal: false, key: 'delegation.state.approved', fallback: 'Approved, starting' },
        running: { icon: '⟳', severity: 'neutral', terminal: false, key: 'delegation.state.running', fallback: 'Running' },
        completed: { icon: '✓', severity: 'ok', terminal: true, key: 'delegation.state.completed', fallback: 'Completed' },
        refused: { icon: '⛔', severity: 'error', terminal: true, key: 'delegation.state.refused', fallback: 'Refused' },
        failed: { icon: '✕', severity: 'error', terminal: true, key: 'delegation.state.failed', fallback: 'Failed' },
        timed_out: { icon: '⏱', severity: 'error', terminal: true, key: 'delegation.state.timed_out', fallback: 'Timed out' },
        rejected: { icon: '✕', severity: 'warn', terminal: true, key: 'delegation.state.rejected', fallback: 'Rejected' },
        not_allowed: { icon: '⊘', severity: 'warn', terminal: true, key: 'delegation.state.not_allowed', fallback: 'Not allowed' },
        approval_expired: { icon: '⌛', severity: 'warn', terminal: true, key: 'delegation.state.approval_expired', fallback: 'Approval expired: the request changed after you approved it' },
        expired: { icon: '⌛', severity: 'warn', terminal: true, key: 'delegation.state.expired', fallback: 'Expired' },
        cancelled: { icon: '⊘', severity: 'warn', terminal: true, key: 'delegation.state.cancelled', fallback: 'Cancelled' }
    };

    var CODE_KEYS = {
        delegation_not_permitted: ['delegation.code.delegation_not_permitted', 'You are not permitted to delegate to another model in this environment. Nothing was sent.'],
        target_unknown: ['delegation.code.target_unknown', 'The requested model channel does not exist. Nothing was sent.'],
        target_unavailable: ['delegation.code.target_unavailable', 'The requested model is not available right now. Nothing was sent.'],
        budget_exceeded: ['delegation.code.budget_exceeded', 'The delegation budget has been used up. Nothing was sent.'],
        depth_exceeded: ['delegation.code.depth_exceeded', 'A delegate cannot delegate further. Nothing was sent.'],
        limit_exceeded: ['delegation.code.limit_exceeded', 'The limit of delegations for this turn was reached. Nothing was sent.'],
        evidence_not_in_environment: ['delegation.code.evidence_not_in_environment', 'Some of the evidence to share does not belong to this environment, so nothing was sent.'],
        approval_denied: ['delegation.code.approval_denied', 'You declined this request; nothing was sent.'],
        approval_timeout: ['delegation.code.approval_timeout', 'No decision was made in time; nothing was sent.'],
        approval_stale: ['delegation.code.approval_stale', 'The request changed after you approved it; approval was cleared.'],
        provider_refusal: ['delegation.code.provider_refusal', 'The delegate model refused to answer.'],
        timeout: ['delegation.code.timeout', 'The delegate did not answer in time.'],
        invalid_request: ['delegation.code.invalid_request', 'The delegation request was not valid. Nothing was sent.']
    };

    // Failure codes that happen before anything is asked of the user (the flow stopped at "requested").
    var PRE_APPROVAL_CODES = ['delegation_not_permitted', 'target_unknown', 'target_unavailable', 'budget_exceeded',
        'depth_exceeded', 'limit_exceeded', 'evidence_not_in_environment', 'invalid_request'];

    var RANK = { requested: 0, pending_approval: 1, approved: 2, running: 3 };
    var SSE_STATUS = {
        delegation_requested: 'requested',
        delegation_pending_approval: 'pending_approval',
        delegation_started: 'running'
    };
    var SERVER_STATUSES = ['pending_approval', 'approved', 'running', 'completed', 'refused', 'failed', 'denied', 'expired', 'cancelled'];

    var seqCounter = 0;

    function str(v) { return v == null ? '' : String(v).trim(); }
    function has(v) { return v !== undefined && v !== null && v !== ''; }

    function interpolate(template, params) {
        return String(template).replace(/\{\{\s*(\w+)\s*\}\}/g, function (m, k) {
            return params && params[k] != null ? String(params[k]) : '';
        });
    }

    function isTerminalStatus(status) {
        var s = str(status);
        return s === 'completed' || s === 'refused' || s === 'failed' || s === 'denied' || s === 'expired' || s === 'cancelled';
    }

    // Server status (+ code) -> display state key.
    function displayState(d) {
        var s = str(d && d.status);
        var code = str(d && d.denialCode);
        if (s === 'denied' || s === 'expired') {
            if (code === 'approval_stale') return 'approval_expired';
        }
        if (s === 'denied') return code === 'approval_denied' || !code ? 'rejected' : (code === 'approval_timeout' ? 'expired' : 'not_allowed');
        if (s === 'failed' && code === 'timeout') return 'timed_out';
        if (s === 'failed' && code === 'provider_refusal') return 'refused';
        if (STATE_META[s]) return s;
        return 'requested';
    }

    function stateMeta(d) {
        var key = displayState(d);
        var m = STATE_META[key];
        return { state: key, icon: m.icon, severity: m.severity, terminal: m.terminal, key: m.key, fallback: m.fallback };
    }

    function stepIndex(d) {
        var state = displayState(d);
        var code = str(d && d.denialCode);
        var started = has(d && d.startedAt) || str(d && d.status) === 'running';
        switch (state) {
            case 'requested': return 0;
            case 'pending_approval': return 1;
            case 'approved':
            case 'running': return 2;
            case 'completed': return 3;
            case 'rejected':
            case 'expired':
            case 'approval_expired': return 1;
            case 'not_allowed': return 0;
            case 'cancelled': return started || str(d && d.approval) === 'approved' ? 2 : 1;
            default: // refused / failed / timed_out
                if (started) return 2;
                if (PRE_APPROVAL_CODES.indexOf(code) >= 0) return 0;
                return 2;
        }
    }

    // [{id, labelKey, fallback, state: done|current|stopped|pending|skipped}]
    // Stopped before any approval was requested: requested done, the failure sits on "Checked" (validation).
    function blockedBeforeApproval(d) {
        var state = displayState(d);
        if (state === 'not_allowed') return true;
        var started = has(d && d.startedAt) || str(d && d.approval) === 'approved';
        return (state === 'failed' || state === 'refused') && !started && PRE_APPROVAL_CODES.indexOf(str(d && d.denialCode)) >= 0;
    }

    function stepModel(d) {
        var meta = stateMeta(d);
        if (blockedBeforeApproval(d)) {
            var ids = ['requested', 'checked', 'awaiting_approval', 'running', 'completed'];
            return ids.map(function (id, i) {
                return { id: id, labelKey: STEP_KEYS[id][0], fallback: STEP_KEYS[id][1], state: i === 0 ? 'done' : (i === 1 ? 'stopped' : 'skipped') };
            });
        }
        var idx = stepIndex(d);
        return STEPS.map(function (id, i) {
            var st;
            if (meta.state === 'completed') st = 'done';
            else if (i < idx) st = 'done';
            else if (i === idx) st = meta.terminal ? 'stopped' : 'current';
            else st = meta.terminal ? 'skipped' : 'pending';
            return { id: id, labelKey: STEP_KEYS[id][0], fallback: STEP_KEYS[id][1], state: st };
        });
    }

    function codeMessage(code) {
        var c = CODE_KEYS[str(code)];
        return c ? { key: c[0], fallback: c[1] } : null;
    }

    // Reason to show for a non-completed delegation: refusal text from the row, else the code message, else null.
    function reasonFor(d) {
        if (!d) return null;
        var ref = d.refusal && typeof d.refusal === 'object' ? d.refusal : null;
        var refText = ref ? (str(ref.explanation) || str(ref.category).replace(/_/g, ' ')) : '';
        var cm = codeMessage(d.denialCode);
        if (refText) return { text: refText, key: null, fallback: refText, code: str(d.denialCode) };
        if (cm) return { text: '', key: cm.key, fallback: cm.fallback, code: str(d.denialCode) };
        if (displayState(d) === 'cancelled') {
            return { text: '', key: 'delegation.cancelledInterrupted', fallback: 'This delegation was cancelled before it finished (for example by you, or because the server restarted).', code: '' };
        }
        return null;
    }

    // ---- cost / tokens ------------------------------------------------------------------------

    function formatCost(costUsd) {
        if (costUsd == null || costUsd === '' || !isFinite(Number(costUsd))) return '';
        var n = Number(costUsd);
        var UD = root.VeritySecUsageDisplay;
        if (UD && typeof UD.fmtUSD === 'function') return UD.fmtUSD(n);
        return '$' + n.toFixed(4);
    }

    // tokens may be a number or {input, output, total} (several spellings) -> {total, input, output} or null
    function normalizeTokens(tokens) {
        if (tokens == null || tokens === '') return null;
        if (typeof tokens === 'number' || typeof tokens === 'string') {
            var n = Number(tokens);
            return isFinite(n) ? { total: n, input: null, output: null } : null;
        }
        if (typeof tokens !== 'object') return null;
        function pick() {
            for (var i = 0; i < arguments.length; i++) {
                var v = tokens[arguments[i]];
                if (v != null && isFinite(Number(v))) return Number(v);
            }
            return null;
        }
        var input = pick('input', 'inputTokens', 'prompt', 'promptTokens');
        var output = pick('output', 'outputTokens', 'completion', 'completionTokens');
        var total = pick('total', 'totalTokens');
        if (total == null && (input != null || output != null)) total = (input || 0) + (output || 0);
        if (total == null) return null;
        return { total: total, input: input, output: output };
    }

    function groupDigits(n) {
        return String(Math.round(n)).replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    }

    function formatTokens(tokens) {
        var t = normalizeTokens(tokens);
        return t ? groupDigits(t.total) : '';
    }

    // ---- evidence -----------------------------------------------------------------------------

    function parseRefs(refs) {
        if (Array.isArray(refs)) return refs;
        if (typeof refs === 'string' && refs.trim()) {
            try {
                var p = JSON.parse(refs);
                if (Array.isArray(p)) return p;
            } catch (e) { /* plain string */ }
            return [refs];
        }
        return [];
    }

    function evidenceLabel(ref, max) {
        var s;
        if (ref == null) s = '';
        else if (typeof ref === 'object') {
            var id = str(ref.title) || str(ref.name) || str(ref.path) || str(ref.id) || str(ref.ref) || str(ref.evidenceId);
            var kind = str(ref.type) || str(ref.kind);
            if (!id) { try { id = JSON.stringify(ref); } catch (e) { id = ''; } }
            s = kind && id.indexOf(kind) !== 0 ? kind + ': ' + id : id;
        } else s = String(ref).trim();
        max = max || 80;
        return s.length > max ? s.slice(0, max - 1) + '…' : s;
    }

    function summariseEvidence(refs, limit) {
        var list = parseRefs(refs).map(function (r) { return evidenceLabel(r); }).filter(Boolean);
        limit = limit == null ? 3 : limit;
        return { count: list.length, shown: list.slice(0, limit), hidden: Math.max(0, list.length - limit), all: list };
    }

    // ---- cancel -------------------------------------------------------------------------------

    function canCancel(d) {
        var s = str(d && d.status);
        return s === 'pending_approval' || s === 'running';
    }

    function buildCancelRequest(id) {
        return { url: '/api/delegations/' + encodeURIComponent(str(id)) + '/cancel', method: 'POST', body: '{}' };
    }

    // ---- view-model / merging -----------------------------------------------------------------

    function toMs(v) {
        if (v == null || v === '') return null;
        if (typeof v === 'number') return v;
        var t = Date.parse(v);
        return isFinite(t) ? t : null;
    }

    var FIELDS = ['conversationId', 'environmentId', 'requestedByParticipantId', 'requestedByMessageId', 'targetChannelId',
        'targetChannelName', 'targetParticipantId', 'targetProvider', 'targetModel', 'objective', 'evidenceRefs', 'expectedOutput',
        'denialCode', 'approval', 'approvalId', 'resultMessageId', 'costUsd', 'tokens', 'budget', 'requestDigest',
        'createdAt', 'startedAt', 'finishedAt', 'refusal', 'sameProvider', 'interruptId'];

    function blank(id) {
        seqCounter += 1;
        return { id: str(id), status: 'requested', seq: seqCounter };
    }

    function rankOf(status) {
        if (isTerminalStatus(status)) return 10;
        return RANK[status] != null ? RANK[status] : 0;
    }

    function copyFields(out, src) {
        FIELDS.forEach(function (f) {
            if (has(src[f])) out[f] = src[f];
        });
        if (has(src.delegationId) && !out.id) out.id = str(src.delegationId);
        if (has(src.approvalId) && !has(out.interruptId)) out.interruptId = src.approvalId;
    }

    // Apply a status without ever regressing: a terminal status is final, an active one only moves forward.
    function applyStatus(out, status) {
        status = str(status);
        if (!status) return;
        if (SERVER_STATUSES.indexOf(status) < 0 && status !== 'requested') return;
        if (isTerminalStatus(out.status)) return;
        if (rankOf(status) >= rankOf(out.status)) out.status = status;
    }

    // Merge an SSE payload into a delegation view-model. Pure and idempotent: replaying the same event is a no-op.
    function mergeSse(prev, type, payload) {
        payload = payload || {};
        var id = str(payload.delegationId || payload.id || (prev && prev.id));
        if (!id) return prev || null;
        var out = prev ? Object.assign({}, prev) : blank(id);
        out.id = id;
        var wasTerminal = isTerminalStatus(out.status);
        copyFields(out, payload);
        if (wasTerminal) {
            // keep the terminal status/code; only enrich with identifiers that were still missing
            return out;
        }
        if (type === 'delegation_result') {
            applyStatus(out, payload.status);
            if (!isTerminalStatus(out.status)) {
                // a result event with an unknown/non-terminal status still ends the run: treat as failed
                if (!str(payload.status)) out.status = 'failed';
            }
        } else if (SSE_STATUS[type]) {
            applyStatus(out, payload.status && rankOf(payload.status) >= rankOf(SSE_STATUS[type]) ? payload.status : SSE_STATUS[type]);
        }
        return out;
    }

    // Merge an authoritative REST row (from the list or the detail endpoint).
    function mergeRow(prev, row) {
        if (!row || !str(row.id)) return prev || null;
        var out = prev ? Object.assign({}, prev) : blank(row.id);
        out.id = str(row.id);
        copyFields(out, row);
        var rowStatus = str(row.status);
        if (isTerminalStatus(rowStatus)) {
            out.status = rowStatus;
        } else if (!isTerminalStatus(out.status)) {
            applyStatus(out, rowStatus);
        }
        return out;
    }

    function orderKey(d) { return toMs(d && d.createdAt); }

    function compareDelegations(a, b) {
        var ka = orderKey(a), kb = orderKey(b);
        if (ka != null && kb != null && ka !== kb) return ka - kb;
        if ((a.seq || 0) !== (b.seq || 0) && (ka == null || kb == null)) return (a.seq || 0) - (b.seq || 0);
        return str(a.id) < str(b.id) ? -1 : (str(a.id) > str(b.id) ? 1 : 0);
    }

    function sortDelegations(list) {
        return (list || []).slice().sort(compareDelegations);
    }

    // Groups by the delegator message the card hangs under. Each group keeps request order.
    // -> [{ anchorId, items }] ; items without an anchor are under anchorId ''.
    function groupByAnchor(list) {
        var groups = [];
        var byId = {};
        sortDelegations(list).forEach(function (d) {
            var a = str(d.requestedByMessageId);
            if (!byId.hasOwnProperty(a)) {
                byId[a] = { anchorId: a, items: [] };
                groups.push(byId[a]);
            }
            byId[a].items.push(d);
        });
        return groups;
    }

    // The ordered list of things that must follow an anchor message: [{type:'card'|'message', id}]
    function placementSequence(items) {
        var seq = [];
        sortDelegations(items).forEach(function (d) {
            seq.push({ type: 'card', id: d.id });
            if (str(d.resultMessageId)) seq.push({ type: 'message', id: str(d.resultMessageId), delegationId: d.id });
        });
        return seq;
    }

    // ---- HITL approval variant ----------------------------------------------------------------

    function isDelegationHitl(data) {
        if (!data || typeof data !== 'object') return false;
        var payload = data.payload && typeof data.payload === 'object' ? data.payload : {};
        return str(data.kind) === 'delegation' || str(payload.kind) === 'delegation';
    }

    function firstDefined() {
        for (var i = 0; i < arguments.length; i++) if (has(arguments[i])) return arguments[i];
        return undefined;
    }

    function hitlViewModel(data) {
        data = data || {};
        var payload = data.payload && typeof data.payload === 'object' ? data.payload : {};
        var args = payload.argumentsObj && typeof payload.argumentsObj === 'object' ? payload.argumentsObj : {};
        var egress = data.dataEgress && typeof data.dataEgress === 'object' ? data.dataEgress : {};
        var refs = firstDefined(egress.evidenceRefs, egress.evidence, egress.refs, args.evidence_refs, args.evidenceRefs, args.evidence, data.evidenceRefs);
        var provider = str(firstDefined(egress.provider, egress.targetProvider, data.targetProvider, args.targetProvider));
        var model = str(firstDefined(egress.model, egress.targetModel, data.targetModel, args.targetModel));
        var channel = str(firstDefined(egress.channelName, egress.targetChannelName, data.targetChannelName, args.target, args.target_channel, args.channel));
        var notice = typeof data.egressNotice === 'string' ? data.egressNotice.trim()
            : (data.egressNotice && typeof data.egressNotice === 'object' ? str(data.egressNotice.text || data.egressNotice.message) : '');
        return {
            target: channel || model,
            model: model,
            provider: provider,
            objective: str(firstDefined(data.objective, egress.objective, args.objective, args.task)),
            expectedOutput: str(firstDefined(egress.expectedOutput, args.expected_output, args.expectedOutput)),
            evidence: summariseEvidence(refs, 1000).all,
            notice: notice,
            sameProvider: firstDefined(data.sameProvider, egress.sameProvider) === true
        };
    }

    // ---- i18n key inventory (checked by the tests against all three locale files) -------------

    function staticKeys() {
        var k = ['delegation.cardLabel', 'delegation.header', 'delegation.headerUnknownRequester', 'delegation.objective',
            'delegation.expectedOutput', 'delegation.evidenceNone', 'delegation.evidenceOne', 'delegation.evidenceMany',
            'delegation.showAllEvidence', 'delegation.showLessEvidence', 'delegation.inspect', 'delegation.inspectHide',
            'delegation.sentTitle', 'delegation.sentNote', 'delegation.returnedTitle', 'delegation.noContribution',
            'delegation.loading', 'delegation.loadFailed', 'delegation.cancel', 'delegation.cancelling', 'delegation.cancelFailed',
            'delegation.cancelAlready', 'delegation.cost', 'delegation.tokens', 'delegation.costUnknown', 'delegation.target',
            'delegation.approvalLabel', 'delegation.cancelledInterrupted', 'delegation.progressLabel', 'delegation.stepStopped',
            'delegation.unverified', 'delegation.unverifiedHint', 'delegation.collapse', 'delegation.expand',
            'delegation.contributionFrom', 'delegation.refusalNoText', 'delegation.moreText', 'delegation.lessText',
            'delegation.hitl.title', 'delegation.hitl.eyebrow', 'delegation.hitl.egressDefault', 'delegation.hitl.egressSame',
            'delegation.hitl.target', 'delegation.hitl.provider', 'delegation.hitl.objective', 'delegation.hitl.evidence',
            'delegation.hitl.noEvidence', 'delegation.hitl.approve', 'delegation.hitl.reject', 'delegation.hitl.note',
            'delegation.hitl.notePlaceholder', 'delegation.hitl.question', 'delegation.hitl.unknownProvider'];
        return k;
    }

    function allKeys() {
        var keys = staticKeys();
        Object.keys(STATE_META).forEach(function (s) { keys.push(STATE_META[s].key); });
        Object.keys(STEP_KEYS).forEach(function (s) { keys.push(STEP_KEYS[s][0]); });
        Object.keys(CODE_KEYS).forEach(function (c) { keys.push(CODE_KEYS[c][0]); });
        return keys;
    }

    var api = {
        STEPS: STEPS,
        STATE_META: STATE_META,
        CODE_KEYS: CODE_KEYS,
        SERVER_STATUSES: SERVER_STATUSES,
        interpolate: interpolate,
        isTerminalStatus: isTerminalStatus,
        displayState: displayState,
        stateMeta: stateMeta,
        stepIndex: stepIndex,
        stepModel: stepModel,
        codeMessage: codeMessage,
        reasonFor: reasonFor,
        formatCost: formatCost,
        formatTokens: formatTokens,
        normalizeTokens: normalizeTokens,
        evidenceLabel: evidenceLabel,
        summariseEvidence: summariseEvidence,
        canCancel: canCancel,
        buildCancelRequest: buildCancelRequest,
        mergeSse: mergeSse,
        mergeRow: mergeRow,
        sortDelegations: sortDelegations,
        groupByAnchor: groupByAnchor,
        placementSequence: placementSequence,
        isDelegationHitl: isDelegationHitl,
        hitlViewModel: hitlViewModel,
        allKeys: allKeys
    };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.VeritySecDelegation = api;
})(typeof window !== 'undefined' ? window : globalThis);
