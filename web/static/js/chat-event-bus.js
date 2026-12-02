/* Normalized chat event bus. Wraps window.handleStreamEvent exactly once and
 * emits CustomEvent('veritysec:stream-event') with normalized events. */
(function () {
    'use strict';
    if (window.chatEventBus) return;

    var EVT = 'veritysec:stream-event';
    var HISTORY_CAP = 500;
    var AGENT_IDLE_MS = 10000;

    var subs = Object.create(null);
    var allSubs = [];
    var activeTools = new Map();   // toolCallId -> {name,status,startTime,agentName}
    var activeAgents = new Map();  // name -> {role,lastEventTime,status}
    var history = new Map();       // conversationId -> [events]
    var taskStarted = new Set();   // progressId/conversation keys
    var idleTimers = new Map();

    function safe(fn, arg) { try { fn(arg); } catch (e) { console.error('[chatEventBus]', e); } }

    function emit(ev) {
        (subs[ev.type] || []).slice().forEach(function (cb) { safe(cb, ev); });
        allSubs.slice().forEach(function (cb) { safe(cb, ev); });
    }

    function record(ev) {
        var cid = ev.conversationId || '_';
        var arr = history.get(cid);
        if (!arr) { arr = []; history.set(cid, arr); }
        arr.push(ev);
        if (arr.length > HISTORY_CAP) arr.splice(0, arr.length - HISTORY_CAP);
    }

    function base(type, raw, extra) {
        var d = (raw && raw.data) || {};
        var cid = d.conversationId || window.currentConversationId ||
            (typeof currentConversationId !== 'undefined' ? currentConversationId : null) || null;
        var ev = {
            type: type,
            conversationId: cid,
            messageId: d.messageId || d.assistantMessageId || null,
            timestamp: Date.now(),
            raw: raw,
            toolName: d.toolName || null,
            toolCallId: d.toolCallId || null,
            agentName: d.einoAgent || null,
            agentRole: d.einoRole || null
        };
        if (extra) for (var k in extra) ev[k] = extra[k];
        return ev;
    }

    function scheduleIdle(name) {
        clearTimeout(idleTimers.get(name));
        idleTimers.set(name, setTimeout(function () { setIdle(name, null); }, AGENT_IDLE_MS));
    }

    function setIdle(name, raw) {
        var a = activeAgents.get(name);
        if (!a || a.status === 'idle') return;
        a.status = 'idle';
        clearTimeout(idleTimers.get(name));
        emit(base('agent:idle', raw || null, { agentName: name, agentRole: a.role }));
    }

    function touchAgent(raw, out) {
        var d = (raw && raw.data) || {};
        var name = d.einoAgent;
        if (!name) return;
        var a = activeAgents.get(name);
        var wasActive = a && a.status === 'active';
        if (!a) { a = { role: d.einoRole || null, lastEventTime: 0, status: 'active' }; activeAgents.set(name, a); }
        a.lastEventTime = Date.now();
        if (d.einoRole) a.role = d.einoRole;
        a.status = 'active';
        scheduleIdle(name);
        if (!wasActive) out.push(base('agent:active', raw));
    }

    function toolOutcome(raw) {
        var d = (raw && raw.data) || {};
        var state = null;
        try {
            if (typeof window.getToolResultDisplayState === 'function') {
                state = window.getToolResultDisplayState(d, { rawText: raw.message || '' });
            }
        } catch (e) { /* fall through */ }
        if (state) {
            if (state.kind === 'blocked') return 'blocked';
            if (state.kind === 'background_running') return 'progress';
            return state.success ? 'completed' : 'failed';
        }
        if (d.status === 'blocked') return 'blocked';
        if (d.isError || d.success === false) return 'failed';
        return 'completed';
    }

    function normalize(raw) {
        var out = [];
        if (!raw || !raw.type) return out;
        var d = raw.data || {};
        touchAgent(raw, out);

        switch (raw.type) {
            case 'iteration': {
                var key = d.conversationId || window.currentConversationId || '_';
                if (!taskStarted.has(key)) { taskStarted.add(key); out.push(base('task:started', raw)); }
                break;
            }
            case 'tool_calls_detected': out.push(base('tool:queued', raw)); break;
            case 'tool_call': {
                var ev = base('tool:started', raw);
                if (ev.toolCallId) {
                    activeTools.set(ev.toolCallId, { name: ev.toolName, status: 'running', startTime: ev.timestamp, agentName: ev.agentName });
                }
                out.push(ev);
                break;
            }
            case 'tool_result_delta': out.push(base('tool:progress', raw)); break;
            case 'tool_result': {
                var o = toolOutcome(raw);
                var rev = base(o === 'progress' ? 'tool:progress' : 'tool:' + o, raw);
                var t = rev.toolCallId && activeTools.get(rev.toolCallId);
                if (t) {
                    rev.duration = rev.timestamp - t.startTime;
                    if (!rev.toolName) rev.toolName = t.name;
                    if (o !== 'progress') activeTools.delete(rev.toolCallId);
                }
                out.push(rev);
                break;
            }
            case 'response_start': out.push(base('message:started', raw)); break;
            case 'response_delta': out.push(base('message:delta', raw, { delta: raw.message || d.delta || '' })); break;
            case 'response':
                out.push(base('message:completed', raw));
                if (d.einoAgent) out.push(base('agent:completed', raw));
                break;
            case 'done':
            case 'error':
            case 'cancelled': {
                var map = { done: 'task:completed', error: 'task:failed', cancelled: 'task:cancelled' };
                out.push(base(map[raw.type], raw));
                taskStarted.delete(d.conversationId || window.currentConversationId || '_');
                activeTools.clear();
                activeAgents.forEach(function (a, name) { setIdle(name, raw); });
                break;
            }
        }
        return out;
    }

    // Bus listens to the CustomEvent; the bridge fires it with the raw event.
    window.addEventListener(EVT, function (e) {
        var d = e.detail;
        if (d && d.__raw) {
            normalize(d.__raw).forEach(function (ev) {
                if (ev.type.indexOf('tool:') === 0 || ev.type.indexOf('agent:') === 0) record(ev);
                emit(ev);
            });
        }
    });

    function subscribe(type, cb) {
        if (typeof cb !== 'function') return function () {};
        (subs[type] = subs[type] || []).push(cb);
        return function () { subs[type] = (subs[type] || []).filter(function (f) { return f !== cb; }); };
    }
    function subscribeAll(cb) {
        if (typeof cb !== 'function') return function () {};
        allSubs.push(cb);
        return function () { allSubs = allSubs.filter(function (f) { return f !== cb; }); };
    }

    window.chatEventBus = {
        subscribe: subscribe,
        subscribeAll: subscribeAll,
        getActiveTools: function () { return new Map(activeTools); },
        getActiveAgents: function () {
            var s = new Set();
            activeAgents.forEach(function (a, n) { if (a.status === 'active') s.add(n); });
            return s;
        },
        getToolHistory: function (cid) { return (history.get(cid || '_') || []).slice(); }
    };

    // Single bridge: wrap handleStreamEvent once.
    function install() {
        var orig = window.handleStreamEvent;
        if (typeof orig !== 'function' || orig.__veritysecBridge) return !!(orig && orig.__veritysecBridge);
        var wrapped = function () {
            var result = orig.apply(this, arguments);
            try {
                // detail carries the raw event; normalized events are produced by the bus listener
                window.dispatchEvent(new CustomEvent(EVT, { detail: { __raw: arguments[0] } }));
            } catch (e) { console.error('[chatEventBus] bridge', e); }
            return result;
        };
        wrapped.__veritysecBridge = true;
        window.handleStreamEvent = wrapped;
        return true;
    }
    if (!install()) {
        window.addEventListener('DOMContentLoaded', install, { once: true });
        window.addEventListener('load', install, { once: true });
    }
})();
