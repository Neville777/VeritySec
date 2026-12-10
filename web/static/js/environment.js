/* Persistent environment workspace. The chat stays the only conversation UI;
 * this panel reads the environment the chat is attached to and shows the state
 * that outlives it. */
(function () {
    'use strict';

    var requestSeq = 0;
    var lastEnvironment = null;
    var refreshTimer = null;
    var pendingTaskConversationID = '';

    function conversationID() {
        var current = '';
        if (typeof window.currentConversationId === 'string') current = window.currentConversationId.trim();
        if (!current) { try { current = String(currentConversationId || '').trim(); } catch (e) { current = ''; } }
        return current || pendingTaskConversationID;
    }

    function panel() { return document.getElementById('environment-panel'); }
    function byId(id) { return document.getElementById(id); }

    function toast(message, type) {
        if (typeof window.showChatToast === 'function') {
            window.showChatToast(message, type || 'info');
        } else if (typeof showChatToast === 'function') {
            showChatToast(message, type || 'info');
        }
    }

    function syncButton() {
        var btn = byId('environment-btn');
        var cid = conversationID();
        if (btn) btn.disabled = !cid;
        var fab = byId('environment-fab');
        if (fab) fab.style.display = cid ? 'inline-flex' : 'none';
    }

    function setText(id, value) {
        var el = byId(id);
        if (el) el.textContent = value == null || value === '' ? '—' : String(value);
    }

    function emptyList(id, text) {
        var el = byId(id);
        if (!el) return;
        el.textContent = '';
        var span = document.createElement('span');
        span.className = 'environment-panel-muted';
        span.textContent = text || 'None yet.';
        el.appendChild(span);
    }

    function renderItems(id, items, formatter) {
        var el = byId(id);
        if (!el) return;
        el.textContent = '';
        if (!items || !items.length) { emptyList(id, 'None yet.'); return; }
        items.slice(0, 5).forEach(function (item) {
            var row = document.createElement('div');
            row.className = 'environment-panel-item';
            var main = document.createElement('div');
            main.textContent = formatter.main(item);
            row.appendChild(main);
            var meta = formatter.meta(item);
            if (meta) {
                var small = document.createElement('small');
                small.textContent = meta;
                row.appendChild(small);
            }
            el.appendChild(row);
        });
    }

    async function getJSON(url) {
        var res = await window.apiFetch(url);
        if (!res.ok) {
            var detail = '';
            try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
            var err = new Error(detail || ('HTTP ' + res.status));
            err.status = res.status;
            throw err;
        }
        return res.json();
    }

    function showEmpty(message) {
        var empty = byId('environment-panel-empty');
        var content = byId('environment-panel-content');
        if (empty) { empty.style.display = ''; empty.textContent = message; }
        if (content) content.style.display = 'none';
    }

    function showContent() {
        var empty = byId('environment-panel-empty');
        var content = byId('environment-panel-content');
        if (empty) empty.style.display = 'none';
        if (content) content.style.display = '';
    }

    function renderSummary(env, summary, policy) {
        lastEnvironment = env;
        setText('environment-panel-name', env.name || 'Environment');
        setText('environment-panel-id', 'Environment ID ' + env.id);
        var description = byId('environment-panel-description');
        if (description) {
            var parts = [];
            if (env.description) parts.push(env.description);
            parts.push('Projects: ' + ((env.project_ids && env.project_ids.length) || 0));
            parts.push('Attached chats: ' + ((env.active_conversation_ids && env.active_conversation_ids.length) || 0));
            parts.push('Status: ' + (env.status || 'active'));
            if (policy) {
                parts.push('Run budget: ' + (policy.run_token_budget > 0 ? String(policy.run_token_budget) : 'application default'));
                parts.push('Approval: ' + (policy.approval_mode || 'inherit'));
                if (policy.budget_tokens_total > 0) {
                    parts.push('Pool: ' + (policy.budget_used || 0) + ' used / ' + policy.budget_tokens_total);
                }
            }
            description.textContent = parts.join(' · ');
        }
        setText('env-facts', summary.fact_count || 0);
        setText('env-evidence', summary.evidence_count || 0);
        setText('env-vulns', summary.vulnerability_count || 0);
        setText('env-hypotheses', summary.hypothesis_count || 0);
        setText('env-investigations', summary.active_investigations || 0);
        setText('env-steps', summary.running_plan_steps || 0);
        setText('env-executions', summary.tool_execution_count || 0);
        setText('env-budget', summary.active_budget_tokens || 0);
    }

    function renderInvestigations(data) {
        var rows = (data && data.investigations) || [];
        renderItems('environment-investigations-list', rows, {
            main: function (i) { return i.title || i.case_id || i.id; },
            meta: function (i) { return [i.status || 'unknown', i.id].filter(Boolean).join(' · '); }
        });
    }

    function renderEvidence(data) {
        var rows = (data && data.evidence) || [];
        renderItems('environment-evidence-list', rows, {
            main: function (e) { return e.title || e.kind || e.id; },
            meta: function (e) { return [e.kind, e.origin, e.id].filter(Boolean).join(' · '); }
        });
    }

    function renderFacts(data) {
        var rows = (data && data.facts) || [];
        renderItems('environment-facts-list', rows, {
            main: function (f) { return f.summary || f.fact_key || f.id; },
            meta: function (f) { return [f.category, f.confidence, f.fact_key].filter(Boolean).join(' · '); }
        });
    }

    function renderActivity(data) {
        var rows = (data && data.items) || [];
        renderItems('environment-activity-list', rows, {
            main: function (a) { return (a.tool_name || 'tool') + ' · ' + (a.status || 'unknown'); },
            meta: function (a) {
                var when = a.start_time ? new Date(a.start_time).toLocaleString() : '';
                var chat = a.conversation_id ? 'chat ' + a.conversation_id.slice(0, 8) : '';
                return [when, chat, a.id].filter(Boolean).join(' · ');
            }
        });
    }

    var currentPolicy = null;

    function renderApprovals(data) {
        var el = byId('environment-approvals-list');
        if (!el) return;
        el.textContent = '';
        var rows = ((data && data.approvals) || []).filter(function (a) { return a.status === 'pending'; });
        if (!rows.length) {
            var none = document.createElement('span');
            none.className = 'environment-panel-muted';
            none.textContent = 'No pending approvals.';
            el.appendChild(none);
            return;
        }
        rows.forEach(function (approval) {
            var row = document.createElement('div');
            row.className = 'environment-panel-item';
            var main = document.createElement('div');
            main.textContent = approval.tool_name + ' · chat ' + String(approval.conversation_id || '').slice(0, 8);
            row.appendChild(main);
            var small = document.createElement('small');
            small.textContent = 'args ' + String(approval.arguments_hash || '').slice(0, 12) + ' · expires ' + new Date(approval.expires_at).toLocaleTimeString();
            row.appendChild(small);
            var actions = document.createElement('div');
            actions.className = 'environment-approval-actions';
            [['approve', 'Approve'], ['deny', 'Deny']].forEach(function (pair) {
                var button = document.createElement('button');
                button.type = 'button';
                button.textContent = pair[1];
                if (pair[0] === 'deny') button.className = 'secondary';
                button.addEventListener('click', function () { decideApproval(approval.id, pair[0], button); });
                actions.appendChild(button);
            });
            row.appendChild(actions);
            el.appendChild(row);
        });
    }

    async function decideApproval(approvalID, action, button) {
        if (!lastEnvironment) return;
        if (button) button.disabled = true;
        try {
            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/approvals/' + encodeURIComponent(approvalID) + '/' + action, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({})
            });
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            toast(action === 'approve' ? 'Approved. The agent can retry that exact call.' : 'Denied.', 'success');
            await refreshEnvironmentPanel();
        } catch (err) {
            toast('Could not ' + action + ' approval: ' + err.message, 'error');
            if (button) button.disabled = false;
        }
    }

    function renderPolicyForm(policy) {
        currentPolicy = policy || null;
        var budget = byId('environment-policy-budget');
        var total = byId('environment-policy-total');
        var approval = byId('environment-policy-approval');
        if (budget) budget.value = policy && policy.run_token_budget > 0 ? String(policy.run_token_budget) : '';
        if (total) total.value = policy && policy.budget_tokens_total > 0 ? String(policy.budget_tokens_total) : '';
        if (approval) approval.value = (policy && policy.approval_mode) || 'inherit';
    }

    async function savePolicy() {
        if (!lastEnvironment) return;
        var budgetEl = byId('environment-policy-budget');
        var approvalEl = byId('environment-policy-approval');
        var button = byId('environment-policy-save');
        var totalEl = byId('environment-policy-total');
        var body = {
            run_token_budget: budgetEl && budgetEl.value !== '' ? parseInt(budgetEl.value, 10) || 0 : 0,
            budget_tokens_total: totalEl && totalEl.value !== '' ? parseInt(totalEl.value, 10) || 0 : 0,
            approval_mode: approvalEl ? approvalEl.value : 'inherit'
        };
        if (currentPolicy && typeof currentPolicy.version === 'number') body.if_version = currentPolicy.version;
        if (button) button.disabled = true;
        try {
            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/policy', {
                method: 'PUT',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(body)
            });
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            toast('Environment policy saved. New runs use it.', 'success');
            await refreshEnvironmentPanel();
        } catch (err) {
            toast('Could not save policy: ' + err.message, 'error');
        } finally {
            if (button) button.disabled = false;
        }
    }

    async function loadAttachOptions(currentEnvID, seq) {
        var select = byId('environment-attach-select');
        var button = byId('environment-attach-btn');
        if (!select || !button) return;
        select.textContent = '';
        var placeholder = document.createElement('option');
        placeholder.value = '';
        placeholder.textContent = 'Select an environment…';
        select.appendChild(placeholder);
        button.disabled = true;
        try {
            var data = await getJSON('/api/environments');
            if (seq !== requestSeq) return;
            var envs = (data && data.environments) || [];
            envs.forEach(function (env) {
                if (env.id === currentEnvID) return;
                var option = document.createElement('option');
                option.value = env.id;
                option.textContent = (env.name || 'Environment') + ' · ' + env.id.slice(0, 8);
                select.appendChild(option);
            });
            button.disabled = select.options.length < 2;
        } catch (err) {
            var option = document.createElement('option');
            option.value = '';
            option.textContent = 'No other accessible environments';
            select.appendChild(option);
        }
    }

    async function refreshEnvironmentPanel() {
        var p = panel();
        if (!p || p.style.display === 'none') return;
        var cid = conversationID();
        if (!cid) { showEmpty('Open or start a conversation to enter an environment.'); return; }
        var seq = ++requestSeq;
        p.dataset.conversationId = cid;
        try {
            var resolved = await getJSON('/api/conversations/' + encodeURIComponent(cid) + '/environment');
            if (seq !== requestSeq) return;
            var env = resolved && resolved.environment;
            if (!env) { showEmpty('This conversation has no environment.'); return; }
            var results = await Promise.all([
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/summary'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/investigations'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/evidence?limit=10'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/facts?limit=10'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/activity?limit=20'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/policy'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/approvals?status=pending')
            ]);
            if (seq !== requestSeq) return;
            showContent();
            renderSummary(env, results[0] || {}, (results[5] && results[5].policy) || null);
            renderPolicyForm((results[5] && results[5].policy) || null);
            renderApprovals(results[6]);
            renderInvestigations(results[1]);
            renderEvidence(results[2]);
            renderFacts(results[3]);
            renderActivity(results[4]);
            loadAttachOptions(env.id, seq);
        } catch (err) {
            if (seq !== requestSeq) return;
            showEmpty(err.status === 403 ? 'You do not have access to this environment.' : ('Environment state unavailable: ' + err.message));
        }
    }

    window.toggleEnvironmentPanel = function (force) {
        var p = panel();
        if (!p) return;
        var open = typeof force === 'boolean' ? force : p.style.display === 'none';
        p.style.display = open ? 'flex' : 'none';
        if (open) {
            refreshEnvironmentPanel();
            var select = byId('environment-attach-select');
            if (select) select.focus({ preventScroll: true });
        }
    };

    function scheduleRefresh() {
        clearTimeout(refreshTimer);
        refreshTimer = setTimeout(refreshEnvironmentPanel, 900);
    }

    async function attachConversation() {
        var select = byId('environment-attach-select');
        var button = byId('environment-attach-btn');
        var cid = conversationID();
        if (!select || !button || !cid) return;
        var envID = select.value;
        if (!envID) return;
        button.disabled = true;
        try {
            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(envID) + '/conversations', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ conversation_id: cid })
            });
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            toast('Conversation attached to the environment. New work will accumulate there.', 'success');
            await refreshEnvironmentPanel();
        } catch (err) {
            toast('Could not attach conversation: ' + err.message, 'error');
            button.disabled = false;
        }
    }

    function install() {
        var refresh = byId('environment-panel-refresh');
        if (refresh) refresh.addEventListener('click', refreshEnvironmentPanel);
        var save = byId('environment-policy-save');
        if (save) save.addEventListener('click', savePolicy);
        var attach = byId('environment-attach-btn');
        if (attach) attach.addEventListener('click', attachConversation);
        var select = byId('environment-attach-select');
        if (select) select.addEventListener('change', function () {
            var button = byId('environment-attach-btn');
            if (button) button.disabled = !select.value;
        });
        window.addEventListener('conversation-changed', function () {
            pendingTaskConversationID = '';
            syncButton();
            scheduleRefresh();
        });
        window.addEventListener('conversation-deleted', function (event) {
            if (event && event.detail && event.detail.conversationId === pendingTaskConversationID) pendingTaskConversationID = '';
            syncButton();
            scheduleRefresh();
        });
        if (window.chatEventBus && typeof window.chatEventBus.subscribe === 'function') {
            ['task:started', 'task:completed', 'task:failed', 'task:cancelled'].forEach(function (type) {
                window.chatEventBus.subscribe(type, scheduleRefresh);
            });
            ['task:started', 'task:completed'].forEach(function (type) {
                window.chatEventBus.subscribe(type, function (event) {
                    var current = (typeof window.currentConversationId === 'string') ? window.currentConversationId.trim() : '';
                    if (!current && event && event.conversationId) {
                        pendingTaskConversationID = String(event.conversationId);
                        syncButton();
                    }
                });
            });
        }
        syncButton();
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', install, { once: true });
    } else {
        install();
    }
})();
