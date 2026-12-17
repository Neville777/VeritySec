/* Persistent environment workspace. The chat stays the only conversation UI;
 * this panel reads the environment the chat is attached to and shows the state
 * that outlives it. It is grouped into domains with collapsible sections, uses
 * the shared theme tokens, and pushes the chat left instead of covering it. */
(function () {
    'use strict';

    var requestSeq = 0;
    var lastEnvironment = null;
    var refreshTimer = null;
    var pendingTaskConversationID = '';
    var closeTimer = null;
    var streamTimer = null;
    var seenKeys = Object.create(null);
    var lastCounts = Object.create(null);
    var primedEnvID = '';

    function conversationID() {
        var current = '';
        if (typeof window.currentConversationId === 'string') current = window.currentConversationId.trim();
        if (!current) { try { current = String(currentConversationId || '').trim(); } catch (e) { current = ''; } }
        return current || pendingTaskConversationID;
    }

    function panel() { return document.getElementById('environment-panel'); }
    function byId(id) { return document.getElementById(id); }
    function chatShell() { return document.querySelector('.chat-container'); }

    function toast(message, type) {
        if (typeof window.showChatToast === 'function') {
            window.showChatToast(message, type || 'info');
        } else if (typeof showChatToast === 'function') {
            showChatToast(message, type || 'info');
        }
    }

    function el(tag, className, text) {
        var node = document.createElement(tag);
        if (className) node.className = className;
        if (text !== undefined && text !== null) node.textContent = String(text);
        return node;
    }

    function shorten(value, size) {
        var text = String(value || '');
        return text.length > size ? text.slice(0, size) + '…' : text;
    }

    function syncButton() {
        var cid = conversationID();
        ['environment-btn', 'environment-fab'].forEach(function (id) {
            var button = byId(id);
            if (!button) return;
            button.disabled = id === 'environment-btn' && !cid;
            if (id === 'environment-fab') button.style.display = cid ? 'inline-flex' : 'none';
        });
        var btn = byId('environment-btn');
        if (btn) btn.setAttribute('aria-expanded', panel() && panel().classList.contains('is-open') ? 'true' : 'false');
    }

    function setText(id, value) {
        var node = byId(id);
        if (node) node.textContent = value == null || value === '' ? '—' : String(value);
    }

    function setCount(id, value) {
        var node = byId(id);
        if (!node) return;
        var next = String(value == null ? 0 : value);
        node.textContent = next;
        if (lastCounts[id] !== undefined && lastCounts[id] !== next) {
            node.classList.remove('is-changed');
            void node.offsetWidth;
            node.classList.add('is-changed');
            setTimeout(function () { node.classList.remove('is-changed'); }, 750);
        }
        lastCounts[id] = next;
    }

    function setBadge(id, value) {
        var node = byId(id);
        if (!node) return;
        var number = Number(value) || 0;
        node.textContent = String(number);
        node.classList.toggle('is-nonzero', number > 0);
    }

    function markNew(key) {
        if (seenKeys[key]) return false;
        seenKeys[key] = true;
        return true;
    }

    function toneForStatus(status) {
        switch (String(status || '').toLowerCase()) {
            case 'active': case 'open': case 'approved': case 'completed': case 'ready': case 'verified':
                return 'ok';
            case 'claimed': case 'running': case 'pending': case 'validating': case 'discovered': case 'installed': case 'streaming':
                return 'accent';
            case 'blocked': case 'quarantined': case 'unverified': case 'paused':
                return 'warn';
            case 'failed': case 'revoked': case 'denied': case 'cancelled': case 'error':
                return 'danger';
            default:
                return '';
        }
    }

    function appendChips(parent, entries) {
        var list = (entries || []).filter(function (entry) { return entry && entry.text; });
        if (!list.length) return;
        var meta = el('div', 'environment-item-meta');
        list.forEach(function (entry) {
            if (typeof entry === 'string') entry = { text: entry };
            var chip = el('span', 'environment-meta-chip' + (entry.tone ? ' is-' + entry.tone : ''), entry.text);
            meta.appendChild(chip);
        });
        parent.appendChild(meta);
    }

    function renderList(id, items, options) {
        options = options || {};
        var container = byId(id);
        if (!container) return;
        container.textContent = '';
        var rows = (items || []).filter(function (item) { return item; });
        if (!rows.length) {
            container.appendChild(el('span', 'environment-panel-muted', options.empty || container.dataset.empty || 'None yet.'));
            return;
        }
        var limit = options.limit || 5;
        rows.slice(0, limit).forEach(function (item) {
            var key = String((options.key ? options.key(item) : (item.id || item.title || item.tool_name || JSON.stringify(item))));
            var row = el('div', 'environment-panel-item');
            var tone = options.tone ? options.tone(item) : '';
            if (tone) row.setAttribute('data-tone', tone);
            if (markNew(id + ':' + key)) row.classList.add('is-new');
            row.appendChild(el('div', 'environment-item-title', options.title ? options.title(item) : (item.title || item.id || '')));
            appendChips(row, options.meta ? options.meta(item) : []);
            if (options.actions) options.actions(item, row);
            container.appendChild(row);
        });
        if (rows.length > limit) {
            container.appendChild(el('span', 'environment-panel-muted', '+' + (rows.length - limit) + ' more in this environment'));
        }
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
        var idEl = byId('environment-panel-id');
        if (idEl) { idEl.textContent = shorten(env.id, 18); idEl.title = env.id; }
        var status = byId('environment-panel-status');
        if (status) {
            status.textContent = env.status || 'active';
            status.style.color = '';
            status.style.background = '';
            status.style.borderColor = '';
        }
        var description = byId('environment-panel-description');
        if (description) {
            description.textContent = '';
            if (env.description) description.appendChild(el('div', '', env.description));
            var bits = [];
            bits.push({ text: ((env.project_ids && env.project_ids.length) || 0) + ' projects' });
            bits.push({ text: ((env.active_conversation_ids && env.active_conversation_ids.length) || 0) + ' attached chats' });
            if (policy) {
                bits.push({ text: 'approval: ' + (policy.approval_mode || 'inherit'), tone: policy.approval_mode === 'required' ? 'warn' : '' });
                bits.push({ text: 'budget: ' + (policy.run_token_budget > 0 ? String(policy.run_token_budget) : 'app default') });
                if (policy.budget_tokens_total > 0) bits.push({ text: 'pool: ' + (policy.budget_used || 0) + '/' + policy.budget_tokens_total });
            }
            appendChips(description, bits);
        }
        var openWork = (summary.open_objectives || 0) + (summary.active_investigations || 0) + (summary.open_work_items || 0);
        setCount('env-work-open', openWork);
        setCount('env-objectives', summary.open_objectives || 0);
        setCount('env-investigations', summary.active_investigations || 0);
        setCount('env-ready-work', summary.ready_work_items || 0);
        setCount('env-steps', summary.running_plan_steps || 0);
        setCount('env-evidence', summary.evidence_count || 0);
        setCount('env-vulns', summary.vulnerability_count || 0);
        setCount('env-hypotheses', summary.hypothesis_count || 0);
        setCount('env-chain', summary.attack_chain_nodes || 0);
        setCount('env-facts', summary.fact_count || 0);
        setCount('env-engagements', summary.open_engagements || 0);
        setCount('env-executions', summary.tool_execution_count || 0);
        setCount('env-budget', summary.active_budget_tokens || 0);
    }

    function renderBadges(summary, approvals, capabilities, artifactsData, observationsData) {
        var s = summary || {};
        var openApprovals = ((approvals && approvals.approvals) || []).filter(function (a) { return a.status === 'pending'; }).length;
        setCount('env-pending', openApprovals);
        var capabilityRows = (capabilities && capabilities.capabilities) || [];
        setCount('env-capabilities', capabilityRows.length);
        setCount('env-active-capabilities', capabilityRows.filter(function (row) {
            return String(row.state || row.status || '').toLowerCase() === 'active';
        }).length);
        setBadge('environment-work-count', (s.active_investigations || 0) + (s.open_objectives || 0) + (s.open_work_items || 0));
        var artifactCount = ((artifactsData && artifactsData.artifacts) || []).length;
        var observationCount = ((observationsData && observationsData.observations) || []).length;
        setBadge('environment-knowledge-count', artifactCount + observationCount + (s.evidence_count || 0) + (s.vulnerability_count || 0) + (s.hypothesis_count || 0) + (s.attack_chain_nodes || 0));
        setBadge('environment-system-count', (s.fact_count || 0) + (s.open_engagements || 0));
        setBadge('environment-capabilities-count', capabilityRows.length);
        setBadge('environment-governance-count', openApprovals);
        primeExpandedSections(s, openApprovals, capabilityRows, observationsData);
    }

    function primeExpandedSections(summary, openApprovals, capabilityRows, observationsData) {
        if (!lastEnvironment) return;
        if (primedEnvID === lastEnvironment.id) return;
        primedEnvID = lastEnvironment.id;
        var counts = {};
        counts['environment-section-work'] = (summary.open_objectives || 0) + (summary.active_investigations || 0) + (summary.open_work_items || 0);
        counts['environment-section-knowledge'] = (summary.evidence_count || 0) + (summary.attack_chain_nodes || 0) + (summary.hypothesis_count || 0) + (summary.vulnerability_count || 0) + ((observationsData && observationsData.observations) || []).length;
        counts['environment-section-system'] = (summary.fact_count || 0) + (summary.open_engagements || 0);
        counts['environment-section-capabilities'] = (capabilityRows || []).length;
        counts['environment-section-governance'] = openApprovals || 0;
        Object.keys(counts).forEach(function (id) {
            var section = byId(id);
            if (section && counts[id] > 0) section.open = true;
        });
    }

    function renderInvestigations(data) {
        var rows = ((data && data.investigations) || []).slice().sort(function (a, b) {
            var rank = { active: 0, paused: 1 };
            return (rank[a.status] || 2) - (rank[b.status] || 2);
        });
        renderList('environment-investigations-list', rows, {
            title: function (i) { return i.title || i.case_id || 'Investigation'; },
            meta: function (i) { return [{ text: i.status || 'unknown', tone: toneForStatus(i.status) }, { text: shorten(i.id, 10) }]; },
            tone: function (i) { return toneForStatus(i.status); }
        });
    }

    function renderObjectives(data) {
        var rows = ((data && data.objectives) || []).filter(function (o) { return ['achieved', 'abandoned'].indexOf(o.status) < 0; });
        renderList('environment-objectives-list', rows, {
            title: function (o) { return o.title || 'Objective'; },
            meta: function (o) { return [{ text: o.status || 'open', tone: toneForStatus(o.status) }, { text: shorten(o.id, 10) }]; },
            tone: function (o) { return toneForStatus(o.status); }
        });
    }

    function renderActivity(data) {
        var rows = (data && data.items) || [];
        setBadge('environment-activity-count', rows.length);
        renderList('environment-activity-list', rows, {
            title: function (a) { return (a.tool_name || 'tool') + ' · ' + (a.status || 'unknown'); },
            meta: function (a) {
                var when = a.start_time ? new Date(a.start_time).toLocaleString() : '';
                var chat = a.conversation_id ? 'chat ' + shorten(a.conversation_id, 8) : '';
                var run = a.id ? shorten(a.id, 10) : '';
                return [{ text: when }, { text: chat }, { text: run, tone: 'accent' }];
            },
            tone: function (a) { return toneForStatus(a.status); }
        });
    }

    function renderWork(data) {
        var container = byId('environment-work-list');
        if (!container) return;
        container.textContent = '';
        var rows = (data && data.work_items) || [];
        if (!rows.length) { container.appendChild(el('span', 'environment-panel-muted', 'No open work items.')); return; }
        var cid = conversationID();
        rows.slice(0, 6).forEach(function (item) {
            var row = el('div', 'environment-panel-item');
            row.setAttribute('data-tone', toneForStatus(item.status) || 'accent');
            if (markNew('work:' + item.id)) row.classList.add('is-new');
            row.appendChild(el('div', 'environment-item-title', (item.title || 'Work item') + ' · ' + (item.kind || 'generic')));
            var chips = [{ text: item.status || 'open', tone: toneForStatus(item.status) }];
            if (item.outcome) {
                var outcomeTone = item.outcome === 'completed' ? 'ok' : (item.outcome === 'partial' ? 'warn' : (item.outcome === 'inconclusive' || item.outcome === 'failed' ? 'danger' : ''));
                chips.push({ text: 'outcome: ' + item.outcome, tone: outcomeTone });
            }
            if (item.claimed_by_conversation) {
                chips.push({ text: item.claimed_by_conversation === cid ? 'held by this chat' : 'held by chat ' + shorten(item.claimed_by_conversation, 8), tone: 'accent' });
            }
            if (item.blocked_reason) chips.push({ text: 'blocked: ' + shorten(item.blocked_reason, 40), tone: 'warn' });
            if (item.stages && item.stages.length) {
                item.stages.forEach(function (s) {
                    var stageTone = s.status === 'executed' ? 'ok' : (s.status === 'blocked' || s.status === 'failed' ? 'danger' : (s.status === 'not_completed' ? 'warn' : ''));
                    chips.push({ text: s.name + ': ' + s.status, tone: stageTone });
                });
            }
            chips.push({ text: shorten(item.id, 10) });
            appendChips(row, chips);
            var actions = el('div', 'environment-approval-actions');
            var heldByMe = item.status === 'claimed' && item.claimed_by_conversation && item.claimed_by_conversation === cid;
            if (item.status === 'open' && item.ready && cid) {
                addWorkAction(actions, 'Claim', function () { return workAction(item.id, 'claim', {}, false); });
            }
            if (heldByMe) {
                addWorkAction(actions, 'Complete', function () { return workAction(item.id, 'complete', { result: 'completed from the environment panel', conversation_id: cid }, false); });
                addWorkAction(actions, 'Release', function () { return workAction(item.id, 'release', { reason: 'released from the environment panel', conversation_id: cid }, true); }, true);
            }
            if (heldByMe || item.status === 'open') {
                addWorkAction(actions, 'Block', function () { return workAction(item.id, 'block', { reason: 'blocked from the environment panel', conversation_id: cid }, true); }, true);
            }
            if (item.status === 'blocked') {
                addWorkAction(actions, 'Unblock', function () { return workAction(item.id, 'unblock', { reason: 'unblocked from the environment panel', conversation_id: cid }, true); }, true);
            }
            var timeline = addWorkTimeline(row);
            addWorkAction(actions, 'Timeline', function () { return toggleWorkTimeline(timeline, item.id); }, true);
            if (actions.childNodes.length) row.appendChild(actions);
            container.appendChild(row);
        });
    }

    function addWorkTimeline(row) {
        var node = el('div', 'environment-work-events');
        node.style.display = 'none';
        row.appendChild(node);
        return node;
    }

    async function toggleWorkTimeline(node, itemID) {
        if (!lastEnvironment || !node) return;
        if (node.dataset.loaded === '1') {
            node.style.display = node.style.display === 'none' ? '' : 'none';
            return;
        }
        node.textContent = '';
        node.appendChild(el('span', 'environment-panel-muted', 'Loading timeline…'));
        node.style.display = '';
        try {
            var data = await getJSON('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/work-items/' + encodeURIComponent(itemID));
            node.textContent = '';
            var events = (data && data.events) || [];
            if (!events.length) {
                node.appendChild(el('span', 'environment-panel-muted', 'No events recorded.'));
            }
            events.forEach(function (event) {
                var line = el('div', 'environment-work-event');
                var parts = [event.event_type || 'event'];
                if (event.actor) parts.push(event.actor);
                if (event.conversation_id) parts.push('chat ' + shorten(event.conversation_id, 8));
                if (event.created_at) parts.push(new Date(event.created_at).toLocaleString());
                line.textContent = parts.join(' · ');
                if (event.detail_json && event.detail_json !== '{}') {
                    line.appendChild(el('small', '', ' ' + String(event.detail_json).slice(0, 180)));
                }
                node.appendChild(line);
            });
            node.dataset.loaded = '1';
        } catch (err) {
            node.textContent = '';
            node.appendChild(el('span', 'environment-panel-muted', 'Timeline unavailable: ' + err.message));
        }
    }

    function addWorkAction(parent, label, handler, secondary) {
        var button = el('button', secondary ? 'secondary' : '', label);
        button.type = 'button';
        button.addEventListener('click', function () { handler().finally(function () { button.disabled = false; }); });
        parent.appendChild(button);
    }

    async function workAction(itemID, action, body, silentSuccess) {
        if (!lastEnvironment) return;
        var payload = Object.assign({}, body);
        if (!payload.conversation_id && conversationID()) payload.conversation_id = conversationID();
        try {
            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/work-items/' + encodeURIComponent(itemID) + '/' + action, {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify(payload)
            });
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            if (!silentSuccess) toast('Work item ' + action + ' recorded.', 'success');
            await refreshEnvironmentPanel();
        } catch (err) {
            toast('Could not ' + action + ' work item: ' + err.message, 'error');
        }
    }

    async function createWorkItem() {
        if (!lastEnvironment) return;
        var input = byId('environment-work-title');
        var button = byId('environment-work-create');
        var title = input ? String(input.value || '').trim() : '';
        if (!title) { toast('Enter a work item title.', 'error'); return; }
        if (button) button.disabled = true;
        try {
            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/work-items', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({ title: title, conversation_id: conversationID() })
            });
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            if (input) input.value = '';
            toast('Work item recorded in the environment.', 'success');
            await refreshEnvironmentPanel();
        } catch (err) {
            toast('Could not add work item: ' + err.message, 'error');
        } finally {
            if (button) button.disabled = false;
        }
    }

    function renderEvidence(data) {
        var rows = (data && data.evidence) || [];
        renderList('environment-evidence-list', rows, {
            title: function (e) { return e.title || e.kind || 'Evidence'; },
            meta: function (e) { return [{ text: e.kind || 'evidence' }, { text: e.origin || '' }, { text: shorten(e.id, 10) }]; },
            tone: function () { return 'accent'; },
            empty: 'No evidence recorded yet. Executions that produce artifacts will appear here.'
        });
    }

    function formatBytes(value) {
        var n = Number(value) || 0;
        if (n < 1024) return n + ' B';
        if (n < 1024 * 1024) return (n / 1024).toFixed(1) + ' KB';
        if (n < 1024 * 1024 * 1024) return (n / (1024 * 1024)).toFixed(1) + ' MB';
        return (n / (1024 * 1024 * 1024)).toFixed(1) + ' GB';
    }

    function renderArtifacts(data, envID) {
        var rows = (data && data.artifacts) || [];
        setCount('env-artifacts', rows.length);
        renderList('environment-artifacts-list', rows, {
            title: function (a) { return a.title || a.tool_name || 'Artifact'; },
            meta: function (a) {
                var chips = [
                    { text: a.state || 'streaming', tone: toneForStatus(a.state === 'partial' ? 'paused' : a.state) },
                    { text: (a.kind || 'unknown') + (a.format && a.format !== 'unknown' ? ' / ' + a.format : ''), tone: 'accent' }
                ];
                if (a.sensitivity === 'secret' || a.sensitivity === 'restricted') {
                    chips.push({ text: a.sensitivity, tone: a.sensitivity === 'secret' ? 'danger' : 'warn' });
                }
                if (a.state === 'streaming') {
                    chips.push({ text: formatBytes(a.durable_bytes) + ' durable of ' + formatBytes(a.received_bytes) });
                } else {
                    chips.push({ text: formatBytes(a.size_bytes || a.bytes_written) });
                }
                if (a.truncated) chips.push({ text: 'truncated', tone: 'warn' });
                if (a.project_id) chips.push({ text: 'project ' + shorten(a.project_id, 8) });
                return chips;
            },
            actions: function (a, row) {
                if (!a.storage_path || !envID) return;
                var button = el('button', 'secondary', a.state === 'streaming' ? 'Open received' : 'Open');
                button.type = 'button';
                button.addEventListener('click', function () {
                    window.open('/api/environments/' + encodeURIComponent(envID) + '/artifacts/' + encodeURIComponent(a.id) + '/content', '_blank', 'noopener');
                });
                var actions = el('div', 'environment-approval-actions');
                actions.appendChild(button);
                if (a.state === 'complete' || a.state === 'partial') {
                    var verify = el('button', 'ghost', 'Verify');
                    verify.type = 'button';
                    verify.addEventListener('click', async function () {
                        verify.disabled = true;
                        try {
                            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(envID) + '/artifacts/' + encodeURIComponent(a.id) + '/verify', { method: 'POST' });
                            var body = await res.json().catch(function () { return {}; });
                            if (!res.ok) throw new Error(body.error || ('HTTP ' + res.status));
                            toast(body.verified ? 'Artifact hash verified.' : 'Artifact content no longer matches its hash.', body.verified ? 'success' : 'error');
                        } catch (err) {
                            toast('Could not verify artifact: ' + err.message, 'error');
                        } finally {
                            verify.disabled = false;
                        }
                    });
                    actions.appendChild(verify);
                }
                row.appendChild(actions);
            },
            empty: 'No streamed tool output yet. Long-running tools persist their output as it arrives.'
        });
    }

    function renderAttackChain(data) {
        var nodes = (data && data.nodes) || [];
        renderList('environment-chain-list', nodes, {
            title: function (n) { return n.label || n.type || 'Node'; },
            meta: function (n) {
                var chips = [{ text: n.type || 'node' }];
                if (n.risk_score) chips.push({ text: 'risk ' + n.risk_score, tone: n.risk_score >= 7 ? 'danger' : 'warn' });
                chips.push({ text: shorten(n.id, 10) });
                return chips;
            },
            empty: 'No attack-chain nodes yet. Validated steps between assets and findings appear here.'
        });
    }

    function renderMembers(data) {
        var rows = (data && data.members) || [];
        setCount('env-members', rows.length);
        renderList('environment-members-list', rows, {
            title: function (m) { return m.display_name || m.username || shorten(m.user_id, 12) || 'Member'; },
            meta: function (m) { return [{ text: m.role || 'viewer', tone: m.role === 'owner' || m.role === 'admin' ? 'accent' : '' }]; },
            empty: 'Only you can access this environment.'
        });
    }

    function renderFacts(data) {
        var rows = (data && data.facts) || [];
        renderList('environment-facts-list', rows, {
            title: function (f) { return f.summary || f.fact_key || 'Fact'; },
            meta: function (f) { return [{ text: f.category || 'fact' }, { text: f.confidence ? 'confidence ' + f.confidence : '' }, { text: shorten(f.fact_key, 16) }]; },
            tone: function () { return 'ok'; },
            empty: 'No validated facts yet. Facts are the environment\'s structured understanding of the system.'
        });
    }

    function renderObservations(data) {
        var rows = (data && data.observations) || [];
        setCount('env-observations', rows.length);
        renderList('environment-observations-list', rows, {
            title: function (o) { return [o.subject, o.predicate, o.object].filter(Boolean).join(' ') || 'Observation'; },
            meta: function (o) {
                var tone = o.observation_type === 'SECURITY_OBSERVATION' ? 'danger' : (o.observation_type === 'RELATIONSHIP' ? 'accent' : '');
                var chips = [
                    { text: o.observation_type || 'OBSERVATION', tone: tone },
                    { text: o.epistemic_state || 'OBSERVED', tone: o.epistemic_state === 'INFERRED' ? 'warn' : '' },
                    { text: 'confidence ' + (o.confidence != null ? Number(o.confidence).toFixed(2) : '?') },
                    { text: 'artifact ' + shorten(o.artifact_id, 8) }
                ];
                if (o.status && o.status !== 'active') chips.push({ text: o.status, tone: 'muted' });
                return chips;
            },
            empty: 'No artifact-derived observations yet. Captured dumps and reports are parsed into schema and security observations.'
        });
    }

    function renderApprovals(data) {
        var container = byId('environment-approvals-list');
        if (!container) return;
        container.textContent = '';
        var rows = ((data && data.approvals) || []).filter(function (a) { return a.status === 'pending'; });
        if (!rows.length) {
            container.appendChild(el('span', 'environment-panel-muted', 'No pending approvals.'));
            return;
        }
        rows.forEach(function (approval) {
            var row = el('div', 'environment-panel-item');
            row.setAttribute('data-tone', 'warn');
            if (markNew('approval:' + approval.id)) row.classList.add('is-new');
            row.appendChild(el('div', 'environment-item-title', (approval.tool_name || 'tool') + ' wants to run'));
            appendChips(row, [
                { text: 'chat ' + shorten(approval.conversation_id, 8) },
                { text: 'args ' + shorten(approval.arguments_hash, 10), tone: 'accent' },
                { text: 'egress r' + (approval.egress_version || 0) },
                { text: 'expires ' + (approval.expires_at ? new Date(approval.expires_at).toLocaleTimeString() : '') },
                { text: 'pending', tone: 'warn' }
            ]);
            var actions = el('div', 'environment-approval-actions');
            [['approve', 'Approve'], ['deny', 'Deny']].forEach(function (pair) {
                var button = el('button', pair[0] === 'deny' ? 'secondary' : '', pair[1]);
                button.type = 'button';
                button.addEventListener('click', function () { decideApproval(approval.id, pair[0], button); });
                actions.appendChild(button);
            });
            row.appendChild(actions);
            container.appendChild(row);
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

    var CAPABILITY_ACTIONS = {
        discovered: [['install', 'Install']],
        installed: [['validate', 'Validate']],
        validating: [['pass', 'Pass'], ['fail', 'Fail']],
        unverified: [['promote', 'Promote']],
        verified: [['approve', 'Approve']],
        approved: [['activate', 'Activate']],
        active: [['quarantine', 'Quarantine'], ['replace', 'Replace']],
        quarantined: [['restore', 'Restore']],
        revoked: []
    };

    function renderCapabilities(data) {
        var container = byId('environment-capabilities-list');
        if (!container) return;
        container.textContent = '';
        var rows = (data && data.capabilities) || [];
        if (!rows.length) {
            container.appendChild(el('span', 'environment-panel-muted', 'No capabilities discovered. Tools execute under application policy until one is registered here.'));
            return;
        }
        rows.forEach(function (cap) {
            var row = el('div', 'environment-panel-item');
            row.setAttribute('data-tone', toneForStatus(cap.state) || 'accent');
            if (markNew('capability:' + cap.tool_name)) row.classList.add('is-new');
            row.appendChild(el('div', 'environment-item-title', cap.tool_name + ' · ' + (cap.state || 'legacy')));
            appendChips(row, [
                { text: 'r' + (cap.version || 0), tone: 'accent' },
                { text: cap.implementation && cap.implementation_version ? cap.implementation + ' ' + cap.implementation_version : cap.implementation },
                { text: cap.source },
                { text: cap.validation_result ? 'validation ' + cap.validation_result : '', tone: cap.validation_result === 'passed' ? 'ok' : 'warn' },
                { text: cap.trust, tone: toneForStatus(cap.state) }
            ]);
            var actions = el('div', 'environment-approval-actions');
            (CAPABILITY_ACTIONS[cap.state] || []).forEach(function (pair) {
                var button = el('button', pair[0] === 'quarantine' ? 'secondary' : '', pair[1]);
                button.type = 'button';
                button.addEventListener('click', function () { capabilityAction(cap.tool_name, pair[0], button); });
                actions.appendChild(button);
            });
            if (cap.state !== 'revoked') {
                var revoke = el('button', 'secondary', 'Revoke');
                revoke.type = 'button';
                revoke.addEventListener('click', function () { capabilityAction(cap.tool_name, 'revoke', revoke); });
                actions.appendChild(revoke);
            }
            if (actions.childNodes.length) row.appendChild(actions);
            container.appendChild(row);
        });
    }

    function capabilityAction(tool, action, button) {
        if (!lastEnvironment) return;
        var path = action;
        var body = {};
        if (action === 'pass' || action === 'fail') {
            path = 'validate';
            body.passed = action === 'pass';
        }
        if (action === 'quarantine' || action === 'revoke') {
            body.reason = window.prompt(action === 'quarantine' ? 'Why quarantine this capability?' : 'Why revoke this capability?', '') || '';
        }
        if (action === 'replace') {
            var version = window.prompt('New implementation version (or leave blank for a new manifest hash):', '');
            if (version === null) return;
            var hash = window.prompt('New manifest hash (optional):', '') || '';
            if (!version && !hash) { toast('A replacement needs a version or manifest hash.', 'error'); return; }
            path = 'replace';
            body.implementation_version = version;
            body.manifest_hash = hash;
            body.reason = 'replaced by ' + (version || hash);
        }
        if (button) button.disabled = true;
        window.apiFetch('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/capabilities/' + encodeURIComponent(tool) + '/' + path, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify(body)
        }).then(async function (res) {
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            toast('Capability ' + tool + ': ' + action + ' recorded.', 'success');
            await refreshEnvironmentPanel();
        }).catch(function (err) {
            toast('Capability ' + action + ' failed: ' + err.message, 'error');
            if (button) button.disabled = false;
        });
    }

    async function discoverCapability() {
        if (!lastEnvironment) return;
        var tool = byId('environment-capability-tool');
        var source = byId('environment-capability-source');
        var version = byId('environment-capability-version');
        var button = byId('environment-capability-discover');
        if (!tool || !String(tool.value || '').trim()) { toast('Enter a capability name to discover.', 'error'); return; }
        if (!source || !String(source.value || '').trim()) { toast('Enter the capability source (provenance).', 'error'); return; }
        if (button) button.disabled = true;
        try {
            var res = await window.apiFetch('/api/environments/' + encodeURIComponent(lastEnvironment.id) + '/capabilities', {
                method: 'POST',
                headers: { 'Content-Type': 'application/json' },
                body: JSON.stringify({
                    tool_name: String(tool.value).trim(),
                    source: String(source.value).trim(),
                    implementation_version: version ? String(version.value).trim() : ''
                })
            });
            if (!res.ok) {
                var detail = '';
                try { detail = (await res.json()).error || ''; } catch (e) { /* ignore */ }
                throw new Error(detail || ('HTTP ' + res.status));
            }
            toast('Capability discovered. Install it next; it cannot execute yet.', 'success');
            if (tool) tool.value = '';
            if (version) version.value = '';
            await refreshEnvironmentPanel();
        } catch (err) {
            toast('Could not discover capability: ' + err.message, 'error');
        } finally {
            if (button) button.disabled = false;
        }
    }

    var currentPolicy = null;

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
        var placeholder = el('option', '', 'Select an environment…');
        placeholder.value = '';
        select.appendChild(placeholder);
        button.disabled = true;
        try {
            var data = await getJSON('/api/environments');
            if (seq !== requestSeq) return;
            var envs = (data && data.environments) || [];
            envs.forEach(function (env) {
                if (env.id === currentEnvID) return;
                var option = el('option', '', (env.name || 'Environment') + ' · ' + shorten(env.id, 8));
                option.value = env.id;
                select.appendChild(option);
            });
            button.disabled = select.options.length < 2;
        } catch (err) {
            var option = el('option', '', 'No other accessible environments');
            option.value = '';
            select.appendChild(option);
        }
    }

    function setRefreshing(active) {
        var p = panel();
        if (p) p.setAttribute('aria-busy', active ? 'true' : 'false');
        var button = byId('environment-panel-refresh');
        if (button) button.classList.toggle('is-spinning', !!active);
        var bar = byId('environment-refresh-bar');
        if (bar) bar.classList.toggle('is-active', !!active);
    }

    function stampUpdated() {
        var node = byId('environment-panel-updated');
        if (!node) return;
        var now = new Date();
        node.textContent = 'updated ' + now.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' });
        node.classList.remove('is-fresh');
        void node.offsetWidth;
        node.classList.add('is-fresh');
    }

    function scheduleStreamRefresh(artifactsData) {
        if (streamTimer) { clearTimeout(streamTimer); streamTimer = null; }
        var rows = (artifactsData && artifactsData.artifacts) || [];
        var streaming = rows.some(function (a) { return a && a.state === 'streaming'; });
        if (!streaming) return;
        streamTimer = setTimeout(function () {
            streamTimer = null;
            refreshEnvironmentPanel();
        }, 3000);
    }

    async function refreshEnvironmentPanel() {
        var p = panel();
        if (!p || !p.classList.contains('is-open')) return;
        if (streamTimer) { clearTimeout(streamTimer); streamTimer = null; }
        var cid = conversationID();
        if (!cid) { showEmpty('Open or start a conversation to enter an environment.'); return; }
        var seq = ++requestSeq;
        p.dataset.conversationId = cid;
        setRefreshing(true);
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
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/approvals?status=pending'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/capabilities'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/objectives'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/work-items'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/attack-chain'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/members'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/artifacts?limit=10'),
                getJSON('/api/environments/' + encodeURIComponent(env.id) + '/observations?limit=10&include_sensitive=true')
            ]);
            if (seq !== requestSeq) return;
            showContent();
            var summary = results[0] || {};
            var policy = (results[5] && results[5].policy) || null;
            renderSummary(env, summary, policy);
            renderPolicyForm(policy);
            renderBadges(summary, results[6], results[7], results[12], results[13]);
            renderObservations(results[13]);
            renderApprovals(results[6]);
            renderCapabilities(results[7]);
            renderObjectives(results[8]);
            renderWork(results[9]);
            renderAttackChain(results[10]);
            renderMembers(results[11]);
            renderArtifacts(results[12], env.id);
            renderInvestigations(results[1]);
            renderEvidence(results[2]);
            renderFacts(results[3]);
            renderActivity(results[4]);
            loadAttachOptions(env.id, seq);
            stampUpdated();
            scheduleStreamRefresh(results[12]);
        } catch (err) {
            if (seq !== requestSeq) return;
            showEmpty(err.status === 403 ? 'You do not have access to this environment.' : ('Environment state unavailable: ' + err.message));
        } finally {
            if (seq === requestSeq) setRefreshing(false);
        }
    }

    function openPanel() {
        var p = panel();
        if (!p) return;
        if (closeTimer) { clearTimeout(closeTimer); closeTimer = null; }
        p.style.display = 'flex';
        p.classList.remove('is-closing');
        var shell = chatShell();
        if (shell) shell.classList.add('environment-open');
        var button = byId('environment-btn');
        if (button) button.setAttribute('aria-expanded', 'true');
        seenKeys = Object.create(null);
        lastCounts = Object.create(null);
        requestAnimationFrame(function () {
            p.classList.add('is-open');
            var name = byId('environment-panel-name');
            if (name) name.focus({ preventScroll: true });
            refreshEnvironmentPanel();
        });
    }

    function closePanel() {
        var p = panel();
        if (!p) return;
        p.classList.remove('is-open');
        p.classList.add('is-closing');
        var shell = chatShell();
        if (shell) shell.classList.remove('environment-open');
        var button = byId('environment-btn');
        if (streamTimer) { clearTimeout(streamTimer); streamTimer = null; }
        if (button) button.setAttribute('aria-expanded', 'false');
        closeTimer = setTimeout(function () {
            if (p.classList.contains('is-open')) return;
            p.style.display = 'none';
            p.classList.remove('is-closing');
            closeTimer = null;
        }, 260);
    }

    window.toggleEnvironmentPanel = function (force) {
        var p = panel();
        if (!p) return;
        var open = typeof force === 'boolean' ? force : !p.classList.contains('is-open');
        if (open) openPanel(); else closePanel();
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
            seenKeys = Object.create(null);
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
        var discover = byId('environment-capability-discover');
        if (discover) discover.addEventListener('click', discoverCapability);
        var createWork = byId('environment-work-create');
        if (createWork) createWork.addEventListener('click', createWorkItem);
        var attach = byId('environment-attach-btn');
        if (attach) attach.addEventListener('click', attachConversation);
        var select = byId('environment-attach-select');
        if (select) select.addEventListener('change', function () {
            var button = byId('environment-attach-btn');
            if (button) button.disabled = !select.value;
        });
        document.querySelectorAll('.environment-domain-card[data-jump]').forEach(function (card) {
            card.addEventListener('click', function () {
                var section = byId(card.dataset.jump);
                if (!section) return;
                section.open = true;
                section.scrollIntoView({ behavior: 'smooth', block: 'start' });
            });
        });
        document.addEventListener('keydown', function (event) {
            var p = panel();
            if (event.key === 'Escape' && p && p.classList.contains('is-open') && p.contains(document.activeElement)) {
                closePanel();
            }
        });
        window.addEventListener('conversation-changed', function () {
            pendingTaskConversationID = '';
            seenKeys = Object.create(null);
            lastCounts = Object.create(null);
            primedEnvID = '';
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
