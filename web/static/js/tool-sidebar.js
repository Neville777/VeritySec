/**
 * Tool Execution Sidebar
 * Animated side panel showing tool calls in real-time as the AI works.
 * Intercepts addTimelineItem calls for tool_call/tool_result events.
 */
(function () {
    'use strict';

    // ── Tool icon mapping ──────────────────────────────────────────────
    const TOOL_ICONS = {
        nmap: '📡', nuclei: '⚛️', sqlmap: '💉', ffuf: '📂', gobuster: '📂',
        feroxbuster: '📂', dirsearch: '📂', nikto: '🔍', hydra: '🔑',
        hashcat: '🔑', john: '🔑', medusa: '🔑', subfinder: '🌐',
        amass: '🌐', whatweb: '🌐', wappalyzer: '🌐', curl: '📤',
        wget: '📥', burp: '🕷️', metasploit: '💀', msfvenom: '💀',
        searchsploit: '📚', exploitdb: '📚', crackmapexec: '🏰',
        netexec: '🏰', impacket: '🏰', bloodhound: '🐕', rubeus: '🎟️',
        mimikatz: '🔓', responder: '📻', chisel: '🔗', ligolo: '🔗',
        socat: '🔗', ssh: '🖥️', sshuttle: '🔗', prowler: '☁️',
        scoutsuite: '☁️', pacu: '☁️', docker: '🐳', kubectl: '☸️',
        trivy: '🛡️', shodan: '👁️', censys: '👁️', fofa: '👁️',
        theHarvester: '🌾', recon_ng: '🔍', wafw00f: '🧱', tplmap: '📐',
        sstimap: '📐', xsstrike: '⚡', dalfox: '⚡', commix: '💻',
        wpscan: '📰', joomscan: '📰', droopescan: '📰', dnsrecon: '🌐',
        dnsenum: '🌐', fierce: '🌐', masscan: '📡', rustscan: '📡',
        certspotter: '📜', crt_sh: '📜', gitrob: '🐙', trufflehog: '🐷',
        gitleaks: '🐙', linpeas: '🐧', winpeas: '🪟', pspy: '👀',
        // Built-in MCP tools
        record_vulnerability: '🎯', list_vulnerabilities: '📋',
        get_vulnerability: '📋', upsert_project_fact: '📝',
        list_project_facts: '📝', search_project_facts: '🔎',
        get_project_fact: '📝', search_knowledge_base: '📚',
        list_knowledge_risk_types: '📚', create_asset: '🏷️',
        query_assets: '🏷️', web_search: '🌍', read_file: '📄',
        ls: '📁', list_dir: '📁', glob: '📁', grep: '🔎',
        engagement_stage: '🎯', batch_task_create: '📦',
    };
    const DEFAULT_ICON = '🔧';

    function getToolIcon(name) {
        if (!name) return DEFAULT_ICON;
        var lower = name.toLowerCase().replace(/[^a-z0-9_]/g, '_');
        if (TOOL_ICONS[lower]) return TOOL_ICONS[lower];
        for (var key in TOOL_ICONS) {
            if (lower.indexOf(key) !== -1) return TOOL_ICONS[key];
        }
        return DEFAULT_ICON;
    }

    function formatToolName(name) {
        if (!name) return 'Unknown';
        return name.replace(/::/g, '__').replace(/^mcp__[^_]+__/, '');
    }

    // ── State ──────────────────────────────────────────────────────────
    var tools = new Map();     // toolCallId → {el, timer, startTime, status, agent}
    var totalCount = 0;
    var runningCount = 0;
    var successCount = 0;
    var failCount = 0;
    var sidebarEl = null;
    var bodyEl = null;
    var badgeEl = null;
    var statsRunning = null;
    var statsDone = null;
    var emptyEl = null;
    var isOpen = false;
    var agentGroups = new Map(); // agentName → {labelEl, toolsEl, collapsed}

    // ── Build DOM ──────────────────────────────────────────────────────
    function init() {
        if (sidebarEl) return;
        buildSidebar();
        buildToggleButton();
        hookIntoTimeline();
        // Restore open state
        try {
            if (localStorage.getItem('cs-tool-sidebar-open') === '1') {
                show();
            }
        } catch (e) { /* ignore */ }
    }

    function buildSidebar() {
        sidebarEl = document.createElement('div');
        sidebarEl.className = 'tool-sidebar';
        sidebarEl.id = 'tool-sidebar';
        sidebarEl.innerHTML =
            '<div class="tool-sidebar-resize" id="tool-sidebar-resize"></div>' +
            '<div class="tool-sidebar-header">' +
                '<div class="tool-sidebar-title">' +
                    '<span class="tool-sidebar-title-icon">⚡</span>' +
                    '<span>Tool Activity</span>' +
                '</div>' +
                '<div class="tool-sidebar-stats">' +
                    '<span id="ts-stats-running" style="color:var(--vs-accent)">●&nbsp;<b id="ts-running-num">0</b></span>' +
                    '<span id="ts-stats-done" style="color:var(--text-muted)">✓&nbsp;<b id="ts-done-num">0</b></span>' +
                '</div>' +
                '<button class="tool-sidebar-clear" id="tool-sidebar-clear" title="Clear">✕</button>' +
            '</div>' +
            '<div class="tool-sidebar-body" id="tool-sidebar-body">' +
                '<div class="tool-sidebar-empty" id="tool-sidebar-empty">' +
                    '<div class="tool-sidebar-empty-icon">⚡</div>' +
                    '<div class="tool-sidebar-empty-text">Tools will appear here as the AI works</div>' +
                '</div>' +
            '</div>';

        bodyEl = sidebarEl.querySelector('#tool-sidebar-body');
        emptyEl = sidebarEl.querySelector('#tool-sidebar-empty');
        statsRunning = sidebarEl.querySelector('#ts-running-num');
        statsDone = sidebarEl.querySelector('#ts-done-num');

        // Clear button
        sidebarEl.querySelector('#tool-sidebar-clear').addEventListener('click', clearAll);

        // Resize handle
        initResize();

        // Inject into chat container
        var chatContainer = document.querySelector('.chat-container');
        if (chatContainer) {
            chatContainer.appendChild(sidebarEl);
        }
    }

    function buildToggleButton() {
        var header = document.getElementById('conversation-header');
        if (!header) return;
        var content = header.querySelector('.conversation-header-content');
        if (!content) return;

        var btn = document.createElement('button');
        btn.className = 'tool-sidebar-toggle';
        btn.id = 'tool-sidebar-toggle';
        btn.title = 'Tool Activity';
        btn.innerHTML =
            '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
                '<path d="M14.7 6.3a1 1 0 0 0 0 1.4l1.6 1.6a1 1 0 0 0 1.4 0l3.77-3.77a6 6 0 0 1-7.94 7.94l-6.91 6.91a2.12 2.12 0 0 1-3-3l6.91-6.91a6 6 0 0 1 7.94-7.94l-3.76 3.76z"/>' +
            '</svg>' +
            '<span class="tool-sidebar-badge" id="tool-sidebar-badge" data-count="0"></span>';

        btn.addEventListener('click', toggle);
        content.appendChild(btn);
        badgeEl = btn.querySelector('#tool-sidebar-badge');
    }

    // ── Resize ─────────────────────────────────────────────────────────
    function initResize() {
        var handle = sidebarEl.querySelector('#tool-sidebar-resize');
        if (!handle) return;
        var startX, startWidth;

        function onMouseDown(e) {
            e.preventDefault();
            startX = e.clientX;
            startWidth = sidebarEl.offsetWidth;
            handle.classList.add('dragging');
            document.addEventListener('mousemove', onMouseMove);
            document.addEventListener('mouseup', onMouseUp);
        }
        function onMouseMove(e) {
            var delta = startX - e.clientX;
            var newWidth = Math.max(240, Math.min(startWidth + delta, window.innerWidth * 0.5));
            sidebarEl.style.width = newWidth + 'px';
        }
        function onMouseUp() {
            handle.classList.remove('dragging');
            document.removeEventListener('mousemove', onMouseMove);
            document.removeEventListener('mouseup', onMouseUp);
        }
        handle.addEventListener('mousedown', onMouseDown);
    }

    // ── Hook into addTimelineItem ──────────────────────────────────────
    function hookIntoTimeline() {
        // Monkey-patch addTimelineItem to intercept tool events
        if (typeof window.addTimelineItem !== 'function') {
            // monitor.js hasn't loaded yet; wait for it
            var checkInterval = setInterval(function () {
                if (typeof window.addTimelineItem === 'function') {
                    clearInterval(checkInterval);
                    patchAddTimelineItem();
                }
            }, 200);
            return;
        }
        patchAddTimelineItem();
    }

    function patchAddTimelineItem() {
        var original = window.addTimelineItem;
        window.addTimelineItem = function (timeline, type, options) {
            var result = original.apply(this, arguments);
            try {
                if (type === 'tool_call') {
                    onToolCall(options);
                } else if (type === 'tool_result') {
                    onToolResult(options);
                }
            } catch (e) {
                console.warn('[ToolSidebar] Error processing event:', e);
            }
            return result;
        };
    }

    // ── Event handlers ─────────────────────────────────────────────────
    function onToolCall(opts) {
        var data = opts.data || {};
        var toolCallId = data.toolCallId || ('anon-' + Date.now() + '-' + Math.random().toString(36).substr(2, 5));
        var toolName = data.toolName || 'Unknown';
        var agent = data.einoAgent ? String(data.einoAgent).trim() : '';
        var args = data.argumentsObj || data.arguments || '';
        if (typeof args === 'object') {
            try { args = JSON.stringify(args, null, 2); } catch (e) { args = String(args); }
        }
        if (typeof args !== 'string') args = String(args || '');

        // Don't duplicate
        if (tools.has(toolCallId)) return;

        totalCount++;
        runningCount++;
        updateStats();
        updateBadge();
        hideEmpty();

        var card = document.createElement('div');
        card.className = 'tool-card running';
        card.dataset.toolCallId = toolCallId;
        card.innerHTML =
            '<div class="tool-card-header">' +
                '<div class="tool-card-icon">' + getToolIcon(toolName) + '</div>' +
                '<div class="tool-card-name" title="' + escHtml(toolName) + '">' + escHtml(formatToolName(toolName)) + '</div>' +
                '<div class="tool-card-status">' +
                    '<span class="tool-card-timer">0.0s</span>' +
                    '<span class="tool-card-status-dot running"></span>' +
                '</div>' +
            '</div>' +
            (args ? '<div class="tool-card-details">' +
                '<div class="tool-card-args" title="Click to expand">' + escHtml(truncate(args, 120)) + '</div>' +
            '</div>' : '') +
            '<div class="tool-card-shimmer"></div>';

        // Expand/collapse args on click
        var argsEl = card.querySelector('.tool-card-args');
        if (argsEl) {
            argsEl._fullText = args;
            argsEl.addEventListener('click', function () {
                if (this.classList.contains('expanded')) {
                    this.classList.remove('expanded');
                    this.textContent = truncate(this._fullText, 120);
                } else {
                    this.classList.add('expanded');
                    this.textContent = this._fullText;
                }
            });
        }

        // Insert into agent group or top-level
        var container = getAgentContainer(agent);
        container.insertBefore(card, container.firstChild);

        // Start timer
        var startTime = Date.now();
        var timerEl = card.querySelector('.tool-card-timer');
        var timerInterval = setInterval(function () {
            var elapsed = (Date.now() - startTime) / 1000;
            timerEl.textContent = elapsed < 10 ? elapsed.toFixed(1) + 's' : Math.round(elapsed) + 's';
        }, 100);

        tools.set(toolCallId, {
            el: card,
            timerInterval: timerInterval,
            startTime: startTime,
            status: 'running',
            agent: agent
        });

        // Auto-scroll sidebar to top (newest first)
        bodyEl.scrollTop = 0;
    }

    function onToolResult(opts) {
        var data = opts.data || {};
        var toolCallId = data.toolCallId;
        if (!toolCallId) return;

        var entry = tools.get(toolCallId);
        if (!entry) return;
        if (entry.status !== 'running') return;

        // Determine status
        var displayState = getDisplayState(data);
        var status = displayState.status; // 'success', 'failed', 'blocked'
        entry.status = status;

        // Stop timer
        clearInterval(entry.timerInterval);
        var elapsed = (Date.now() - entry.startTime) / 1000;
        var timerEl = entry.el.querySelector('.tool-card-timer');
        if (timerEl) {
            timerEl.textContent = elapsed < 10 ? elapsed.toFixed(1) + 's' : Math.round(elapsed) + 's';
        }

        // Update card styling
        var card = entry.el;
        card.classList.remove('running');
        card.classList.add(status);

        // Remove shimmer
        var shimmer = card.querySelector('.tool-card-shimmer');
        if (shimmer) shimmer.remove();

        // Update status dot/icon
        var statusContainer = card.querySelector('.tool-card-status');
        var dot = statusContainer.querySelector('.tool-card-status-dot');
        if (dot) {
            dot.classList.remove('running');
            dot.classList.add(status);
            dot.style.animation = 'none';
        }

        // Add result preview
        var resultText = data.result || data.error || data.resultPreview || '';
        if (typeof resultText === 'object') {
            try { resultText = JSON.stringify(resultText, null, 2); } catch (e) { resultText = String(resultText); }
        }
        resultText = String(resultText);
        if (resultText) {
            var details = card.querySelector('.tool-card-details');
            if (!details) {
                details = document.createElement('div');
                details.className = 'tool-card-details';
                card.appendChild(details);
            }
            var label = document.createElement('div');
            label.className = 'tool-card-result-label';
            label.textContent = status === 'failed' ? 'Error' : 'Result';
            details.appendChild(label);

            var resultEl = document.createElement('div');
            resultEl.className = 'tool-card-result';
            resultEl.textContent = truncate(resultText, 200);
            resultEl._fullText = resultText;
            resultEl.addEventListener('click', function () {
                if (this.classList.contains('expanded')) {
                    this.classList.remove('expanded');
                    this.textContent = truncate(this._fullText, 200);
                } else {
                    this.classList.add('expanded');
                    this.textContent = this._fullText;
                }
            });
            details.appendChild(resultEl);
        }

        // Update counts
        runningCount = Math.max(0, runningCount - 1);
        if (status === 'success') successCount++;
        else failCount++;
        updateStats();

        // Dim successful cards after 5s
        if (status === 'success') {
            setTimeout(function () {
                if (card.parentNode) card.classList.add('dimmed');
            }, 5000);
        }
    }

    function getDisplayState(data) {
        var success = true;
        var isBlocked = false;
        if (data.blocked === true) {
            isBlocked = true;
            success = false;
        } else if (data.isError === true || data.error) {
            success = false;
        } else if (data.success === false) {
            success = false;
        }
        return {
            status: isBlocked ? 'blocked' : (success ? 'success' : 'failed')
        };
    }

    // ── Agent grouping ─────────────────────────────────────────────────
    function getAgentContainer(agentName) {
        if (!agentName) return bodyEl;

        if (agentGroups.has(agentName)) {
            return agentGroups.get(agentName).toolsEl;
        }

        var group = document.createElement('div');
        group.className = 'tool-sidebar-agent-group';

        var label = document.createElement('div');
        label.className = 'tool-sidebar-agent-label';
        label.innerHTML = '<span class="agent-caret">▼</span> ' + escHtml(agentName);
        label.addEventListener('click', function () {
            var toolsContainer = group.querySelector('.tool-sidebar-agent-tools');
            if (label.classList.contains('collapsed')) {
                label.classList.remove('collapsed');
                toolsContainer.classList.remove('collapsed');
                toolsContainer.style.maxHeight = toolsContainer.scrollHeight + 'px';
            } else {
                label.classList.add('collapsed');
                toolsContainer.style.maxHeight = toolsContainer.scrollHeight + 'px';
                // force reflow
                toolsContainer.offsetHeight; // eslint-disable-line no-unused-expressions
                toolsContainer.classList.add('collapsed');
            }
        });

        var toolsContainer = document.createElement('div');
        toolsContainer.className = 'tool-sidebar-agent-tools';

        group.appendChild(label);
        group.appendChild(toolsContainer);
        bodyEl.insertBefore(group, bodyEl.firstChild);

        agentGroups.set(agentName, {
            groupEl: group,
            labelEl: label,
            toolsEl: toolsContainer,
            collapsed: false
        });

        return toolsContainer;
    }

    // ── Show / Hide / Toggle ───────────────────────────────────────────
    function wrapChatChildren() {
        var chatContainer = document.querySelector('.chat-container');
        if (!chatContainer || chatContainer.querySelector('.chat-container-main')) return;
        var wrapper = document.createElement('div');
        wrapper.className = 'chat-container-main';
        var children = Array.prototype.slice.call(chatContainer.childNodes);
        children.forEach(function (child) {
            if (child !== sidebarEl) {
                wrapper.appendChild(child);
            }
        });
        chatContainer.insertBefore(wrapper, sidebarEl);
    }

    function show() {
        if (!sidebarEl) return;
        isOpen = true;
        wrapChatChildren();
        sidebarEl.classList.add('open');
        var chatContainer = sidebarEl.closest('.chat-container');
        if (chatContainer) chatContainer.classList.add('tool-sidebar-open');
        var toggleBtn = document.getElementById('tool-sidebar-toggle');
        if (toggleBtn) toggleBtn.classList.add('active');
        try { localStorage.setItem('cs-tool-sidebar-open', '1'); } catch (e) { /* ignore */ }
    }

    function hide() {
        if (!sidebarEl) return;
        isOpen = false;
        sidebarEl.classList.remove('open');
        var chatContainer = sidebarEl.closest('.chat-container');
        if (chatContainer) chatContainer.classList.remove('tool-sidebar-open');
        // Unwrap children back to normal layout
        var wrapper = chatContainer && chatContainer.querySelector('.chat-container-main');
        if (wrapper) {
            var children = Array.prototype.slice.call(wrapper.childNodes);
            children.forEach(function (child) {
                chatContainer.insertBefore(child, sidebarEl);
            });
            wrapper.remove();
        }
        var toggleBtn = document.getElementById('tool-sidebar-toggle');
        if (toggleBtn) toggleBtn.classList.remove('active');
        try { localStorage.setItem('cs-tool-sidebar-open', '0'); } catch (e) { /* ignore */ }
    }

    function toggle() {
        if (isOpen) hide(); else show();
    }

    // ── Clear ──────────────────────────────────────────────────────────
    function clearAll() {
        tools.forEach(function (entry) {
            clearInterval(entry.timerInterval);
        });
        tools.clear();
        agentGroups.clear();
        totalCount = 0;
        runningCount = 0;
        successCount = 0;
        failCount = 0;
        updateStats();
        updateBadge();
        // Remove all cards and groups
        while (bodyEl.firstChild) {
            bodyEl.removeChild(bodyEl.firstChild);
        }
        // Re-add empty state
        emptyEl = document.createElement('div');
        emptyEl.className = 'tool-sidebar-empty';
        emptyEl.id = 'tool-sidebar-empty';
        emptyEl.innerHTML =
            '<div class="tool-sidebar-empty-icon">⚡</div>' +
            '<div class="tool-sidebar-empty-text">Tools will appear here as the AI works</div>';
        bodyEl.appendChild(emptyEl);
    }

    // ── Helpers ─────────────────────────────────────────────────────────
    function updateStats() {
        if (statsRunning) statsRunning.textContent = runningCount;
        if (statsDone) statsDone.textContent = successCount + failCount;
    }

    function updateBadge() {
        if (!badgeEl) return;
        badgeEl.textContent = runningCount > 0 ? runningCount : '';
        badgeEl.dataset.count = runningCount;
        // Bump animation
        if (runningCount > 0) {
            badgeEl.classList.add('bump');
            setTimeout(function () { badgeEl.classList.remove('bump'); }, 200);
        }
    }

    function hideEmpty() {
        if (emptyEl && emptyEl.parentNode) {
            emptyEl.remove();
            emptyEl = null;
        }
    }

    function truncate(str, len) {
        if (!str) return '';
        str = String(str);
        return str.length > len ? str.substring(0, len) + '…' : str;
    }

    function escHtml(str) {
        if (!str) return '';
        var div = document.createElement('div');
        div.textContent = str;
        return div.innerHTML;
    }

    // ── Public API ─────────────────────────────────────────────────────
    window.toolSidebar = {
        show: show,
        hide: hide,
        toggle: toggle,
        clear: clearAll,
        addTool: function (data) {
            onToolCall({ data: data });
        },
        updateTool: function (toolCallId, resultData) {
            resultData.toolCallId = toolCallId;
            onToolResult({ data: resultData });
        },
        isOpen: function () { return isOpen; },
        getStats: function () {
            return { total: totalCount, running: runningCount, success: successCount, failed: failCount };
        }
    };

    // ── Init on DOM ready ──────────────────────────────────────────────
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        // DOM already ready, but wait a tick for chat-container to exist
        setTimeout(init, 100);
    }

    // Re-inject toggle button when conversation header appears (SPA navigation)
    var headerObserver = new MutationObserver(function () {
        var header = document.getElementById('conversation-header');
        if (header && !document.getElementById('tool-sidebar-toggle')) {
            buildToggleButton();
        }
    });
    headerObserver.observe(document.body, { childList: true, subtree: true });
})();
