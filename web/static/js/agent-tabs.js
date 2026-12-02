/**
 * agent-tabs.js — Multi-agent tab system for CyberStrike AI chat
 *
 * Non-invasive: hooks into existing DOM via MutationObserver and
 * monkey-patches addTimelineItem to tag parent messages with data-eino-agent.
 * Does NOT modify chat.js or monitor.js.
 */
(function () {
    'use strict';

    const AGENT_ICONS = {
        orchestrator: '🧠',
        recon: '🔍',
        reconnaissance: '🔍',
        pentester: '⚔️',
        penetration: '⚔️',
        exploit: '💥',
        exploitation: '💥',
        'privilege-escalation': '⬆️',
        privesc: '⬆️',
        'lateral-movement': '↔️',
        lateral: '↔️',
        persistence: '🔒',
        exfiltration: '📤',
        planner: '📋',
        executor: '⚙️',
        replanner: '🔄',
        'web-scanner': '🌐',
        'vuln-scanner': '⚠️',
        default: '🤖'
    };

    const state = {
        active: false,
        currentTab: '__all__',
        tabs: new Map(),         // name -> { el, badge, unread, lastEventTime }
        tabBar: null,
        chatContainer: null,
        observer: null,
        agentColors: new Map()
    };

    const NEON_PALETTE = [
        '#00e5a0', '#7c5cfc', '#00d4ff', '#ff6b9d', '#ffd93d',
        '#ff8c42', '#c471f5', '#45f0df', '#f97316', '#06d6a0'
    ];
    let colorIdx = 0;

    function getAgentColor(name) {
        if (!state.agentColors.has(name)) {
            state.agentColors.set(name, NEON_PALETTE[colorIdx % NEON_PALETTE.length]);
            colorIdx++;
        }
        return state.agentColors.get(name);
    }

    function getAgentIcon(name) {
        const key = name.toLowerCase().replace(/\s+/g, '-');
        return AGENT_ICONS[key] || AGENT_ICONS.default;
    }

    function formatAgentName(name) {
        return name.charAt(0).toUpperCase() + name.slice(1).replace(/[-_]/g, ' ');
    }

    // ── Tab bar creation ───────────────────────────────────────────────

    function createTabBar() {
        if (state.tabBar) return state.tabBar;

        const bar = document.createElement('div');
        bar.id = 'agent-tab-bar';
        bar.className = 'agent-tab-bar';
        bar.setAttribute('role', 'tablist');

        // "All Agents" tab
        const allTab = createTabElement('__all__', '📡', 'All Agents');
        allTab.classList.add('agent-tab--active');
        bar.appendChild(allTab);

        state.tabBar = bar;
        state.tabs.set('__all__', {
            el: allTab,
            badge: allTab.querySelector('.agent-tab-badge'),
            unread: 0,
            lastEventTime: 0
        });

        // Insert inside the conversation header (not as a .chat-container flex child)
        const headerContent = document.querySelector('#conversation-header .conversation-header-content');
        if (headerContent) {
            headerContent.appendChild(bar);
        } else {
            document.body.appendChild(bar);
        }

        return bar;
    }

    function createTabElement(name, icon, displayName) {
        const tab = document.createElement('button');
        tab.className = 'agent-tab';
        tab.dataset.agentTab = name;
        tab.setAttribute('role', 'tab');
        tab.setAttribute('aria-selected', name === state.currentTab ? 'true' : 'false');

        const color = name === '__all__' ? 'var(--vs-accent, #00e5a0)' : getAgentColor(name);

        tab.innerHTML =
            '<span class="agent-tab-icon">' + icon + '</span>' +
            '<span class="agent-tab-name">' + displayName + '</span>' +
            '<span class="agent-tab-badge" style="display:none;">0</span>' +
            '<span class="agent-tab-pulse" style="--agent-color:' + color + ';"></span>';

        tab.style.setProperty('--agent-color', color);

        tab.addEventListener('click', function () {
            switchTo(name);
        });

        return tab;
    }

    function ensureTab(agentName) {
        if (!agentName || state.tabs.has(agentName)) return;
        if (!state.tabBar) createTabBar();

        const icon = getAgentIcon(agentName);
        const display = formatAgentName(agentName);
        const tab = createTabElement(agentName, icon, display);
        state.tabBar.appendChild(tab);

        state.tabs.set(agentName, {
            el: tab,
            badge: tab.querySelector('.agent-tab-badge'),
            unread: 0,
            lastEventTime: Date.now()
        });

        // Show the tab bar now that we have more than just "All"
        if (state.tabs.size > 1 && state.tabBar) {
            state.tabBar.classList.add('agent-tab-bar--visible');
        }
    }

    // ── Tab switching & filtering ──────────────────────────────────────

    function switchTo(name) {
        state.currentTab = name;

        // Update tab active states
        state.tabs.forEach(function (info, tabName) {
            const isActive = tabName === name;
            info.el.classList.toggle('agent-tab--active', isActive);
            info.el.setAttribute('aria-selected', isActive ? 'true' : 'false');
            if (isActive) {
                info.unread = 0;
                updateBadge(tabName);
            }
        });

        // Filter messages
        const chatMessages = document.getElementById('chat-messages');
        if (!chatMessages) return;

        const messages = chatMessages.querySelectorAll('.message');
        messages.forEach(function (msg) {
            if (name === '__all__') {
                msg.classList.remove('agent-tab-hidden');
                return;
            }
            const msgAgent = msg.dataset.einoAgent || '';
            // User messages are always shown
            if (msg.classList.contains('user') || msg.classList.contains('system')) {
                msg.classList.remove('agent-tab-hidden');
                return;
            }
            // Check if this message or any of its timeline items match the agent
            const hasAgentContent = msgAgent === name ||
                msg.querySelector('[data-eino-agent="' + CSS.escape(name) + '"]') !== null;
            msg.classList.toggle('agent-tab-hidden', !hasAgentContent);
        });

        // Scroll to bottom of visible content
        if (chatMessages.lastElementChild) {
            chatMessages.scrollTop = chatMessages.scrollHeight;
        }
    }

    function updateBadge(agentName) {
        const info = state.tabs.get(agentName);
        if (!info || !info.badge) return;
        if (info.unread > 0) {
            info.badge.textContent = info.unread > 99 ? '99+' : String(info.unread);
            info.badge.style.display = '';
        } else {
            info.badge.style.display = 'none';
        }
    }

    function incrementUnread(agentName) {
        if (agentName === state.currentTab || state.currentTab === '__all__') return;
        const info = state.tabs.get(agentName);
        if (!info) return;
        info.unread++;
        updateBadge(agentName);

        // Also increment the "All" tab if viewing a specific agent
        if (state.currentTab !== '__all__') {
            const allInfo = state.tabs.get('__all__');
            if (allInfo) {
                allInfo.unread++;
                updateBadge('__all__');
            }
        }
    }

    // ── Pulse animation for active agent ───────────────────────────────

    let pulseTimeout = null;

    function pulseAgent(agentName) {
        const info = state.tabs.get(agentName);
        if (!info) return;
        info.el.classList.add('agent-tab--active-pulse');
        info.lastEventTime = Date.now();

        clearTimeout(pulseTimeout);
        pulseTimeout = setTimeout(function () {
            state.tabs.forEach(function (i) {
                if (Date.now() - i.lastEventTime > 2000) {
                    i.el.classList.remove('agent-tab--active-pulse');
                }
            });
        }, 2500);
    }

    // ── Monkey-patch addTimelineItem to tag parent messages ────────────

    function patchAddTimelineItem() {
        const original = window.addTimelineItem;
        if (!original || original.__agentTabsPatched) return;

        window.addTimelineItem = function (timeline, type, options) {
            const result = original.apply(this, arguments);

            // Extract agent info from options
            const data = options && options.data;
            const agentName = data && data.einoAgent != null
                ? String(data.einoAgent).trim() : '';

            if (agentName && result) {
                // Tag the timeline item element
                const item = document.getElementById(result);
                if (item) {
                    item.dataset.einoAgent = agentName;
                }

                // Tag the parent .message element
                const parentMsg = item && item.closest('.message');
                if (parentMsg && !parentMsg.dataset.einoAgent) {
                    parentMsg.dataset.einoAgent = agentName;
                }

                // Ensure tab exists and handle unread
                ensureTab(agentName);
                incrementUnread(agentName);
                pulseAgent(agentName);
            }

            return result;
        };
        window.addTimelineItem.__agentTabsPatched = true;
    }

    // ── Observe for multi-agent mode activation ────────────────────────

    function checkMultiAgentActive() {
        const modeSelect = document.getElementById('agent-mode-select');
        if (!modeSelect) return false;
        const mode = modeSelect.value;
        return mode === 'deep' || mode === 'plan_execute' || mode === 'supervisor';
    }

    function onAgentModeChange() {
        const isMulti = checkMultiAgentActive();
        if (isMulti && !state.active) {
            activate();
        } else if (!isMulti && state.active) {
            deactivate();
        }
    }

    function activate() {
        state.active = true;
        createTabBar();
        patchAddTimelineItem();

        // Scan existing messages for agent tags
        const chatMessages = document.getElementById('chat-messages');
        if (chatMessages) {
            chatMessages.querySelectorAll('[data-eino-agent]').forEach(function (el) {
                const name = el.dataset.einoAgent;
                if (name) {
                    ensureTab(name);
                    const parentMsg = el.closest('.message');
                    if (parentMsg && !parentMsg.dataset.einoAgent) {
                        parentMsg.dataset.einoAgent = name;
                    }
                }
            });
        }
    }

    function deactivate() {
        state.active = false;
        if (state.tabBar) {
            state.tabBar.classList.remove('agent-tab-bar--visible');
        }
        // Show all messages
        const chatMessages = document.getElementById('chat-messages');
        if (chatMessages) {
            chatMessages.querySelectorAll('.agent-tab-hidden').forEach(function (el) {
                el.classList.remove('agent-tab-hidden');
            });
        }
    }

    // ── Conversation change: reset tabs ────────────────────────────────

    function reset() {
        state.currentTab = '__all__';
        state.tabs.forEach(function (info, name) {
            if (name !== '__all__') {
                info.el.remove();
            }
        });
        state.tabs.clear();
        colorIdx = 0;
        state.agentColors.clear();

        if (state.tabBar) {
            // Re-add the All tab
            const allTab = createTabElement('__all__', '📡', 'All Agents');
            allTab.classList.add('agent-tab--active');
            state.tabBar.innerHTML = '';
            state.tabBar.appendChild(allTab);
            state.tabBar.classList.remove('agent-tab-bar--visible');
            state.tabs.set('__all__', {
                el: allTab,
                badge: allTab.querySelector('.agent-tab-badge'),
                unread: 0,
                lastEventTime: 0
            });
        }

        // Show all messages
        var chatMessages = document.getElementById('chat-messages');
        if (chatMessages) {
            chatMessages.querySelectorAll('.agent-tab-hidden').forEach(function (el) {
                el.classList.remove('agent-tab-hidden');
            });
        }
    }

    // ── Public API ─────────────────────────────────────────────────────

    window.agentTabs = {
        createTab: ensureTab,
        switchTo: switchTo,
        getActiveTab: function () { return state.currentTab; },
        reset: reset,
        activate: activate,
        deactivate: deactivate,
        isActive: function () { return state.active; },
        getAgentColor: getAgentColor
    };

    // ── Init ───────────────────────────────────────────────────────────

    function init() {
        // Patch addTimelineItem early so it's ready when events arrive
        if (window.addTimelineItem) {
            patchAddTimelineItem();
        } else {
            // Retry until monitor.js has loaded
            var retries = 0;
            var interval = setInterval(function () {
                if (window.addTimelineItem) {
                    patchAddTimelineItem();
                    clearInterval(interval);
                } else if (++retries > 50) {
                    clearInterval(interval);
                }
            }, 200);
        }

        // Listen for agent mode changes
        var modeSelect = document.getElementById('agent-mode-select');
        if (modeSelect) {
            var modeObserver = new MutationObserver(function () {
                onAgentModeChange();
            });
            modeObserver.observe(modeSelect, { attributes: true, attributeFilter: ['value'] });
        }

        // Also hook the selectAgentMode function if it exists
        if (typeof window.selectAgentMode === 'function') {
            var origSelectAgentMode = window.selectAgentMode;
            window.selectAgentMode = function () {
                origSelectAgentMode.apply(this, arguments);
                setTimeout(onAgentModeChange, 100);
            };
        }

        // Listen for conversation switches (reset tabs)
        if (typeof window.addEventListener === 'function') {
            window.addEventListener('conversationChanged', reset);
        }

        // Also observe the chat container for new messages with agent data
        var chatMessages = document.getElementById('chat-messages');
        if (chatMessages) {
            state.observer = new MutationObserver(function (mutations) {
                if (!state.active) return;
                mutations.forEach(function (m) {
                    m.addedNodes.forEach(function (node) {
                        if (node.nodeType !== 1) return;
                        // Check if the new node or its children have agent data
                        var agentEls = node.querySelectorAll
                            ? node.querySelectorAll('[data-eino-agent]')
                            : [];
                        agentEls.forEach(function (el) {
                            var name = el.dataset.einoAgent;
                            if (name) {
                                ensureTab(name);
                                var parentMsg = el.closest('.message');
                                if (parentMsg && !parentMsg.dataset.einoAgent) {
                                    parentMsg.dataset.einoAgent = name;
                                }
                            }
                        });
                        // Also check the node itself
                        if (node.dataset && node.dataset.einoAgent) {
                            ensureTab(node.dataset.einoAgent);
                        }
                    });
                });
            });
            state.observer.observe(chatMessages, { childList: true, subtree: true });
        }

        // Check if multi-agent is already active (e.g., page reload during session)
        if (checkMultiAgentActive()) {
            activate();
        }
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
