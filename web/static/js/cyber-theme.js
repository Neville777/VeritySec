/**
 * CyberStrike AI — Neon Cyber Theme Controller
 * Per-chat toggle for cyberpunk visual mode.
 * Manages toggle button, localStorage persistence, and class application.
 */
(function () {
    'use strict';

    const STORAGE_KEY_PREFIX = 'cyberstrike_cyber_mode_';
    const GLOBAL_STORAGE_KEY = 'cyberstrike_cyber_mode_default';

    let _enabled = false;
    let _toggleBtn = null;

    function getConversationId() {
        return (typeof currentConversationId !== 'undefined' && currentConversationId)
            ? String(currentConversationId).trim()
            : null;
    }

    function storageKey() {
        const cid = getConversationId();
        return cid ? STORAGE_KEY_PREFIX + cid : GLOBAL_STORAGE_KEY;
    }

    function loadPreference() {
        try {
            const val = localStorage.getItem(storageKey());
            if (val !== null) return val === '1';
            const fallback = localStorage.getItem(GLOBAL_STORAGE_KEY);
            if (fallback !== null) return fallback === '1';
        } catch (e) { /* private browsing */ }
        return false;
    }

    function savePreference(enabled) {
        try {
            localStorage.setItem(storageKey(), enabled ? '1' : '0');
        } catch (e) { /* private browsing */ }
    }

    function apply(enabled) {
        _enabled = enabled;
        if (enabled) {
            document.body.classList.add('cyber-mode');
        } else {
            document.body.classList.remove('cyber-mode');
        }
        updateToggleButton();
    }

    function updateToggleButton() {
        if (!_toggleBtn) return;
        _toggleBtn.setAttribute('data-tooltip', _enabled ? 'Cyber mode: ON' : 'Cyber mode: OFF');
        _toggleBtn.setAttribute('aria-pressed', String(_enabled));
        _toggleBtn.innerHTML = _enabled
            ? '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>'
            : '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>';
    }

    function createToggleButton() {
        const btn = document.createElement('button');
        btn.type = 'button';
        btn.className = 'cyber-toggle-btn';
        btn.setAttribute('aria-label', 'Toggle cyber mode');
        btn.setAttribute('aria-pressed', 'false');
        btn.setAttribute('data-tooltip', 'Cyber mode: OFF');
        btn.innerHTML = '<svg width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polygon points="13 2 3 14 12 14 11 22 21 10 12 10 13 2"/></svg>';
        btn.addEventListener('click', function (e) {
            e.preventDefault();
            e.stopPropagation();
            window.cyberTheme.toggle();
        });
        return btn;
    }

    function insertToggleButton() {
        if (_toggleBtn && _toggleBtn.parentNode) return;

        _toggleBtn = createToggleButton();

        // Try to insert into the conversation header
        const headerContent = document.querySelector('.conversation-header-content');
        if (headerContent) {
            headerContent.appendChild(_toggleBtn);
            return;
        }

        // Fallback: insert before the chat messages area
        const chatContainer = document.querySelector('.chat-container');
        const chatMessages = document.getElementById('chat-messages');
        if (chatContainer && chatMessages) {
            const wrapper = document.createElement('div');
            wrapper.style.cssText = 'display:flex;justify-content:flex-end;padding:4px 8px;position:relative;z-index:10;';
            wrapper.appendChild(_toggleBtn);
            chatContainer.insertBefore(wrapper, chatMessages);
            return;
        }
    }

    // Public API
    window.cyberTheme = {
        enable: function () {
            apply(true);
            savePreference(true);
        },
        disable: function () {
            apply(false);
            savePreference(false);
        },
        toggle: function () {
            if (_enabled) {
                this.disable();
            } else {
                this.enable();
            }
            return _enabled;
        },
        isEnabled: function () {
            return _enabled;
        },
        refresh: function () {
            apply(loadPreference());
        },
        ensureButton: function () {
            insertToggleButton();
            updateToggleButton();
        }
    };

    // Initialize on DOM ready
    function init() {
        apply(loadPreference());
        insertToggleButton();

        // Re-check button placement when the conversation header changes (narrow scope)
        var headerHost = document.getElementById('conversation-header') || document.querySelector('.conversation-header-content');
        if (headerHost) {
            new MutationObserver(function () {
                var header = document.querySelector('.conversation-header-content');
                if (header && !header.querySelector('.cyber-toggle-btn')) {
                    insertToggleButton();
                    updateToggleButton();
                }
            }).observe(headerHost.parentNode || headerHost, { childList: true, subtree: false });
        }

        // Re-apply preference when conversation changes
        var origConvoId = getConversationId();
        function onConvoChange() {
            var newId = getConversationId();
            if (newId !== origConvoId) {
                origConvoId = newId;
                apply(loadPreference());
            }
        }
        window.addEventListener('hashchange', onConvoChange);
        window.addEventListener('popstate', onConvoChange);
    }

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
