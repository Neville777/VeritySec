/* Rich-mode toggle: per-conversation preference, body.rich-mode class.
   Button is statically placed in the chat-input-leading bar (index.html).
   Default: ON (rich mode enabled unless user explicitly turned it off). */
(function () {
    'use strict';
    var PREFIX = 'veritysec_rich_mode_';
    var DEFAULT_KEY = PREFIX + 'default';
    var btn = null;
    var lastCid;

    function store(fn) { try { return fn(); } catch (e) { return null; } }

    function currentCid() {
        var cid = window.currentConversationId;
        if (cid === undefined && typeof currentConversationId !== 'undefined') cid = currentConversationId;
        if (!cid) {
            var m = (location.hash || '').match(/[?&]conversation=([^&]+)/);
            cid = m ? decodeURIComponent(m[1]) : null;
        }
        return typeof cid === 'string' && cid.trim() ? cid.trim() : null;
    }

    function readPref(cid) {
        var v = null;
        if (cid) v = store(function () { return localStorage.getItem(PREFIX + cid); });
        if (v === null || v === undefined) v = store(function () { return localStorage.getItem(DEFAULT_KEY); });
        // Default to ON: only off if explicitly set to '0'
        return v !== '0';
    }

    function apply(on) {
        document.body.classList.toggle('rich-mode', on);
        if (btn) {
            btn.classList.toggle('active', on);
            btn.setAttribute('aria-pressed', on ? 'true' : 'false');
        }
        window.dispatchEvent(new CustomEvent('veritysec:rich-mode-change', { detail: { enabled: on, conversationId: lastCid } }));
    }

    function sync() {
        var cid = currentCid();
        if (cid === lastCid && btn) return;
        lastCid = cid;
        apply(readPref(cid));
    }

    function toggle() {
        var on = !document.body.classList.contains('rich-mode');
        var key = lastCid ? PREFIX + lastCid : DEFAULT_KEY;
        store(function () { localStorage.setItem(key, on ? '1' : '0'); });
        apply(on);
    }

    // Detect changes to window.currentConversationId without polling.
    function watchGlobal() {
        var desc = Object.getOwnPropertyDescriptor(window, 'currentConversationId');
        if (desc && (desc.get || desc.set || desc.configurable === false)) return;
        var val = window.currentConversationId;
        try {
            Object.defineProperty(window, 'currentConversationId', {
                configurable: true, enumerable: true,
                get: function () { return val; },
                set: function (v) { val = v; sync(); }
            });
        } catch (e) { /* non-configurable (let/const global): rely on events below */ }
    }

    function init() {
        btn = document.getElementById('rich-mode-toggle');
        if (btn) {
            btn.addEventListener('click', toggle);
        }
        // Apply default state immediately
        apply(readPref(currentCid()));
        sync();
        window.addEventListener('hashchange', sync);
        window.addEventListener('popstate', sync);
        window.addEventListener('veritysec:conversation-changed', sync);
        document.addEventListener('click', function () { setTimeout(sync, 0); }, true);
        watchGlobal();
    }

    window.richMode = {
        isEnabled: function () { return document.body.classList.contains('rich-mode'); },
        set: function (on) { var k = lastCid ? PREFIX + lastCid : DEFAULT_KEY; store(function () { localStorage.setItem(k, on ? '1' : '0'); }); apply(!!on); },
        sync: sync
    };

    if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', init);
    else init();
})();
