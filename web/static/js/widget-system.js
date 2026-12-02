/**
 * CyberStrike AI — Widget System
 *
 * Reusable artifact/widget layout that lets map, attack graph, port matrix,
 * MITRE heatmap, and custom widgets be pinned, resized, and arranged around
 * the chat area.  Three layout modes: sidebar, bottom-panel, floating.
 *
 * Usage:
 *   widgetSystem.register({ id, title, icon, description, ... });
 *   widgetSystem.open('geoip-map');
 *   widgetSystem.close('geoip-map');
 *
 * Exposed as window.widgetSystem.
 */
(function () {
    'use strict';

    /* ================================================================
       CONSTANTS
       ================================================================ */
    const LAYOUT_SIDEBAR  = 'sidebar';
    const LAYOUT_BOTTOM   = 'bottom';
    const LAYOUT_FLOATING = 'floating';
    const STATE_COLLAPSED = 'collapsed';
    const STATE_COMPACT   = 'compact';
    const STATE_EXPANDED  = 'expanded';
    const STORAGE_KEY_PREFIX = 'cs_widgets_';

    /* ================================================================
       INTERNAL STATE
       ================================================================ */
    const registry      = {};          // id -> widget config
    const instances      = {};          // id -> { el, state, pinned, pos, size, subscriptions }
    let   currentLayout  = LAYOUT_SIDEBAR;
    let   conversationId = null;
    let   dockEl         = null;
    let   pickerBtnEl    = null;
    let   pickerDropEl   = null;
    let   chatContainer  = null;
    let   initialized    = false;

    /* drag state */
    let   dragTarget     = null;
    let   dragOffsetX    = 0;
    let   dragOffsetY    = 0;
    let   dragStarted    = false;

    /* resize state */
    let   resizeTarget   = null;
    let   resizeStartW   = 0;
    let   resizeStartH   = 0;
    let   resizeStartX   = 0;
    let   resizeStartY   = 0;

    /* SSE event bus: listeners by eventType */
    const eventBus = {};  // eventType -> Set<callback>

    /* ================================================================
       HELPERS
       ================================================================ */

    function storageKey() {
        return STORAGE_KEY_PREFIX + (conversationId || '_default');
    }

    function saveState() {
        try {
            const state = { layout: currentLayout, widgets: {} };
            for (const [id, inst] of Object.entries(instances)) {
                state.widgets[id] = {
                    state: inst.state,
                    pinned: inst.pinned,
                    pos: inst.pos,
                    size: inst.size,
                };
            }
            localStorage.setItem(storageKey(), JSON.stringify(state));
        } catch (_) { /* storage full or blocked */ }
    }

    function loadState() {
        try {
            const raw = localStorage.getItem(storageKey());
            return raw ? JSON.parse(raw) : null;
        } catch (_) { return null; }
    }

    function svgIcon(path, w, h) {
        return `<svg width="${w||14}" height="${h||14}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">${path}</svg>`;
    }
    const ICON_PIN   = svgIcon('<line x1="12" y1="17" x2="12" y2="22"/><path d="M5 17h14v-1.76a2 2 0 0 0-1.11-1.79l-1.78-.9A2 2 0 0 1 15 10.76V6h1a2 2 0 0 0 0-4H8a2 2 0 0 0 0 4h1v4.76a2 2 0 0 1-1.11 1.79l-1.78.9A2 2 0 0 0 5 15.24Z"/>');
    const ICON_MIN   = svgIcon('<line x1="5" y1="12" x2="19" y2="12"/>');
    const ICON_MAX   = svgIcon('<rect x="3" y="3" width="18" height="18" rx="2"/>');
    const ICON_CLOSE = svgIcon('<line x1="18" y1="6" x2="6" y2="18"/><line x1="6" y1="6" x2="18" y2="18"/>');
    const ICON_WIDGETS = svgIcon('<rect x="3" y="3" width="7" height="7" rx="1"/><rect x="14" y="3" width="7" height="7" rx="1"/><rect x="3" y="14" width="7" height="7" rx="1"/><rect x="14" y="14" width="7" height="7" rx="1"/>', 16, 16);

    /* ================================================================
       DOM CREATION
       ================================================================ */

    function createDock() {
        if (dockEl) return;
        chatContainer = document.querySelector('.chat-container');
        if (!chatContainer) return;

        dockEl = document.createElement('div');
        dockEl.className = 'widget-dock active';
        applyLayoutClass();
        chatContainer.appendChild(dockEl);
    }

    function applyLayoutClass() {
        if (!dockEl) return;
        dockEl.classList.remove('widget-dock--sidebar', 'widget-dock--bottom', 'widget-dock--floating');
        chatContainer.classList.remove('widget-dock-sidebar-open', 'widget-dock-bottom-open');

        const hasWidgets = Object.keys(instances).length > 0;

        if (currentLayout === LAYOUT_SIDEBAR) {
            dockEl.classList.add('widget-dock--sidebar');
            if (hasWidgets) chatContainer.classList.add('widget-dock-sidebar-open');
        } else if (currentLayout === LAYOUT_BOTTOM) {
            dockEl.classList.add('widget-dock--bottom');
            if (hasWidgets) chatContainer.classList.add('widget-dock-bottom-open');
        } else {
            dockEl.classList.add('widget-dock--floating');
        }
    }

    function updateDockVisibility() {
        const hasWidgets = Object.keys(instances).length > 0;
        if (dockEl) {
            dockEl.classList.toggle('active', hasWidgets);
        }
        chatContainer.classList.toggle('widget-dock-sidebar-open', hasWidgets && currentLayout === LAYOUT_SIDEBAR);
        chatContainer.classList.toggle('widget-dock-bottom-open', hasWidgets && currentLayout === LAYOUT_BOTTOM);
        updatePickerBadge();
    }

    /* ---- Widget picker button (injected into conversation-header-content) ---- */

    function createPickerButton() {
        const headerContent = document.querySelector('.conversation-header-content');
        if (!headerContent || pickerBtnEl) return;

        const wrapper = document.createElement('div');
        wrapper.style.position = 'relative';
        wrapper.style.display = 'inline-flex';

        pickerBtnEl = document.createElement('button');
        pickerBtnEl.type = 'button';
        pickerBtnEl.className = 'widget-picker-btn';
        pickerBtnEl.title = 'Widgets';
        pickerBtnEl.innerHTML = `${ICON_WIDGETS}<span>Widgets</span>`;
        pickerBtnEl.addEventListener('click', togglePicker);

        const badge = document.createElement('span');
        badge.className = 'widget-picker-badge';
        badge.id = 'widget-picker-badge';
        pickerBtnEl.appendChild(badge);

        pickerDropEl = document.createElement('div');
        pickerDropEl.className = 'widget-picker-dropdown';
        pickerDropEl.id = 'widget-picker-dropdown';

        wrapper.appendChild(pickerBtnEl);
        wrapper.appendChild(pickerDropEl);
        headerContent.appendChild(wrapper);

        document.addEventListener('click', (e) => {
            if (pickerDropEl.classList.contains('open') &&
                !wrapper.contains(e.target)) {
                pickerDropEl.classList.remove('open');
            }
        });
    }

    function togglePicker(e) {
        e && e.stopPropagation();
        if (!pickerDropEl) return;
        const isOpen = pickerDropEl.classList.toggle('open');
        if (isOpen) renderPickerDropdown();
    }

    function renderPickerDropdown() {
        if (!pickerDropEl) return;
        pickerDropEl.innerHTML = '';

        // Layout selector
        const layoutBar = document.createElement('div');
        layoutBar.className = 'widget-picker-layout-selector';
        [
            { mode: LAYOUT_SIDEBAR,  label: '⫍ Side' },
            { mode: LAYOUT_BOTTOM,   label: '⬓ Bottom' },
            { mode: LAYOUT_FLOATING, label: '⧉ Float' },
        ].forEach(({ mode, label }) => {
            const btn = document.createElement('button');
            btn.type = 'button';
            btn.className = 'widget-picker-layout-btn' + (currentLayout === mode ? ' active' : '');
            btn.textContent = label;
            btn.addEventListener('click', () => setLayout(mode));
            layoutBar.appendChild(btn);
        });
        pickerDropEl.appendChild(layoutBar);

        // Widget items
        const ids = Object.keys(registry).sort((a, b) => registry[a].title.localeCompare(registry[b].title));
        if (ids.length === 0) {
            const empty = document.createElement('div');
            empty.style.padding = '16px';
            empty.style.textAlign = 'center';
            empty.style.fontSize = '12px';
            empty.style.color = 'var(--text-secondary, #6c6c8a)';
            empty.textContent = 'No widgets registered yet';
            pickerDropEl.appendChild(empty);
            return;
        }

        ids.forEach(id => {
            const cfg = registry[id];
            const isOpen = id in instances;

            const item = document.createElement('div');
            item.className = 'widget-picker-item';

            item.innerHTML = `
                <span class="widget-picker-item-icon">${cfg.icon || '◻'}</span>
                <div class="widget-picker-item-info">
                    <div class="widget-picker-item-title">${escHtml(cfg.title)}</div>
                    ${cfg.description ? `<div class="widget-picker-item-desc">${escHtml(cfg.description)}</div>` : ''}
                </div>
                <label class="widget-picker-toggle" title="${isOpen ? 'Close' : 'Open'}">
                    <input type="checkbox" ${isOpen ? 'checked' : ''}>
                    <span class="widget-picker-toggle-track"></span>
                    <span class="widget-picker-toggle-thumb"></span>
                </label>
            `;

            const checkbox = item.querySelector('input[type="checkbox"]');
            checkbox.addEventListener('change', () => {
                if (checkbox.checked) openWidget(id);
                else closeWidget(id);
            });

            pickerDropEl.appendChild(item);
        });
    }

    function updatePickerBadge() {
        const badge = document.getElementById('widget-picker-badge');
        if (!badge) return;
        const count = Object.keys(instances).length;
        badge.textContent = count || '';
        badge.classList.toggle('has-count', count > 0);
    }

    function escHtml(s) {
        const d = document.createElement('div');
        d.textContent = s;
        return d.innerHTML;
    }

    /* ================================================================
       WIDGET LIFECYCLE
       ================================================================ */

    function openWidget(id) {
        if (instances[id]) return;
        const cfg = registry[id];
        if (!cfg) { console.warn('[WidgetSystem] Unknown widget:', id); return; }

        createDock();

        const saved = loadState();
        const savedW = saved && saved.widgets && saved.widgets[id];

        const state  = (savedW && savedW.state) || cfg.defaultState || STATE_EXPANDED;
        const pinned = (savedW && savedW.pinned) || false;
        const pos    = (savedW && savedW.pos) || { x: 60, y: 60 };
        const size   = (savedW && savedW.size) || { w: cfg.defaultSize?.w || 340, h: cfg.defaultSize?.h || 280 };

        // Build DOM
        const el = document.createElement('div');
        el.className = `widget widget--${state}`;
        el.dataset.widgetId = id;
        if (currentLayout === LAYOUT_FLOATING) {
            el.style.left = pos.x + 'px';
            el.style.top  = pos.y + 'px';
            el.style.width  = size.w + 'px';
            el.style.height = state === STATE_COLLAPSED ? 'auto' : size.h + 'px';
        }

        // Header
        const header = document.createElement('div');
        header.className = 'widget-header';
        header.innerHTML = `
            <span class="widget-header-icon">${cfg.icon || '◻'}</span>
            <span class="widget-header-title">${escHtml(cfg.title)}</span>
            <div class="widget-header-actions">
                <button type="button" class="widget-header-btn widget-btn-pin ${pinned ? 'pinned' : ''}" title="Pin">${ICON_PIN}</button>
                <button type="button" class="widget-header-btn widget-btn-collapse" title="Collapse">${ICON_MIN}</button>
                <button type="button" class="widget-header-btn widget-btn-expand" title="Expand">${ICON_MAX}</button>
                <button type="button" class="widget-header-btn widget-btn-close" title="Close">${ICON_CLOSE}</button>
            </div>
        `;

        // Header actions
        header.querySelector('.widget-btn-pin').addEventListener('click', () => togglePin(id));
        header.querySelector('.widget-btn-collapse').addEventListener('click', () => setWidgetState(id, STATE_COLLAPSED));
        header.querySelector('.widget-btn-expand').addEventListener('click', () => setWidgetState(id, STATE_EXPANDED));
        header.querySelector('.widget-btn-close').addEventListener('click', () => closeWidget(id));

        // Double-click toggle compact/expanded
        header.addEventListener('dblclick', (e) => {
            if (e.target.closest('.widget-header-btn')) return;
            const inst = instances[id];
            if (!inst) return;
            setWidgetState(id, inst.state === STATE_EXPANDED ? STATE_COMPACT : STATE_EXPANDED);
        });

        // Drag (header)
        header.addEventListener('mousedown', (e) => {
            if (e.target.closest('.widget-header-btn')) return;
            if (e.button !== 0) return;
            startDrag(id, e);
        });

        el.appendChild(header);

        // Body
        const body = document.createElement('div');
        body.className = 'widget-body';
        el.appendChild(body);

        // Resize handle (floating mode)
        if (currentLayout === LAYOUT_FLOATING) {
            const rh = document.createElement('div');
            rh.className = 'widget-resize-handle';
            rh.addEventListener('mousedown', (e) => { e.stopPropagation(); startResize(id, e); });
            el.appendChild(rh);
        }

        dockEl.appendChild(el);

        const inst = {
            el, state, pinned, pos, size,
            subscriptions: new Map(),
            config: cfg,
        };
        instances[id] = inst;

        // Call render
        if (cfg.render) {
            try { cfg.render(body, inst); } catch (err) { console.error('[WidgetSystem] render error for', id, err); }
        }

        updateDockVisibility();
        saveState();
    }

    function closeWidget(id) {
        const inst = instances[id];
        if (!inst) return;

        // Unsubscribe SSE listeners
        inst.subscriptions.forEach((cb, evtType) => {
            const set = eventBus[evtType];
            if (set) set.delete(cb);
        });

        // Animate out
        inst.el.classList.add('removing');
        inst.el.addEventListener('animationend', () => {
            if (inst.config.destroy) {
                try { inst.config.destroy(inst.el.querySelector('.widget-body'), inst); } catch (_) {}
            }
            inst.el.remove();
            delete instances[id];
            updateDockVisibility();
            saveState();
        }, { once: true });
    }

    function setWidgetState(id, newState) {
        const inst = instances[id];
        if (!inst) return;
        inst.state = newState;
        inst.el.classList.remove('widget--collapsed', 'widget--compact', 'widget--expanded');
        inst.el.classList.add('widget--' + newState);
        if (currentLayout === LAYOUT_FLOATING) {
            inst.el.style.height = newState === STATE_COLLAPSED ? 'auto' : inst.size.h + 'px';
        }
        saveState();
    }

    function togglePin(id) {
        const inst = instances[id];
        if (!inst) return;
        inst.pinned = !inst.pinned;
        const btn = inst.el.querySelector('.widget-btn-pin');
        if (btn) btn.classList.toggle('pinned', inst.pinned);
        saveState();
    }

    /* ================================================================
       DRAG (floating mode + reorder in sidebar/bottom)
       ================================================================ */

    function startDrag(id, e) {
        const inst = instances[id];
        if (!inst) return;
        dragTarget = id;
        dragStarted = false;

        if (currentLayout === LAYOUT_FLOATING) {
            const rect = inst.el.getBoundingClientRect();
            const dockRect = dockEl.getBoundingClientRect();
            dragOffsetX = e.clientX - rect.left;
            dragOffsetY = e.clientY - rect.top;
        }

        document.addEventListener('mousemove', onDragMove);
        document.addEventListener('mouseup', onDragEnd);
        e.preventDefault();
    }

    function onDragMove(e) {
        if (!dragTarget) return;
        dragStarted = true;
        const inst = instances[dragTarget];
        if (!inst) return;

        if (currentLayout === LAYOUT_FLOATING) {
            const dockRect = dockEl.getBoundingClientRect();
            let x = e.clientX - dockRect.left - dragOffsetX;
            let y = e.clientY - dockRect.top  - dragOffsetY;
            x = Math.max(0, Math.min(x, dockRect.width  - 60));
            y = Math.max(0, Math.min(y, dockRect.height - 36));
            inst.el.style.left = x + 'px';
            inst.el.style.top  = y + 'px';
            inst.pos = { x, y };
        } else {
            // Reorder: find nearest sibling and insert before/after
            const rect = inst.el.getBoundingClientRect();
            const midY = currentLayout === LAYOUT_SIDEBAR ? e.clientY : e.clientX;
            let nearest = null;
            let insertBefore = true;
            for (const child of dockEl.children) {
                if (child === inst.el) continue;
                const cr = child.getBoundingClientRect();
                const childMid = currentLayout === LAYOUT_SIDEBAR
                    ? cr.top + cr.height / 2
                    : cr.left + cr.width / 2;
                if (midY < childMid) { nearest = child; break; }
                nearest = child;
                insertBefore = false;
            }
            if (nearest) {
                if (insertBefore) dockEl.insertBefore(inst.el, nearest);
                else if (nearest.nextSibling) dockEl.insertBefore(inst.el, nearest.nextSibling);
                else dockEl.appendChild(inst.el);
            }
        }
    }

    function onDragEnd() {
        if (dragTarget && dragStarted) saveState();
        dragTarget = null;
        dragStarted = false;
        document.removeEventListener('mousemove', onDragMove);
        document.removeEventListener('mouseup', onDragEnd);
    }

    /* ================================================================
       RESIZE (floating mode)
       ================================================================ */

    function startResize(id, e) {
        const inst = instances[id];
        if (!inst) return;
        resizeTarget = id;
        resizeStartW = inst.el.offsetWidth;
        resizeStartH = inst.el.offsetHeight;
        resizeStartX = e.clientX;
        resizeStartY = e.clientY;
        document.addEventListener('mousemove', onResizeMove);
        document.addEventListener('mouseup', onResizeEnd);
        e.preventDefault();
    }

    function onResizeMove(e) {
        if (!resizeTarget) return;
        const inst = instances[resizeTarget];
        if (!inst) return;
        const cfg = inst.config;
        const minW = cfg.minSize?.w || 200;
        const minH = cfg.minSize?.h || 100;
        const maxW = cfg.maxSize?.w || 1200;
        const maxH = cfg.maxSize?.h || 900;

        let w = resizeStartW + (e.clientX - resizeStartX);
        let h = resizeStartH + (e.clientY - resizeStartY);
        w = Math.max(minW, Math.min(w, maxW));
        h = Math.max(minH, Math.min(h, maxH));
        inst.el.style.width  = w + 'px';
        inst.el.style.height = h + 'px';
        inst.size = { w, h };
    }

    function onResizeEnd() {
        if (resizeTarget) saveState();
        resizeTarget = null;
        document.removeEventListener('mousemove', onResizeMove);
        document.removeEventListener('mouseup', onResizeEnd);
    }

    /* ================================================================
       LAYOUT MANAGEMENT
       ================================================================ */

    function setLayout(mode) {
        if (mode === currentLayout) return;
        currentLayout = mode;

        // Rebuild all widget DOM for new layout
        const openIds = Object.keys(instances);
        const stateMap = {};
        openIds.forEach(id => {
            const inst = instances[id];
            stateMap[id] = { state: inst.state, pinned: inst.pinned, pos: inst.pos, size: inst.size };
        });

        // Remove all
        openIds.forEach(id => {
            const inst = instances[id];
            if (inst.config.destroy) {
                try { inst.config.destroy(inst.el.querySelector('.widget-body'), inst); } catch (_) {}
            }
            inst.subscriptions.forEach((cb, evtType) => {
                const set = eventBus[evtType];
                if (set) set.delete(cb);
            });
            inst.el.remove();
            delete instances[id];
        });

        applyLayoutClass();

        // Reopen all
        openIds.forEach(id => {
            openWidget(id);
            const saved = stateMap[id];
            if (saved) {
                setWidgetState(id, saved.state);
                if (saved.pinned) togglePin(id);
            }
        });

        saveState();
        renderPickerDropdown();
    }

    /* ================================================================
       SSE EVENT BUS — widgets subscribe to streaming events
       ================================================================ */

    function subscribeWidget(widgetId, eventType, callback) {
        const inst = instances[widgetId];
        if (!inst) return;
        if (!eventBus[eventType]) eventBus[eventType] = new Set();
        eventBus[eventType].add(callback);
        inst.subscriptions.set(eventType, callback);
    }

    /**
     * Called from the SSE handler (chat.js / monitor.js) to dispatch
     * events to subscribed widgets.
     */
    function dispatchEvent(eventType, data) {
        const set = eventBus[eventType];
        if (!set || set.size === 0) return;
        set.forEach(cb => {
            try { cb(data); } catch (err) { console.error('[WidgetSystem] event handler error:', err); }
        });
    }

    /* ================================================================
       CONVERSATION SWITCH
       ================================================================ */

    function setConversation(convId) {
        if (convId === conversationId) return;

        // Close all non-pinned widgets
        Object.keys(instances).forEach(id => {
            if (!instances[id].pinned) closeWidget(id);
        });

        conversationId = convId;

        // Restore from localStorage
        const saved = loadState();
        if (saved) {
            if (saved.layout && saved.layout !== currentLayout) {
                currentLayout = saved.layout;
                applyLayoutClass();
            }
            if (saved.widgets) {
                Object.keys(saved.widgets).forEach(id => {
                    if (registry[id] && !instances[id]) {
                        openWidget(id);
                    }
                });
            }
        }
    }

    /* ================================================================
       INIT
       ================================================================ */

    function init() {
        if (initialized) return;
        initialized = true;

        createDock();
        createPickerButton();

        // Observe cyber-mode changes (MutationObserver on body class)
        const observer = new MutationObserver(() => {
            // widgets auto-pick up cyber-mode via CSS
        });
        observer.observe(document.body, { attributes: true, attributeFilter: ['class'] });
    }

    // Auto-init when DOM ready
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        // defer one tick so other scripts have attached
        setTimeout(init, 0);
    }

    /* ================================================================
       PUBLIC API — window.widgetSystem
       ================================================================ */

    window.widgetSystem = {
        /** Register a widget type */
        register(config) {
            if (!config || !config.id) { console.warn('[WidgetSystem] register requires { id }'); return; }
            registry[config.id] = config;
            updatePickerBadge();
        },

        /** Open a registered widget */
        open: openWidget,

        /** Close (remove) a widget */
        close: closeWidget,

        /** Pin a widget so it persists across conversation switches */
        pin(id) {
            const inst = instances[id];
            if (inst && !inst.pinned) togglePin(id);
        },

        /** Unpin a widget */
        unpin(id) {
            const inst = instances[id];
            if (inst && inst.pinned) togglePin(id);
        },

        /** Get the current state of a widget */
        getState(id) {
            const inst = instances[id];
            if (!inst) return null;
            return {
                open: true,
                state: inst.state,
                pinned: inst.pinned,
                pos: { ...inst.pos },
                size: { ...inst.size },
            };
        },

        /** Check if a widget is registered */
        isRegistered(id) { return id in registry; },

        /** Check if a widget is currently open */
        isOpen(id) { return id in instances; },

        /** Get all registered widget ids */
        getRegistered() { return Object.keys(registry); },

        /** Get all currently open widget ids */
        getOpen() { return Object.keys(instances); },

        /** Set the layout mode */
        setLayout,

        /** Get current layout mode */
        getLayout() { return currentLayout; },

        /** Subscribe a widget to SSE events */
        subscribe: subscribeWidget,

        /** Dispatch an SSE event to all subscribed widgets (call from chat.js) */
        dispatch: dispatchEvent,

        /** Set the current conversation id (call on conversation switch) */
        setConversation,

        /** Force-update a widget's body by calling its update() callback */
        update(id, data) {
            const inst = instances[id];
            if (!inst || !inst.config.update) return;
            const body = inst.el.querySelector('.widget-body');
            try { inst.config.update(body, data, inst); } catch (err) {
                console.error('[WidgetSystem] update error for', id, err);
            }
        },

        /** Get the widget body element (for external manipulation) */
        getBody(id) {
            const inst = instances[id];
            return inst ? inst.el.querySelector('.widget-body') : null;
        },

        /** Layout constants */
        LAYOUT_SIDEBAR,
        LAYOUT_BOTTOM,
        LAYOUT_FLOATING,

        /** State constants */
        STATE_COLLAPSED,
        STATE_COMPACT,
        STATE_EXPANDED,

        /** Re-initialize (call after page template change) */
        init,
    };

})();
