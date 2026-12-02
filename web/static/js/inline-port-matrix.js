/* Inline Port Matrix: renders a compact port grid card in the chat timeline
 * when a port-scan tool completes (rich mode only). */
(function () {
    'use strict';
    if (window.inlinePortMatrix) return;
    var TOOLS = /(^|[_-])(nmap|port_?scan|network_?scan|masscan)([_-]|$)|nmap|masscan|port_?scan|network_?scan/i;
    var MAX_PORT_CELLS = 400;

    function isRich() { return !!(document.body && document.body.classList.contains('rich-mode')); }
    function el(tag, cls, text) {
        var e = document.createElement(tag);
        if (cls) e.className = cls;
        if (text != null) e.textContent = text;
        return e;
    }
    function stringify(v) {
        if (v == null) return '';
        if (typeof v === 'string') return v;
        try { return JSON.stringify(v); } catch (e) { return String(v); }
    }
    function fetchJSON(url) {
        var p = (typeof window.apiFetch === 'function')
            ? window.apiFetch(url)
            : fetch(url, { credentials: 'include' });
        return Promise.resolve(p).then(function (r) { return r.json(); });
    }
    function getResultText(ev) {
        var d = (ev.raw && ev.raw.data) || {};
        var pid = d.processDetailId;
        var inline = d.result != null ? stringify(d.result) : '';
        if (!pid) return Promise.resolve(inline || stringify(d.resultPreview));
        return fetchJSON('/api/process-details/' + encodeURIComponent(pid)).then(function (j) {
            var pd = j && (j.processDetail || j);
            var data = pd && pd.data;
            if (data && typeof data === 'object') {
                var r = data.result != null ? data.result : (data.resultPreview != null ? data.resultPreview : data.error);
                if (r != null) return stringify(r);
            }
            return inline || stringify(d.resultPreview);
        }).catch(function () { return inline || stringify(d.resultPreview); });
    }
    function findHost(ev) {
        var id = ev.toolCallId, card = null;
        if (id) {
            try {
                card = document.querySelector('[data-tool-call-id="' + (window.CSS && CSS.escape ? CSS.escape(id) : id) + '"]');
            } catch (e) { card = null; }
        }
        var tl = card && card.closest && card.closest('.progress-timeline');
        if (!tl) { var all = document.querySelectorAll('.progress-timeline'); tl = all[all.length - 1]; }
        if (tl) return { parent: tl, after: card && card.parentNode === tl ? card : null };
        return { parent: document.getElementById('chat-messages'), after: null };
    }

    /* ---- parsing ---- */
    function parse(text) {
        var hosts = Object.create(null), order = [], cur = null, notShown = {};
        function host(h) {
            if (!hosts[h]) { hosts[h] = { name: h, ports: [], closedHint: 0 }; order.push(h); }
            return hosts[h];
        }
        text.split(/\r?\n/).forEach(function (line) {
            var m;
            if ((m = line.match(/Nmap scan report for\s+(.+?)\s*$/i))) {
                var ip = m[1].match(/\(([^)]+)\)/);
                cur = host(ip ? ip[1] : m[1]);
                return;
            }
            if ((m = line.match(/Discovered open port\s+(\d+)\/(tcp|udp)\s+on\s+(\S+)/i))) {
                host(m[3]).ports.push({ port: +m[1], proto: m[2], state: 'open', service: '' });
                return;
            }
            if ((m = line.match(/^Host:\s+(\S+).*?Ports:\s*(.+)$/i))) {   // grepable
                var h = host(m[1]);
                m[2].split(/,\s*/).forEach(function (p) {
                    var f = p.split('/');
                    if (f.length > 4 && /^\d+$/.test(f[0].trim())) {
                        h.ports.push({ port: +f[0], proto: f[2] || 'tcp', state: f[1], service: f[4] || '' });
                    }
                });
                return;
            }
            if ((m = line.match(/Not shown:\s*(\d+)\s+(\w+)/i)) && cur) { cur.closedHint += +m[1]; return; }
            if ((m = line.match(/^\s*(\d{1,5})\/(tcp|udp)\s+(open\|filtered|open|closed|filtered|unfiltered)\s*(\S*)/i))) {
                if (!cur) cur = host('target');
                cur.ports.push({ port: +m[1], proto: m[2].toLowerCase(), state: m[3].toLowerCase(), service: m[4] || '' });
            }
        });
        return order.map(function (h) { return hosts[h]; }).filter(function (h) { return h.ports.length || h.closedHint; });
    }
    function stateClass(s) {
        if (s === 'open') return 'ipm-open';
        if (s === 'closed') return 'ipm-closed';
        if (s.indexOf('filtered') >= 0) return 'ipm-filtered';
        return 'ipm-unknown';
    }

    /* ---- rendering ---- */
    function render(ev, hosts) {
        var card = el('div', 'inline-port-matrix rich-only');
        card.setAttribute('data-ipm-for', ev.toolCallId || '');
        var open = 0, closed = 0, filtered = 0;
        hosts.forEach(function (h) {
            closed += h.closedHint;
            h.ports.forEach(function (p) {
                if (p.state === 'open') open++;
                else if (p.state === 'closed') closed++;
                else if (p.state.indexOf('filtered') >= 0) filtered++;
            });
        });
        var title = hosts.length === 1 ? hosts[0].name : hosts.length + ' hosts';
        var head = el('button', 'ipm-header');
        head.type = 'button';
        head.setAttribute('aria-expanded', 'false');
        head.appendChild(el('span', 'ipm-title',
            'Port Scan: ' + title + ' — ' + open + ' open, ' + closed + ' closed' + (filtered ? ', ' + filtered + ' filtered' : '')));
        head.appendChild(el('span', 'ipm-chevron', '▾'));
        card.appendChild(head);

        var body = el('div', 'ipm-body');
        hosts.forEach(function (h) {
            var grp = el('div', 'ipm-host');
            if (hosts.length > 1) grp.appendChild(el('div', 'ipm-host-name', h.name));
            var grid = el('div', 'ipm-grid');
            h.ports.slice().sort(function (a, b) { return a.port - b.port; }).slice(0, MAX_PORT_CELLS).forEach(function (p) {
                var c = el('span', 'ipm-cell ' + stateClass(p.state), String(p.port));
                c.title = p.port + '/' + p.proto + ' — ' + (p.service || 'unknown') + ' — ' + p.state;
                c.tabIndex = 0;
                grid.appendChild(c);
            });
            grp.appendChild(grid);
            body.appendChild(grp);
        });
        var legend = el('div', 'ipm-legend');
        [['ipm-open', 'open'], ['ipm-closed', 'closed'], ['ipm-filtered', 'filtered'], ['ipm-unknown', 'unknown']].forEach(function (l) {
            var s = el('span', 'ipm-legend-item');
            s.appendChild(el('i', 'ipm-swatch ' + l[0]));
            s.appendChild(document.createTextNode(l[1]));
            legend.appendChild(s);
        });
        body.appendChild(legend);

        var det = el('div', 'ipm-details');
        det.hidden = true;
        var tbl = el('table', 'ipm-table');
        var thead = el('thead'), hr = el('tr');
        ['Host', 'Port', 'State', 'Service'].forEach(function (t) { hr.appendChild(el('th', null, t)); });
        thead.appendChild(hr); tbl.appendChild(thead);
        var tb = el('tbody');
        hosts.forEach(function (h) {
            h.ports.forEach(function (p) {
                var tr = el('tr');
                tr.appendChild(el('td', null, h.name));
                tr.appendChild(el('td', null, p.port + '/' + p.proto));
                tr.appendChild(el('td', 'ipm-st ' + stateClass(p.state), p.state));
                tr.appendChild(el('td', null, p.service || '-'));
                tb.appendChild(tr);
            });
        });
        tbl.appendChild(tb);
        det.appendChild(tbl);
        var more = el('button', 'ipm-more', 'Show details table');
        more.type = 'button';
        more.addEventListener('click', function () {
            det.hidden = !det.hidden;
            more.textContent = det.hidden ? 'Show details table' : 'Hide details table';
        });
        body.appendChild(more);
        body.appendChild(det);
        card.appendChild(body);

        head.addEventListener('click', function () {
            var o = card.classList.toggle('ipm-expanded');
            head.setAttribute('aria-expanded', o ? 'true' : 'false');
        });
        return card;
    }

    function handle(ev) {
        if (!ev.toolName || !TOOLS.test(ev.toolName)) return;
        if (!isRich()) return;
        getResultText(ev).then(function (text) {
            if (!text) return;
            var hosts = parse(text);
            if (!hosts.length) return;
            if (!isRich()) return;
            var card = render(ev, hosts);
            var h = findHost(ev);
            if (!h.parent) return;
            if (h.after && h.after.nextSibling) h.parent.insertBefore(card, h.after.nextSibling);
            else h.parent.appendChild(card);
        });
    }

    window.inlinePortMatrix = { parse: parse };
    function init() {
        if (!window.chatEventBus) return;
        window.chatEventBus.subscribe('tool:completed', handle);
    }
    init();
})();
