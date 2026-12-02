/* Inline Network Topology: tiny SVG spring-layout graph of hosts found in
 * network tool output (rich mode only). No external libraries. */
(function () {
    'use strict';
    if (window.inlineNetworkTopology) return;
    var TOOLS = /nmap|masscan|traceroute|tracert|mtr|ping|arp|netdiscover|route|network|port_?scan|hping|netstat|bloodhound|topology/i;
    var IPV4 = /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g;
    var NS = 'http://www.w3.org/2000/svg';
    var MAX_NODES = 40;

    function isRich() { return !!(document.body && document.body.classList.contains('rich-mode')); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function sv(tag, attrs) {
        var e = document.createElementNS(NS, tag);
        for (var k in attrs) e.setAttribute(k, attrs[k]);
        return e;
    }
    function stringify(v) { if (v == null) return ''; if (typeof v === 'string') return v; try { return JSON.stringify(v); } catch (e) { return String(v); } }
    function fetchJSON(url) {
        var p = (typeof window.apiFetch === 'function') ? window.apiFetch(url) : fetch(url, { credentials: 'include' });
        return Promise.resolve(p).then(function (r) { return r.json(); });
    }
    function getResultText(ev) {
        var d = (ev.raw && ev.raw.data) || {};
        var inline = d.result != null ? stringify(d.result) : '';
        if (!d.processDetailId) return Promise.resolve(inline || stringify(d.resultPreview));
        return fetchJSON('/api/process-details/' + encodeURIComponent(d.processDetailId)).then(function (j) {
            var pd = j && (j.processDetail || j), data = pd && pd.data;
            if (data && typeof data === 'object') {
                var r = data.result != null ? data.result : (data.resultPreview != null ? data.resultPreview : data.error);
                if (r != null) return stringify(r);
            }
            return inline || stringify(d.resultPreview);
        }).catch(function () { return inline || stringify(d.resultPreview); });
    }
    function findHost(ev) {
        var card = null;
        if (ev.toolCallId) {
            try { card = document.querySelector('[data-tool-call-id="' + (window.CSS && CSS.escape ? CSS.escape(ev.toolCallId) : ev.toolCallId) + '"]'); } catch (e) { card = null; }
        }
        var tl = card && card.closest && card.closest('.progress-timeline');
        if (!tl) { var all = document.querySelectorAll('.progress-timeline'); tl = all[all.length - 1]; }
        if (tl) return { parent: tl, after: card && card.parentNode === tl ? card : null };
        return { parent: document.getElementById('chat-messages'), after: null };
    }

    /* ---- graph extraction ---- */
    function extract(text) {
        var nodes = Object.create(null), edges = [], edgeSet = Object.create(null);
        function node(id) {
            if (!nodes[id]) nodes[id] = { id: id, ports: 0, role: 'other', scanned: false, hop: false };
            return nodes[id];
        }
        function edge(a, b) {
            if (a === b) return;
            var k = a < b ? a + '|' + b : b + '|' + a;
            if (!edgeSet[k]) { edgeSet[k] = 1; edges.push({ a: a, b: b }); }
        }
        var cur = null, prevHop = 'attacker', isTrace = false;
        node('attacker').role = 'attacker';
        text.split(/\r?\n/).forEach(function (line) {
            var m;
            if ((m = line.match(/Nmap scan report for\s+(.+?)\s*$/i))) {
                var ip = (m[1].match(/\(([^)]+)\)/) || [])[1] || m[1];
                if (ip.length > 64) { cur = null; return; }
                cur = node(ip); cur.scanned = true; return;
            }
            if (cur && /^\s*\d+\/(tcp|udp)\s+open\b/i.test(line)) { cur.ports++; return; }
            if ((m = line.match(/Discovered open port\s+\d+\/\w+\s+on\s+(\S+)/i))) { node(m[1]).ports++; node(m[1]).scanned = true; return; }
            if ((m = line.match(/^\s*(\d{1,2})\s+.*?((?:\d{1,3}\.){3}\d{1,3})/)) && /traceroute|tracert|mtr|ms\b/i.test(line + text.slice(0, 200))) {
                isTrace = true;
                var h = m[2]; node(h).hop = true; edge(prevHop, h); prevHop = h; return;
            }
            var ips = line.match(IPV4);
            if (ips) ips.forEach(function (p) { node(p); });
        });
        var ids = Object.keys(nodes);
        // roles
        var hops = ids.filter(function (i) { return nodes[i].hop; });
        hops.forEach(function (h, idx) { if (idx < hops.length - 1 || !nodes[h].scanned) nodes[h].role = 'gateway'; });
        if (isTrace && hops.length) nodes[hops[hops.length - 1]].role = 'target';
        ids.forEach(function (i) {
            var n = nodes[i];
            if (n.role !== 'other') return;
            if (/\.(1|254)$/.test(i)) n.role = 'gateway';
            else if (n.scanned || n.ports) n.role = 'target';
        });
        if (!isTrace) {
            var tgts = ids.filter(function (i) { return i !== 'attacker' && nodes[i].role === 'target'; });
            var gws = ids.filter(function (i) { return nodes[i].role === 'gateway'; });
            var hub = gws.length ? gws[0] : 'attacker';
            if (hub !== 'attacker') edge('attacker', hub);
            ids.forEach(function (i) { if (i !== 'attacker' && i !== hub) edge(hub, i); });
            void tgts;
        }
        var list = ids.slice(0, MAX_NODES).map(function (i) { return nodes[i]; });
        var keep = Object.create(null); list.forEach(function (n) { keep[n.id] = 1; });
        return { nodes: list, edges: edges.filter(function (e) { return keep[e.a] && keep[e.b]; }), count: ids.length - 1 };
    }

    /* ---- layout ---- */
    function layout(g, W, H) {
        g.nodes.forEach(function (n, i) {
            var a = (i / g.nodes.length) * Math.PI * 2;
            n.x = W / 2 + Math.cos(a) * W * 0.3; n.y = H / 2 + Math.sin(a) * H * 0.3; n.vx = 0; n.vy = 0;
        });
        var idx = Object.create(null); g.nodes.forEach(function (n) { idx[n.id] = n; });
        for (var it = 0; it < 10; it++) {
            g.nodes.forEach(function (a) {
                g.nodes.forEach(function (b) {
                    if (a === b) return;
                    var dx = a.x - b.x, dy = a.y - b.y, d2 = dx * dx + dy * dy + 0.01, f = 3000 / d2, d = Math.sqrt(d2);
                    a.vx += dx / d * f; a.vy += dy / d * f;
                });
            });
            g.edges.forEach(function (e) {
                var a = idx[e.a], b = idx[e.b], dx = b.x - a.x, dy = b.y - a.y, d = Math.sqrt(dx * dx + dy * dy) || 1, f = (d - 90) * 0.1;
                a.vx += dx / d * f; a.vy += dy / d * f; b.vx -= dx / d * f; b.vy -= dy / d * f;
            });
            g.nodes.forEach(function (n) {
                n.vx += (W / 2 - n.x) * 0.01; n.vy += (H / 2 - n.y) * 0.01;
                n.x = Math.max(20, Math.min(W - 20, n.x + n.vx * 0.5)); n.y = Math.max(20, Math.min(H - 20, n.y + n.vy * 0.5));
                n.vx = n.vy = 0;
            });
        }
        g.idx = idx;
    }
    function radius(n) { return 7 + Math.min(14, Math.sqrt(n.ports) * 3); }

    function render(g) {
        var W = 600, H = 300;
        layout(g, W, H);
        var card = el('div', 'inline-network-topology rich-only');
        var head = el('button', 'int-header');
        head.type = 'button'; head.setAttribute('aria-expanded', 'false');
        head.appendChild(el('span', 'int-title', 'Network Topology — ' + g.count + ' host' + (g.count === 1 ? '' : 's')));
        head.appendChild(el('span', 'int-expand', 'Expand'));
        card.appendChild(head);
        var wrap = el('div', 'int-canvas');
        var svg = sv('svg', { viewBox: '0 0 ' + W + ' ' + H, preserveAspectRatio: 'xMidYMid meet', role: 'img', 'aria-label': 'Network topology graph' });
        var eg = sv('g', {}), ng = sv('g', {});
        svg.appendChild(eg); svg.appendChild(ng);
        var lines = g.edges.map(function (e) {
            var l = sv('line', { 'class': 'int-edge' }); eg.appendChild(l); return { l: l, e: e };
        });
        var info = el('div', 'int-info', 'Hover a node for details. Drag to rearrange.');
        var els = g.nodes.map(function (n) {
            var grp = sv('g', { 'class': 'int-node int-' + n.role });
            var c = sv('circle', { r: radius(n) });
            var t = sv('text', { 'class': 'int-label', dy: radius(n) + 11, 'text-anchor': 'middle' });
            t.textContent = n.id === 'attacker' ? 'source' : n.id;
            grp.appendChild(c); grp.appendChild(t); ng.appendChild(grp);
            grp.addEventListener('mouseenter', function () {
                info.textContent = (n.id === 'attacker' ? 'Source / scanner' : n.id) + ' — ' + n.role + ' — ' + n.ports + ' open port' + (n.ports === 1 ? '' : 's');
            });
            return { n: n, g: grp };
        });
        function draw() {
            lines.forEach(function (o) {
                var a = g.idx[o.e.a], b = g.idx[o.e.b];
                o.l.setAttribute('x1', a.x); o.l.setAttribute('y1', a.y); o.l.setAttribute('x2', b.x); o.l.setAttribute('y2', b.y);
            });
            els.forEach(function (o) { o.g.setAttribute('transform', 'translate(' + o.n.x + ',' + o.n.y + ')'); });
        }
        draw();
        function pt(evt) {
            var r = svg.getBoundingClientRect();
            return { x: (evt.clientX - r.left) * W / r.width, y: (evt.clientY - r.top) * H / r.height };
        }
        els.forEach(function (o) {
            o.g.addEventListener('pointerdown', function (evt) {
                evt.preventDefault();
                try { o.g.setPointerCapture(evt.pointerId); } catch (e) { /* ignore */ }
                o.g.classList.add('int-drag');
                function move(e2) {
                    var p = pt(e2);
                    o.n.x = Math.max(10, Math.min(W - 10, p.x)); o.n.y = Math.max(10, Math.min(H - 10, p.y)); draw();
                }
                function up() {
                    o.g.classList.remove('int-drag');
                    o.g.removeEventListener('pointermove', move); o.g.removeEventListener('pointerup', up);
                    o.g.removeEventListener('pointercancel', up);
                }
                o.g.addEventListener('pointermove', move); o.g.addEventListener('pointerup', up); o.g.addEventListener('pointercancel', up);
            });
        });
        wrap.appendChild(svg);
        card.appendChild(wrap);
        var legend = el('div', 'int-legend');
        [['attacker', 'source'], ['target', 'target'], ['gateway', 'gateway'], ['other', 'other']].forEach(function (l) {
            var s = el('span', 'int-legend-item'); s.appendChild(el('i', 'int-swatch int-' + l[0])); s.appendChild(document.createTextNode(l[1])); legend.appendChild(s);
        });
        card.appendChild(legend);
        card.appendChild(info);
        head.addEventListener('click', function () {
            var o = card.classList.toggle('int-expanded');
            head.setAttribute('aria-expanded', o ? 'true' : 'false');
            head.lastChild.textContent = o ? 'Collapse' : 'Expand';
        });
        return card;
    }

    function handle(ev) {
        if (!ev.toolName || !TOOLS.test(ev.toolName) || !isRich()) return;
        getResultText(ev).then(function (text) {
            if (!text) return;
            var g = extract(text);
            if (g.count < 2 || !isRich()) return;
            var card = render(g), h = findHost(ev);
            if (!h.parent) return;
            // place after port matrix card if present, so the order is stable
            var anchor = h.after;
            if (anchor && anchor.nextSibling && anchor.nextSibling.classList && anchor.nextSibling.classList.contains('inline-port-matrix')) anchor = anchor.nextSibling;
            if (anchor && anchor.nextSibling) h.parent.insertBefore(card, anchor.nextSibling); else h.parent.appendChild(card);
        });
    }

    window.inlineNetworkTopology = { extract: extract };
    if (window.chatEventBus) window.chatEventBus.subscribe('tool:completed', handle);
})();
