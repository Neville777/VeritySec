/* Inline GeoIP map (rich mode). Uses Leaflet with CARTO dark tiles.
 * GeoIP lookups via ip-api.com (private IPs placed at center). */
(function () {
    'use strict';
    if (window.inlineGeoipMap) return;

    var LEAFLET_CSS = 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css';
    var LEAFLET_JS  = 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js';
    var TILE_URL    = 'https://basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png';
    var TILE_ATTR   = '&copy; <a href="https://carto.com/">CARTO</a>';
    var GEOIP_API   = 'https://ipwho.is/';
    var IP_RE = /\b\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}\b/g;
    var MAX_IPS = 40;
    var PRIVATE_RE = /^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.)/;
    var PIN_COLORS = { target: '#dc3545', intermediate: '#f5a623', source: '#3b82f6' };

    var leafletReady = false;
    var leafletLoading = false;
    var geoCache = {};
    var state = null;
    var card = null;
    var mapDiv = null;
    var listHost = null;
    var leafletMap = null;
    var markers = [];
    var arcs = [];
    var args = {};

    function loadLeaflet() {
        if (leafletReady) return Promise.resolve();
        if (leafletLoading) {
            return new Promise(function (res) {
                var t = setInterval(function () { if (leafletReady) { clearInterval(t); res(); } }, 80);
            });
        }
        leafletLoading = true;
        return new Promise(function (resolve, reject) {
            var link = document.createElement('link');
            link.rel = 'stylesheet'; link.href = LEAFLET_CSS;
            document.head.appendChild(link);
            var script = document.createElement('script');
            script.src = LEAFLET_JS;
            script.onload = function () { leafletReady = true; resolve(); };
            script.onerror = function () { reject(new Error('Leaflet failed to load')); };
            document.head.appendChild(script);
        });
    }

    function parseIp(str) {
        var p = str.split('.').map(Number);
        for (var i = 0; i < 4; i++) if (!(p[i] >= 0 && p[i] <= 255)) return null;
        if (p[0] === 0 || p[0] === 127 || p[0] >= 224) return null;
        return p;
    }
    function isPrivate(ip) { return PRIVATE_RE.test(ip); }
    function extract(text) { return (String(text || '').match(IP_RE) || []).filter(function (i) { return parseIp(i); }); }
    function str(v) { if (v == null) return ''; if (typeof v === 'string') return v; try { return JSON.stringify(v); } catch (e) { return ''; } }

    function isRich() { return document.body && document.body.classList.contains('rich-mode'); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }

    function findHost() {
        var msgs = document.querySelectorAll('#chat-messages .message.assistant .message-content');
        if (msgs.length) return msgs[msgs.length - 1];
        return document.getElementById('chat-messages');
    }

    function geoLookup(ip) {
        if (geoCache[ip]) return Promise.resolve(geoCache[ip]);
        if (isPrivate(ip)) {
            var r = { lat: 0, lon: 0, city: 'Private', country: 'LAN', query: ip };
            geoCache[ip] = r;
            return Promise.resolve(r);
        }
        return fetch(GEOIP_API + encodeURIComponent(ip))
            .then(function (resp) { return resp.json(); })
            .then(function (data) {
                if (data.success) {
                    var r = { lat: data.latitude, lon: data.longitude, city: data.city || '', country: data.country || '', query: ip };
                    geoCache[ip] = r;
                    return r;
                }
                var fallback = { lat: 0, lon: 0, city: 'Unknown', country: 'Unknown', query: ip };
                geoCache[ip] = fallback;
                return fallback;
            })
            .catch(function () {
                var fallback = { lat: 0, lon: 0, city: 'Unknown', country: 'Unknown', query: ip };
                geoCache[ip] = fallback;
                return fallback;
            });
    }

    function reset(cid) {
        state = { cid: cid, ips: {}, links: {} };
        args = {};
        markers.forEach(function (m) { if (leafletMap) leafletMap.removeLayer(m); });
        arcs.forEach(function (a) { if (leafletMap) leafletMap.removeLayer(a); });
        markers = [];
        arcs = [];
        if (card && card.parentNode) card.parentNode.removeChild(card);
        card = null;
        leafletMap = null;
        mapDiv = null;
        listHost = null;
    }

    function ensure(ev) { var cid = ev.conversationId || null; if (!state || state.cid !== cid) reset(cid); }

    function addIp(ip, role) {
        var rec = state.ips[ip];
        if (!rec) {
            if (Object.keys(state.ips).length >= MAX_IPS) return false;
            rec = state.ips[ip] = { ip: ip, role: role, tools: [], geo: null };
        }
        var rank = { target: 3, intermediate: 2, source: 1 };
        if ((rank[role] || 0) > (rank[rec.role] || 0)) rec.role = role;
        return true;
    }

    function circleIcon(color) {
        return window.L.divIcon({
            className: 'igm-leaflet-pin',
            html: '<div style="width:12px;height:12px;border-radius:50%;background:' + color + ';border:2px solid rgba(255,255,255,.8);box-shadow:0 0 6px ' + color + '"></div>',
            iconSize: [12, 12],
            iconAnchor: [6, 6]
        });
    }

    function ensureCard() {
        if (card) return;
        var host = findHost();
        if (!host) return;
        card = el('div', 'igm-card rich-only');
        card.appendChild(el('div', 'igm-title', 'Network Map'));
        mapDiv = el('div', 'igm-map-container');
        mapDiv.style.height = '260px';
        mapDiv.style.borderRadius = '6px';
        mapDiv.style.overflow = 'hidden';
        listHost = el('div', 'igm-list');
        card.appendChild(mapDiv);
        card.appendChild(listHost);
        var bubble = host.querySelector('.message-bubble');
        if (bubble) {
            host.insertBefore(card, bubble);
        } else {
            host.insertBefore(card, host.firstChild);
        }
    }

    function ensureLeafletMap() {
        if (leafletMap) return Promise.resolve();
        return loadLeaflet().then(function () {
            if (!mapDiv || leafletMap) return;
            leafletMap = window.L.map(mapDiv, {
                center: [20, 0], zoom: 2,
                zoomControl: true, attributionControl: true,
                scrollWheelZoom: true
            });
            window.L.tileLayer(TILE_URL, { attribution: TILE_ATTR, maxZoom: 18 }).addTo(leafletMap);
        });
    }

    function renderMarkers() {
        if (!leafletMap || !window.L) return;
        var ips = Object.keys(state.ips);
        var bounds = [];

        ips.forEach(function (ip) {
            var rec = state.ips[ip];
            if (!rec.geo) return;
            var lat = rec.geo.lat, lon = rec.geo.lon;
            if (lat === 0 && lon === 0 && rec.geo.city === 'Private') return;
            var color = PIN_COLORS[rec.role] || '#00e5a0';
            var marker = window.L.marker([lat, lon], { icon: circleIcon(color) })
                .bindPopup('<b>' + rec.ip + '</b><br>' + (rec.geo.city || '') + ', ' + (rec.geo.country || '') +
                    (rec.tools.length ? '<br><small>' + rec.tools.join(', ') + '</small>' : ''))
                .addTo(leafletMap);
            markers.push(marker);
            bounds.push([lat, lon]);
        });

        if (bounds.length > 1) {
            leafletMap.fitBounds(bounds, { padding: [30, 30], maxZoom: 6 });
        } else if (bounds.length === 1) {
            leafletMap.setView(bounds[0], 4);
        }

        // Draw arcs from source to targets
        arcs.forEach(function (a) { leafletMap.removeLayer(a); });
        arcs = [];
        Object.keys(state.links).forEach(function (k) {
            var pair = state.links[k];
            var a = state.ips[pair[0]], b = state.ips[pair[1]];
            if (a && a.geo && b && b.geo) {
                var line = window.L.polyline(
                    [[a.geo.lat, a.geo.lon], [b.geo.lat, b.geo.lon]],
                    { color: '#dc3545', weight: 1.5, opacity: 0.6, dashArray: '5 5' }
                ).addTo(leafletMap);
                arcs.push(line);
            }
        });
    }

    function renderList() {
        if (!listHost) return;
        while (listHost.firstChild) listHost.removeChild(listHost.firstChild);
        var legend = el('div', 'igm-legend');
        [['source', 'Source', '#3b82f6'], ['target', 'Target', '#dc3545'], ['intermediate', 'Found', '#f5a623']].forEach(function (l) {
            var sp = el('span', 'igm-legend-item');
            var sw = el('i', 'igm-swatch');
            sw.style.background = l[2];
            sp.appendChild(sw);
            sp.appendChild(document.createTextNode(l[1]));
            legend.appendChild(sp);
        });
        listHost.appendChild(legend);
        var rows = el('div', 'igm-rows');
        Object.keys(state.ips).forEach(function (ip) {
            var r = state.ips[ip];
            var row = el('div', 'igm-row');
            var sw = el('i', 'igm-swatch');
            sw.style.background = PIN_COLORS[r.role] || '#00e5a0';
            row.appendChild(sw);
            row.appendChild(el('span', 'igm-ip', r.ip));
            var loc = r.geo ? (r.geo.city || '') + (r.geo.city && r.geo.country ? ', ' : '') + (r.geo.country || '') : 'Resolving...';
            row.appendChild(el('span', 'igm-region', loc));
            if (r.tools.length) row.appendChild(el('span', 'igm-tools', r.tools.join(', ')));
            rows.appendChild(row);
        });
        listHost.appendChild(rows);
    }

    function render() {
        if (!isRich() || !state) return;
        var ips = Object.keys(state.ips);
        if (!ips.length) return;
        ensureCard();
        if (!card) return;
        var host = findHost();
        if (host && card.parentNode !== host) {
            var bubble = host.querySelector('.message-bubble');
            if (bubble) { host.insertBefore(card, bubble); } else { host.insertBefore(card, host.firstChild); }
        }

        // Resolve all IPs then render
        var pending = ips.filter(function (ip) { return !state.ips[ip].geo; });
        if (pending.length) {
            var resolved = 0;
            pending.forEach(function (ip) {
                geoLookup(ip).then(function (geo) {
                    state.ips[ip].geo = geo;
                    resolved++;
                    if (resolved >= pending.length) {
                        ensureLeafletMap().then(function () {
                            renderMarkers();
                            renderList();
                        });
                    }
                });
            });
        } else {
            ensureLeafletMap().then(function () {
                renderMarkers();
                renderList();
            });
        }
    }

    function onStarted(ev) {
        var d = (ev.raw && ev.raw.data) || {};
        var a = str(d.argumentsObj != null ? d.argumentsObj : d.arguments);
        if (ev.toolCallId) args[ev.toolCallId] = a;
    }

    function onDone(ev) {
        ensure(ev);
        var d = (ev.raw && ev.raw.data) || {};
        var res = str(d.result != null ? d.result : d.resultPreview != null ? d.resultPreview : ev.raw && ev.raw.message).slice(0, 50000);
        var a = (ev.toolCallId && args[ev.toolCallId]) || str(d.argumentsObj != null ? d.argumentsObj : d.arguments);
        var targetIps = extract(a), foundIps = extract(res);
        if (!targetIps.length && !foundIps.length) return;
        var changed = false, seen = {};
        targetIps.forEach(function (ip) { if (addIp(ip, 'target')) { changed = true; seen[ip] = 1; } });
        foundIps.forEach(function (ip) {
            if (seen[ip]) return;
            if (addIp(ip, 'intermediate')) changed = true;
        });
        var t0 = targetIps[0];
        Object.keys(state.ips).forEach(function (ip) {
            var r = state.ips[ip];
            if (r.tools.indexOf(ev.toolName) < 0 && (seen[ip] || foundIps.indexOf(ip) >= 0)) r.tools.push(ev.toolName);
        });
        if (t0) foundIps.forEach(function (ip) { if (ip !== t0 && state.ips[ip]) state.links[t0 + '>' + ip] = [t0, ip]; });
        if (changed) render();
    }

    function remountAfterComplete() {
        if (!card || !state || !Object.keys(state.ips).length) return;
        setTimeout(function () {
            var host = findHost();
            if (!host || card.parentNode === host) return;
            if (card.parentNode) card.parentNode.removeChild(card);
            var bubble = host.querySelector('.message-bubble');
            if (bubble) { host.insertBefore(card, bubble); } else { host.insertBefore(card, host.firstChild); }
            if (leafletMap) setTimeout(function () { leafletMap.invalidateSize(); }, 200);
        }, 1000);
    }

    function init() {
        if (!window.chatEventBus) return false;
        chatEventBus.subscribe('tool:started', onStarted);
        chatEventBus.subscribe('tool:completed', onDone);
        chatEventBus.subscribe('tool:failed', onDone);
        chatEventBus.subscribe('task:completed', remountAfterComplete);
        chatEventBus.subscribe('task:failed', remountAfterComplete);
        chatEventBus.subscribe('task:cancelled', remountAfterComplete);
        window.addEventListener('veritysec:rich-mode-change', function () {
            if (card && !isRich() && card.parentNode) card.parentNode.removeChild(card);
            else render();
        });
        return true;
    }

    window.inlineGeoipMap = {
        reset: function () { reset(null); }
    };

    if (!init()) window.addEventListener('DOMContentLoaded', init, { once: true });
})();
