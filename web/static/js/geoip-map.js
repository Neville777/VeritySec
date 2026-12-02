/**
 * GeoIP Map Widget — floating map panel showing discovered target locations.
 * Lazy-loads Leaflet on first open. Zero extra AI tokens — purely frontend.
 *
 * API: window.geoipMap.show() / hide() / toggle()
 *       window.geoipMap.addTarget(ip, label)
 *       window.geoipMap.scanText(text)        — extract & add all IPs found
 *       window.geoipMap.clearTargets()
 *       window.geoipMap.getTargetCount()
 */
(function () {
  'use strict';

  // ── Config ──
  const LEAFLET_CSS  = 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.css';
  const LEAFLET_JS   = 'https://cdnjs.cloudflare.com/ajax/libs/leaflet/1.9.4/leaflet.min.js';
  const TILE_URL     = 'https://basemaps.cartocdn.com/dark_all/{z}/{x}/{y}{r}.png';
  const TILE_ATTR    = '&copy; <a href="https://carto.com/">CARTO</a>';
  const GEOIP_API    = 'https://ipwho.is/';
  const PIN_COLORS   = ['#00e5a0','#7c5cfc','#ff6b6b','#ffd93d','#4ecdc4','#ff9ff3','#54a0ff','#ff6348'];
  const HOME_LATLNG  = [0, 0];           // default center; replaced by first target
  const DEFAULT_ZOOM = 2;

  const IPV4_RE = /\b(?:(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\.){3}(?:25[0-5]|2[0-4]\d|1\d{2}|[1-9]?\d)\b/g;
  const PRIVATE_RE = /^(?:10\.|172\.(?:1[6-9]|2\d|3[01])\.|192\.168\.|127\.|0\.)/;

  // ── State ──
  let leafletLoaded = false;
  let leafletLoading = false;
  let map = null;
  let panelEl = null;
  let mapBodyEl = null;
  let targetListEl = null;
  let countEl = null;
  let badgeEl = null;
  let toggleBtn = null;
  let visible = false;

  const geoCache   = new Map();   // ip → {lat,lon,city,country,isp,...}
  const targets     = new Map();  // ip → {marker, arcLayer, colorIdx, label, geo}
  let colorIdx     = 0;
  const pendingQueue = [];        // IPs queued while Leaflet is loading

  // ── Leaflet lazy-load ──

  function loadLeaflet() {
    if (leafletLoaded) return Promise.resolve();
    if (leafletLoading) {
      return new Promise(function (resolve) {
        var check = setInterval(function () {
          if (leafletLoaded) { clearInterval(check); resolve(); }
        }, 80);
      });
    }
    leafletLoading = true;
    return new Promise(function (resolve, reject) {
      var link = document.createElement('link');
      link.rel = 'stylesheet';
      link.href = LEAFLET_CSS;
      document.head.appendChild(link);

      var script = document.createElement('script');
      script.src = LEAFLET_JS;
      script.onload = function () {
        leafletLoaded = true;
        leafletLoading = false;
        resolve();
      };
      script.onerror = function () {
        leafletLoading = false;
        reject(new Error('Failed to load Leaflet'));
      };
      document.head.appendChild(script);
    });
  }

  // ── DOM setup ──

  function ensurePanel() {
    if (panelEl) return;

    panelEl = document.createElement('div');
    panelEl.className = 'geoip-map-panel geoip-entering';
    panelEl.setAttribute('hidden', '');
    panelEl.innerHTML =
      '<div class="geoip-map-header">' +
        '<span class="geoip-map-title">' +
          '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10A15.3 15.3 0 0 1 12 2z"/></svg>' +
          'Target Map <span class="geoip-target-count" id="geoip-count">0 targets</span>' +
        '</span>' +
        '<div class="geoip-map-actions">' +
          '<button class="geoip-map-action-btn" id="geoip-fit-btn" title="Fit all targets">' +
            '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M15 3h6v6M9 21H3v-6M21 3l-7 7M3 21l7-7"/></svg>' +
          '</button>' +
          '<button class="geoip-map-action-btn" id="geoip-clear-btn" title="Clear targets">' +
            '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M3 6h18M19 6v14a2 2 0 0 1-2 2H7a2 2 0 0 1-2-2V6m3 0V4a2 2 0 0 1 2-2h4a2 2 0 0 1 2 2v2"/></svg>' +
          '</button>' +
          '<button class="geoip-map-action-btn" id="geoip-close-btn" title="Close map">' +
            '<svg width="14" height="14" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><path d="M18 6L6 18M6 6l12 12"/></svg>' +
          '</button>' +
        '</div>' +
      '</div>' +
      '<div class="geoip-map-body" id="geoip-map-body"></div>' +
      '<div class="geoip-target-list" id="geoip-target-list"></div>';

    var chatContainer = document.querySelector('.chat-container');
    if (chatContainer) {
      chatContainer.style.position = 'relative';
      chatContainer.appendChild(panelEl);
    } else {
      document.body.appendChild(panelEl);
    }

    mapBodyEl   = panelEl.querySelector('#geoip-map-body');
    targetListEl = panelEl.querySelector('#geoip-target-list');
    countEl     = panelEl.querySelector('#geoip-count');

    panelEl.querySelector('#geoip-close-btn').addEventListener('click', hide);
    panelEl.querySelector('#geoip-clear-btn').addEventListener('click', clearTargets);
    panelEl.querySelector('#geoip-fit-btn').addEventListener('click', fitAllTargets);

    setupDrag(panelEl, panelEl.querySelector('.geoip-map-header'));
  }

  function ensureToggleBtn() {
    if (toggleBtn) return;

    var headerContent = document.querySelector('.conversation-header-content');
    if (!headerContent) return;

    toggleBtn = document.createElement('button');
    toggleBtn.className = 'geoip-toggle-btn';
    toggleBtn.title = 'Toggle target map';
    toggleBtn.innerHTML =
      '<svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2"><circle cx="12" cy="12" r="10"/><path d="M2 12h20M12 2a15.3 15.3 0 0 1 4 10 15.3 15.3 0 0 1-4 10 15.3 15.3 0 0 1-4-10A15.3 15.3 0 0 1 12 2z"/></svg>' +
      '<span class="geoip-toggle-badge" id="geoip-badge"></span>';

    toggleBtn.addEventListener('click', toggle);
    headerContent.appendChild(toggleBtn);
    badgeEl = toggleBtn.querySelector('#geoip-badge');
  }

  // ── Drag support ──

  function setupDrag(panel, handle) {
    var startX, startY, startLeft, startTop;

    handle.addEventListener('mousedown', function (e) {
      if (e.target.closest('button')) return;
      e.preventDefault();
      var rect = panel.getBoundingClientRect();
      var parentRect = panel.parentElement.getBoundingClientRect();
      startX = e.clientX;
      startY = e.clientY;
      startLeft = rect.left - parentRect.left;
      startTop  = rect.top - parentRect.top;

      function onMove(e2) {
        var dx = e2.clientX - startX;
        var dy = e2.clientY - startY;
        panel.style.left = (startLeft + dx) + 'px';
        panel.style.top  = (startTop + dy) + 'px';
        panel.style.right = 'auto';
      }

      function onUp() {
        document.removeEventListener('mousemove', onMove);
        document.removeEventListener('mouseup', onUp);
      }

      document.addEventListener('mousemove', onMove);
      document.addEventListener('mouseup', onUp);
    });
  }

  // ── Map init ──

  function initMap() {
    if (map) return Promise.resolve();
    return loadLeaflet().then(function () {
      map = L.map(mapBodyEl, {
        center: HOME_LATLNG,
        zoom: DEFAULT_ZOOM,
        zoomControl: true,
        attributionControl: true
      });

      L.tileLayer(TILE_URL, {
        attribution: TILE_ATTR,
        maxZoom: 18,
        subdomains: 'abcd'
      }).addTo(map);

      // Process any IPs that were queued while Leaflet loaded
      while (pendingQueue.length) {
        var item = pendingQueue.shift();
        addTargetInternal(item.ip, item.label);
      }

      // Fix Leaflet sizing after panel becomes visible
      setTimeout(function () { map.invalidateSize(); }, 100);
    });
  }

  // ── GeoIP lookup ──

  function lookupGeo(ip) {
    if (geoCache.has(ip)) return Promise.resolve(geoCache.get(ip));

    var url = GEOIP_API + encodeURIComponent(ip);
    return fetch(url).then(function (r) { return r.json(); }).then(function (data) {
      if (data.success) {
        var geo = {
          ip: data.ip || ip,
          lat: data.latitude,
          lon: data.longitude,
          city: data.city || 'Unknown',
          country: data.country || 'Unknown',
          isp: data.connection && data.connection.isp || '',
          org: data.connection && data.connection.org || '',
          as: data.connection && data.connection.asn ? 'AS' + data.connection.asn : ''
        };
        geoCache.set(ip, geo);
        return geo;
      }
      return null;
    }).catch(function () {
      return null;
    });
  }

  // ── Add target ──

  function addTargetInternal(ip, label) {
    if (targets.has(ip)) return;
    if (!map) {
      pendingQueue.push({ ip: ip, label: label || ip });
      return;
    }

    var ci = colorIdx % PIN_COLORS.length;
    colorIdx++;

    lookupGeo(ip).then(function (geo) {
      if (!geo) return;

      // Create marker
      var pinHtml = '<div class="geoip-marker-pin" data-color="' + ci + '"></div>';
      var icon = L.divIcon({
        className: 'geoip-marker-icon',
        html: pinHtml,
        iconSize: [12, 12],
        iconAnchor: [6, 6]
      });

      var marker = L.marker([geo.lat, geo.lon], { icon: icon }).addTo(map);

      // Popup
      var popupHtml =
        '<div class="geoip-popup-ip">' + escHtml(ip) + '</div>' +
        (label && label !== ip ? '<div class="geoip-popup-row" style="margin-bottom:4px;color:rgba(255,255,255,0.5);">' + escHtml(label) + '</div>' : '') +
        '<div class="geoip-popup-row"><span class="geoip-popup-label">City</span>' + escHtml(geo.city) + '</div>' +
        '<div class="geoip-popup-row"><span class="geoip-popup-label">Country</span>' + escHtml(geo.country) + '</div>' +
        '<div class="geoip-popup-row"><span class="geoip-popup-label">ISP</span>' + escHtml(geo.isp) + '</div>' +
        '<div class="geoip-popup-row"><span class="geoip-popup-label">Coords</span>' + geo.lat.toFixed(4) + ', ' + geo.lon.toFixed(4) + '</div>';

      marker.bindPopup(popupHtml, { className: 'geoip-popup', maxWidth: 260 });

      // Arc line from center to target
      var arcLayer = drawArc(HOME_LATLNG, [geo.lat, geo.lon], PIN_COLORS[ci]);

      targets.set(ip, { marker: marker, arcLayer: arcLayer, colorIdx: ci, label: label || ip, geo: geo });

      // Update UI
      updateCount();
      addTargetChip(ip, geo, ci);

      // Pan to show new target
      if (targets.size === 1) {
        map.setView([geo.lat, geo.lon], 4, { animate: true });
      } else {
        fitAllTargets();
      }
    });
  }

  function drawArc(from, to, color) {
    if (!map) return null;
    var points = generateArcPoints(from, to, 40);
    var polyline = L.polyline(points, {
      color: color,
      weight: 1.5,
      opacity: 0.6,
      className: 'geoip-arc-path',
      dashArray: '8 4'
    }).addTo(map);
    return polyline;
  }

  function generateArcPoints(from, to, numPoints) {
    var points = [];
    for (var i = 0; i <= numPoints; i++) {
      var t = i / numPoints;
      var lat = from[0] + (to[0] - from[0]) * t;
      var lng = from[1] + (to[1] - from[1]) * t;
      // Add curvature: parabolic arc peaking at midpoint
      var alt = Math.sin(Math.PI * t) * Math.min(30, Math.abs(to[0] - from[0]) + Math.abs(to[1] - from[1]) * 0.15);
      lat += alt;
      points.push([lat, lng]);
    }
    return points;
  }

  function addTargetChip(ip, geo, ci) {
    if (!targetListEl) return;
    var chip = document.createElement('span');
    chip.className = 'geoip-target-chip';
    chip.style.borderColor = PIN_COLORS[ci] + '40';
    chip.style.color = PIN_COLORS[ci];
    chip.textContent = ip + ' · ' + geo.city;
    chip.title = geo.country + ' — ' + geo.isp;
    chip.addEventListener('click', function () {
      if (map) {
        map.setView([geo.lat, geo.lon], 6, { animate: true });
        targets.get(ip).marker.openPopup();
      }
    });
    targetListEl.appendChild(chip);
  }

  function updateCount() {
    var n = targets.size;
    if (countEl) countEl.textContent = n + ' target' + (n !== 1 ? 's' : '');
    if (badgeEl) {
      badgeEl.textContent = n > 0 ? n : '';
    }
  }

  // ── Fit view ──

  function fitAllTargets() {
    if (!map || targets.size === 0) return;
    var bounds = L.latLngBounds([]);
    targets.forEach(function (t) {
      bounds.extend([t.geo.lat, t.geo.lon]);
    });
    map.fitBounds(bounds.pad(0.3), { animate: true, maxZoom: 8 });
  }

  // ── Show / Hide / Toggle ──

  function show() {
    ensurePanel();
    ensureToggleBtn();
    panelEl.removeAttribute('hidden');
    panelEl.classList.add('geoip-entering');
    if (toggleBtn) toggleBtn.classList.add('active');
    visible = true;

    initMap().then(function () {
      requestAnimationFrame(function () {
        panelEl.classList.remove('geoip-entering');
        panelEl.classList.add('geoip-visible');
        if (map) map.invalidateSize();
      });
    });
  }

  function hide() {
    if (!panelEl) return;
    panelEl.classList.remove('geoip-visible');
    panelEl.classList.add('geoip-entering');
    if (toggleBtn) toggleBtn.classList.remove('active');
    visible = false;
    setTimeout(function () {
      if (!visible) panelEl.setAttribute('hidden', '');
    }, 250);
  }

  function toggle() {
    visible ? hide() : show();
  }

  // ── Clear ──

  function clearTargets() {
    targets.forEach(function (t) {
      if (map) {
        map.removeLayer(t.marker);
        if (t.arcLayer) map.removeLayer(t.arcLayer);
      }
    });
    targets.clear();
    colorIdx = 0;
    if (targetListEl) targetListEl.innerHTML = '';
    updateCount();
  }

  // ── IP scanner ──

  function scanText(text) {
    if (!text) return;
    var matches = text.match(IPV4_RE);
    if (!matches) return;
    var seen = new Set();
    matches.forEach(function (ip) {
      if (seen.has(ip) || targets.has(ip) || PRIVATE_RE.test(ip)) return;
      seen.add(ip);
      addTarget(ip);
    });
  }

  function addTarget(ip, label) {
    if (!ip || targets.has(ip) || PRIVATE_RE.test(ip)) return;
    ensurePanel();
    ensureToggleBtn();
    updateCount(); // show badge even if map isn't open
    addTargetInternal(ip, label || ip);
  }

  // ── Helpers ──

  function escHtml(s) {
    var d = document.createElement('div');
    d.textContent = s;
    return d.innerHTML;
  }

  // ── Public API ──

  window.geoipMap = {
    show: show,
    hide: hide,
    toggle: toggle,
    addTarget: addTarget,
    scanText: scanText,
    clearTargets: clearTargets,
    getTargetCount: function () { return targets.size; },
    isVisible: function () { return visible; }
  };

})();
