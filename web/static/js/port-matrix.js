/**
 * Port / Service Discovery Matrix
 * Real-time grid of hosts × ports, updated from SSE tool events.
 *
 * API: window.portMatrix.{show,hide,toggle,addHost,addPort,parseToolResult,
 *                          parseResponseText,clear,destroy}
 */
(function () {
  'use strict';

  /* ── constants ──────────────────────────────────────────────────── */
  const PORT_GROUPS = [
    { label: 'HTTP',  ports: [80, 443, 8080, 8443, 8000, 8888, 3000, 5000, 9090] },
    { label: 'SSH',   ports: [22, 2222] },
    { label: 'FTP',   ports: [21, 990] },
    { label: 'DNS',   ports: [53] },
    { label: 'DB',    ports: [3306, 5432, 1433, 27017, 6379, 9200, 5984, 1521] },
    { label: 'SMB',   ports: [445, 139] },
    { label: 'RDP',   ports: [3389] },
    { label: 'Mail',  ports: [25, 465, 587, 110, 143, 993, 995] },
  ];
  const ALL_KNOWN_PORTS = new Set(PORT_GROUPS.flatMap(g => g.ports));

  const SVC_CLASS_MAP = {
    http: 'pm-svc-http', https: 'pm-svc-http', 'ssl/http': 'pm-svc-http',
    'http-proxy': 'pm-svc-http', nginx: 'pm-svc-http', apache: 'pm-svc-http',
    ssh: 'pm-svc-ssh', 'ssh-alt': 'pm-svc-ssh',
    ftp: 'pm-svc-ftp', 'ftp-data': 'pm-svc-ftp', ftps: 'pm-svc-ftp',
    dns: 'pm-svc-dns', domain: 'pm-svc-dns',
    mysql: 'pm-svc-db', postgresql: 'pm-svc-db', postgres: 'pm-svc-db',
    'ms-sql-s': 'pm-svc-db', mssql: 'pm-svc-db',
    mongodb: 'pm-svc-db', redis: 'pm-svc-db', elasticsearch: 'pm-svc-db',
    couchdb: 'pm-svc-db', oracle: 'pm-svc-db',
    'microsoft-ds': 'pm-svc-smb', netbios: 'pm-svc-smb', smb: 'pm-svc-smb',
    'netbios-ssn': 'pm-svc-smb',
    'ms-wbt-server': 'pm-svc-rdp', rdp: 'pm-svc-rdp',
    smtp: 'pm-svc-mail', pop3: 'pm-svc-mail', imap: 'pm-svc-mail',
    smtps: 'pm-svc-mail', imaps: 'pm-svc-mail', pop3s: 'pm-svc-mail',
  };

  function svcClass(service, port) {
    if (!service) service = '';
    const s = service.toLowerCase().trim();
    if (SVC_CLASS_MAP[s]) return SVC_CLASS_MAP[s];
    if (/http|nginx|apache|tomcat|iis|weblogic|websphere/.test(s)) return 'pm-svc-http';
    if (/ssh/.test(s)) return 'pm-svc-ssh';
    if (/ftp/.test(s)) return 'pm-svc-ftp';
    if (/dns|domain/.test(s)) return 'pm-svc-dns';
    if (/mysql|postgres|mssql|mongo|redis|elastic|oracle|couch|maria|sqlite/.test(s)) return 'pm-svc-db';
    if (/smb|netbios|samba|cifs/.test(s)) return 'pm-svc-smb';
    if (/rdp|remote.desk/.test(s)) return 'pm-svc-rdp';
    if (/smtp|pop3|imap|mail/.test(s)) return 'pm-svc-mail';

    // fallback by port number
    const p = Number(port);
    for (const g of PORT_GROUPS) {
      if (g.ports.includes(p)) {
        const map = { HTTP: 'pm-svc-http', SSH: 'pm-svc-ssh', FTP: 'pm-svc-ftp',
                      DNS: 'pm-svc-dns', DB: 'pm-svc-db', SMB: 'pm-svc-smb',
                      RDP: 'pm-svc-rdp', Mail: 'pm-svc-mail' };
        return map[g.label] || 'pm-svc-unknown';
      }
    }
    return 'pm-svc-unknown';
  }

  /* ── data store ─────────────────────────────────────────────────── */
  //  hosts: Map<ip, Map<port, {service, version, state}>>
  //  customPorts: ports that don't belong to any group
  const store = {
    hosts: new Map(),
    customPorts: new Set(),
  };

  /* ── DOM refs ───────────────────────────────────────────────────── */
  let panelEl, headerEl, gridWrapEl, gridEl, badgeEl, tooltipEl, detailOverlay;
  let collapsed = false;
  let inserted = false;

  /* ── build DOM ──────────────────────────────────────────────────── */
  function ensureDOM() {
    if (inserted) return;
    inserted = true;

    // panel
    panelEl = el('div', 'pm-panel');

    // header
    headerEl = el('div', 'pm-header');
    headerEl.innerHTML = `
      <span class="pm-title">Ports &amp; Services</span>
      <span class="pm-badge" id="pm-badge">0</span>
      <button class="pm-clear-btn" title="Clear matrix">Clear</button>
      <svg class="pm-chevron" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"/></svg>`;
    badgeEl = headerEl.querySelector('.pm-badge');
    headerEl.querySelector('.pm-clear-btn').addEventListener('click', function (e) {
      e.stopPropagation();
      api.clear();
    });
    headerEl.addEventListener('click', function () {
      collapsed = !collapsed;
      panelEl.classList.toggle('pm-collapsed', collapsed);
    });
    panelEl.appendChild(headerEl);

    // grid wrap
    gridWrapEl = el('div', 'pm-grid-wrap');
    gridEl = el('div', 'pm-grid');
    gridWrapEl.appendChild(gridEl);
    panelEl.appendChild(gridWrapEl);

    // tooltip
    tooltipEl = el('div', 'pm-tooltip');
    document.body.appendChild(tooltipEl);

    // detail overlay
    detailOverlay = el('div', 'pm-detail-overlay');
    detailOverlay.addEventListener('click', function (e) {
      if (e.target === detailOverlay) closeDetail();
    });
    document.body.appendChild(detailOverlay);

    // fixed overlay on body (does not take space from the chat layout)
    document.body.appendChild(panelEl);
  }

  function el(tag, cls) {
    var d = document.createElement(tag);
    if (cls) d.className = cls;
    return d;
  }

  /* ── grid rendering ─────────────────────────────────────────────── */
  function getColumns() {
    var cols = PORT_GROUPS.map(function (g) { return g; });
    if (store.customPorts.size > 0) {
      cols.push({ label: 'Other', ports: Array.from(store.customPorts).sort(function (a, b) { return a - b; }) });
    }
    return cols;
  }

  function rebuildGrid() {
    if (!gridEl) return;
    gridEl.innerHTML = '';

    var hosts = Array.from(store.hosts.keys());
    var cols = getColumns();

    if (hosts.length === 0) {
      gridEl.innerHTML = '<div class="pm-empty"><div class="pm-empty-icon">&#x1F50D;</div><div>No hosts discovered yet.<br>Start a port scan to populate this matrix.</div></div>';
      updateBadge();
      return;
    }

    // flat column list for grid
    var flatCols = [];
    cols.forEach(function (g) {
      g.ports.forEach(function (p) { flatCols.push({ group: g.label, port: p }); });
    });

    // set grid template
    var colCount = flatCols.length + 1; // +1 for row header
    gridEl.style.gridTemplateColumns = 'minmax(80px, auto) ' + 'repeat(' + flatCols.length + ', minmax(28px, 1fr))';

    // corner
    var corner = el('div', 'pm-corner');
    corner.textContent = 'Host';
    gridEl.appendChild(corner);

    // column headers
    flatCols.forEach(function (c) {
      var hdr = el('div', 'pm-col-hdr');
      hdr.textContent = c.port;
      hdr.title = c.group + ' : ' + c.port;
      gridEl.appendChild(hdr);
    });

    // rows
    hosts.forEach(function (ip) {
      var rowHdr = el('div', 'pm-row-hdr');
      rowHdr.textContent = ip;
      rowHdr.title = ip;
      gridEl.appendChild(rowHdr);

      var portMap = store.hosts.get(ip);

      flatCols.forEach(function (c) {
        var cell = el('div', 'pm-cell');
        var info = portMap ? portMap.get(c.port) : null;
        if (info) {
          cell.setAttribute('data-state', info.state || 'open');
          cell.classList.add(svcClass(info.service, c.port));
          if (document.body.classList.contains('cyber-mode')) {
            cell.classList.add('pm-pulse');
          }
          cell.textContent = c.port;
          cell.dataset.ip = ip;
          cell.dataset.port = c.port;
          cell.dataset.service = info.service || '';
          cell.dataset.version = info.version || '';
          cell.dataset.stateVal = info.state || 'open';
          cell.addEventListener('mouseenter', showTooltip);
          cell.addEventListener('mousemove', moveTooltip);
          cell.addEventListener('mouseleave', hideTooltip);
          cell.addEventListener('click', function () { openDetail(ip, c.port, info); });
        }
        gridEl.appendChild(cell);
      });
    });

    updateBadge();
  }

  function updateBadge() {
    if (!badgeEl) return;
    var total = 0;
    store.hosts.forEach(function (m) { total += m.size; });
    badgeEl.textContent = total;
  }

  /* ── tooltip ────────────────────────────────────────────────────── */
  function showTooltip(e) {
    var c = e.currentTarget;
    var stateVal = c.dataset.stateVal || 'open';
    var stateClass = stateVal === 'open' ? 'pm-ts-open' : stateVal === 'filtered' ? 'pm-ts-filtered' : 'pm-ts-closed';
    tooltipEl.innerHTML =
      '<div><span class="pm-tooltip-port">' + esc(c.dataset.ip) + ':' + esc(c.dataset.port) + '</span></div>' +
      (c.dataset.service ? '<div>Service: <span class="pm-tooltip-svc">' + esc(c.dataset.service) + '</span></div>' : '') +
      (c.dataset.version ? '<div>Version: <span class="pm-tooltip-ver">' + esc(c.dataset.version) + '</span></div>' : '') +
      '<div><span class="pm-tooltip-state ' + stateClass + '">' + esc(stateVal) + '</span></div>';
    tooltipEl.classList.add('pm-tooltip-show');
    moveTooltip(e);
  }
  function moveTooltip(e) {
    var x = e.clientX + 12;
    var y = e.clientY + 12;
    if (x + 260 > window.innerWidth) x = e.clientX - 270;
    if (y + 100 > window.innerHeight) y = e.clientY - 110;
    tooltipEl.style.left = x + 'px';
    tooltipEl.style.top = y + 'px';
  }
  function hideTooltip() {
    tooltipEl.classList.remove('pm-tooltip-show');
  }

  /* ── detail modal ───────────────────────────────────────────────── */
  function openDetail(ip, port, info) {
    var sc = svcClass(info.service, port).replace('pm-svc-', '');
    detailOverlay.innerHTML =
      '<div class="pm-detail-card" style="position:relative;">' +
        '<button class="pm-detail-close" onclick="this.closest(\'.pm-detail-overlay\').classList.remove(\'pm-detail-show\')">&times;</button>' +
        '<div class="pm-detail-title"><span>' + esc(ip) + ':' + esc(String(port)) + '</span></div>' +
        '<div class="pm-detail-row"><span class="pm-detail-label">Port</span><span class="pm-detail-value">' + esc(String(port)) + '</span></div>' +
        '<div class="pm-detail-row"><span class="pm-detail-label">State</span><span class="pm-detail-value">' + esc(info.state || 'open') + '</span></div>' +
        '<div class="pm-detail-row"><span class="pm-detail-label">Service</span><span class="pm-detail-value">' + esc(info.service || 'unknown') + '</span></div>' +
        '<div class="pm-detail-row"><span class="pm-detail-label">Version</span><span class="pm-detail-value">' + esc(info.version || '—') + '</span></div>' +
        '<div class="pm-detail-row"><span class="pm-detail-label">Category</span><span class="pm-detail-value">' + esc(sc) + '</span></div>' +
      '</div>';
    detailOverlay.classList.add('pm-detail-show');
  }
  function closeDetail() {
    if (detailOverlay) detailOverlay.classList.remove('pm-detail-show');
  }

  /* ── parsers ────────────────────────────────────────────────────── */

  /**
   * Parse Nmap-style output from a tool_result string.
   * Handles both normal and grepable output.
   */
  function parseNmapOutput(text, fallbackHost) {
    if (!text || typeof text !== 'string') return;

    // try to find "Nmap scan report for <host>"
    var hostMatch = text.match(/Nmap scan report for\s+([^\s(]+)/g) || [];
    var currentHost = fallbackHost || '0.0.0.0';

    var lines = text.split('\n');
    for (var i = 0; i < lines.length; i++) {
      var line = lines[i].trim();

      // host header
      var hm = line.match(/^Nmap scan report for\s+(\S+)/);
      if (hm) { currentHost = hm[1]; continue; }

      // port line:  22/tcp  open  ssh  OpenSSH 8.9p1
      var pm = line.match(/^(\d{1,5})\/(tcp|udp)\s+(open|closed|filtered|open\|filtered)\s+(\S+)(?:\s+(.+))?/);
      if (pm) {
        api.addPort(currentHost, Number(pm[1]), pm[4], pm[3], pm[5] || '');
        continue;
      }

      // grepable format: Host: 10.0.0.1 () Ports: 22/open/tcp//ssh///, 80/open/tcp//http///
      var gm = line.match(/^Host:\s+(\S+)\s+.*\s+Ports:\s+(.*)/);
      if (gm) {
        currentHost = gm[1];
        var portEntries = gm[2].split(',');
        portEntries.forEach(function (entry) {
          var parts = entry.trim().split('/');
          if (parts.length >= 5) {
            var prt = Number(parts[0]);
            var state = parts[1];
            var svc = parts[4] || '';
            var ver = parts[6] || '';
            api.addPort(currentHost, prt, svc, state, ver);
          }
        });
      }
    }
  }

  /**
   * Parse masscan / generic JSON port results.
   */
  function parseJsonPorts(text) {
    try {
      var data = JSON.parse(text);
      if (Array.isArray(data)) {
        data.forEach(function (entry) {
          var ip = entry.ip || entry.host || entry.address || '';
          var ports = entry.ports || entry.port || [];
          if (!Array.isArray(ports)) ports = [ports];
          ports.forEach(function (p) {
            if (typeof p === 'object') {
              api.addPort(ip, Number(p.port || p.portid), p.service || p.name || '', p.state || 'open', p.version || '');
            } else if (typeof p === 'number') {
              api.addPort(ip, p, '', 'open', '');
            }
          });
        });
        return true;
      }
    } catch (e) { /* not JSON */ }
    return false;
  }

  /**
   * Detect ports mentioned in AI response text.
   * Looks for patterns like "port 22", "80/tcp", "10.0.0.1:8080"
   */
  function parseResponseText(text, fallbackHost) {
    if (!text || typeof text !== 'string') return;
    var host = fallbackHost || '';

    // ip:port pattern
    var ipPort = /(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3}):(\d{1,5})/g;
    var m;
    while ((m = ipPort.exec(text)) !== null) {
      api.addPort(m[1], Number(m[2]), '', 'open', '');
    }

    // "port 22 (ssh)" or "port 22/tcp"
    var portRef = /port\s+(\d{1,5})(?:\/(tcp|udp))?(?:\s*\(([^)]+)\))?/gi;
    while ((m = portRef.exec(text)) !== null) {
      if (host) api.addPort(host, Number(m[1]), m[3] || '', 'open', '');
    }
  }

  /* ── utility ────────────────────────────────────────────────────── */
  function esc(s) {
    var d = document.createElement('div');
    d.textContent = s;
    return d.innerHTML;
  }

  /* ── public API ─────────────────────────────────────────────────── */
  var api = {
    show: function () {
      ensureDOM();
      panelEl.classList.add('pm-visible');
      panelEl.classList.remove('pm-collapsed');
      collapsed = false;
      rebuildGrid();
    },

    hide: function () {
      if (panelEl) panelEl.classList.remove('pm-visible');
    },

    toggle: function () {
      if (!panelEl || !panelEl.classList.contains('pm-visible')) {
        api.show();
      } else {
        api.hide();
      }
    },

    isVisible: function () {
      return panelEl && panelEl.classList.contains('pm-visible');
    },

    addHost: function (ip) {
      if (!ip) return;
      ip = ip.trim();
      if (!store.hosts.has(ip)) {
        store.hosts.set(ip, new Map());
        if (panelEl && panelEl.classList.contains('pm-visible')) rebuildGrid();
      }
    },

    addPort: function (ip, port, service, state, version) {
      if (!ip || !port) return;
      ip = ip.trim();
      port = Number(port);
      if (isNaN(port) || port < 1 || port > 65535) return;
      state = (state || 'open').toLowerCase().trim();
      service = (service || '').trim();
      version = (version || '').trim();

      if (!store.hosts.has(ip)) {
        store.hosts.set(ip, new Map());
      }

      // track custom ports
      if (!ALL_KNOWN_PORTS.has(port)) {
        store.customPorts.add(port);
      }

      var existing = store.hosts.get(ip).get(port);
      // update if new or more info
      if (!existing || service || version) {
        store.hosts.get(ip).set(port, {
          service: service || (existing && existing.service) || '',
          version: version || (existing && existing.version) || '',
          state: state || (existing && existing.state) || 'open',
        });
      }

      // auto-show on first port discovery
      ensureDOM();
      if (!panelEl.classList.contains('pm-visible') && store.hosts.size > 0) {
        api.show();
      } else {
        rebuildGrid();
      }
    },

    /**
     * Called from the SSE event handler when a tool_result arrives.
     * @param {string} toolName  the tool that produced this result
     * @param {string} result    the raw result text
     * @param {string} [host]    optional fallback host from the conversation
     */
    parseToolResult: function (toolName, result, host) {
      if (!result) return;
      var name = (toolName || '').toLowerCase();

      // skip tools that definitely aren't port scanners
      var scannerHints = ['nmap', 'port', 'scan', 'masscan', 'rustscan', 'netcat',
                          'nc', 'zmap', 'unicorn', 'amap'];
      var isScanTool = scannerHints.some(function (h) { return name.indexOf(h) !== -1; });

      // also check if result contains Nmap-like output even from generic tools
      var hasPortData = /\d{1,5}\/(tcp|udp)\s+(open|closed|filtered)/i.test(result) ||
                        /Nmap scan report/i.test(result) ||
                        /Host:.*Ports:/i.test(result);

      if (!isScanTool && !hasPortData) return;

      // try JSON first
      if (!parseJsonPorts(result)) {
        parseNmapOutput(result, host);
      }
    },

    /**
     * Parse AI response text for port mentions.
     */
    parseResponseText: parseResponseText,

    clear: function () {
      store.hosts.clear();
      store.customPorts.clear();
      if (gridEl) gridEl.innerHTML = '';
      rebuildGrid();
    },

    destroy: function () {
      store.hosts.clear();
      store.customPorts.clear();
      if (panelEl && panelEl.parentNode) panelEl.parentNode.removeChild(panelEl);
      if (tooltipEl && tooltipEl.parentNode) tooltipEl.parentNode.removeChild(tooltipEl);
      if (detailOverlay && detailOverlay.parentNode) detailOverlay.parentNode.removeChild(detailOverlay);
      inserted = false;
      panelEl = null;
      gridEl = null;
    },

    /** Expose store for external inspection / testing. */
    _store: store,
  };

  window.portMatrix = api;
})();
