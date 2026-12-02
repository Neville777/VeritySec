/**
 * Tool Icons — Animated SVG icons for pentesting tools.
 * Pure SVG + CSS animations, no external dependencies.
 *
 * API:
 *   toolIcons.getIcon(toolName, size?)  → HTMLElement (.tool-icon wrapper)
 *   toolIcons.setState(iconEl, state)   → void  (state: 'idle'|'running'|'done'|'failed')
 *   toolIcons.getToolCategory(toolName) → string
 *   toolIcons.CATEGORIES                → { scanning: [...], injection: [...], ... }
 */
(function () {
    'use strict';

    // =====================================================================
    //  Tool → Category mapping
    // =====================================================================
    var CATEGORIES = {
        scanning: [
            'nmap', 'masscan', 'rustscan', 'port_scan', 'zmap',
            'nuclei', 'vuln_scan', 'openvas', 'nessus', 'vulnerability_scan'
        ],
        dir_scan: [
            'ffuf', 'gobuster', 'feroxbuster', 'dirsearch', 'dirb',
            'dir_scan', 'wfuzz', 'directory_scan'
        ],
        injection: [
            'sqlmap', 'sql_injection', 'sqli', 'nosqlmap', 'nosql_injection',
            'commix', 'command_injection', 'cmd_injection', 'tplmap', 'ssti'
        ],
        brute_force: [
            'hydra', 'medusa', 'patator', 'brute_force', 'bruteforce',
            'john', 'hashcat', 'password_attack', 'crackmapexec', 'netexec'
        ],
        web_scan: [
            'nikto', 'web_scan', 'wappalyzer', 'whatweb', 'arjun',
            'burp', 'zap', 'owasp_zap', 'web_spider'
        ],
        http_request: [
            'curl', 'wget', 'http_request', 'httpx', 'web_request',
            'fetch', 'web_search'
        ],
        knowledge: [
            'search_knowledge_base', 'list_knowledge_risk_types',
            'knowledge_retrieval', 'rag_search'
        ],
        vulnerability: [
            'record_vulnerability', 'list_vulnerabilities', 'get_vulnerability',
            'update_vulnerability_status', 'vulnerability'
        ],
        dns: [
            'nslookup', 'dig', 'dns', 'dns_lookup', 'host',
            'subfinder', 'amass', 'subdomain', 'dnsrecon'
        ],
        shell: [
            'exec', 'shell', 'bash', 'cmd', 'powershell', 'terminal',
            'webshell_exec', 'execute_command', 'run_command',
            'tool_exec', 'wait_tool_execution', 'get_tool_execution'
        ],
        auth: [
            'auth_bypass', 'jwt_tool', 'jwt', 'oauth', 'login',
            'authentication', 'session', 'cookie'
        ],
        file_ops: [
            'file_upload', 'file_read', 'file_write', 'read_file', 'ls',
            'list_dir', 'glob', 'grep', 'webshell_file_read',
            'webshell_file_write', 'webshell_file_list'
        ],
        recon: [
            'whois', 'shodan', 'censys', 'fofa', 'zoomeye',
            'recon', 'osint', 'information_gathering', 'asset_discovery',
            'create_asset', 'query_assets', 'get_asset'
        ],
        exploit: [
            'exploit', 'metasploit', 'msfvenom', 'payload',
            'reverse_shell', 'privilege_escalation', 'privesc'
        ],
        project: [
            'upsert_project_fact', 'get_project_fact', 'list_project_facts',
            'search_project_facts', 'deprecate_project_fact', 'restore_project_fact'
        ],
        c2: [
            'c2', 'c2_event', 'c2_file', 'implant', 'beacon',
            'manage_webshell_list'
        ]
    };

    // Build reverse lookup: toolName → category
    var _toolCategoryMap = {};
    Object.keys(CATEGORIES).forEach(function (cat) {
        CATEGORIES[cat].forEach(function (name) {
            _toolCategoryMap[name.toLowerCase()] = cat;
        });
    });

    function getToolCategory(toolName) {
        if (!toolName) return 'default';
        var key = toolName.toLowerCase().replace(/[-\s]/g, '_');
        if (_toolCategoryMap[key]) return _toolCategoryMap[key];
        // Partial match
        var keys = Object.keys(_toolCategoryMap);
        for (var i = 0; i < keys.length; i++) {
            if (key.indexOf(keys[i]) !== -1 || keys[i].indexOf(key) !== -1) {
                return _toolCategoryMap[keys[i]];
            }
        }
        return 'default';
    }

    // =====================================================================
    //  SVG helpers
    // =====================================================================
    var NS = 'http://www.w3.org/2000/svg';

    function svg(size) {
        var el = document.createElementNS(NS, 'svg');
        el.setAttribute('width', size);
        el.setAttribute('height', size);
        el.setAttribute('viewBox', '0 0 24 24');
        el.setAttribute('fill', 'none');
        el.setAttribute('stroke', 'currentColor');
        el.setAttribute('stroke-width', '1.5');
        el.setAttribute('stroke-linecap', 'round');
        el.setAttribute('stroke-linejoin', 'round');
        return el;
    }

    function el(tag, attrs, parent) {
        var e = document.createElementNS(NS, tag);
        if (attrs) {
            Object.keys(attrs).forEach(function (k) {
                if (k === 'className') {
                    e.setAttribute('class', attrs[k]);
                } else {
                    e.setAttribute(k, attrs[k]);
                }
            });
        }
        if (parent) parent.appendChild(e);
        return e;
    }

    // Overlay: checkmark (done)
    function addDoneOverlay(s) {
        var g = el('g', { className: 'ti-overlay-done' }, s);
        el('circle', { cx: '18', cy: '18', r: '5', fill: 'var(--ti-done)', stroke: 'none' }, g);
        el('polyline', { points: '16,18 17.5,19.5 20,17', stroke: '#fff', 'stroke-width': '1.5', fill: 'none' }, g);
    }

    // Overlay: X (failed)
    function addFailOverlay(s) {
        var g = el('g', { className: 'ti-overlay-fail' }, s);
        el('circle', { cx: '18', cy: '18', r: '5', fill: 'var(--ti-fail)', stroke: 'none' }, g);
        el('line', { x1: '16.5', y1: '16.5', x2: '19.5', y2: '19.5', stroke: '#fff', 'stroke-width': '1.5' }, g);
        el('line', { x1: '19.5', y1: '16.5', x2: '16.5', y2: '19.5', stroke: '#fff', 'stroke-width': '1.5' }, g);
    }

    // =====================================================================
    //  Icon builders — each returns an SVG element
    // =====================================================================

    // Radar sweep (nmap / port scan)
    function iconRadar(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        el('circle', { cx: '12', cy: '12', r: '10', 'stroke-width': '1.5' }, g);
        el('circle', { cx: '12', cy: '12', r: '6', 'stroke-width': '1', opacity: '0.5' }, g);
        el('circle', { cx: '12', cy: '12', r: '2', 'stroke-width': '1', opacity: '0.3' }, g);
        el('line', { x1: '12', y1: '12', x2: '12', y2: '2', className: 'ti-anim ti-radar-line', 'stroke-width': '2', stroke: 'var(--ti-primary)' }, g);
        // Blip dots
        el('circle', { cx: '15', cy: '8', r: '1', fill: 'var(--ti-primary)', stroke: 'none', opacity: '0.7' }, g);
        el('circle', { cx: '8', cy: '14', r: '1', fill: 'var(--ti-primary)', stroke: 'none', opacity: '0.5' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Syringe / injection (sqlmap)
    function iconInjection(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Barrel
        el('rect', { x: '9', y: '6', width: '6', height: '12', rx: '1', 'stroke-width': '1.5' }, g);
        // Needle
        el('line', { x1: '12', y1: '18', x2: '12', y2: '22', 'stroke-width': '2', stroke: 'var(--ti-primary)' }, g);
        // Plunger handle
        el('line', { x1: '10', y1: '3', x2: '14', y2: '3', 'stroke-width': '2' }, g);
        // Plunger rod (animated)
        var pg = el('g', { className: 'ti-anim ti-inject-plunger' }, g);
        el('line', { x1: '12', y1: '3', x2: '12', y2: '8', 'stroke-width': '1.5' }, pg);
        el('line', { x1: '10', y1: '8', x2: '14', y2: '8', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, pg);
        // Liquid marks
        el('line', { x1: '10', y1: '11', x2: '14', y2: '11', 'stroke-width': '0.5', opacity: '0.4' }, g);
        el('line', { x1: '10', y1: '14', x2: '14', y2: '14', 'stroke-width': '0.5', opacity: '0.4' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Atom with orbiting electrons (nuclei / vuln scan)
    function iconAtom(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Nucleus
        el('circle', { cx: '12', cy: '12', r: '2.5', fill: 'var(--ti-primary)', stroke: 'none' }, g);
        // Orbits
        el('ellipse', { cx: '12', cy: '12', rx: '9', ry: '4', className: 'ti-anim ti-orbit-1', 'stroke-width': '1', opacity: '0.6' }, g);
        el('ellipse', { cx: '12', cy: '12', rx: '9', ry: '4', className: 'ti-anim ti-orbit-2', 'stroke-width': '1', opacity: '0.6', transform: 'rotate(60 12 12)' }, g);
        el('ellipse', { cx: '12', cy: '12', rx: '9', ry: '4', className: 'ti-anim ti-orbit-3', 'stroke-width': '1', opacity: '0.6', transform: 'rotate(120 12 12)' }, g);
        // Electrons
        el('circle', { cx: '21', cy: '12', r: '1.5', fill: 'var(--ti-secondary)', stroke: 'none', className: 'ti-anim ti-orbit-1' }, g);
        el('circle', { cx: '3', cy: '12', r: '1.5', fill: 'var(--ti-secondary)', stroke: 'none', className: 'ti-anim ti-orbit-2' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Magnifying glass (ffuf / dir scan)
    function iconSearch(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        var sg = el('g', { className: 'ti-anim ti-search-glass' }, g);
        el('circle', { cx: '10', cy: '10', r: '6', 'stroke-width': '1.5' }, sg);
        el('line', { x1: '14.5', y1: '14.5', x2: '20', y2: '20', 'stroke-width': '2' }, sg);
        // Lens highlight
        el('path', { d: 'M7 8 Q8 6, 10 6', 'stroke-width': '1', opacity: '0.4', stroke: 'var(--ti-primary)' }, sg);
        // Folder lines (background, static)
        el('line', { x1: '3', y1: '18', x2: '8', y2: '18', 'stroke-width': '1', opacity: '0.3' }, g);
        el('line', { x1: '3', y1: '20', x2: '10', y2: '20', 'stroke-width': '1', opacity: '0.3' }, g);
        el('line', { x1: '3', y1: '22', x2: '7', y2: '22', 'stroke-width': '1', opacity: '0.2' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Key (hydra / brute force)
    function iconKey(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        var kg = el('g', { className: 'ti-anim ti-key-body' }, g);
        // Key head (circle)
        el('circle', { cx: '8', cy: '8', r: '4', 'stroke-width': '1.5' }, kg);
        el('circle', { cx: '8', cy: '8', r: '1.5', 'stroke-width': '1', opacity: '0.5' }, kg);
        // Key shaft
        el('line', { x1: '11', y1: '11', x2: '20', y2: '20', 'stroke-width': '1.5' }, kg);
        // Key teeth
        el('line', { x1: '17', y1: '17', x2: '19', y2: '15', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, kg);
        el('line', { x1: '15', y1: '15', x2: '17', y2: '13', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, kg);
        // Lock outline
        el('rect', { x: '17', y: '18', width: '6', height: '5', rx: '1', 'stroke-width': '1', opacity: '0.3' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Spider (nikto / web scan)
    function iconSpider(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        var body = el('g', { className: 'ti-anim ti-spider-body' }, g);
        // Body
        el('ellipse', { cx: '12', cy: '10', rx: '4', ry: '3', 'stroke-width': '1.5' }, body);
        el('ellipse', { cx: '12', cy: '14', rx: '3', ry: '2.5', 'stroke-width': '1.5' }, body);
        // Eyes
        el('circle', { cx: '10.5', cy: '9', r: '0.8', fill: 'var(--ti-primary)', stroke: 'none' }, body);
        el('circle', { cx: '13.5', cy: '9', r: '0.8', fill: 'var(--ti-primary)', stroke: 'none' }, body);
        // Legs
        var legs = el('g', { className: 'ti-anim ti-spider-legs', 'stroke-width': '1' }, body);
        // Left legs
        el('path', { d: 'M8 9 Q5 7, 3 5' }, legs);
        el('path', { d: 'M8 11 Q5 11, 2 10' }, legs);
        el('path', { d: 'M9 14 Q6 15, 3 17' }, legs);
        el('path', { d: 'M9 16 Q7 18, 4 20' }, legs);
        // Right legs
        el('path', { d: 'M16 9 Q19 7, 21 5' }, legs);
        el('path', { d: 'M16 11 Q19 11, 22 10' }, legs);
        el('path', { d: 'M15 14 Q18 15, 21 17' }, legs);
        el('path', { d: 'M15 16 Q17 18, 20 20' }, legs);
        // Web thread
        el('line', { x1: '12', y1: '7', x2: '12', y2: '2', 'stroke-width': '0.5', opacity: '0.3', 'stroke-dasharray': '1 1' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Arrow (curl / http request)
    function iconArrow(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Server box
        el('rect', { x: '2', y: '8', width: '6', height: '8', rx: '1', 'stroke-width': '1.5', opacity: '0.5' }, g);
        el('circle', { cx: '5', cy: '11', r: '0.8', fill: 'currentColor', stroke: 'none', opacity: '0.5' }, g);
        el('circle', { cx: '5', cy: '13', r: '0.8', fill: 'currentColor', stroke: 'none', opacity: '0.5' }, g);
        // Target box
        el('rect', { x: '16', y: '8', width: '6', height: '8', rx: '1', 'stroke-width': '1.5', opacity: '0.5' }, g);
        // Arrow
        var ag = el('g', { className: 'ti-anim ti-arrow-head' }, g);
        el('line', { x1: '8', y1: '12', x2: '16', y2: '12', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, ag);
        el('polyline', { points: '14,10 16,12 14,14', 'stroke-width': '1.5', stroke: 'var(--ti-primary)', fill: 'none' }, ag);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Book (knowledge base)
    function iconBook(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Book cover
        el('path', { d: 'M4 4 L4 20 Q4 21, 5 21 L19 21 Q20 21, 20 20 L20 4 Q20 3, 19 3 L5 3 Q4 3, 4 4', 'stroke-width': '1.5' }, g);
        // Spine
        el('line', { x1: '7', y1: '3', x2: '7', y2: '21', 'stroke-width': '1', opacity: '0.5' }, g);
        // Pages (animated)
        el('rect', { x: '9', y: '5', width: '9', height: '14', rx: '0.5', className: 'ti-anim ti-book-page', 'stroke-width': '0.5', fill: 'var(--ti-primary)', opacity: '0.15' }, g);
        // Text lines
        el('line', { x1: '9', y1: '8', x2: '17', y2: '8', 'stroke-width': '0.5', opacity: '0.3' }, g);
        el('line', { x1: '9', y1: '10', x2: '15', y2: '10', 'stroke-width': '0.5', opacity: '0.3' }, g);
        el('line', { x1: '9', y1: '12', x2: '16', y2: '12', 'stroke-width': '0.5', opacity: '0.3' }, g);
        el('line', { x1: '9', y1: '14', x2: '13', y2: '14', 'stroke-width': '0.5', opacity: '0.3' }, g);
        // Magnifier accent
        el('circle', { cx: '18', cy: '7', r: '2.5', 'stroke-width': '1', stroke: 'var(--ti-primary)', opacity: '0.5' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Shield (record vulnerability)
    function iconShield(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        var sg = el('g', { className: 'ti-anim ti-shield' }, g);
        el('path', { d: 'M12 2 L20 6 L20 12 Q20 18, 12 22 Q4 18, 4 12 L4 6 Z', 'stroke-width': '1.5' }, sg);
        // Exclamation
        el('line', { x1: '12', y1: '8', x2: '12', y2: '14', className: 'ti-anim ti-shield-bang', 'stroke-width': '2', stroke: 'var(--ti-primary)' }, sg);
        el('circle', { cx: '12', cy: '17', r: '1', className: 'ti-anim ti-shield-bang', fill: 'var(--ti-primary)', stroke: 'none' }, sg);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Globe (dns / nslookup)
    function iconGlobe(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        el('circle', { cx: '12', cy: '12', r: '9', 'stroke-width': '1.5' }, g);
        // Equator
        el('ellipse', { cx: '12', cy: '12', rx: '9', ry: '3.5', 'stroke-width': '0.8', opacity: '0.5' }, g);
        // Meridians
        el('ellipse', { cx: '12', cy: '12', rx: '3.5', ry: '9', className: 'ti-anim ti-globe-meridian', 'stroke-width': '0.8', opacity: '0.5', 'stroke-dasharray': '3 2' }, g);
        // Ping
        el('circle', { cx: '16', cy: '8', r: '2', className: 'ti-anim ti-ping', fill: 'none', stroke: 'var(--ti-primary)', 'stroke-width': '1.5' }, g);
        el('circle', { cx: '16', cy: '8', r: '1', fill: 'var(--ti-primary)', stroke: 'none' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Gear (default / unknown)
    function iconGear(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        var gg = el('g', { className: 'ti-anim ti-gear' }, g);
        // Gear path (12-tooth simplified)
        el('path', {
            d: 'M12 2 L13.5 4.5 L16 4 L16.5 6.5 L19 7.5 L18 10 L20 12 L18 14 L19 16.5 L16.5 17.5 L16 20 L13.5 19.5 L12 22 L10.5 19.5 L8 20 L7.5 17.5 L5 16.5 L6 14 L4 12 L6 10 L5 7.5 L7.5 6.5 L8 4 L10.5 4.5 Z',
            'stroke-width': '1.2'
        }, gg);
        el('circle', { cx: '12', cy: '12', r: '3', 'stroke-width': '1.2' }, gg);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Terminal (shell / exec)
    function iconTerminal(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Terminal box
        el('rect', { x: '3', y: '4', width: '18', height: '16', rx: '2', 'stroke-width': '1.5' }, g);
        // Title bar
        el('line', { x1: '3', y1: '8', x2: '21', y2: '8', 'stroke-width': '1', opacity: '0.3' }, g);
        el('circle', { cx: '6', cy: '6', r: '0.8', fill: 'var(--vs-danger, #ff4d6a)', stroke: 'none' }, g);
        el('circle', { cx: '8.5', cy: '6', r: '0.8', fill: 'var(--vs-warning, #ffb020)', stroke: 'none' }, g);
        el('circle', { cx: '11', cy: '6', r: '0.8', fill: 'var(--vs-accent, #00e5a0)', stroke: 'none' }, g);
        // Prompt
        el('polyline', { points: '6,12 9,14 6,16', 'stroke-width': '1.5', stroke: 'var(--ti-primary)', fill: 'none' }, g);
        // Cursor
        el('line', { x1: '11', y1: '14', x2: '16', y2: '14', className: 'ti-anim ti-cursor', 'stroke-width': '2', stroke: 'var(--ti-primary)' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Lock pick (auth bypass)
    function iconLockPick(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Lock body
        el('rect', { x: '6', y: '11', width: '12', height: '10', rx: '2', 'stroke-width': '1.5' }, g);
        // Lock shackle
        el('path', { d: 'M9 11 L9 7 Q9 4, 12 4 Q15 4, 15 7 L15 11', 'stroke-width': '1.5', fill: 'none' }, g);
        // Keyhole
        el('circle', { cx: '12', cy: '15', r: '1.5', fill: 'var(--ti-primary)', stroke: 'none' }, g);
        el('line', { x1: '12', y1: '16.5', x2: '12', y2: '18.5', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, g);
        // Pick tool
        var pg = el('g', { className: 'ti-anim ti-pick' }, g);
        el('line', { x1: '12', y1: '15', x2: '20', y2: '21', 'stroke-width': '1', stroke: 'var(--ti-secondary)' }, pg);
        el('circle', { cx: '20', cy: '21', r: '1', fill: 'var(--ti-secondary)', stroke: 'none' }, pg);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // File / folder (file ops)
    function iconFile(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Folder
        el('path', { d: 'M3 6 L3 20 Q3 21, 4 21 L20 21 Q21 21, 21 20 L21 9 Q21 8, 20 8 L12 8 L10 5 Q9.5 4.5, 9 4.5 L4 4.5 Q3 4.5, 3 6', 'stroke-width': '1.5' }, g);
        // Upload arrow
        var ag = el('g', { className: 'ti-anim ti-upload-arrow' }, g);
        el('line', { x1: '12', y1: '17', x2: '12', y2: '12', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, ag);
        el('polyline', { points: '9,14 12,11 15,14', 'stroke-width': '1.5', stroke: 'var(--ti-primary)', fill: 'none' }, ag);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Crosshair (exploit / target)
    function iconCrosshair(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        var cg = el('g', { className: 'ti-anim ti-crosshair' }, g);
        el('circle', { cx: '12', cy: '12', r: '8', 'stroke-width': '1.5' }, cg);
        el('circle', { cx: '12', cy: '12', r: '4', 'stroke-width': '1', opacity: '0.5' }, cg);
        el('circle', { cx: '12', cy: '12', r: '1', fill: 'var(--ti-primary)', stroke: 'none' }, cg);
        // Crosshair lines
        el('line', { x1: '12', y1: '2', x2: '12', y2: '7', 'stroke-width': '1.5' }, cg);
        el('line', { x1: '12', y1: '17', x2: '12', y2: '22', 'stroke-width': '1.5' }, cg);
        el('line', { x1: '2', y1: '12', x2: '7', y2: '12', 'stroke-width': '1.5' }, cg);
        el('line', { x1: '17', y1: '12', x2: '22', y2: '12', 'stroke-width': '1.5' }, cg);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Notepad (project facts)
    function iconNotepad(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        el('rect', { x: '5', y: '3', width: '14', height: '18', rx: '2', 'stroke-width': '1.5' }, g);
        // Lines
        el('line', { x1: '8', y1: '8', x2: '16', y2: '8', 'stroke-width': '1', opacity: '0.5' }, g);
        el('line', { x1: '8', y1: '11', x2: '14', y2: '11', 'stroke-width': '1', opacity: '0.5' }, g);
        el('line', { x1: '8', y1: '14', x2: '16', y2: '14', 'stroke-width': '1', opacity: '0.5' }, g);
        el('line', { x1: '8', y1: '17', x2: '12', y2: '17', 'stroke-width': '1', opacity: '0.5' }, g);
        // Pen
        var pg = el('g', { className: 'ti-anim ti-upload-arrow' }, g);
        el('line', { x1: '17', y1: '15', x2: '21', y2: '11', 'stroke-width': '1.5', stroke: 'var(--ti-primary)' }, pg);
        el('circle', { cx: '21', cy: '11', r: '1', fill: 'var(--ti-primary)', stroke: 'none' }, pg);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Antenna (C2 / implant)
    function iconAntenna(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Tower
        el('line', { x1: '12', y1: '10', x2: '12', y2: '22', 'stroke-width': '2' }, g);
        el('line', { x1: '8', y1: '22', x2: '16', y2: '22', 'stroke-width': '1.5' }, g);
        el('line', { x1: '9', y1: '16', x2: '15', y2: '16', 'stroke-width': '1', opacity: '0.5' }, g);
        // Antenna top
        el('circle', { cx: '12', cy: '8', r: '2', fill: 'var(--ti-primary)', stroke: 'none' }, g);
        // Signal waves
        el('path', { d: 'M7 6 Q7 2, 12 2 Q17 2, 17 6', className: 'ti-anim ti-ping', fill: 'none', stroke: 'var(--ti-primary)', 'stroke-width': '1.5' }, g);
        el('path', { d: 'M9 7 Q9 4, 12 4 Q15 4, 15 7', fill: 'none', stroke: 'var(--ti-primary)', 'stroke-width': '1', opacity: '0.6' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // Binoculars (recon / OSINT)
    function iconBinoculars(size) {
        var s = svg(size);
        var g = el('g', { className: 'ti-main' }, s);
        // Left lens
        el('circle', { cx: '7', cy: '14', r: '5', 'stroke-width': '1.5' }, g);
        el('circle', { cx: '7', cy: '14', r: '2', 'stroke-width': '1', opacity: '0.5' }, g);
        // Right lens
        el('circle', { cx: '17', cy: '14', r: '5', 'stroke-width': '1.5' }, g);
        el('circle', { cx: '17', cy: '14', r: '2', 'stroke-width': '1', opacity: '0.5' }, g);
        // Bridge
        el('path', { d: 'M12 12 Q12 10, 12 9', 'stroke-width': '2' }, g);
        el('line', { x1: '10', y1: '11', x2: '14', y2: '11', 'stroke-width': '1.5' }, g);
        // Lens glare
        el('circle', { cx: '5.5', cy: '12.5', r: '1', fill: 'var(--ti-primary)', stroke: 'none', opacity: '0.3' }, g);
        el('circle', { cx: '15.5', cy: '12.5', r: '1', fill: 'var(--ti-primary)', stroke: 'none', opacity: '0.3' }, g);
        addDoneOverlay(s);
        addFailOverlay(s);
        return s;
    }

    // =====================================================================
    //  Category → icon builder mapping
    // =====================================================================
    var ICON_BUILDERS = {
        scanning: iconRadar,
        dir_scan: iconSearch,
        injection: iconInjection,
        brute_force: iconKey,
        web_scan: iconSpider,
        http_request: iconArrow,
        knowledge: iconBook,
        vulnerability: iconShield,
        dns: iconGlobe,
        shell: iconTerminal,
        auth: iconLockPick,
        file_ops: iconFile,
        recon: iconBinoculars,
        exploit: iconCrosshair,
        project: iconNotepad,
        c2: iconAntenna,
        default: iconGear
    };

    // =====================================================================
    //  Public API
    // =====================================================================

    function getIcon(toolName, size) {
        size = size || 24;
        var category = getToolCategory(toolName);
        var builder = ICON_BUILDERS[category] || ICON_BUILDERS['default'];
        var svgEl = builder(size);

        var wrapper = document.createElement('div');
        wrapper.className = 'tool-icon';
        wrapper.setAttribute('data-state', 'idle');
        wrapper.setAttribute('data-tool', toolName || 'unknown');
        wrapper.setAttribute('data-category', category);
        wrapper.appendChild(svgEl);

        return wrapper;
    }

    function setState(iconEl, state) {
        if (!iconEl) return;
        var validStates = ['idle', 'running', 'done', 'failed'];
        if (validStates.indexOf(state) === -1) state = 'idle';
        iconEl.setAttribute('data-state', state);
    }

    // Convenience: create icon already in a state
    function getIconWithState(toolName, state, size) {
        var icon = getIcon(toolName, size);
        setState(icon, state);
        return icon;
    }

    // Get all available categories
    function getCategories() {
        return Object.keys(CATEGORIES);
    }

    // Check if a tool name is known
    function isKnownTool(toolName) {
        return getToolCategory(toolName) !== 'default';
    }

    // =====================================================================
    //  Expose
    // =====================================================================
    window.toolIcons = {
        getIcon: getIcon,
        getIconWithState: getIconWithState,
        setState: setState,
        getToolCategory: getToolCategory,
        getCategories: getCategories,
        isKnownTool: isKnownTool,
        CATEGORIES: CATEGORIES,
        _ICON_BUILDERS: ICON_BUILDERS
    };
})();
