/* Inline MITRE ATT&CK coverage card (rich mode). Maps completed tools to techniques. */
(function () {
    'use strict';
    if (window.inlineMitreHeatmap) return;

    var TACTICS = ['Recon', 'Initial Access', 'Execution', 'Persistence', 'Priv Esc', 'Defense Evasion', 'Cred Access', 'Discovery', 'Lateral Mvmt', 'Collection', 'C2', 'Exfil', 'Impact'];
    // [id, name, tacticIndex]
    var TECHS = [
        ['T1595', 'Active Scanning', 0], ['T1592', 'Gather Victim Host Info', 0], ['T1590', 'Gather Victim Network Info', 0], ['T1593', 'Search Open Websites', 0], ['T1596', 'Search Open Technical DBs', 0],
        ['T1190', 'Exploit Public-Facing App', 1], ['T1133', 'External Remote Services', 1], ['T1078', 'Valid Accounts', 1], ['T1566', 'Phishing', 1],
        ['T1059', 'Command & Scripting Interp.', 2], ['T1203', 'Exploitation for Client Exec', 2], ['T1047', 'WMI', 2], ['T1053', 'Scheduled Task/Job', 2],
        ['T1136', 'Create Account', 3], ['T1505', 'Server Software Component', 3], ['T1547', 'Boot/Logon Autostart', 3],
        ['T1068', 'Exploitation for Priv Esc', 4], ['T1548', 'Abuse Elevation Control', 4], ['T1055', 'Process Injection', 4],
        ['T1027', 'Obfuscated Files', 5], ['T1070', 'Indicator Removal', 5], ['T1562', 'Impair Defenses', 5],
        ['T1110', 'Brute Force', 6], ['T1003', 'OS Credential Dumping', 6], ['T1557', 'Adversary-in-the-Middle', 6], ['T1552', 'Unsecured Credentials', 6], ['T1558', 'Steal/Forge Kerberos', 6],
        ['T1046', 'Network Service Discovery', 7], ['T1018', 'Remote System Discovery', 7], ['T1087', 'Account Discovery', 7], ['T1135', 'Network Share Discovery', 7], ['T1082', 'System Info Discovery', 7], ['T1083', 'File & Directory Discovery', 7],
        ['T1021', 'Remote Services', 8], ['T1550', 'Use Alternate Auth Material', 8], ['T1210', 'Exploit Remote Services', 8],
        ['T1005', 'Data from Local System', 9], ['T1213', 'Data from Repositories', 9], ['T1119', 'Automated Collection', 9],
        ['T1071', 'Application Layer Protocol', 10], ['T1090', 'Proxy', 10], ['T1572', 'Protocol Tunneling', 10],
        ['T1041', 'Exfil Over C2', 11], ['T1048', 'Exfil Over Alt Protocol', 11],
        ['T1486', 'Data Encrypted for Impact', 12], ['T1499', 'Endpoint DoS', 12], ['T1498', 'Network DoS', 12]
    ];
    var TECH_BY_ID = {};
    TECHS.forEach(function (t) { TECH_BY_ID[t[0]] = t; });

    // Ordered [regex on lowercased tool name, [technique ids]]
    var MAP = [
        [/nmap|port_?scan|masscan|rustscan|zmap|network_?scan/, ['T1046', 'T1595']],
        [/hydra|medusa|brute|patator|ncrack|ssh_?bf/, ['T1110']],
        [/nuclei|nikto|wpscan|vuln(erability)?_?scan|web_?scan|zap|burp|acunetix/, ['T1595', 'T1190']],
        [/whois|dig|dns|nslookup|subfinder|amass|subdomain|dnsenum|fierce/, ['T1590', 'T1596']],
        [/osint|theharvester|shodan|censys|google_?dork|recon-ng|spiderfoot/, ['T1593', 'T1596']],
        [/whatweb|wappalyzer|httpx|fingerprint|banner/, ['T1592']],
        [/gobuster|feroxbuster|ffuf|dirsearch|dirb|directory|crawler|katana|spider/, ['T1083', 'T1595']],
        [/sqlmap|sqli|xss|commix|ssrf|lfi|rfi|xxe|dalfox/, ['T1190']],
        [/metasploit|msfconsole|msfvenom|exploit|searchsploit/, ['T1190', 'T1203']],
        [/smb|enum4linux|smbclient|smbmap/, ['T1135', 'T1087']],
        [/ldap|bloodhound|ldapsearch|rpcclient/, ['T1087', 'T1018']],
        [/kerberoast|asrep|impacket.*(spn|tgs)|kerbrute/, ['T1558']],
        [/mimikatz|secretsdump|credential_?dump|lsass|hashdump|procdump/, ['T1003']],
        [/hashcat|john|crack/, ['T1110']],
        [/responder|mitm|bettercap|ettercap|arpspoof/, ['T1557']],
        [/privilege_?escalation|privesc|linpeas|winpeas|sudo|suid|potato/, ['T1068', 'T1548']],
        [/lateral|psexec|wmiexec|crackmapexec|netexec|evil-?winrm|smbexec|winrm/, ['T1021', 'T1210']],
        [/ssh|rdp|telnet|ftp/, ['T1021', 'T1078']],
        [/pass.*hash|pth|ticket/, ['T1550']],
        [/chisel|ligolo|tunnel|socat|proxychains|sshuttle/, ['T1572', 'T1090']],
        [/reverse_?shell|shell|netcat|\bnc\b|payload|webshell/, ['T1059', 'T1505']],
        [/persist|cron|backdoor|implant|autorun/, ['T1053', 'T1547']],
        [/exfil|download|dump_?db|scp/, ['T1041', 'T1005']],
        [/dos|flood|slowloris|hping/, ['T1499']],
        [/ping|arp|netdiscover|hostdiscovery|traceroute/, ['T1018']],
        [/sysinfo|systeminfo|uname|enumerat|enum/, ['T1082']],
        [/git|trufflehog|gitleaks|secret|\.env/, ['T1552', 'T1213']],
        [/curl|http_?request|wget|nc_?http/, ['T1071']]
    ];

    var VULN_RE = /CVE-\d{4}-\d{3,}|vulnerable|injectable|exploit(ed)? (success|worked)|pwned|shell (obtained|opened)|login (found|success)|valid credentials|\[\+\].*(password|cred)|session \d+ opened/i;

    var state = null; // {cid, cells: {tid: {state, hits: []}}}
    var card = null, expanded = false, selected = null, unsubs = [];

    function isRich() { return document.body && document.body.classList.contains('rich-mode'); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function resultText(raw) {
        var d = (raw && raw.data) || {};
        var r = d.result != null ? d.result : d.resultPreview != null ? d.resultPreview : d.error != null ? d.error : raw && raw.message;
        if (r == null) return '';
        if (typeof r === 'string') return r;
        try { return JSON.stringify(r); } catch (e) { return ''; }
    }
    function mapTool(name) {
        var n = String(name || '').toLowerCase();
        for (var i = 0; i < MAP.length; i++) if (MAP[i][0].test(n)) return MAP[i][1];
        return [];
    }
    function reset(cid) {
        state = { cid: cid, cells: {}, tools: 0 };
        selected = null;
        if (card && card.parentNode) card.parentNode.removeChild(card);
        card = null;
    }
    var RANK = { none: 0, partial: 1, tested: 2, vuln: 3 };
    function record(ev, ok) {
        var ids = mapTool(ev.toolName);
        if (!ids.length) return false;
        var txt = resultText(ev.raw).slice(0, 20000);
        var level = !ok ? 'partial' : (VULN_RE.test(txt) ? 'vuln' : 'tested');
        var summary = txt.replace(/\s+/g, ' ').trim().slice(0, 160);
        ids.forEach(function (id) {
            var c = state.cells[id] || (state.cells[id] = { state: 'none', hits: [] });
            if (RANK[level] > RANK[c.state]) c.state = level;
            c.hits.push({ tool: ev.toolName, level: level, summary: summary });
        });
        state.tools++;
        return true;
    }
    function findHost() {
        var tls = document.querySelectorAll('.progress-timeline');
        if (tls.length) return tls[tls.length - 1];
        return document.getElementById('progress-timeline') || document.getElementById('chat-messages');
    }
    function render() {
        if (!isRich() || !state) return;
        var host = findHost();
        if (!host) return;
        if (!card) {
            card = el('div', 'imh-card rich-only');
        }
        if (card.parentNode !== host || host.lastElementChild !== card) host.appendChild(card);
        while (card.firstChild) card.removeChild(card.firstChild);

        var tested = 0, vuln = 0;
        TECHS.forEach(function (t) { var c = state.cells[t[0]]; if (c) { tested++; if (c.state === 'vuln') vuln++; } });

        var head = el('div', 'imh-head');
        head.appendChild(el('span', 'imh-title', 'MITRE Coverage: ' + tested + '/' + TECHS.length + ' techniques tested' + (vuln ? ' (' + vuln + ' vulnerable)' : '')));
        var btn = el('button', 'imh-toggle', expanded ? 'Collapse' : 'Expand');
        btn.type = 'button';
        btn.setAttribute('aria-expanded', expanded ? 'true' : 'false');
        btn.addEventListener('click', function () { expanded = !expanded; render(); });
        head.appendChild(btn);
        card.appendChild(head);

        var grid = el('div', 'imh-grid' + (expanded ? ' imh-expanded' : ''));
        TACTICS.forEach(function (tac, ti) {
            var col = el('div', 'imh-col');
            col.appendChild(el('div', 'imh-tactic', tac));
            TECHS.forEach(function (t) {
                if (t[2] !== ti) return;
                var c = state.cells[t[0]];
                var st = c ? c.state : 'none';
                var cell = el('button', 'imh-cell imh-' + st + (selected === t[0] ? ' imh-sel' : ''));
                cell.type = 'button';
                cell.title = t[0] + ' ' + t[1];
                cell.setAttribute('aria-label', t[0] + ' ' + t[1] + ': ' + (st === 'none' ? 'not tested' : st));
                if (expanded) cell.appendChild(el('span', 'imh-cell-name', t[1]));
                cell.addEventListener('click', function () { selected = selected === t[0] ? null : t[0]; render(); });
                col.appendChild(cell);
            });
            grid.appendChild(col);
        });
        card.appendChild(grid);

        var legend = el('div', 'imh-legend');
        [['tested', 'Tested'], ['partial', 'Partial'], ['vuln', 'Vulnerable'], ['none', 'Not tested']].forEach(function (l) {
            var s = el('span', 'imh-legend-item');
            s.appendChild(el('i', 'imh-swatch imh-' + l[0]));
            s.appendChild(document.createTextNode(l[1]));
            legend.appendChild(s);
        });
        card.appendChild(legend);

        if (selected) {
            var t = TECH_BY_ID[selected], c = state.cells[selected];
            var det = el('div', 'imh-detail');
            det.appendChild(el('div', 'imh-detail-title', t[0] + ' - ' + t[1] + ' (' + TACTICS[t[2]] + ')'));
            if (!c) det.appendChild(el('div', 'imh-detail-line', 'Not tested yet.'));
            else c.hits.forEach(function (h) {
                var line = el('div', 'imh-detail-line');
                line.appendChild(el('span', 'imh-detail-tool', h.tool));
                line.appendChild(el('span', 'imh-badge imh-' + h.level, h.level === 'vuln' ? 'vulnerable' : h.level));
                if (h.summary) line.appendChild(el('span', 'imh-detail-sum', h.summary));
                det.appendChild(line);
            });
            card.appendChild(det);
        }
    }
    function onCompleted(ev) {
        var cid = ev.conversationId || null;
        if (!state || state.cid !== cid) reset(cid);
        if (record(ev, true)) render();
    }
    function onFailed(ev) {
        var cid = ev.conversationId || null;
        if (!state || state.cid !== cid) reset(cid);
        if (record(ev, false)) render();
    }
    function init() {
        if (!window.chatEventBus) return false;
        unsubs.push(chatEventBus.subscribe('tool:completed', onCompleted));
        unsubs.push(chatEventBus.subscribe('tool:failed', onFailed));
        window.addEventListener('veritysec:rich-mode-change', function () {
            if (card && !isRich() && card.parentNode) card.parentNode.removeChild(card);
            else render();
        });
        return true;
    }
    window.inlineMitreHeatmap = { mapTool: mapTool, techniques: TECHS, reset: function () { reset(null); } };
    if (!init()) window.addEventListener('DOMContentLoaded', init, { once: true });
})();
