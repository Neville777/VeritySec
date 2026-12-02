/**
 * MITRE ATT&CK Heatmap Widget
 * Real-time progress visualization for the chat interface.
 *
 * API: window.mitreHeatmap.show() / .hide() / .toggle()
 *      .highlightTechnique(id, state)  — state: "in-progress"|"attempted"|"confirmed"|"failed"
 *      .highlightTactic(tactic, state) — lights the first untested cell in that tactic
 *      .getCoverage()                  — { total, tested, pct, byTactic: { [name]: {total,tested,pct} } }
 *      .onToolCall(toolName)           — auto-maps common tools to tactics
 *      .reset()                        — clears all highlights
 */
(function () {
    'use strict';

    // ── Tactic display order ──
    const TACTIC_ORDER = [
        'Reconnaissance',
        'Initial Access',
        'Execution',
        'Persistence',
        'Privilege Escalation',
        'Credential Access',
        'Discovery',
        'Lateral Movement',
        'Collection',
        'Command and Control',
        'Exfiltration',
        'Impact'
    ];

    // ── Tool → Tactic auto-mapping ──
    const TOOL_TACTIC_MAP = {
        'nmap': 'Reconnaissance',
        'masscan': 'Reconnaissance',
        'subfinder': 'Reconnaissance',
        'amass': 'Reconnaissance',
        'gobuster': 'Reconnaissance',
        'feroxbuster': 'Reconnaissance',
        'ffuf': 'Reconnaissance',
        'dirsearch': 'Reconnaissance',
        'whatweb': 'Reconnaissance',
        'wappalyzer': 'Reconnaissance',
        'nuclei': 'Initial Access',
        'sqlmap': 'Initial Access',
        'nikto': 'Initial Access',
        'wpscan': 'Initial Access',
        'hydra': 'Credential Access',
        'medusa': 'Credential Access',
        'hashcat': 'Credential Access',
        'john': 'Credential Access',
        'john_the_ripper': 'Credential Access',
        'mimikatz': 'Credential Access',
        'responder': 'Credential Access',
        'crackmapexec': 'Lateral Movement',
        'netexec': 'Lateral Movement',
        'evil-winrm': 'Lateral Movement',
        'psexec': 'Lateral Movement',
        'wmiexec': 'Lateral Movement',
        'chisel': 'Lateral Movement',
        'ligolo': 'Lateral Movement',
        'metasploit': 'Execution',
        'msfvenom': 'Execution',
        'msfconsole': 'Execution',
        'linpeas': 'Privilege Escalation',
        'winpeas': 'Privilege Escalation',
        'linenum': 'Privilege Escalation',
        'bloodhound': 'Discovery',
        'sharphound': 'Discovery',
        'enum4linux': 'Discovery',
        'web_search': 'Reconnaissance',
        'shodan': 'Reconnaissance',
        'fofa': 'Reconnaissance',
        'censys': 'Reconnaissance',
    };

    const STATE_PRIORITY = { 'untested': 0, 'in-progress': 1, 'attempted': 2, 'failed': 3, 'confirmed': 4 };

    let techniques = [];       // [{id, tactic, name, description, url}]
    let tacticMap = {};         // { tactic: [technique, ...] }
    let cellStates = {};        // { techniqueId: state }
    let fetched = false;
    let panelEl = null;
    let tooltipEl = null;
    let isOpen = false;
    let isExpanded = false;

    // ── Fetch techniques from backend ──
    async function fetchTechniques() {
        if (fetched) return;
        try {
            const resp = await fetch('/api/mitre-attack/techniques');
            if (!resp.ok) throw new Error('HTTP ' + resp.status);
            const data = await resp.json();
            techniques = data.techniques || [];
            tacticMap = {};
            techniques.forEach(t => {
                if (!tacticMap[t.tactic]) tacticMap[t.tactic] = [];
                tacticMap[t.tactic].push(t);
                if (!cellStates[t.id]) cellStates[t.id] = 'untested';
            });
            fetched = true;
        } catch (e) {
            console.warn('[MITRE Heatmap] Failed to fetch techniques:', e);
            seedFallback();
            fetched = true;
        }
    }

    function seedFallback() {
        const fallback = [
            { id: 'T1595', tactic: 'Reconnaissance', name: 'Active Scanning' },
            { id: 'T1190', tactic: 'Initial Access', name: 'Exploit Public-Facing Application' },
            { id: 'T1059', tactic: 'Execution', name: 'Command and Scripting Interpreter' },
            { id: 'T1547', tactic: 'Persistence', name: 'Boot or Logon Autostart Execution' },
            { id: 'T1548', tactic: 'Privilege Escalation', name: 'Abuse Elevation Control Mechanism' },
            { id: 'T1110', tactic: 'Credential Access', name: 'Brute Force' },
            { id: 'T1046', tactic: 'Discovery', name: 'Network Service Discovery' },
            { id: 'T1021', tactic: 'Lateral Movement', name: 'Remote Services' },
            { id: 'T1005', tactic: 'Collection', name: 'Data from Local System' },
            { id: 'T1071', tactic: 'Command and Control', name: 'Application Layer Protocol' },
            { id: 'T1041', tactic: 'Exfiltration', name: 'Exfiltration Over C2 Channel' },
            { id: 'T1486', tactic: 'Impact', name: 'Data Encrypted for Impact' },
        ];
        techniques = fallback;
        tacticMap = {};
        fallback.forEach(t => {
            if (!tacticMap[t.tactic]) tacticMap[t.tactic] = [];
            tacticMap[t.tactic].push(t);
            cellStates[t.id] = 'untested';
        });
    }

    // ── Build DOM ──
    function createPanel() {
        if (panelEl) return;

        panelEl = document.createElement('div');
        panelEl.className = 'mitre-heatmap-panel';
        panelEl.innerHTML = `
            <div class="mitre-heatmap-header">
                <div class="mitre-heatmap-title">
                    <svg class="mitre-heatmap-title-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M12 2L2 7l10 5 10-5-10-5z"/>
                        <path d="M2 17l10 5 10-5"/>
                        <path d="M2 12l10 5 10-5"/>
                    </svg>
                    MITRE ATT&CK Coverage
                </div>
                <div class="mitre-heatmap-coverage">
                    <span class="mitre-heatmap-coverage-text">0 / 0</span>
                    <div class="mitre-heatmap-coverage-bar">
                        <div class="mitre-heatmap-coverage-fill" style="width:0%"></div>
                    </div>
                    <span class="mitre-heatmap-coverage-pct">0%</span>
                </div>
                <div class="mitre-heatmap-controls">
                    <button class="mitre-heatmap-btn mitre-expand-btn" title="Expand/Compact">⤢</button>
                    <button class="mitre-heatmap-btn mitre-close-btn" title="Close">✕</button>
                </div>
            </div>
            <div class="mitre-heatmap-body">
                <div class="mitre-heatmap-loading">Loading techniques…</div>
            </div>
        `;

        document.body.appendChild(panelEl);

        panelEl.querySelector('.mitre-close-btn').addEventListener('click', hide);
        panelEl.querySelector('.mitre-expand-btn').addEventListener('click', toggleExpand);

        tooltipEl = document.createElement('div');
        tooltipEl.className = 'mitre-tooltip';
        document.body.appendChild(tooltipEl);
    }

    function renderMatrix() {
        const body = panelEl.querySelector('.mitre-heatmap-body');
        const orderedTactics = TACTIC_ORDER.filter(t => tacticMap[t] && tacticMap[t].length > 0);
        const maxRows = Math.max(...orderedTactics.map(t => tacticMap[t].length));

        const grid = document.createElement('div');
        grid.className = 'mitre-matrix';
        grid.style.gridTemplateColumns = `repeat(${orderedTactics.length}, minmax(60px, 1fr))`;
        grid.style.gridTemplateRows = `auto repeat(${maxRows}, 1fr)`;

        orderedTactics.forEach((tactic, colIdx) => {
            const techs = tacticMap[tactic];
            const testedCount = techs.filter(t => cellStates[t.id] && cellStates[t.id] !== 'untested').length;
            const pct = techs.length ? Math.round((testedCount / techs.length) * 100) : 0;

            const header = document.createElement('div');
            header.className = 'mitre-tactic-header';
            header.style.gridColumn = colIdx + 1;
            header.style.gridRow = 1;
            header.innerHTML = `
                <span class="mitre-tactic-label">${tactic}</span>
                <span class="mitre-tactic-pct">${pct}%</span>
            `;
            grid.appendChild(header);

            techs.forEach((tech, rowIdx) => {
                const cell = document.createElement('div');
                cell.className = 'mitre-cell';
                cell.dataset.id = tech.id;
                cell.dataset.state = cellStates[tech.id] || 'untested';
                cell.style.gridColumn = colIdx + 1;
                cell.style.gridRow = rowIdx + 2;
                cell.innerHTML = `<span class="mitre-cell-label">${tech.id} ${tech.name}</span>`;
                cell.addEventListener('mouseenter', (e) => showTooltip(e, tech));
                cell.addEventListener('mousemove', moveTooltip);
                cell.addEventListener('mouseleave', hideTooltip);
                grid.appendChild(cell);
            });
        });

        body.innerHTML = '';
        body.appendChild(grid);
        updateCoverage();
    }

    // ── Tooltip ──
    function showTooltip(e, tech) {
        const state = cellStates[tech.id] || 'untested';
        const stateLabel = state.charAt(0).toUpperCase() + state.slice(1).replace('-', ' ');
        tooltipEl.innerHTML = `
            <div class="mitre-tooltip-id">${tech.id}</div>
            <div class="mitre-tooltip-name">${tech.name}</div>
            <div class="mitre-tooltip-tactic">${tech.tactic}</div>
            <span class="mitre-tooltip-state" data-state="${state}">${stateLabel}</span>
        `;
        tooltipEl.classList.add('visible');
        moveTooltip(e);
    }

    function moveTooltip(e) {
        const pad = 12;
        let x = e.clientX + pad;
        let y = e.clientY - pad - 60;
        const rect = tooltipEl.getBoundingClientRect();
        if (x + rect.width > window.innerWidth) x = e.clientX - rect.width - pad;
        if (y < 0) y = e.clientY + pad;
        tooltipEl.style.left = x + 'px';
        tooltipEl.style.top = y + 'px';
    }

    function hideTooltip() {
        tooltipEl.classList.remove('visible');
    }

    // ── Coverage stats ──
    function updateCoverage() {
        if (!panelEl) return;
        const total = techniques.length;
        const tested = techniques.filter(t => cellStates[t.id] && cellStates[t.id] !== 'untested').length;
        const pct = total ? Math.round((tested / total) * 100) : 0;

        const textEl = panelEl.querySelector('.mitre-heatmap-coverage-text');
        const fillEl = panelEl.querySelector('.mitre-heatmap-coverage-fill');
        const pctEl = panelEl.querySelector('.mitre-heatmap-coverage-pct');
        if (textEl) textEl.textContent = `${tested} / ${total}`;
        if (fillEl) fillEl.style.width = pct + '%';
        if (pctEl) pctEl.textContent = pct + '%';

        // Update per-tactic percentages
        const headers = panelEl.querySelectorAll('.mitre-tactic-header');
        headers.forEach(h => {
            const label = h.querySelector('.mitre-tactic-label');
            const pctSpan = h.querySelector('.mitre-tactic-pct');
            if (!label || !pctSpan) return;
            const tactic = label.textContent;
            const techs = tacticMap[tactic] || [];
            const tTested = techs.filter(t => cellStates[t.id] && cellStates[t.id] !== 'untested').length;
            const tPct = techs.length ? Math.round((tTested / techs.length) * 100) : 0;
            pctSpan.textContent = tPct + '%';
        });
    }

    // ── Public: highlight a specific technique ──
    function highlightTechnique(techId, state) {
        if (!cellStates.hasOwnProperty(techId)) return;
        const current = cellStates[techId];
        if ((STATE_PRIORITY[state] || 0) < (STATE_PRIORITY[current] || 0)) return;
        cellStates[techId] = state;
        const cell = panelEl ? panelEl.querySelector(`.mitre-cell[data-id="${techId}"]`) : null;
        if (cell) {
            cell.dataset.state = state;
            cell.style.transition = 'none';
            cell.offsetHeight; // force reflow
            cell.style.transition = '';
        }
        updateCoverage();
    }

    // ── Public: highlight a tactic (first untested cell) ──
    function highlightTactic(tactic, state) {
        const techs = tacticMap[tactic];
        if (!techs) return;
        state = state || 'in-progress';
        const untested = techs.find(t => !cellStates[t.id] || cellStates[t.id] === 'untested');
        if (untested) {
            highlightTechnique(untested.id, state);
        }
    }

    // ── Public: tool call mapping ──
    function onToolCall(toolName) {
        if (!toolName) return;
        const normalized = toolName.toLowerCase().replace(/[\s_-]+/g, '_');
        for (const [pattern, tactic] of Object.entries(TOOL_TACTIC_MAP)) {
            if (normalized.includes(pattern)) {
                highlightTactic(tactic, 'in-progress');
                return;
            }
        }
    }

    // ── Public: tool result mapping ──
    function onToolResult(toolName, success) {
        if (!toolName) return;
        const normalized = toolName.toLowerCase().replace(/[\s_-]+/g, '_');
        for (const [pattern, tactic] of Object.entries(TOOL_TACTIC_MAP)) {
            if (normalized.includes(pattern)) {
                const techs = tacticMap[tactic];
                if (!techs) return;
                const inProgress = techs.find(t => cellStates[t.id] === 'in-progress');
                if (inProgress) {
                    highlightTechnique(inProgress.id, success ? 'attempted' : 'failed');
                }
                return;
            }
        }
    }

    // ── Public: when a vulnerability is recorded with MITRE mapping ──
    function onVulnerabilityMapped(techniqueId) {
        highlightTechnique(techniqueId, 'confirmed');
    }

    // ── Public: get coverage stats ──
    function getCoverage() {
        const total = techniques.length;
        const tested = techniques.filter(t => cellStates[t.id] && cellStates[t.id] !== 'untested').length;
        const byTactic = {};
        TACTIC_ORDER.forEach(tactic => {
            const techs = tacticMap[tactic] || [];
            const tTested = techs.filter(t => cellStates[t.id] && cellStates[t.id] !== 'untested').length;
            byTactic[tactic] = {
                total: techs.length,
                tested: tTested,
                pct: techs.length ? Math.round((tTested / techs.length) * 100) : 0
            };
        });
        return { total, tested, pct: total ? Math.round((tested / total) * 100) : 0, byTactic };
    }

    // ── Show / Hide / Toggle ──
    async function show() {
        createPanel();
        if (!fetched) {
            panelEl.classList.add('open');
            isOpen = true;
            await fetchTechniques();
            renderMatrix();
        } else {
            panelEl.classList.add('open');
            isOpen = true;
        }
    }

    function hide() {
        if (panelEl) panelEl.classList.remove('open');
        isOpen = false;
        const btn = document.querySelector('.mitre-toggle-btn');
        if (btn) btn.classList.remove('active');
    }

    function toggle() {
        if (isOpen) hide(); else show();
        const btn = document.querySelector('.mitre-toggle-btn');
        if (btn) btn.classList.toggle('active', isOpen);
    }

    function toggleExpand() {
        if (!panelEl) return;
        isExpanded = !isExpanded;
        panelEl.classList.toggle('expanded', isExpanded);
        const btn = panelEl.querySelector('.mitre-expand-btn');
        if (btn) btn.textContent = isExpanded ? '⤡' : '⤢';
    }

    function reset() {
        Object.keys(cellStates).forEach(id => { cellStates[id] = 'untested'; });
        if (panelEl) {
            panelEl.querySelectorAll('.mitre-cell').forEach(c => { c.dataset.state = 'untested'; });
        }
        updateCoverage();
    }

    // ── Create toggle button for chat header ──
    function createToggleButton() {
        const btn = document.createElement('button');
        btn.className = 'mitre-toggle-btn';
        btn.title = 'MITRE ATT&CK Coverage';
        btn.innerHTML = `
            <svg viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                <path d="M12 2L2 7l10 5 10-5-10-5z"/>
                <path d="M2 17l10 5 10-5"/>
                <path d="M2 12l10 5 10-5"/>
            </svg>
            ATT&CK
        `;
        btn.addEventListener('click', toggle);
        return btn;
    }

    // ── Auto-inject toggle into chat header ──
    function injectToggle() {
        const chatHeader = document.querySelector('.chat-header-actions, .chat-header .actions, .chat-controls');
        if (chatHeader && !chatHeader.querySelector('.mitre-toggle-btn')) {
            chatHeader.prepend(createToggleButton());
        }
    }

    // ── Init ──
    function init() {
        injectToggle();
        if (document.readyState === 'loading') {
            document.addEventListener('DOMContentLoaded', injectToggle);
        }
    }

    // ── Expose global API ──
    window.mitreHeatmap = {
        show,
        hide,
        toggle,
        highlightTechnique,
        highlightTactic,
        onToolCall,
        onToolResult,
        onVulnerabilityMapped,
        getCoverage,
        reset,
        createToggleButton,
        init
    };

    init();
})();
