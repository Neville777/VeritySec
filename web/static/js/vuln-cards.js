/* ============================================================
   Vulnerability Severity Pulse Cards
   Renders rich inline cards for record_vulnerability tool results
   ============================================================ */
(function () {
    'use strict';

    var SEVERITY_ORDER = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    var severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    var totalCount = 0;
    var highestSeverity = 'info';
    var counterElement = null;
    var pendingToolCalls = {};

    function escHtml(str) {
        if (!str) return '';
        var d = document.createElement('div');
        d.textContent = String(str);
        return d.innerHTML;
    }

    function normalizeSeverity(raw) {
        var s = String(raw || 'info').trim().toLowerCase();
        if (SEVERITY_ORDER.hasOwnProperty(s)) return s;
        if (s === 'crit') return 'critical';
        return 'info';
    }

    function normalizeConfidence(raw) {
        var c = String(raw || 'potential').trim().toLowerCase();
        if (['verified', 'confirmed', 'potential'].indexOf(c) !== -1) return c;
        return 'potential';
    }

    function chevronSvg() {
        return '<svg class="vc-expand-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="6 9 12 15 18 9"></polyline></svg>';
    }

    function shieldSvg() {
        return '<svg class="vc-counter-icon" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/></svg>';
    }

    function buildDetailSection(label, text) {
        if (!text) return '';
        return '<div class="vc-detail-section">' +
            '<div class="vc-detail-label">' + escHtml(label) + '</div>' +
            '<div class="vc-detail-text">' + escHtml(text) + '</div>' +
            '</div>';
    }

    function renderCard(data) {
        var severity = normalizeSeverity(data.severity);
        var confidence = normalizeConfidence(data.confidence);
        var title = data.title || 'Untitled Vulnerability';
        var target = data.target || '';
        var description = data.description || '';
        var impact = data.impact || '';
        var evidence = data.evidence || '';
        var reproduction = data.reproduction_steps || data.reproductionSteps || '';
        var recommendation = data.recommendation || '';

        var card = document.createElement('div');
        card.className = 'vc-card vc-card--' + severity + ' vc-card-enter';

        var html = '<div class="vc-header">' +
            '<span class="vc-badge vc-badge--' + severity + '">' + severity.toUpperCase() + '</span>' +
            '<span class="vc-title" title="' + escHtml(title) + '">' + escHtml(title) + '</span>' +
            '<span class="vc-confidence vc-confidence--' + confidence + '">' + confidence + '</span>' +
            chevronSvg() +
            '</div>';

        if (target) {
            html += '<div class="vc-target">' + escHtml(target) + '</div>';
        }

        if (description) {
            html += '<div class="vc-impact-preview">' + escHtml(description) + '</div>';
        }

        html += '<div class="vc-details">';
        html += buildDetailSection('Description', description);
        html += buildDetailSection('Impact', impact);
        html += buildDetailSection('Evidence', evidence);
        html += buildDetailSection('Reproduction Steps', reproduction);
        html += buildDetailSection('Recommendation', recommendation);
        html += '</div>';

        card.innerHTML = html;

        card.addEventListener('click', function (e) {
            e.stopPropagation();
            card.classList.toggle('vc-expanded');
        });

        updateCounts(severity);

        return card;
    }

    function updateCounts(severity) {
        severityCounts[severity] = (severityCounts[severity] || 0) + 1;
        totalCount++;

        for (var s in SEVERITY_ORDER) {
            if (severityCounts[s] > 0) {
                highestSeverity = s;
                break;
            }
        }

        renderCounter();
    }

    function renderCounter() {
        if (!counterElement) {
            var header = document.getElementById('conversation-header');
            if (!header) return;
            var content = header.querySelector('.conversation-header-content');
            if (!content) return;

            counterElement = document.createElement('span');
            counterElement.className = 'vc-findings-counter';
            content.appendChild(counterElement);
        }

        var breakdownHtml = '';
        var severities = ['critical', 'high', 'medium', 'low', 'info'];
        var colors = {
            critical: 'var(--vc-critical)',
            high: 'var(--vc-high)',
            medium: 'var(--vc-medium)',
            low: 'var(--vc-low)',
            info: 'var(--vc-info)'
        };

        for (var i = 0; i < severities.length; i++) {
            var sev = severities[i];
            if (severityCounts[sev] > 0) {
                breakdownHtml += '<span class="vc-counter-dot" style="background:' + colors[sev] + '" title="' + sev + ': ' + severityCounts[sev] + '"></span>';
                breakdownHtml += '<span>' + severityCounts[sev] + '</span>';
            }
        }

        counterElement.innerHTML = shieldSvg() + '<span>' + totalCount + '</span>' +
            '<span class="vc-counter-breakdown">' + breakdownHtml + '</span>';
        counterElement.setAttribute('data-highest', highestSeverity);
        counterElement.title = 'Findings: ' + totalCount +
            ' (C:' + severityCounts.critical +
            ' H:' + severityCounts.high +
            ' M:' + severityCounts.medium +
            ' L:' + severityCounts.low +
            ' I:' + severityCounts.info + ')';
        counterElement.style.display = '';
    }

    function resetCounts() {
        severityCounts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
        totalCount = 0;
        highestSeverity = 'info';
        if (counterElement) {
            counterElement.style.display = 'none';
        }
    }

    function parseToolArgs(data) {
        var args = data.argumentsObj || data.args || data.arguments || {};
        if (typeof args === 'string') {
            try { args = JSON.parse(args); } catch (e) { args = {}; }
        }
        return args;
    }

    function interceptToolCall(data) {
        var toolName = String(data.toolName || '').toLowerCase().replace(/[-_]/g, '');
        if (toolName !== 'recordvulnerability') return;

        var args = parseToolArgs(data);
        var callId = data.toolCallId || data.id || '';
        if (callId) {
            pendingToolCalls[callId] = args;
        }
    }

    function interceptToolResult(data, timelineItem) {
        var toolName = String(data.toolName || '').toLowerCase().replace(/[-_]/g, '');
        if (toolName !== 'recordvulnerability') return false;

        if (data.success === false) return false;

        var callId = data.toolCallId || data.id || '';
        var args = pendingToolCalls[callId] || parseToolArgs(data);
        delete pendingToolCalls[callId];

        if (!args.title && !args.severity) return false;

        var card = renderCard(args);

        if (timelineItem && timelineItem.parentElement) {
            timelineItem.parentElement.insertBefore(card, timelineItem.nextSibling);
        } else {
            var chatMessages = document.getElementById('chat-messages');
            if (chatMessages) {
                var lastMsg = chatMessages.querySelector('.message.assistant:last-child .message-bubble');
                if (lastMsg) {
                    lastMsg.appendChild(card);
                } else {
                    chatMessages.appendChild(card);
                }
            }
        }

        return true;
    }

    function hookStreamEvents() {
        var origAddTimelineItem = window.addTimelineItem;
        if (typeof origAddTimelineItem !== 'function') {
            setTimeout(hookStreamEvents, 500);
            return;
        }

        window.addTimelineItem = function (timeline, type, options) {
            var data = (options && options.data) || {};

            if (type === 'tool_call') {
                interceptToolCall(data);
            }

            var itemId = origAddTimelineItem.apply(this, arguments);

            if (type === 'tool_result') {
                var timelineItem = itemId ? document.getElementById(itemId) : null;
                interceptToolResult(data, timelineItem);
            }

            return itemId;
        };
    }

    function handleConversationSwitch() {
        resetCounts();
        pendingToolCalls = {};
        counterElement = null;
    }

    function init() {
        hookStreamEvents();

        window.addEventListener('conversation-switched', handleConversationSwitch);

        var origLoadConversation = window.loadConversation;
        if (typeof origLoadConversation === 'function') {
            window.loadConversation = function () {
                handleConversationSwitch();
                return origLoadConversation.apply(this, arguments);
            };
        }
    }

    window.vulnCards = {
        renderCard: renderCard,
        getCount: function () { return totalCount; },
        getSeverityCounts: function () { return Object.assign({}, severityCounts); },
        getHighestSeverity: function () { return highestSeverity; },
        reset: resetCounts,
        interceptToolCall: interceptToolCall,
        interceptToolResult: interceptToolResult
    };

    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        init();
    }
})();
