/**
 * Chat Enhancements Integration Glue
 * Hooks SSE events to all visual enhancement modules.
 * Loaded after all enhancement modules, before mobile-ui.js.
 */
(function () {
    'use strict';

    // Wait for DOM and all modules to be ready
    function init() {
        hookSSEEvents();
        hookMessageRendering();
        registerWidgets();
        console.log('[chat-enhancements] All visual modules integrated');
    }

    // --- SSE Event Routing ---
    // Monkey-patch the SSE event dispatcher to route events to visual modules.
    // The chat uses handleStreamEvent(data) in monitor.js for all SSE events.
    function hookSSEEvents() {
        // Try to intercept the stream event handler
        var origHandleStreamEvent = window.handleStreamEvent;
        if (typeof origHandleStreamEvent === 'function') {
            window.handleStreamEvent = function (data) {
                // Call original first
                origHandleStreamEvent.apply(this, arguments);
                // Route to enhancement modules
                routeSSEEvent(data);
            };
        }

        // Also hook into addTimelineItem if not already hooked by individual modules
        // Some modules (tool-sidebar, vuln-cards) already hook this themselves
    }

    function routeSSEEvent(data) {
        if (!data || !data.type) return;

        try {
            // Sound effects
            if (window.soundFx && typeof window.soundFx.handleSSEEvent === 'function') {
                window.soundFx.handleSSEEvent(data.type, data);
            }

            // MITRE heatmap - tool call mapping
            if (window.mitreHeatmap) {
                if (data.type === 'tool_call' && data.toolName) {
                    window.mitreHeatmap.onToolCall(data.toolName);
                }
                if (data.type === 'tool_result' && data.toolName) {
                    window.mitreHeatmap.onToolResult(data.toolName, data.success !== false);
                }
            }

            // Port matrix - parse tool results for port data
            if (window.portMatrix && data.type === 'tool_result') {
                var resultText = data.result || data.text || '';
                if (resultText && typeof window.portMatrix.parseToolResult === 'function') {
                    window.portMatrix.parseToolResult(
                        data.toolName || '',
                        resultText,
                        extractHost(data)
                    );
                }
            }

            // GeoIP map - scan tool results and responses for IPs
            if (window.geoipMap) {
                if (data.type === 'tool_result') {
                    var text = data.result || data.text || '';
                    if (text && typeof window.geoipMap.scanText === 'function') {
                        window.geoipMap.scanText(text);
                    }
                }
                if (data.type === 'response' || data.type === 'response_delta') {
                    var respText = data.text || data.content || '';
                    if (respText && typeof window.geoipMap.scanText === 'function') {
                        window.geoipMap.scanText(respText);
                    }
                }
            }

            // Connection lines - connect tool calls to sidebar cards
            if (window.connectionLines && window.toolSidebar) {
                if (data.type === 'tool_call' && data.toolCallId) {
                    // Defer slightly to let DOM render
                    setTimeout(function () {
                        connectToolToSidebar(data.toolCallId);
                    }, 100);
                }
                if (data.type === 'tool_result' && data.toolCallId) {
                    var status = data.success === false ? 'fail' : 'success';
                    window.connectionLines.updateStatus('conn-' + data.toolCallId, status);
                }
            }

            // 3D Attack Graph - parse tool results for hosts/services/vulns
            if (window.attackGraph3D && window.attackGraph3D.isVisible()) {
                if (data.type === 'tool_result') {
                    var agText = data.result || data.text || '';
                    if (agText) {
                        window.attackGraph3D.parseToolResult(
                            data.toolName || '',
                            agText,
                            extractHost(data)
                        );
                    }
                }
                if (data.type === 'response' || data.type === 'response_delta') {
                    var agResp = data.text || data.content || '';
                    if (agResp) {
                        window.attackGraph3D.parseResponseText(agResp);
                    }
                }
            }

            // Widget system - dispatch events to subscribed widgets
            if (window.widgetSystem && typeof window.widgetSystem.dispatch === 'function') {
                window.widgetSystem.dispatch(data.type, data);
            }

        } catch (e) {
            console.warn('[chat-enhancements] Error routing SSE event:', e);
        }
    }

    // --- Message Rendering Hooks ---
    function hookMessageRendering() {
        // Hook addMessage to scan AI responses for IPs
        var origAddMessage = window.addMessage;
        if (typeof origAddMessage === 'function') {
            window.addMessage = function () {
                var result = origAddMessage.apply(this, arguments);
                try {
                    var content = arguments[0];
                    var role = arguments[1];
                    if (role === 'assistant' && content && window.geoipMap) {
                        window.geoipMap.scanText(typeof content === 'string' ? content : '');
                    }
                    if (role === 'assistant' && content && window.portMatrix) {
                        window.portMatrix.parseResponseText(
                            typeof content === 'string' ? content : '', ''
                        );
                    }
                } catch (e) {
                    // Don't break message rendering
                }
                return result;
            };
        }
    }

    // --- Widget Registration ---
    function registerWidgets() {
        if (!window.widgetSystem) return;

        // GeoIP Map widget removed

        // Register Port Matrix as a widget
        if (window.portMatrix) {
            window.widgetSystem.register({
                id: 'port-matrix',
                title: 'Port Matrix',
                icon: '\u{1F4CA}',
                minSize: { width: 400, height: 200 },
                render: function (container) {
                    window.portMatrix.show();
                },
                destroy: function () {
                    window.portMatrix.hide();
                }
            });
        }

        // Register 3D Attack Graph as a widget
        if (window.attackGraph3D) {
            window.widgetSystem.register({
                id: 'attack-graph-3d',
                title: '3D Attack Graph',
                icon: '\u{1F578}',
                minSize: { width: 400, height: 300 },
                render: function (container) {
                    window.attackGraph3D.show();
                },
                destroy: function () {
                    window.attackGraph3D.hide();
                }
            });
        }

        // Register MITRE Heatmap as a widget
        if (window.mitreHeatmap) {
            window.widgetSystem.register({
                id: 'mitre-heatmap',
                title: 'MITRE ATT&CK',
                icon: '\u{1F6E1}',
                minSize: { width: 500, height: 300 },
                render: function (container) {
                    window.mitreHeatmap.show();
                },
                destroy: function () {
                    window.mitreHeatmap.hide();
                }
            });
        }
    }

    // --- Helpers ---
    function extractHost(data) {
        // Try to find a host/target from tool arguments
        if (data.argumentsObj) {
            return data.argumentsObj.target ||
                data.argumentsObj.host ||
                data.argumentsObj.ip ||
                data.argumentsObj.url ||
                '';
        }
        return '';
    }

    function connectToolToSidebar(toolCallId) {
        // Find the source message (last assistant message in chat)
        var messages = document.querySelectorAll('#chat-messages .message.assistant');
        var sourceEl = messages.length > 0 ? messages[messages.length - 1] : null;

        // Find the target tool card in sidebar
        var targetEl = document.querySelector(
            '[data-tool-call-id="' + toolCallId + '"]'
        ) || document.querySelector(
            '#tool-sidebar .tool-card:last-child'
        );

        if (sourceEl && targetEl && window.connectionLines) {
            window.connectionLines.connect(sourceEl, targetEl, 'running');
        }
    }

    // --- Initialize ---
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', init);
    } else {
        // Slight delay to ensure all other modules have initialized
        setTimeout(init, 100);
    }
})();
