/**
 * Glitch Text Effect — CyberStrike AI
 *
 * Intercepts the streaming plain-text pipeline to add a "decrypt" reveal
 * effect on each new character. Only active when body.cyber-mode is set.
 *
 * API: window.glitchText.enable() / disable() / setIntensity(level)
 */
(function () {
    'use strict';

    // --- Constants -----------------------------------------------------------
    var GLITCH_CHARS = '█▓░▒╬╠╣│┃┐└┘├┤─┬┴┼αβγδ01';
    var CYCLE_STEPS = 3;
    var CYCLE_INTERVAL_MS = 40;
    var RESOLVE_DELAY_MS = CYCLE_STEPS * CYCLE_INTERVAL_MS; // ~120ms total
    var MAX_ACTIVE_SPANS = 6; // max simultaneous glitch spans to avoid DOM thrashing
    var MATRIX_DURATION_MS = 350;
    var MATRIX_COLS_SCALE = 0.06; // columns per pixel of width
    var FPS_SAMPLE_SIZE = 10;
    var FPS_DISABLE_THRESHOLD = 20; // disable effects below this FPS

    // --- State ---------------------------------------------------------------
    var enabled = false;
    var intensity = 1; // 0 = off, 0.5 = subtle, 1 = full
    var activeSpans = 0;
    var fpsSamples = [];
    var lastFrameTime = 0;
    var fpsCheckId = 0;
    var performanceOk = true;

    // --- Original function references (for monkey-patching) ------------------
    var origApplyStreamPlainTextNow = null;
    var patched = false;

    // --- Utility -------------------------------------------------------------
    function isCyberMode() {
        return document.body.classList.contains('cyber-mode');
    }

    function randomGlyphChar() {
        return GLITCH_CHARS[Math.floor(Math.random() * GLITCH_CHARS.length)];
    }

    function shouldSkipChar(ch) {
        // Skip whitespace, newlines, markdown syntax chars
        return /[\s\n\r\t*_`#\[\](){}|>~\\]/.test(ch);
    }

    // --- FPS monitoring (auto-disable under load) ----------------------------
    function sampleFps(ts) {
        if (!enabled) return;
        if (lastFrameTime > 0) {
            var delta = ts - lastFrameTime;
            if (delta > 0) {
                fpsSamples.push(1000 / delta);
                if (fpsSamples.length > FPS_SAMPLE_SIZE) fpsSamples.shift();
            }
        }
        lastFrameTime = ts;

        if (fpsSamples.length >= FPS_SAMPLE_SIZE) {
            var avg = fpsSamples.reduce(function (s, v) { return s + v; }, 0) / fpsSamples.length;
            performanceOk = avg >= FPS_DISABLE_THRESHOLD;
        }
        fpsCheckId = requestAnimationFrame(sampleFps);
    }

    // --- Glitch character animation ------------------------------------------
    function createGlitchSpan(realChar) {
        if (activeSpans >= MAX_ACTIVE_SPANS || !performanceOk) return null;
        activeSpans++;

        var span = document.createElement('span');
        span.className = 'glitch-char';
        span.textContent = randomGlyphChar();
        span.setAttribute('data-real', realChar);

        var step = 0;
        var iv = setInterval(function () {
            step++;
            if (step >= CYCLE_STEPS) {
                clearInterval(iv);
                span.textContent = realChar;
                span.classList.add('resolved');
                // Clean up: replace span with plain text node after animation
                requestAnimationFrame(function () {
                    if (span.parentNode) {
                        var textNode = document.createTextNode(realChar);
                        span.parentNode.replaceChild(textNode, span);
                        // Merge adjacent text nodes
                        if (textNode.previousSibling && textNode.previousSibling.nodeType === Node.TEXT_NODE) {
                            textNode.previousSibling.appendData(textNode.nodeValue);
                            textNode.parentNode.removeChild(textNode);
                        }
                    }
                    activeSpans--;
                });
            } else {
                span.textContent = randomGlyphChar();
            }
        }, CYCLE_INTERVAL_MS);

        return span;
    }

    // --- Matrix rain effect for code blocks ----------------------------------
    function triggerMatrixRain(preElement) {
        if (!preElement || !performanceOk) return;

        var rect = preElement.getBoundingClientRect();
        if (rect.width < 50 || rect.height < 20) return;

        var overlay = document.createElement('div');
        overlay.className = 'matrix-rain-overlay';

        var canvas = document.createElement('canvas');
        var w = Math.floor(rect.width);
        var h = Math.floor(rect.height);
        canvas.width = w;
        canvas.height = h;
        overlay.appendChild(canvas);
        preElement.appendChild(overlay);

        var ctx = canvas.getContext('2d');
        var cols = Math.max(4, Math.floor(w * MATRIX_COLS_SCALE));
        var fontSize = Math.floor(w / cols);
        var drops = [];
        for (var i = 0; i < cols; i++) {
            drops[i] = Math.random() * -10;
        }

        var startTime = performance.now();
        var matrixChars = '01アイウエオカキクケコサシスセソタチツテトナニヌネノハヒフヘホマミムメモ';

        function drawFrame() {
            var elapsed = performance.now() - startTime;
            if (elapsed > MATRIX_DURATION_MS) {
                if (overlay.parentNode) overlay.parentNode.removeChild(overlay);
                return;
            }

            ctx.fillStyle = 'rgba(0, 0, 0, 0.1)';
            ctx.fillRect(0, 0, w, h);
            ctx.fillStyle = '#00e5a0';
            ctx.font = fontSize + 'px monospace';

            for (var j = 0; j < drops.length; j++) {
                var ch = matrixChars[Math.floor(Math.random() * matrixChars.length)];
                ctx.fillText(ch, j * fontSize, drops[j] * fontSize);
                if (drops[j] * fontSize > h && Math.random() > 0.95) {
                    drops[j] = 0;
                }
                drops[j] += 0.5 + Math.random() * 0.5;
            }
            requestAnimationFrame(drawFrame);
        }

        // Fill initial black
        ctx.fillStyle = '#000';
        ctx.fillRect(0, 0, w, h);
        requestAnimationFrame(drawFrame);
    }

    // --- Monkey-patch the streaming text pipeline ----------------------------
    // We intercept applyStreamPlainTextNow to add glitch effects to new chars.
    // The original appends plain text via textNode.appendData(delta).
    // We replace that with per-character glitch span insertion.

    function patchedApplyStreamPlainTextNow(contentEl, text, state) {
        if (!contentEl) return;

        // If not in cyber mode or disabled, use original
        if (!enabled || !isCyberMode() || !performanceOk || intensity <= 0) {
            return origApplyStreamPlainTextNow.call(this, contentEl, text, state);
        }

        var full = text == null ? '' : String(text);
        var prevLen = state && state.renderedLen ? state.renderedLen : 0;
        contentEl.classList.add('timeline-stream-plain');

        if (full.length <= prevLen) {
            // No new content or content shrank — use original
            return origApplyStreamPlainTextNow.call(this, contentEl, text, state);
        }

        var delta = full.slice(prevLen);

        // If the delta is very large (>50 chars, e.g. a paste or catch-up),
        // skip glitch and just append normally
        if (delta.length > 50) {
            return origApplyStreamPlainTextNow.call(this, contentEl, text, state);
        }

        // Check if we're in a code block context (``` boundary)
        var inCodeBlock = false;
        if (full.indexOf('```') !== -1) {
            var backtickCount = (full.match(/```/g) || []).length;
            inCodeBlock = backtickCount % 2 !== 0; // odd = inside a code block
        }

        // For code block content, skip per-char glitch
        if (inCodeBlock) {
            return origApplyStreamPlainTextNow.call(this, contentEl, text, state);
        }

        // Apply glitch to each new character
        // First, ensure there's a trailing text node to work with
        var lastChild = contentEl.lastChild;
        var existingText = '';
        if (lastChild && lastChild.nodeType === Node.TEXT_NODE) {
            existingText = lastChild.nodeValue;
        }

        // Sample chars for glitch based on intensity
        for (var i = 0; i < delta.length; i++) {
            var ch = delta[i];

            if (shouldSkipChar(ch) || Math.random() > intensity || activeSpans >= MAX_ACTIVE_SPANS) {
                // Append as plain text
                if (contentEl.lastChild && contentEl.lastChild.nodeType === Node.TEXT_NODE) {
                    contentEl.lastChild.appendData(ch);
                } else {
                    contentEl.appendChild(document.createTextNode(ch));
                }
            } else {
                var span = createGlitchSpan(ch);
                if (span) {
                    contentEl.appendChild(span);
                } else {
                    // Fallback: plain text
                    if (contentEl.lastChild && contentEl.lastChild.nodeType === Node.TEXT_NODE) {
                        contentEl.lastChild.appendData(ch);
                    } else {
                        contentEl.appendChild(document.createTextNode(ch));
                    }
                }
            }
        }

        if (state) {
            state.renderedLen = full.length;
            state.pendingText = full;
        }
    }

    function installPatch() {
        if (patched) return;

        // Wait for the original function to be available
        if (typeof window.scheduleStreamPlainTextUpdate !== 'function') {
            setTimeout(installPatch, 200);
            return;
        }

        // We need to patch applyStreamPlainTextNow which is a closure variable
        // in monitor.js. Since it's not directly on window, we'll override
        // scheduleStreamPlainTextUpdate instead — but that uses rAF internally.
        // The cleanest approach: override the global flushStreamPlainTextUpdate
        // and scheduleStreamPlainTextUpdate to use our patched apply.

        // Store references
        var origSchedule = window.scheduleStreamPlainTextUpdate;
        var origFlush = window.flushStreamPlainTextUpdate;

        // We need access to the internal state map. Since we can't access the
        // closure directly, we'll use a parallel tracking approach:
        // intercept at the schedule level and add our decoration after the
        // original renders.

        // Actually, the most reliable approach is to use a MutationObserver
        // on the streaming content element to detect new text additions and
        // wrap the latest characters in glitch spans.

        // Let's use the observer approach — it's non-destructive and doesn't
        // require patching internal closures.

        installObserver();
        patched = true;
    }

    // --- MutationObserver approach (non-destructive) -------------------------
    var observedElements = new WeakSet();
    var mainObserver = null;

    function installObserver() {
        // Observe the chat/timeline container for new streaming content elements
        var chatContainer = document.getElementById('chat-messages');
        var monitorContainer = document.getElementById('progress-timeline');

        function observeContainer(container) {
            if (!container) return;

            var containerObserver = new MutationObserver(function (mutations) {
                if (!enabled || !isCyberMode()) return;

                mutations.forEach(function (m) {
                    // Look for new elements with timeline-stream-plain class
                    m.addedNodes.forEach(function (node) {
                        if (node.nodeType !== Node.ELEMENT_NODE) return;
                        var streamEls = [];
                        if (node.classList && node.classList.contains('timeline-stream-plain')) {
                            streamEls.push(node);
                        }
                        var nested = node.querySelectorAll ? node.querySelectorAll('.timeline-stream-plain') : [];
                        for (var i = 0; i < nested.length; i++) streamEls.push(nested[i]);

                        streamEls.forEach(function (el) {
                            if (!observedElements.has(el)) {
                                observeStreamElement(el);
                                observedElements.add(el);
                            }
                        });
                    });
                });
            });

            containerObserver.observe(container, { childList: true, subtree: true });
        }

        observeContainer(chatContainer);
        observeContainer(monitorContainer);

        // Also watch for containers that might be created later
        var bodyObserver = new MutationObserver(function (mutations) {
            mutations.forEach(function (m) {
                m.addedNodes.forEach(function (node) {
                    if (node.nodeType !== Node.ELEMENT_NODE) return;
                    if (node.id === 'chat-messages' || node.id === 'progress-timeline') {
                        observeContainer(node);
                    }
                });
            });
        });
        bodyObserver.observe(document.body, { childList: true, subtree: false });
    }

    function observeStreamElement(el) {
        var prevLen = (el.textContent || '').length;

        var obs = new MutationObserver(function (mutations) {
            if (!enabled || !isCyberMode() || !performanceOk || intensity <= 0) return;

            mutations.forEach(function (m) {
                if (m.type === 'characterData') {
                    var currentText = m.target.nodeValue || '';
                    var oldLen = prevLen;
                    prevLen = currentText.length;

                    if (currentText.length <= oldLen) return;

                    var delta = currentText.slice(oldLen);
                    if (delta.length > 50) return; // skip large chunks

                    // Check code block context
                    var fullText = el.textContent || '';
                    var backtickCount = (fullText.match(/```/g) || []).length;
                    if (backtickCount % 2 !== 0) return; // inside code block

                    // Decorate latest characters
                    decorateDelta(m.target, delta, oldLen);
                }

                if (m.type === 'childList') {
                    m.addedNodes.forEach(function (node) {
                        if (node.nodeType === Node.TEXT_NODE) {
                            prevLen = (el.textContent || '').length;
                        }
                    });
                }
            });
        });

        obs.observe(el, {
            characterData: true,
            childList: true,
            subtree: true
        });

        // Stop observing when element is removed or class changes
        var classObs = new MutationObserver(function () {
            if (!el.classList.contains('timeline-stream-plain')) {
                obs.disconnect();
                classObs.disconnect();
                observedElements.delete(el);
            }
        });
        classObs.observe(el, { attributes: true, attributeFilter: ['class'] });
    }

    function decorateDelta(textNode, delta, startOffset) {
        // We need to split the text node at startOffset, then insert
        // glitch spans for the new characters

        if (!textNode.parentNode) return;
        if (activeSpans >= MAX_ACTIVE_SPANS) return;

        // Only glitch a subset of chars (based on intensity)
        var charsToGlitch = [];
        for (var i = 0; i < delta.length; i++) {
            if (!shouldSkipChar(delta[i]) && Math.random() < intensity * 0.6) {
                charsToGlitch.push(startOffset + i);
            }
        }
        if (charsToGlitch.length === 0) return;

        // Limit to last 3 characters max
        if (charsToGlitch.length > 3) {
            charsToGlitch = charsToGlitch.slice(-3);
        }

        // For each char to glitch, temporarily replace with a glitch span
        // Work backwards to maintain offsets
        var fullText = textNode.nodeValue;

        for (var j = charsToGlitch.length - 1; j >= 0; j--) {
            var idx = charsToGlitch[j];
            if (idx >= fullText.length) continue;

            var realChar = fullText[idx];

            // Split: before[idx] | char | after[idx+1]
            var afterNode = textNode.splitText(idx);
            afterNode.deleteData(0, 1); // remove the char we're replacing

            var span = createGlitchSpan(realChar);
            if (span) {
                textNode.parentNode.insertBefore(span, afterNode);
            } else {
                // Revert: put char back
                afterNode.insertData(0, realChar);
            }

            // Update textNode reference for next iteration
            // (textNode is now the "before" portion)
        }
    }

    // --- Code block matrix rain trigger --------------------------------------
    // Watch for code blocks appearing in finalized messages
    function installCodeBlockObserver() {
        var chatContainer = document.getElementById('chat-messages');
        if (!chatContainer) return;

        var codeObs = new MutationObserver(function (mutations) {
            if (!enabled || !isCyberMode()) return;

            mutations.forEach(function (m) {
                m.addedNodes.forEach(function (node) {
                    if (node.nodeType !== Node.ELEMENT_NODE) return;
                    // Check for pre elements (code blocks)
                    var pres = [];
                    if (node.tagName === 'PRE') pres.push(node);
                    var nested = node.querySelectorAll ? node.querySelectorAll('pre') : [];
                    for (var i = 0; i < nested.length; i++) pres.push(nested[i]);

                    pres.forEach(function (pre) {
                        // Only trigger for code blocks in assistant messages
                        if (pre.closest('.message.assistant')) {
                            triggerMatrixRain(pre);
                        }
                    });
                });
            });
        });

        codeObs.observe(chatContainer, { childList: true, subtree: true });
    }

    // --- Public API ----------------------------------------------------------
    window.glitchText = {
        enable: function () {
            enabled = true;
            if (!patched) installPatch();
            installCodeBlockObserver();
            fpsCheckId = requestAnimationFrame(sampleFps);
        },

        disable: function () {
            enabled = false;
            if (fpsCheckId) {
                cancelAnimationFrame(fpsCheckId);
                fpsCheckId = 0;
            }
            fpsSamples = [];
            performanceOk = true;
            activeSpans = 0;
        },

        setIntensity: function (level) {
            // 0 = off, 0.5 = subtle, 1 = full
            intensity = Math.max(0, Math.min(1, level));
        },

        isEnabled: function () {
            return enabled && isCyberMode();
        },

        isPerformanceOk: function () {
            return performanceOk;
        },

        // Manually trigger glitch on a text string (for testing / one-off use)
        processText: function (containerEl, text) {
            if (!containerEl || !text) return;
            for (var i = 0; i < text.length; i++) {
                var ch = text[i];
                if (shouldSkipChar(ch) || Math.random() > intensity) {
                    containerEl.appendChild(document.createTextNode(ch));
                } else {
                    var span = createGlitchSpan(ch);
                    if (span) {
                        containerEl.appendChild(span);
                    } else {
                        containerEl.appendChild(document.createTextNode(ch));
                    }
                }
            }
        }
    };

    // --- Auto-init -----------------------------------------------------------
    // If cyber-mode is already active when this script loads, enable immediately
    if (document.readyState === 'loading') {
        document.addEventListener('DOMContentLoaded', function () {
            if (isCyberMode()) window.glitchText.enable();
        });
    } else {
        if (isCyberMode()) window.glitchText.enable();
    }

    // Listen for cyber-mode toggle
    var modeObserver = new MutationObserver(function (mutations) {
        mutations.forEach(function (m) {
            if (m.attributeName === 'class') {
                if (isCyberMode() && !enabled) {
                    window.glitchText.enable();
                } else if (!isCyberMode() && enabled) {
                    window.glitchText.disable();
                }
            }
        });
    });
    modeObserver.observe(document.body, { attributes: true, attributeFilter: ['class'] });

})();
