(function() {
  'use strict';

  var ctx = null;
  var volume = 0.3;
  var muted = true; // default OFF — opt-in
  var cyberMode = false;
  var lastPlayTime = {};
  var THROTTLE_MS = 500;
  var initialized = false;

  function ensureContext() {
    if (!ctx) {
      try {
        ctx = new (window.AudioContext || window.webkitAudioContext)();
      } catch (e) {
        return null;
      }
    }
    if (ctx.state === 'suspended') ctx.resume();
    return ctx;
  }

  function gainNode(vol, t) {
    var g = ctx.createGain();
    g.gain.setValueAtTime(vol * volume, t);
    g.connect(ctx.destination);
    return g;
  }

  function osc(type, freq, startTime, duration, vol, detune) {
    var o = ctx.createOscillator();
    var g = gainNode(vol || 0.15, startTime);
    o.type = type;
    o.frequency.setValueAtTime(freq, startTime);
    if (detune) o.detune.setValueAtTime(detune, startTime);
    o.connect(g);
    g.gain.exponentialRampToValueAtTime(0.001, startTime + duration);
    o.start(startTime);
    o.stop(startTime + duration);
    return { osc: o, gain: g };
  }

  // --- Sound designs ---

  var sounds = {
    toolStart: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('square', 1200, t, 0.06, 0.08);
        osc('square', 1600, t + 0.03, 0.06, 0.06);
      } else {
        osc('sine', 880, t, 0.05, 0.1);
        osc('sine', 1100, t + 0.02, 0.05, 0.07);
      }
    },

    toolSuccess: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('square', 523, t, 0.1, 0.1);
        osc('square', 659, t + 0.07, 0.1, 0.08);
        osc('square', 784, t + 0.14, 0.15, 0.08);
      } else {
        osc('sine', 523, t, 0.1, 0.12);
        osc('sine', 659, t + 0.08, 0.1, 0.1);
        osc('sine', 784, t + 0.16, 0.12, 0.1);
      }
    },

    toolFailure: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('sawtooth', 200, t, 0.15, 0.08);
        osc('square', 150, t + 0.05, 0.15, 0.06);
      } else {
        osc('sine', 330, t, 0.12, 0.1);
        osc('sine', 260, t + 0.06, 0.15, 0.08);
      }
    },

    vulnFound: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('square', 880, t, 0.08, 0.12);
        osc('square', 1320, t + 0.06, 0.1, 0.1);
        osc('sawtooth', 880, t + 0.12, 0.15, 0.06, 7);
      } else {
        osc('sine', 880, t, 0.08, 0.15);
        osc('triangle', 1320, t + 0.06, 0.1, 0.12);
        osc('sine', 1760, t + 0.12, 0.12, 0.1);
      }
    },

    criticalVuln: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('square', 1000, t, 0.1, 0.15);
        osc('square', 1400, t + 0.08, 0.1, 0.12);
        osc('square', 1000, t + 0.2, 0.1, 0.15);
        osc('square', 1400, t + 0.28, 0.1, 0.12);
      } else {
        osc('sine', 880, t, 0.1, 0.15);
        osc('triangle', 1100, t + 0.08, 0.1, 0.12);
        osc('sine', 880, t + 0.22, 0.1, 0.15);
        osc('triangle', 1100, t + 0.3, 0.1, 0.12);
      }
    },

    thinking: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        var o = ctx.createOscillator();
        var g = gainNode(0.03, t);
        o.type = 'sawtooth';
        o.frequency.setValueAtTime(60, t);
        o.frequency.linearRampToValueAtTime(80, t + 0.3);
        o.connect(g);
        g.gain.exponentialRampToValueAtTime(0.001, t + 0.3);
        o.start(t);
        o.stop(t + 0.3);
      } else {
        osc('sine', 220, t, 0.2, 0.04);
        osc('sine', 330, t + 0.05, 0.2, 0.03);
      }
    },

    responseComplete: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('triangle', 600, t, 0.08, 0.08);
        osc('triangle', 800, t + 0.06, 0.1, 0.06);
      } else {
        osc('sine', 440, t, 0.08, 0.1);
        osc('sine', 554, t + 0.06, 0.1, 0.08);
      }
    },

    agentDelegation: function() {
      var t = ctx.currentTime;
      if (cyberMode) {
        osc('square', 400, t, 0.06, 0.08);
        osc('square', 600, t + 0.05, 0.06, 0.07);
        osc('square', 900, t + 0.1, 0.08, 0.06);
        osc('sawtooth', 500, t + 0.04, 0.12, 0.03, 10);
      } else {
        osc('sine', 440, t, 0.06, 0.1);
        osc('sine', 660, t + 0.05, 0.06, 0.08);
        osc('sine', 880, t + 0.1, 0.08, 0.08);
      }
    }
  };

  // --- Throttled play ---

  function play(name) {
    if (muted || !sounds[name]) return;
    var now = Date.now();
    if (lastPlayTime[name] && (now - lastPlayTime[name]) < THROTTLE_MS) return;
    lastPlayTime[name] = now;
    if (!ensureContext()) return;
    try {
      sounds[name]();
    } catch (e) { /* silent fail */ }
  }

  // --- SSE event mapping ---

  var sseMap = {
    'tool_call': 'toolStart',
    'tool_result': function(data) {
      if (data && data.error) return 'toolFailure';
      if (data && data.isError) return 'toolFailure';
      return 'toolSuccess';
    },
    'thinking': 'thinking',
    'done': 'responseComplete',
    'response': 'responseComplete',
    'eino_agent_reply': 'agentDelegation',
    'iteration': function(data) {
      if (data && data.einoScope === 'sub') return 'agentDelegation';
      return null;
    }
  };

  function handleSSEEvent(eventType, data) {
    if (muted) return;
    // Vulnerability detection from tool results
    if (eventType === 'tool_result' && data) {
      var toolName = (data.toolName || '').toLowerCase();
      var result = (data.result || '').toLowerCase();
      if (toolName === 'record_vulnerability' || toolName.indexOf('vuln') !== -1) {
        var sev = (data.severity || result || '').toLowerCase();
        if (sev.indexOf('critical') !== -1 || sev.indexOf('high') !== -1) {
          play('criticalVuln');
          return;
        }
        play('vulnFound');
        return;
      }
    }

    var mapping = sseMap[eventType];
    if (!mapping) return;
    if (typeof mapping === 'function') {
      var soundName = mapping(data);
      if (soundName) play(soundName);
    } else {
      play(mapping);
    }
  }

  // --- Volume control UI ---

  function createUI() {
    if (initialized) return;
    initialized = true;

    var container = document.createElement('div');
    container.className = 'sfx-control';
    container.innerHTML =
      '<button class="sfx-toggle" title="Sound Effects">' +
        '<svg class="sfx-icon-on" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
          '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/>' +
          '<path d="M19.07 4.93a10 10 0 0 1 0 14.14"/>' +
          '<path d="M15.54 8.46a5 5 0 0 1 0 7.07"/>' +
        '</svg>' +
        '<svg class="sfx-icon-off" width="18" height="18" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round">' +
          '<polygon points="11 5 6 9 2 9 2 15 6 15 11 19 11 5"/>' +
          '<line x1="23" y1="9" x2="17" y2="15"/>' +
          '<line x1="17" y1="9" x2="23" y2="15"/>' +
        '</svg>' +
      '</button>' +
      '<div class="sfx-slider-wrap">' +
        '<input type="range" class="sfx-slider" min="0" max="100" value="' + Math.round(volume * 100) + '"/>' +
      '</div>';

    var toggle = container.querySelector('.sfx-toggle');
    var slider = container.querySelector('.sfx-slider');

    function updateUI() {
      container.classList.toggle('sfx-muted', muted);
      try { localStorage.setItem('sfx-muted', muted ? '1' : '0'); } catch(e) {}
      try { localStorage.setItem('sfx-volume', String(volume)); } catch(e) {}
    }

    toggle.addEventListener('click', function(e) {
      e.stopPropagation();
      muted = !muted;
      if (!muted) ensureContext();
      updateUI();
    });

    slider.addEventListener('input', function() {
      volume = parseInt(this.value, 10) / 100;
      if (volume > 0 && muted) {
        muted = false;
      } else if (volume === 0) {
        muted = true;
      }
      updateUI();
    });

    // Restore preferences
    try {
      var savedMuted = localStorage.getItem('sfx-muted');
      var savedVol = localStorage.getItem('sfx-volume');
      if (savedMuted !== null) muted = savedMuted === '1';
      if (savedVol !== null) {
        volume = parseFloat(savedVol);
        slider.value = Math.round(volume * 100);
      }
    } catch(e) {}

    updateUI();

    // Insert into chat header area
    var headerTarget = document.querySelector('.chat-header-actions') ||
                       document.querySelector('.chat-header') ||
                       document.querySelector('#chat-header');
    if (headerTarget) {
      headerTarget.appendChild(container);
    } else {
      // Fallback: wait for DOM
      var observer = new MutationObserver(function(mutations, obs) {
        var target = document.querySelector('.chat-header-actions') ||
                     document.querySelector('.chat-header') ||
                     document.querySelector('#chat-header');
        if (target) {
          target.appendChild(container);
          obs.disconnect();
        }
      });
      observer.observe(document.body, { childList: true, subtree: true });
    }

    return container;
  }

  // --- Public API ---

  window.soundFx = {
    play: play,
    handleSSEEvent: handleSSEEvent,
    setVolume: function(v) {
      volume = Math.max(0, Math.min(1, v));
      var slider = document.querySelector('.sfx-slider');
      if (slider) slider.value = Math.round(volume * 100);
      try { localStorage.setItem('sfx-volume', String(volume)); } catch(e) {}
    },
    getVolume: function() { return volume; },
    mute: function() { muted = true; updateUI(); },
    unmute: function() { muted = false; ensureContext(); updateUI(); },
    isMuted: function() { return muted; },
    setCyberMode: function(enabled) { cyberMode = !!enabled; },
    init: createUI,
    getSounds: function() { return Object.keys(sounds); }
  };

  function updateUI() {
    var container = document.querySelector('.sfx-control');
    if (container) container.classList.toggle('sfx-muted', muted);
    try { localStorage.setItem('sfx-muted', muted ? '1' : '0'); } catch(e) {}
  }

  // Auto-init on DOMContentLoaded
  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', createUI);
  } else {
    createUI();
  }

})();
