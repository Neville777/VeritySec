(function () {
  'use strict';

  var STATE_IDLE = 0;
  var STATE_PLAYING = 1;
  var STATE_PAUSED = 2;

  var state = STATE_IDLE;
  var speed = 1;
  var eventQueue = [];
  var eventIndex = 0;
  var timer = null;
  var savedHTML = '';
  var controlsEl = null;
  var badgeEl = null;
  var scanlinesEl = null;
  var seekEl = null;
  var seekTimeEl = null;
  var counterEl = null;
  var playPauseBtn = null;
  var startTime = 0;
  var totalDuration = 0;
  var conversationId = '';

  function formatDuration(ms) {
    var secs = Math.floor(ms / 1000);
    var m = Math.floor(secs / 60);
    var s = secs % 60;
    return String(m).padStart(2, '0') + ':' + String(s).padStart(2, '0');
  }

  function buildControls() {
    if (controlsEl) return;

    controlsEl = document.createElement('div');
    controlsEl.className = 'replay-controls hidden';
    controlsEl.innerHTML =
      '<button class="replay-playpause-btn" title="Play/Pause">' +
        '<svg width="14" height="14" viewBox="0 0 24 24" fill="currentColor"><path class="play-icon" d="M8 5v14l11-7z"/><g class="pause-icon" style="display:none"><rect x="6" y="4" width="4" height="16"/><rect x="14" y="4" width="4" height="16"/></g></svg>' +
      '</button>' +
      '<div class="replay-seek-container">' +
        '<input type="range" class="replay-seek" min="0" max="1000" value="0">' +
        '<span class="replay-seek-time">00:00 / 00:00</span>' +
      '</div>' +
      '<div class="replay-speed-btns">' +
        '<button data-speed="1" class="active">1x</button>' +
        '<button data-speed="2">2x</button>' +
        '<button data-speed="4">4x</button>' +
        '<button data-speed="8">8x</button>' +
      '</div>' +
      '<span class="replay-event-counter"></span>' +
      '<button class="replay-exit-btn" title="Exit replay">Exit</button>';

    document.body.appendChild(controlsEl);

    playPauseBtn = controlsEl.querySelector('.replay-playpause-btn');
    seekEl = controlsEl.querySelector('.replay-seek');
    seekTimeEl = controlsEl.querySelector('.replay-seek-time');
    counterEl = controlsEl.querySelector('.replay-event-counter');

    playPauseBtn.onclick = function () {
      if (state === STATE_PLAYING) pause();
      else if (state === STATE_PAUSED) resume();
    };

    controlsEl.querySelector('.replay-exit-btn').onclick = function () {
      stop();
    };

    controlsEl.querySelectorAll('.replay-speed-btns button').forEach(function (btn) {
      btn.onclick = function () {
        setSpeed(Number(btn.dataset.speed) || 1);
      };
    });

    seekEl.oninput = function () {
      var pct = Number(seekEl.value) / 1000;
      seek(pct);
    };
  }

  function buildBadge() {
    if (badgeEl) return;
    badgeEl = document.createElement('div');
    badgeEl.className = 'replay-badge';
    badgeEl.innerHTML =
      '<span class="replay-dot"></span>' +
      '<span>REPLAY</span>' +
      '<span class="replay-time"></span>' +
      '<span class="replay-speed">1x</span>';
    document.body.appendChild(badgeEl);
  }

  function buildScanlines() {
    if (scanlinesEl) return;
    scanlinesEl = document.createElement('div');
    scanlinesEl.className = 'replay-scanlines';
    scanlinesEl.style.display = 'none';
    document.body.appendChild(scanlinesEl);
  }

  function updateBadge() {
    if (!badgeEl) return;
    var elapsed = 0;
    if (eventIndex > 0 && eventIndex <= eventQueue.length) {
      elapsed = eventQueue[Math.min(eventIndex, eventQueue.length) - 1]._replayOffset || 0;
    }
    var timeSpan = badgeEl.querySelector('.replay-time');
    var speedSpan = badgeEl.querySelector('.replay-speed');
    if (timeSpan) timeSpan.textContent = formatDuration(elapsed);
    if (speedSpan) speedSpan.textContent = speed + 'x';

    if (seekEl) {
      var pct = totalDuration > 0 ? (elapsed / totalDuration) * 1000 : 0;
      seekEl.value = Math.round(pct);
    }
    if (seekTimeEl) {
      seekTimeEl.textContent = formatDuration(elapsed) + ' / ' + formatDuration(totalDuration);
    }
    if (counterEl) {
      counterEl.textContent = eventIndex + ' / ' + eventQueue.length;
    }
  }

  function updatePlayPauseIcon() {
    if (!playPauseBtn) return;
    var playIcon = playPauseBtn.querySelector('.play-icon');
    var pauseIcon = playPauseBtn.querySelector('.pause-icon');
    if (state === STATE_PLAYING) {
      if (playIcon) playIcon.style.display = 'none';
      if (pauseIcon) pauseIcon.style.display = '';
    } else {
      if (playIcon) playIcon.style.display = '';
      if (pauseIcon) pauseIcon.style.display = 'none';
    }
  }

  function updateSpeedButtons() {
    if (!controlsEl) return;
    controlsEl.querySelectorAll('.replay-speed-btns button').forEach(function (btn) {
      btn.classList.toggle('active', Number(btn.dataset.speed) === speed);
    });
  }

  function extractEvents(messages) {
    var events = [];
    var baseTime = null;

    for (var i = 0; i < messages.length; i++) {
      var msg = messages[i];
      var ts = new Date(msg.createdAt || msg.created_at).getTime();
      if (!baseTime || ts < baseTime) baseTime = ts;
    }
    if (!baseTime) baseTime = Date.now();

    for (var j = 0; j < messages.length; j++) {
      var m = messages[j];
      var mTs = new Date(m.createdAt || m.created_at).getTime();

      events.push({
        type: 'message',
        role: m.role,
        content: m.content,
        reasoningContent: m.reasoningContent || '',
        backendId: m.id,
        mcpExecutionIds: m.mcpExecutionIds || [],
        processDetails: m.processDetails || [],
        _replayOffset: mTs - baseTime,
        _rawTime: mTs
      });

      if (m.processDetails && m.processDetails.length > 0) {
        for (var k = 0; k < m.processDetails.length; k++) {
          var pd = m.processDetails[k];
          var pdTs = pd.timestamp ? new Date(pd.timestamp).getTime() : mTs;
          events.push({
            type: 'process_detail',
            parentBackendId: m.id,
            detail: pd,
            _replayOffset: Math.max(0, pdTs - baseTime),
            _rawTime: pdTs
          });
        }
      }
    }

    events.sort(function (a, b) { return a._replayOffset - b._replayOffset; });

    if (events.length > 0) {
      totalDuration = events[events.length - 1]._replayOffset;
    }

    return events;
  }

  function renderEvent(evt) {
    var messagesDiv = document.getElementById('chat-messages');
    if (!messagesDiv) return;

    if (evt.type === 'message') {
      if (typeof window.addMessage === 'function') {
        var opts = null;
        if (evt.role === 'assistant' && evt.mcpExecutionIds && evt.mcpExecutionIds.length > 0) {
          opts = { deferMcpButtons: true };
        }
        var msgId = window.addMessage(
          evt.role,
          evt.content,
          evt.mcpExecutionIds || null,
          null,
          new Date(evt._rawTime).toISOString(),
          opts
        );
        var msgEl = document.getElementById(msgId);
        if (msgEl) {
          msgEl.classList.add('replay-entering');
          if (evt.backendId) {
            msgEl.dataset.backendMessageId = String(evt.backendId);
          }
          if (evt.role === 'assistant' && evt.processDetails && evt.processDetails.length > 0 && typeof window.renderProcessDetails === 'function') {
            // Not rendered here — process_detail events handle it
          }
          setTimeout(function () {
            msgEl.classList.remove('replay-entering');
          }, 400);
        }
        scrollToBottom();
      }
    } else if (evt.type === 'process_detail') {
      // Find the parent message DOM element and append the process detail
      var parentMsgs = messagesDiv.querySelectorAll('.message.assistant');
      var targetMsg = null;
      for (var p = parentMsgs.length - 1; p >= 0; p--) {
        if (parentMsgs[p].dataset.backendMessageId === evt.parentBackendId) {
          targetMsg = parentMsgs[p];
          break;
        }
      }
      if (!targetMsg) {
        targetMsg = parentMsgs[parentMsgs.length - 1];
      }
      if (targetMsg && typeof window.renderProcessDetails === 'function') {
        var targetMsgId = targetMsg.id;
        window.renderProcessDetails(targetMsgId, [evt.detail], { append: true, markLoaded: false });
      }
    }

    if (typeof window.cyberStrikeSoundFx !== 'undefined') {
      if (evt.type === 'message' && evt.role === 'assistant') {
        try { window.cyberStrikeSoundFx.play('message'); } catch (e) {}
      }
      if (evt.type === 'process_detail' && evt.detail) {
        var evtType = evt.detail.eventType || '';
        if (evtType === 'tool_call') {
          try { window.cyberStrikeSoundFx.play('toolStart'); } catch (e) {}
        } else if (evtType === 'tool_result') {
          var success = evt.detail.success !== false && evt.detail.status !== 'error';
          try { window.cyberStrikeSoundFx.play(success ? 'toolSuccess' : 'toolFail'); } catch (e) {}
        }
      }
    }
  }

  function scrollToBottom() {
    var messagesDiv = document.getElementById('chat-messages');
    if (messagesDiv) {
      messagesDiv.scrollTop = messagesDiv.scrollHeight;
    }
  }

  function scheduleNext() {
    if (state !== STATE_PLAYING) return;
    if (eventIndex >= eventQueue.length) {
      state = STATE_PAUSED;
      updatePlayPauseIcon();
      updateBadge();
      return;
    }

    var current = eventQueue[eventIndex];
    var prevOffset = eventIndex > 0 ? eventQueue[eventIndex - 1]._replayOffset : 0;
    var delay = (current._replayOffset - prevOffset) / speed;
    delay = Math.max(delay, 50);
    delay = Math.min(delay, 3000 / speed);

    timer = setTimeout(function () {
      if (state !== STATE_PLAYING) return;
      renderEvent(current);
      eventIndex++;
      updateBadge();
      scheduleNext();
    }, delay);
  }

  function clearChat() {
    var messagesDiv = document.getElementById('chat-messages');
    if (messagesDiv) {
      savedHTML = messagesDiv.innerHTML;
      messagesDiv.innerHTML = '';
    }
  }

  function restoreChat() {
    var messagesDiv = document.getElementById('chat-messages');
    if (messagesDiv && savedHTML) {
      messagesDiv.innerHTML = savedHTML;
      savedHTML = '';
      scrollToBottom();
    }
  }

  async function fetchMessages(convId) {
    var url = '/api/conversations/' + encodeURIComponent(convId) + '?include_process_details=1';
    try {
      var resp = typeof window.apiFetch === 'function'
        ? await window.apiFetch(url)
        : await fetch(url);
      if (!resp.ok) throw new Error('HTTP ' + resp.status);
      var data = await resp.json();
      return data.messages || [];
    } catch (e) {
      console.error('[ReplayMode] Failed to fetch messages:', e);
      return [];
    }
  }

  async function start(spd) {
    var convId = conversationId || window.currentConversationId;
    if (!convId) {
      console.warn('[ReplayMode] No conversation ID');
      return;
    }
    conversationId = convId;

    if (state !== STATE_IDLE) stop();

    speed = spd || 1;

    buildControls();
    buildBadge();
    buildScanlines();

    var messages = await fetchMessages(convId);
    if (!messages || messages.length === 0) {
      console.warn('[ReplayMode] No messages to replay');
      return;
    }

    eventQueue = extractEvents(messages);
    eventIndex = 0;

    clearChat();

    document.body.classList.add('replay-active');
    controlsEl.classList.remove('hidden');
    badgeEl.style.display = '';
    if (scanlinesEl && document.body.classList.contains('cyber-mode')) {
      scanlinesEl.style.display = '';
    }

    state = STATE_PLAYING;
    updatePlayPauseIcon();
    updateSpeedButtons();
    updateBadge();
    scheduleNext();
  }

  function pause() {
    if (state !== STATE_PLAYING) return;
    state = STATE_PAUSED;
    if (timer) { clearTimeout(timer); timer = null; }
    updatePlayPauseIcon();
  }

  function resume() {
    if (state !== STATE_PAUSED) return;
    state = STATE_PLAYING;
    updatePlayPauseIcon();
    scheduleNext();
  }

  function stop() {
    state = STATE_IDLE;
    if (timer) { clearTimeout(timer); timer = null; }
    eventQueue = [];
    eventIndex = 0;
    totalDuration = 0;
    conversationId = '';

    document.body.classList.remove('replay-active');
    if (controlsEl) controlsEl.classList.add('hidden');
    if (badgeEl) badgeEl.style.display = 'none';
    if (scanlinesEl) scanlinesEl.style.display = 'none';

    restoreChat();
  }

  function seek(percent) {
    if (!eventQueue.length) return;
    percent = Math.max(0, Math.min(1, percent));
    var targetOffset = percent * totalDuration;

    var targetIndex = 0;
    for (var i = 0; i < eventQueue.length; i++) {
      if (eventQueue[i]._replayOffset <= targetOffset) {
        targetIndex = i + 1;
      } else {
        break;
      }
    }

    var wasPaused = state === STATE_PAUSED;
    if (timer) { clearTimeout(timer); timer = null; }

    var messagesDiv = document.getElementById('chat-messages');
    if (messagesDiv) messagesDiv.innerHTML = '';

    for (var j = 0; j < targetIndex && j < eventQueue.length; j++) {
      renderEvent(eventQueue[j]);
    }
    eventIndex = targetIndex;
    updateBadge();

    if (!wasPaused && state === STATE_PLAYING) {
      scheduleNext();
    }
  }

  function setSpeed(spd) {
    speed = spd || 1;
    updateSpeedButtons();
    updateBadge();
    if (state === STATE_PLAYING) {
      if (timer) { clearTimeout(timer); timer = null; }
      scheduleNext();
    }
  }

  function isActive() {
    return state !== STATE_IDLE;
  }

  function injectHeaderButton() {
    var header = document.getElementById('conversation-header');
    if (!header) return;
    var content = header.querySelector('.conversation-header-content');
    if (!content) return;
    if (content.querySelector('.replay-btn')) return;

    var btn = document.createElement('button');
    btn.className = 'attack-chain-btn replay-btn';
    btn.title = 'Replay engagement';
    btn.innerHTML =
      '<svg width="16" height="16" viewBox="0 0 24 24" fill="none" xmlns="http://www.w3.org/2000/svg">' +
        '<polygon points="5,3 19,12 5,21" stroke="currentColor" stroke-width="2" stroke-linejoin="round" fill="none"/>' +
      '</svg>' +
      '<span>Replay</span>';
    btn.onclick = function () {
      if (isActive()) {
        stop();
      } else {
        start(1);
      }
    };

    content.appendChild(btn);
  }

  function onConversationChanged() {
    if (isActive()) stop();
    setTimeout(injectHeaderButton, 200);
  }

  window.addEventListener('conversation-changed', onConversationChanged);

  if (document.readyState === 'loading') {
    document.addEventListener('DOMContentLoaded', function () {
      setTimeout(injectHeaderButton, 500);
    });
  } else {
    setTimeout(injectHeaderButton, 500);
  }

  window.replayMode = {
    start: start,
    pause: pause,
    resume: resume,
    stop: stop,
    seek: seek,
    setSpeed: setSpeed,
    isActive: isActive
  };

})();
