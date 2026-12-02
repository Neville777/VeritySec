/**
 * connection-lines.js — Animated SVG bezier curves between chat messages and tool sidebar cards.
 *
 * Exposes window.connectionLines with:
 *   connect(sourceEl, targetEl, status)  → id
 *   updateStatus(id, status)
 *   remove(id)
 *   clear()
 *   destroy()
 *
 * Status values: 'running' | 'success' | 'fail'
 */
(function () {
  'use strict';

  var SVG_NS = 'http://www.w3.org/2000/svg';
  var lines = {};
  var nextId = 1;
  var svg = null;
  var defs = null;
  var container = null;
  var rafPending = false;
  var resizeObserver = null;
  var scrollTarget = null;

  function ensureSvg() {
    if (svg) return svg;

    container = document.querySelector('.chat-container');
    if (!container) return null;

    if (getComputedStyle(container).position === 'static') {
      container.style.position = 'relative';
    }

    svg = document.createElementNS(SVG_NS, 'svg');
    svg.classList.add('connection-lines-overlay');
    svg.setAttribute('aria-hidden', 'true');

    defs = document.createElementNS(SVG_NS, 'defs');
    var filter = document.createElementNS(SVG_NS, 'filter');
    filter.id = 'conn-glow';
    filter.setAttribute('x', '-50%');
    filter.setAttribute('y', '-50%');
    filter.setAttribute('width', '200%');
    filter.setAttribute('height', '200%');

    var blur = document.createElementNS(SVG_NS, 'feGaussianBlur');
    blur.setAttribute('in', 'SourceGraphic');
    blur.setAttribute('stdDeviation', '3');
    blur.setAttribute('result', 'blur');

    var merge = document.createElementNS(SVG_NS, 'feMerge');
    var mn1 = document.createElementNS(SVG_NS, 'feMergeNode');
    mn1.setAttribute('in', 'blur');
    var mn2 = document.createElementNS(SVG_NS, 'feMergeNode');
    mn2.setAttribute('in', 'SourceGraphic');
    merge.appendChild(mn1);
    merge.appendChild(mn2);

    filter.appendChild(blur);
    filter.appendChild(merge);
    defs.appendChild(filter);
    svg.appendChild(defs);

    container.appendChild(svg);

    scrollTarget = document.getElementById('chat-messages') || container;
    scrollTarget.addEventListener('scroll', scheduleUpdate, { passive: true });
    window.addEventListener('resize', scheduleUpdate, { passive: true });

    if (typeof ResizeObserver !== 'undefined') {
      resizeObserver = new ResizeObserver(scheduleUpdate);
      resizeObserver.observe(container);
    }

    return svg;
  }

  function scheduleUpdate() {
    if (rafPending) return;
    rafPending = true;
    requestAnimationFrame(function () {
      rafPending = false;
      recalcAll();
    });
  }

  function getAnchor(el, side) {
    var rect = el.getBoundingClientRect();
    var cRect = container.getBoundingClientRect();
    var x, y;
    y = rect.top + rect.height / 2 - cRect.top;
    if (side === 'right') {
      x = rect.right - cRect.left;
    } else {
      x = rect.left - cRect.left;
    }
    return { x: x, y: y };
  }

  function buildPath(src, tgt) {
    var dx = Math.abs(tgt.x - src.x);
    var cpOffset = Math.max(60, dx * 0.4);
    var srcRight = src.x < tgt.x;
    var cp1x = srcRight ? src.x + cpOffset : src.x - cpOffset;
    var cp2x = srcRight ? tgt.x - cpOffset : tgt.x + cpOffset;
    return 'M' + src.x + ',' + src.y +
           ' C' + cp1x + ',' + src.y +
           ' ' + cp2x + ',' + tgt.y +
           ' ' + tgt.x + ',' + tgt.y;
  }

  function pathLength(pathStr) {
    var tmp = document.createElementNS(SVG_NS, 'path');
    tmp.setAttribute('d', pathStr);
    svg.appendChild(tmp);
    var len = tmp.getTotalLength();
    svg.removeChild(tmp);
    return len;
  }

  function statusClass(status) {
    if (status === 'success') return 'conn-line--success';
    if (status === 'fail') return 'conn-line--fail';
    return 'conn-line--running';
  }

  function dotClass(status) {
    if (status === 'success') return 'conn-dot--success';
    if (status === 'fail') return 'conn-dot--fail';
    return 'conn-dot--running';
  }

  function isSidebarVisible() {
    var sidebar = document.getElementById('tool-sidebar');
    return sidebar && sidebar.offsetParent !== null;
  }

  function recalcLine(entry) {
    if (!entry.sourceEl.isConnected || !entry.targetEl.isConnected || !container) {
      removeLine(entry.id);
      return;
    }
    var srcSide = entry.sourceEl.getBoundingClientRect().left < entry.targetEl.getBoundingClientRect().left ? 'right' : 'left';
    var tgtSide = srcSide === 'right' ? 'left' : 'right';
    var src = getAnchor(entry.sourceEl, srcSide);
    var tgt = getAnchor(entry.targetEl, tgtSide);
    var d = buildPath(src, tgt);
    entry.path.setAttribute('d', d);
    var len = entry.path.getTotalLength();
    entry.path.style.strokeDasharray = len;
    entry.path.style.setProperty('--conn-length', len);

    entry.dotSrc.setAttribute('cx', src.x);
    entry.dotSrc.setAttribute('cy', src.y);
    entry.dotTgt.setAttribute('cx', tgt.x);
    entry.dotTgt.setAttribute('cy', tgt.y);
  }

  function recalcAll() {
    var keys = Object.keys(lines);
    for (var i = 0; i < keys.length; i++) {
      recalcLine(lines[keys[i]]);
    }
  }

  function connect(sourceEl, targetEl, status) {
    if (!sourceEl || !targetEl) return null;
    if (!ensureSvg()) return null;
    if (!isSidebarVisible()) return null;

    status = status || 'running';
    var id = 'conn-' + (nextId++);

    var g = document.createElementNS(SVG_NS, 'g');
    g.id = id;

    var path = document.createElementNS(SVG_NS, 'path');
    path.classList.add('conn-line', statusClass(status));
    path.setAttribute('fill', 'none');

    var dotSrc = document.createElementNS(SVG_NS, 'circle');
    dotSrc.classList.add('conn-dot', dotClass(status));
    dotSrc.setAttribute('r', '3');

    var dotTgt = document.createElementNS(SVG_NS, 'circle');
    dotTgt.classList.add('conn-dot', dotClass(status));
    dotTgt.setAttribute('r', '3');

    g.appendChild(path);
    g.appendChild(dotSrc);
    g.appendChild(dotTgt);
    svg.appendChild(g);

    var entry = {
      id: id,
      sourceEl: sourceEl,
      targetEl: targetEl,
      status: status,
      g: g,
      path: path,
      dotSrc: dotSrc,
      dotTgt: dotTgt,
      fadeTimer: null
    };
    lines[id] = entry;

    recalcLine(entry);

    var len = path.getTotalLength();
    path.style.strokeDasharray = len;
    path.style.strokeDashoffset = len;

    return id;
  }

  function updateStatus(id, status) {
    var entry = lines[id];
    if (!entry) return;

    entry.status = status;

    entry.path.classList.remove('conn-line--running', 'conn-line--success', 'conn-line--fail', 'conn-line--fadeout');
    entry.path.classList.add(statusClass(status));

    entry.dotSrc.classList.remove('conn-dot--running', 'conn-dot--success', 'conn-dot--fail', 'conn-dot--fadeout');
    entry.dotSrc.classList.add(dotClass(status));

    entry.dotTgt.classList.remove('conn-dot--running', 'conn-dot--success', 'conn-dot--fail', 'conn-dot--fadeout');
    entry.dotTgt.classList.add(dotClass(status));

    if (status === 'success' || status === 'fail') {
      if (entry.fadeTimer) clearTimeout(entry.fadeTimer);
      entry.fadeTimer = setTimeout(function () {
        if (!lines[id]) return;
        entry.path.classList.add('conn-line--fadeout');
        entry.dotSrc.classList.add('conn-dot--fadeout');
        entry.dotTgt.classList.add('conn-dot--fadeout');
        setTimeout(function () { removeLine(id); }, 1600);
      }, 3000);
    }
  }

  function removeLine(id) {
    var entry = lines[id];
    if (!entry) return;
    if (entry.fadeTimer) clearTimeout(entry.fadeTimer);
    if (entry.g && entry.g.parentNode) {
      entry.g.parentNode.removeChild(entry.g);
    }
    delete lines[id];
  }

  function clear() {
    var keys = Object.keys(lines);
    for (var i = 0; i < keys.length; i++) {
      removeLine(keys[i]);
    }
  }

  function destroy() {
    clear();
    if (svg && svg.parentNode) {
      svg.parentNode.removeChild(svg);
    }
    if (scrollTarget) {
      scrollTarget.removeEventListener('scroll', scheduleUpdate);
    }
    window.removeEventListener('resize', scheduleUpdate);
    if (resizeObserver) {
      resizeObserver.disconnect();
      resizeObserver = null;
    }
    svg = null;
    defs = null;
    container = null;
    scrollTarget = null;
  }

  window.connectionLines = {
    connect: connect,
    updateStatus: updateStatus,
    remove: removeLine,
    clear: clear,
    destroy: destroy
  };
})();
