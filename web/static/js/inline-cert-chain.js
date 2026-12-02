/* Inline Certificate Chain Viewer: parses TLS/cert tool output and shows the
 * chain as a vertical hierarchy with a quick verdict (rich mode only). */
(function () {
    'use strict';
    if (window.inlineCertChain) return;
    var TOOLS = /ssl|tls|cert|testssl|sslyze|sslscan/i;
    var WEAK_BITS = 2048;

    function isRich() { return !!(document.body && document.body.classList.contains('rich-mode')); }
    function el(tag, cls, text) { var e = document.createElement(tag); if (cls) e.className = cls; if (text != null) e.textContent = text; return e; }
    function stringify(v) { if (v == null) return ''; if (typeof v === 'string') return v; try { return JSON.stringify(v); } catch (e) { return String(v); } }
    function fetchJSON(url) {
        var p = (typeof window.apiFetch === 'function') ? window.apiFetch(url) : fetch(url, { credentials: 'include' });
        return Promise.resolve(p).then(function (r) { return r.json(); });
    }
    function getResultText(ev) {
        var d = (ev.raw && ev.raw.data) || {};
        var inline = d.result != null ? stringify(d.result) : '';
        if (!d.processDetailId) return Promise.resolve(inline || stringify(d.resultPreview));
        return fetchJSON('/api/process-details/' + encodeURIComponent(d.processDetailId)).then(function (j) {
            var pd = j && (j.processDetail || j), data = pd && pd.data;
            if (data && typeof data === 'object') {
                var r = data.result != null ? data.result : (data.resultPreview != null ? data.resultPreview : data.error);
                if (r != null) return stringify(r);
            }
            return inline || stringify(d.resultPreview);
        }).catch(function () { return inline || stringify(d.resultPreview); });
    }
    function findHost(ev) {
        var card = null;
        if (ev.toolCallId) {
            try { card = document.querySelector('[data-tool-call-id="' + (window.CSS && CSS.escape ? CSS.escape(ev.toolCallId) : ev.toolCallId) + '"]'); } catch (e) { card = null; }
        }
        var tl = card && card.closest && card.closest('.progress-timeline');
        if (!tl) { var all = document.querySelectorAll('.progress-timeline'); tl = all[all.length - 1]; }
        if (tl) return { parent: tl, after: card && card.parentNode === tl ? card : null };
        return { parent: document.getElementById('chat-messages'), after: null };
    }

    /* ---- parsing: openssl / sslscan / testssl / sslyze text ---- */
    function parseDate(s) {
        if (!s) return null;
        var d = new Date(s.replace(/\s+GMT$/i, ' UTC').replace(/\s+/g, ' ').trim());
        return isNaN(d.getTime()) ? null : d;
    }
    function parse(text) {
        var certs = [], cur = null;
        function start() { cur = { subject: '', issuer: '', notBefore: null, notAfter: null, bits: 0, sigAlg: '' }; certs.push(cur); }
        function need() { if (!cur) start(); return cur; }
        var lines = text.split(/\r?\n/);
        lines.forEach(function (raw) {
            var line = raw.trim(), m;
            // openssl s_client chain list: " 0 s:CN = x" / "   i:CN = y"
            if ((m = line.match(/^(\d+)\s+s:\s*(.+)$/))) { start(); cur.subject = m[2]; return; }
            if ((m = line.match(/^i:\s*(.+)$/)) && cur) { cur.issuer = m[1]; return; }
            if (/^Certificate:\s*$/i.test(line) || /^-----BEGIN CERTIFICATE-----/.test(line) && false) { start(); return; }
            if ((m = line.match(/^Subject:\s*(.+)$/i))) {
                if (cur && cur.subject && !cur.issuer && !/^\d/.test(line)) { /* same cert block */ }
                if (!cur || (cur.subject && cur._x509)) start();
                cur.subject = cur.subject || m[1]; cur._x509 = true; return;
            }
            if ((m = line.match(/^Issuer:\s*(.+)$/i))) { need().issuer = m[1]; return; }
            if ((m = line.match(/^Not Before\s*:\s*(.+)$/i))) { need().notBefore = parseDate(m[1]); return; }
            if ((m = line.match(/^Not After\s*:\s*(.+)$/i))) { need().notAfter = parseDate(m[1]); return; }
            if ((m = line.match(/(?:Public-Key|RSA Public-Key):\s*\((\d+)\s*bit/i))) { need().bits = +m[1]; return; }
            if ((m = line.match(/Signature Algorithm:\s*(\S+)/i)) && cur && !cur.sigAlg) { cur.sigAlg = m[1]; return; }
            // sslscan
            if ((m = line.match(/^RSA Key Strength:\s*(\d+)/i)) || (m = line.match(/^ECC Key Strength:\s*(\d+)/i))) { need().bits = +m[1]; return; }
            if ((m = line.match(/^Signature Algorithm:\s*(\S+)/i))) { need().sigAlg = m[1]; return; }
            if ((m = line.match(/^Altnames:\s*(.+)$/i)) && cur) { cur.alt = m[1]; return; }
            // testssl.sh
            if ((m = line.match(/^Server key size\s+(?:RSA\s+)?(\d+)\s*bits/i))) { need().bits = +m[1]; return; }
            if ((m = line.match(/^Certificate Validity \(UTC\)\s+.*?(\d{4}-\d{2}-\d{2}).*?(\d{4}-\d{2}-\d{2})/i)) || (m = line.match(/^Certificate Validity.*?(\d{4}-\d{2}-\d{2}).*?(?:\u2192|->|to)\s*(\d{4}-\d{2}-\d{2})/i))) {
                need().notBefore = parseDate(m[1]); cur.notAfter = parseDate(m[2]); return; }
            if ((m = line.match(/^Common Name \(CN\)\s+(.+?)(?:\s{2,}|$)/i))) { need().subject = need().subject || 'CN=' + m[1].trim(); return; }
            if ((m = line.match(/^Issuer\s{2,}(.+)$/i))) { need().issuer = m[1].trim(); return; }
            // sslscan "Subject:" / "Issuer:" handled above; sslscan dates
            if ((m = line.match(/^Not valid before:\s*(.+)$/i))) { need().notBefore = parseDate(m[1]); return; }
            if ((m = line.match(/^Not valid after:\s*(.+)$/i))) { need().notAfter = parseDate(m[1]); return; }
        });
        certs = certs.filter(function (c) { return c.subject || c.issuer; });
        certs.forEach(function (c) { delete c._x509; });
        return certs;
    }
    function norm(s) { return (s || '').replace(/\s+/g, '').toLowerCase(); }
    function assess(c, now) {
        var flags = [];
        if (c.notAfter && c.notAfter.getTime() < now) flags.push('expired');
        if (c.subject && c.issuer && norm(c.subject) === norm(c.issuer)) flags.push('self-signed');
        if (c.bits && c.bits < WEAK_BITS && !/ec|ecdsa|prime/i.test(c.sigAlg || '')) flags.push('weak-key');
        else if (/md5|sha1WithRSA|sha1$/i.test(c.sigAlg || '')) flags.push('weak-key');
        return flags;
    }
    function order(certs) {
        // leaf first as printed; roots (self-signed) rendered at the top
        return certs.slice().reverse();
    }
    function fmtDate(d) { return d ? d.toISOString().slice(0, 10) : '?'; }

    function render(certs) {
        var now = Date.now();
        var verdicts = [];
        var ordered = order(certs);
        var assessed = ordered.map(function (c) { var f = assess(c, now); f.forEach(function (x) { if (verdicts.indexOf(x) < 0) verdicts.push(x); }); return f; });
        var card = el('div', 'inline-cert-chain rich-only');
        var head = el('div', 'icc-header');
        head.appendChild(el('span', 'icc-title', 'Certificate Chain (' + certs.length + ')'));
        var pills = el('span', 'icc-verdicts');
        var label = { expired: 'Expired', 'self-signed': 'Self-signed', 'weak-key': 'Weak key' };
        if (!verdicts.length) pills.appendChild(el('span', 'icc-pill icc-pill-valid', 'Valid'));
        verdicts.forEach(function (v) { pills.appendChild(el('span', 'icc-pill icc-pill-' + v, label[v])); });
        head.appendChild(pills);
        card.appendChild(head);
        var tree = el('div', 'icc-tree');
        ordered.forEach(function (c, i) {
            var f = assessed[i];
            var node = el('div', 'icc-node' + (f.indexOf('expired') >= 0 ? ' icc-expired' : '') + (f.indexOf('self-signed') >= 0 ? ' icc-selfsigned' : '') + (f.indexOf('weak-key') >= 0 ? ' icc-weak' : ''));
            node.style.marginLeft = Math.min(i, 5) * 14 + 'px';
            var role = ordered.length === 1 ? 'Leaf' : (i === 0 ? 'Root / top' : (i === ordered.length - 1 ? 'Leaf' : 'Intermediate'));
            node.appendChild(el('div', 'icc-role', role));
            function row(k, v) { var r = el('div', 'icc-row'); r.appendChild(el('span', 'icc-k', k)); r.appendChild(el('span', 'icc-v', v)); node.appendChild(r); }
            row('Subject', c.subject || '?');
            row('Issuer', c.issuer || '?');
            row('Valid', fmtDate(c.notBefore) + ' \u2192 ' + fmtDate(c.notAfter));
            row('Key', c.bits ? c.bits + ' bit' + (c.sigAlg ? ' (' + c.sigAlg + ')' : '') : (c.sigAlg || '?'));
            tree.appendChild(node);
            if (i < ordered.length - 1) tree.appendChild(el('div', 'icc-link', '\u2193'));
        });
        card.appendChild(tree);
        return card;
    }

    function handle(ev) {
        if (!ev.toolName || !TOOLS.test(ev.toolName) || !isRich()) return;
        getResultText(ev).then(function (text) {
            if (!text) return;
            var certs = parse(text);
            if (!certs.length || !isRich()) return;
            var card = render(certs), h = findHost(ev);
            if (!h.parent) return;
            if (h.after && h.after.nextSibling) h.parent.insertBefore(card, h.after.nextSibling); else h.parent.appendChild(card);
        });
    }

    window.inlineCertChain = { parse: parse, assess: assess };
    if (window.chatEventBus) window.chatEventBus.subscribe('tool:completed', handle);
})();
