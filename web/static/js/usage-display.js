// Pure formatting for the navbar cost display (GET /api/usage/live -> USD / KSh / partial state).
(function (root) {
    'use strict';

    function group(intStr) {
        return intStr.replace(/\B(?=(\d{3})+(?!\d))/g, ',');
    }

    function fmtUSD(v) {
        v = Number(v) || 0;
        return '$' + (v >= 10 ? group(v.toFixed(2)) : v.toFixed(4));
    }

    function fmtKSh(v) {
        v = Number(v) || 0;
        var s = v.toFixed(2).split('.');
        return 'KSh ' + group(s[0]) + '.' + s[1];
    }

    // Picks the "since start" window (same window as the navbar token count); falls back to the legacy top-level totals.
    function usageDisplay(d) {
        d = d || {};
        var w = (d.windows && d.windows.since_start) || null;
        var all = (d.windows && d.windows.all) || null;
        var today = (d.windows && d.windows.today) || null;
        var usd = Number(w ? w.total_usd : (d.total_usd || d.total_usdt || 0)) || 0;
        var rate = Number(d.kes_per_usd) || 0;
        var rateSet = !!d.rate_set && rate > 0;
        var partial = !!(w ? w.partial : d.partial);
        var unpriced = (w ? w.unpriced_models : d.unpriced_models) || [];
        var estimated = !!(w ? w.estimated : d.estimated);
        var prefix = partial ? '≥ ' : '';
        var ksh = rateSet ? usd * rate : null;
        var groups = (w && w.groups) || d.models || [];
        return {
            usd: usd,
            usdText: prefix + fmtUSD(usd),
            ksh: ksh,
            kshText: rateSet ? prefix + fmtKSh(ksh) : null,
            rateSet: rateSet,
            rate: rate,
            partial: partial,
            estimated: estimated,
            unpricedModels: unpriced.slice(),
            allUSD: all ? Number(all.total_usd) || 0 : usd,
            todayUSD: today ? Number(today.total_usd) || 0 : null,
            allPartial: all ? !!all.partial : partial,
            todayPartial: today ? !!today.partial : false,
            groups: groups.map(function (g) {
                return {
                    model: g.model, provider: g.provider || '', channel: g.channel_id || '',
                    usd: g.cost_usd == null ? null : Number(g.cost_usd),
                    priced: g.price_set !== false, estimated: !!g.estimated
                };
            })
        };
    }

    var api = { usageDisplay: usageDisplay, fmtUSD: fmtUSD, fmtKSh: fmtKSh };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.VeritySecUsageDisplay = api;
})(typeof window !== 'undefined' ? window : globalThis);
