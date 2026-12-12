// Pure mapping from a /api/config/model-readiness report to a badge state.
// States: connected | available | compatible | policy_restricted | unavailable | not_tested.
// "compatible" is only ever returned when the application workload was actually verified.
(function (root) {
    'use strict';

    const REASON_LABELS = {
        auth_failed: ['auth failed', 'chat.readinessReasonAuth'],
        quota_or_billing: ['quota or billing', 'chat.readinessReasonQuota'],
        rate_limited: ['rate limited', 'chat.readinessReasonRate'],
        network_error: ['network error', 'chat.readinessReasonNetwork'],
        tls_error: ['network error', 'chat.readinessReasonNetwork'],
        policy_refusal: ['policy refusal', 'chat.readinessReasonPolicy']
    };

    const STATE_META = {
        compatible: ['Compatible', 'chat.readinessCompatible', 'ok', '✓'],
        available: ['Available', 'chat.readinessAvailable', 'info', '●'],
        connected: ['Connected', 'chat.readinessConnected', 'info', '●'],
        policy_restricted: ['Policy restricted', 'chat.readinessPolicyRestricted', 'warn', '!'],
        unavailable: ['Unavailable', 'chat.readinessUnavailable', 'error', '✕'],
        not_tested: ['Not tested', 'chat.readinessNotTested', 'neutral', '?']
    };

    function layerStatus(layer) { return layer && layer.status ? layer.status : 'not_checked'; }

    function failingLayer(report) {
        const layers = [report.connectivity, report.capability, report.compatibility];
        for (let i = 0; i < layers.length; i++) {
            const s = layerStatus(layers[i]);
            if (s === 'unavailable' || s === 'policy_restricted' || s === 'degraded') return layers[i];
        }
        return null;
    }

    // modelReadinessBadge(report) -> { state, label, labelKey, severity, icon, reason, reasonKey,
    //   reasonText, compatTested, detail, checkedAt }
    function modelReadinessBadge(report) {
        let state = 'not_tested';
        let reason = '';
        let detail = '';
        let checkedAt = '';
        let compatTested = false;
        const r = report && typeof report === 'object' ? report : null;
        if (r && r.connectivity) {
            const conn = layerStatus(r.connectivity);
            const cap = layerStatus(r.capability);
            const compat = layerStatus(r.compatibility);
            compatTested = compat !== 'not_checked';
            const bad = failingLayer(r);
            checkedAt = (r.compatibility && r.compatibility.checked_at) || (r.capability && r.capability.checked_at) ||
                (r.connectivity && r.connectivity.checked_at) || '';
            if (r.overall === 'policy_restricted' || compat === 'policy_restricted') {
                state = 'policy_restricted';
                const l = compat === 'policy_restricted' ? r.compatibility : (bad || r.compatibility);
                reason = (l && l.reason) || 'policy_refusal';
                detail = (l && l.detail) || '';
            } else if (r.overall === 'unavailable' || conn === 'unavailable' || cap === 'unavailable' || compat === 'unavailable') {
                state = 'unavailable';
                reason = (bad && bad.reason) || '';
                detail = (bad && bad.detail) || '';
            } else if (r.compatibility_verified === true && r.ready === true && compat === 'ready') {
                state = 'compatible';
            } else if (conn === 'ready' && cap === 'ready') {
                state = 'available';
            } else if (conn === 'ready') {
                state = 'connected';
                if (bad) { reason = bad.reason || ''; detail = bad.detail || ''; }
            }
            if (state === 'available' && bad) { reason = bad.reason || ''; detail = bad.detail || ''; }
        }
        const meta = STATE_META[state];
        const rl = REASON_LABELS[reason];
        return {
            state: state,
            label: meta[0],
            labelKey: meta[1],
            severity: meta[2],
            icon: meta[3],
            reason: reason,
            reasonText: rl ? rl[0] : (reason && reason !== 'ok' && reason !== 'not_checked' ? reason.replace(/_/g, ' ') : ''),
            reasonKey: rl ? rl[1] : '',
            compatTested: compatTested && state !== 'not_tested',
            detail: detail,
            checkedAt: checkedAt
        };
    }

    const api = { modelReadinessBadge: modelReadinessBadge };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.VeritySecModelReadiness = api;
})(typeof window !== 'undefined' ? window : globalThis);
