// Pure mapping from a conversation's persisted agent phase/role (and an escalation Decision)
// to what the chat page shows. Text + icon, never colour alone.
// Phases: light | investigation. A missing/unknown phase is "investigation" (legacy rows).
(function (root) {
    'use strict';

    const PHASE_META = {
        light: ['Light chat', 'chat.phaseLight', '○'],
        investigation: ['Investigation agent', 'chat.phaseInvestigation', '◆']
    };

    // Refusal reason codes returned by POST /api/conversations/:id/start-investigation.
    const REFUSAL_META = {
        provider_policy_restricted: ['The model provider refused this workload, so the investigation was not started. Choose another channel or model and try again.', 'chat.escalationProviderPolicy'],
        unauthorized: ['You are not authorized to start an investigation in this conversation.', 'chat.escalationUnauthorized'],
        environment_forbidden: ['You do not have access to this conversation\'s environment.', 'chat.escalationEnvForbidden'],
        environment_unavailable: ['No usable environment is available for this conversation.', 'chat.escalationEnvUnavailable'],
        investigation_role_missing: ['The configured investigation role does not exist.', 'chat.escalationRoleMissing'],
        investigation_role_disabled: ['The configured investigation role is disabled.', 'chat.escalationRoleDisabled'],
        conversation_not_found: ['Conversation not found.', 'chat.escalationNotFound'],
        invalid_request: ['The request was incomplete.', 'chat.escalationInvalid'],
        persistence_failed: ['The investigation could not be saved. Nothing changed; try again.', 'chat.escalationFailed']
    };

    function normalizePhase(phase) {
        return String(phase || '').trim().toLowerCase() === 'light' ? 'light' : 'investigation';
    }

    // agentPhaseIndicator(conversation) -> { phase, label, labelKey, icon, role, showStart, text }
    // `text` is the English fallback of the full label ("Light chat" / "Investigation agent · role").
    function agentPhaseIndicator(conversation) {
        const c = conversation && typeof conversation === 'object' ? conversation : {};
        const phase = normalizePhase(c.agentPhase || c.agent_phase);
        const role = String(c.roleName || c.role_name || '').trim();
        const meta = PHASE_META[phase];
        const showRole = phase === 'investigation' && role !== '';
        return {
            phase: phase,
            label: meta[0],
            labelKey: meta[1],
            icon: meta[2],
            role: role,
            showStart: phase === 'light',
            text: showRole ? meta[0] + ' · ' + role : meta[0]
        };
    }

    // escalationOutcome(decision) -> { ok, changed, severity, reason, message, messageKey }
    // A refusal is explicit and non-blocking (severity "warn"); success is "info".
    function escalationOutcome(decision) {
        const d = decision && typeof decision === 'object' ? decision : {};
        if (d.allowed) {
            return { ok: true, changed: !!d.changed, severity: 'info', reason: d.reason || '', message: '', messageKey: '' };
        }
        const reason = d.reason || 'persistence_failed';
        const meta = REFUSAL_META[reason];
        return {
            ok: false,
            changed: false,
            severity: 'warn',
            reason: reason,
            message: meta ? meta[0] : (d.detail || 'The investigation was not started.'),
            messageKey: meta ? meta[1] : ''
        };
    }

    const api = { agentPhaseIndicator: agentPhaseIndicator, escalationOutcome: escalationOutcome, normalizePhase: normalizePhase };
    if (typeof module !== 'undefined' && module.exports) module.exports = api;
    root.VeritySecAgentPhase = api;
})(typeof window !== 'undefined' ? window : globalThis);
