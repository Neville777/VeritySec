package database

import (
	"fmt"
	"strings"
	"time"
)

// Conversation agent phases. A conversation persists its phase: "light" conversations
// run the channel's default (lightweight) role; "investigation" conversations run the
// full agent. Rows that predate the column are "investigation" (column default), so
// existing conversations keep their behaviour.
const (
	AgentPhaseLight         = "light"
	AgentPhaseInvestigation = "investigation"
)

// NormalizeAgentPhase maps any stored/requested value to a valid phase; unknown or empty
// values become "investigation" (the legacy behaviour).
func NormalizeAgentPhase(phase string) string {
	if strings.EqualFold(strings.TrimSpace(phase), AgentPhaseLight) {
		return AgentPhaseLight
	}
	return AgentPhaseInvestigation
}

// GetConversationAgentPhase returns the persisted phase of a conversation.
func (db *DB) GetConversationAgentPhase(id string) (string, error) {
	var phase string
	err := db.QueryRow(`SELECT COALESCE(agent_phase, '') FROM conversations WHERE id = ?`, strings.TrimSpace(id)).Scan(&phase)
	if err != nil {
		return "", fmt.Errorf("conversation not found")
	}
	return NormalizeAgentPhase(phase), nil
}

// SetConversationAgentPhase persists a phase without touching the role.
func (db *DB) SetConversationAgentPhase(id, phase string) error {
	res, err := db.Exec(`UPDATE conversations SET agent_phase = ?, updated_at = ? WHERE id = ?`,
		NormalizeAgentPhase(phase), time.Now(), strings.TrimSpace(id))
	if err != nil {
		return fmt.Errorf("failed to update conversation phase: %w", err)
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return fmt.Errorf("conversation not found")
	}
	return nil
}

// PromoteConversationToInvestigation atomically moves a "light" conversation to the
// "investigation" phase and sets its role in one UPDATE. changed is false when the
// conversation was not light (already investigating, or missing), so concurrent callers
// cannot both win and the caller can tell whether it performed the transition.
func (db *DB) PromoteConversationToInvestigation(id, roleName string) (changed bool, err error) {
	res, err := db.Exec(`UPDATE conversations SET agent_phase = ?, role_name = ?, updated_at = ? WHERE id = ? AND agent_phase = ?`,
		AgentPhaseInvestigation, normalizeConversationRoleName(roleName), time.Now(), strings.TrimSpace(id), AgentPhaseLight)
	if err != nil {
		return false, fmt.Errorf("failed to promote conversation: %w", err)
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
