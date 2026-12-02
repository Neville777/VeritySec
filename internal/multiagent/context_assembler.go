package multiagent

import (
	"fmt"
	"strings"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

// EngagementContextBrief is a compact, structured summary of an engagement's current state,
// built from durable stores (not conversation history). It is injected into the system prompt
// so the model can reason about the engagement without resending the full conversation.
type EngagementContextBrief struct {
	EngagementID string
	Name         string
	Objective    string
	Target       string
	Scope        string
	Stage        string
	Status       string

	AssetSummary      string
	FindingSummary    string
	EvidenceSummary   string
	HypothesisSummary string
	ExecutionSummary  string
	BlockedExecutions string
}

// AssembleEngagementContext builds a context brief from durable engagement state.
// This replaces the need to resend full conversation history — the model gets a compact,
// accurate picture of what the engagement knows right now.
func AssembleEngagementContext(db *database.DB, engagementID string, logger *zap.Logger) (*EngagementContextBrief, error) {
	if db == nil || strings.TrimSpace(engagementID) == "" {
		return nil, nil
	}

	eng, err := db.GetEngagement(engagementID)
	if err != nil {
		return nil, fmt.Errorf("get engagement: %w", err)
	}

	brief := &EngagementContextBrief{
		EngagementID: eng.ID,
		Name:         eng.Name,
		Objective:    eng.Objective,
		Target:       eng.Target,
		Scope:        string(eng.ScopeJSON),
		Status:       eng.Status,
	}

	// Current stage
	if stages, err := db.ListAssessmentStages(engagementID); err == nil {
		if cur := database.CurrentStage(stages); cur != nil {
			brief.Stage = cur.Stage
		}
	}

	// Findings (vulnerabilities)
	brief.FindingSummary = assembleFindings(db, engagementID)

	// Evidence summary (counts + recent items, not full content)
	brief.EvidenceSummary = assembleEvidenceSummary(db, engagementID)

	// Hypotheses
	brief.HypothesisSummary = assembleHypotheses(db, engagementID)

	// Recent executions
	brief.ExecutionSummary = assembleRecentExecutions(db, engagementID)

	// Blocked executions
	brief.BlockedExecutions = assembleBlockedExecutions(db, engagementID)

	return brief, nil
}

// FormatAsSystemBlock renders the brief as a compact text block for system prompt injection.
func (b *EngagementContextBrief) FormatAsSystemBlock() string {
	if b == nil {
		return ""
	}
	var sb strings.Builder
	sb.WriteString("## Current Engagement State (from durable storage)\n\n")
	sb.WriteString(fmt.Sprintf("Engagement: %s (%s)\n", b.Name, b.EngagementID))
	sb.WriteString(fmt.Sprintf("Objective: %s\n", b.Objective))
	sb.WriteString(fmt.Sprintf("Target: %s\n", b.Target))
	sb.WriteString(fmt.Sprintf("Status: %s\n", b.Status))
	if b.Stage != "" {
		sb.WriteString(fmt.Sprintf("Current Stage: %s\n", b.Stage))
	}
	if b.Scope != "" && b.Scope != "{}" && b.Scope != "null" {
		sb.WriteString(fmt.Sprintf("Scope: %s\n", b.Scope))
	}

	if b.FindingSummary != "" {
		sb.WriteString("\n### Confirmed Findings\n")
		sb.WriteString(b.FindingSummary)
		sb.WriteString("\n")
	}

	if b.EvidenceSummary != "" {
		sb.WriteString("\n### Evidence Collected\n")
		sb.WriteString(b.EvidenceSummary)
		sb.WriteString("\n")
	}

	if b.HypothesisSummary != "" {
		sb.WriteString("\n### Active Hypotheses\n")
		sb.WriteString(b.HypothesisSummary)
		sb.WriteString("\n")
	}

	if b.ExecutionSummary != "" {
		sb.WriteString("\n### Recent Tool Executions\n")
		sb.WriteString(b.ExecutionSummary)
		sb.WriteString("\n")
	}

	if b.BlockedExecutions != "" {
		sb.WriteString("\n### Blocked Executions (evidence retrieval failed)\n")
		sb.WriteString(b.BlockedExecutions)
		sb.WriteString("\n")
	}

	sb.WriteString("\nThis state is from durable storage and survives context compaction. Use query_execution_result or read_evidence to retrieve full tool outputs. Do not re-execute tools whose results are already recorded above.\n")

	return sb.String()
}

func assembleFindings(db *database.DB, engagementID string) string {
	findings, err := db.ListEngagementFindings(engagementID)
	if err != nil || len(findings) == 0 {
		return ""
	}
	var sb strings.Builder
	for i, f := range findings {
		if i >= 10 {
			sb.WriteString(fmt.Sprintf("... and %d more findings\n", len(findings)-10))
			break
		}
		sb.WriteString(fmt.Sprintf("- [%s] %s: %s", f.Severity, f.Title, truncate(f.Description, 120)))
		if f.ID != "" {
			sb.WriteString(fmt.Sprintf(" (id: %s)", f.ID))
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func assembleEvidenceSummary(db *database.DB, engagementID string) string {
	evidence, err := db.ListEvidence(engagementID)
	if err != nil {
		return ""
	}
	if len(evidence) == 0 {
		return "No evidence collected yet.\n"
	}

	// Count by kind
	kindCounts := make(map[string]int)
	var totalSize int64
	for _, e := range evidence {
		kindCounts[e.Kind]++
		totalSize += e.SizeBytes
	}

	var sb strings.Builder
	sb.WriteString(fmt.Sprintf("Total: %d items, %s\n", len(evidence), formatBytes(totalSize)))
	for kind, count := range kindCounts {
		sb.WriteString(fmt.Sprintf("  %s: %d\n", kind, count))
	}

	// Show most recent 5
	sb.WriteString("Recent:\n")
	start := 0
	if len(evidence) > 5 {
		start = len(evidence) - 5
	}
	for _, e := range evidence[start:] {
		sb.WriteString(fmt.Sprintf("  - %s (%s, %s) [evidence: %s]\n", e.Title, e.Kind, formatBytes(e.SizeBytes), e.ID))
	}
	return sb.String()
}

func assembleHypotheses(db *database.DB, engagementID string) string {
	hyps, err := db.ListHypotheses(engagementID)
	if err != nil || len(hyps) == 0 {
		return ""
	}
	var sb strings.Builder
	for i, h := range hyps {
		if i >= 5 {
			sb.WriteString(fmt.Sprintf("... and %d more hypotheses\n", len(hyps)-5))
			break
		}
		sb.WriteString(fmt.Sprintf("- [%s] %s", h.Status, h.Title))
		if h.ID != "" {
			sb.WriteString(fmt.Sprintf(" (id: %s)", h.ID))
		}
		sb.WriteString("\n")
	}
	return sb.String()
}

func assembleRecentExecutions(db *database.DB, engagementID string) string {
	executions, err := db.ListRecentExecutionsForEngagement(engagementID, 10)
	if err != nil || len(executions) == 0 {
		return ""
	}

	var sb strings.Builder
	for _, e := range executions {
		dur := ""
		if e.EndTime != nil {
			dur = fmt.Sprintf(", %s", e.Duration.Round(time.Millisecond))
		}
		evidTag := ""
		if ev, evErr := db.GetEvidenceByExecutionID(e.ID); evErr == nil && ev != nil {
			evidTag = " [has evidence]"
		}
		sb.WriteString(fmt.Sprintf("- %s: %s%s%s (id: %s)\n", e.ToolName, e.Status, dur, evidTag, e.ID))
	}
	return sb.String()
}

func assembleBlockedExecutions(db *database.DB, engagementID string) string {
	blocked, err := db.ListBlockedExecutions(engagementID, 10)
	if err != nil || len(blocked) == 0 {
		return ""
	}
	var sb strings.Builder
	for _, b := range blocked {
		reason := b.BlockedReason
		if reason == "" {
			reason = "recovery exhausted"
		}
		sb.WriteString(fmt.Sprintf("- %s: %s (attempts: %d, reason: %s)\n", b.ExecutionID, b.EvidenceState, b.RecoveryAttempts, reason))
	}
	sb.WriteString("Do NOT re-execute blocked tools. Use query_execution_result to check if the original execution has usable data.\n")
	return sb.String()
}

func truncate(s string, maxRunes int) string {
	runes := []rune(s)
	if len(runes) <= maxRunes {
		return s
	}
	return string(runes[:maxRunes-3]) + "..."
}

func formatBytes(b int64) string {
	switch {
	case b >= 1<<20:
		return fmt.Sprintf("%.1f MiB", float64(b)/float64(1<<20))
	case b >= 1<<10:
		return fmt.Sprintf("%.1f KiB", float64(b)/float64(1<<10))
	default:
		return fmt.Sprintf("%d B", b)
	}
}
