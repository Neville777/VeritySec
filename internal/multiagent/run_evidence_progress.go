package multiagent

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"strings"

	"veritysec/internal/adaptive"
	"veritysec/internal/investigation"

	"github.com/cloudwego/eino/schema"
)

const (
	// runEvidenceMinBytes keeps tiny acknowledgement strings ("ok") from resetting
	// the stagnation counter on every model call.
	runEvidenceMinBytes = 16
	// runEvidenceActionWindow is how many recent actions are retained for the
	// adaptive evaluator and repeated-action detection.
	runEvidenceActionWindow = 6
)

// runEvidenceTracker derives investigation progress from the actual tool results
// in the model-facing message state. Unlike counting tool-result messages, a
// successful execution only counts as progress when it produces output that has
// not already been observed in this run.
type runEvidenceTracker struct {
	initialized   bool
	seenResults   map[string]struct{}
	callNames     map[string]string
	callArgs      map[string]string
	evidence      map[string]struct{}
	actions       []investigation.ActionRecord
	totalEvidence int
	lastReported  int
}

type runEvidenceSnapshot struct {
	NewEvidenceSinceLast int
	TotalEvidence        int
	RecentActions        []investigation.ActionRecord
	RecentEvidence       []string
}

func newRunEvidenceTracker() *runEvidenceTracker {
	return &runEvidenceTracker{
		seenResults: make(map[string]struct{}),
		callNames:   make(map[string]string),
		callArgs:    make(map[string]string),
		evidence:    make(map[string]struct{}),
	}
}

func (t *runEvidenceTracker) Observe(messages []*schema.AgenticMessage) runEvidenceSnapshot {
	if t == nil {
		return runEvidenceSnapshot{}
	}
	for _, msg := range messages {
		if msg == nil {
			continue
		}
		for _, block := range msg.ContentBlocks {
			if block == nil || block.FunctionToolCall == nil {
				continue
			}
			call := block.FunctionToolCall
			key := strings.TrimSpace(call.CallID)
			if key == "" {
				key = "sig:" + runEvidenceHash(strings.TrimSpace(call.Name)+"\x00"+call.Arguments)
			}
			t.callNames[key] = strings.TrimSpace(call.Name)
			t.callArgs[key] = runEvidenceHash(call.Arguments)
		}
	}
	for _, msg := range messages {
		if msg == nil {
			continue
		}
		for _, block := range msg.ContentBlocks {
			if block == nil || block.FunctionToolResult == nil {
				continue
			}
			result := block.FunctionToolResult
			key := runEvidenceResultKey(result)
			if _, seen := t.seenResults[key]; seen {
				continue
			}
			t.seenResults[key] = struct{}{}
			if !t.initialized {
				continue
			}
			t.recordResult(result)
		}
	}
	t.initialized = true
	delta := t.totalEvidence - t.lastReported
	if delta < 0 {
		delta = 0
	}
	t.lastReported = t.totalEvidence
	return t.snapshot(delta)
}

func (t *runEvidenceTracker) recordResult(result *schema.FunctionToolResult) {
	callID := strings.TrimSpace(result.CallID)
	name := strings.TrimSpace(result.Name)
	argsHash := ""
	if callID != "" {
		if n := t.callNames[callID]; n != "" {
			name = n
		}
		argsHash = t.callArgs[callID]
	}
	text := agenticFunctionToolResultText(result)
	failed := einoToolResultIsError(name, text) || isInfrastructureFailureText(text)
	outcome := "success"
	evidenceID := ""
	if failed {
		outcome = "failed"
	} else if runEvidenceIsSubstantive(result, text) {
		fingerprint := runEvidenceFingerprint(result)
		if _, seen := t.evidence[fingerprint]; !seen {
			t.evidence[fingerprint] = struct{}{}
			t.totalEvidence++
			evidenceID = "tool:" + fingerprint[:16]
		}
	}
	t.actions = append(t.actions, investigation.ActionRecord{
		ID:         callID,
		Name:       name,
		ArgsHash:   argsHash,
		Outcome:    outcome,
		EvidenceID: evidenceID,
	})
	if len(t.actions) > runEvidenceActionWindow {
		t.actions = t.actions[len(t.actions)-runEvidenceActionWindow:]
	}
}

func (t *runEvidenceTracker) snapshot(delta int) runEvidenceSnapshot {
	snap := runEvidenceSnapshot{
		NewEvidenceSinceLast: delta,
		TotalEvidence:        t.totalEvidence,
		RecentActions:        append([]investigation.ActionRecord(nil), t.actions...),
	}
	start := len(snap.RecentActions) - 3
	if start < 0 {
		start = 0
	}
	seen := make(map[string]struct{})
	for _, action := range snap.RecentActions[start:] {
		if action.EvidenceID == "" {
			continue
		}
		if _, ok := seen[action.EvidenceID]; ok {
			continue
		}
		seen[action.EvidenceID] = struct{}{}
		snap.RecentEvidence = append(snap.RecentEvidence, action.EvidenceID)
	}
	return snap
}

// adaptiveAction evaluates the recent window with the deterministic adaptive
// evaluator. Evidence is scoped to the last three actions so NewEvidence means
// "evidence produced by the recent window", not the cumulative run total.
func (s runEvidenceSnapshot) adaptiveAction(ctx context.Context, used, budget int) (string, string) {
	if len(s.RecentActions) == 0 {
		return "", ""
	}
	state := &investigation.State{
		Usage:   investigation.ResourceUsage{TokensUsed: used, TokenBudget: budget},
		Actions: append([]investigation.ActionRecord(nil), s.RecentActions...),
	}
	for _, id := range s.RecentEvidence {
		state.Evidence = append(state.Evidence, investigation.EvidenceRef{ID: id, Kind: "tool_output"})
	}
	assessment, err := (adaptive.DeterministicEvaluator{}).EvaluateProgress(ctx, state)
	if err != nil || assessment == nil {
		return "", ""
	}
	return assessment.RecommendedAction, assessment.Reason
}

func runEvidenceIsSubstantive(result *schema.FunctionToolResult, text string) bool {
	if len(text) >= runEvidenceMinBytes {
		return true
	}
	if text != "" || result == nil {
		return false
	}
	for _, block := range result.Content {
		if block != nil && block.Type != schema.FunctionToolResultContentBlockTypeText {
			return true
		}
	}
	return false
}

func runEvidenceResultKey(result *schema.FunctionToolResult) string {
	if result == nil {
		return "nil"
	}
	if callID := strings.TrimSpace(result.CallID); callID != "" {
		return "call:" + callID
	}
	return "hash:" + runEvidenceFingerprint(result)
}

func runEvidenceFingerprint(result *schema.FunctionToolResult) string {
	if result == nil {
		return ""
	}
	var b strings.Builder
	b.WriteString(strings.TrimSpace(result.Name))
	for _, block := range result.Content {
		if block == nil {
			continue
		}
		b.WriteByte('\x00')
		b.WriteString(string(block.Type))
		switch {
		case block.Text != nil:
			b.WriteByte('\x00')
			b.WriteString(strings.TrimSpace(block.Text.Text))
		case block.Image != nil:
			b.WriteByte('\x00')
			b.WriteString(strings.TrimSpace(block.Image.URL))
			b.WriteByte('\x00')
			b.WriteString(block.Image.Base64Data)
		case block.File != nil:
			b.WriteByte('\x00')
			b.WriteString(strings.TrimSpace(block.File.URL))
			b.WriteByte('\x00')
			b.WriteString(strings.TrimSpace(block.File.Name))
			b.WriteByte('\x00')
			b.WriteString(block.File.Base64Data)
		}
	}
	return runEvidenceHash(b.String())
}

func runEvidenceHash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])
}
