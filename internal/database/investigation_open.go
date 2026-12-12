package database

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"sync"
	"unicode/utf8"

	"github.com/google/uuid"
)

// Limits for investigation cases opened by a model through a tool call.
const (
	MaxOpenInvestigationChecks    = 25
	MaxOpenInvestigationTitle     = 200
	MaxOpenInvestigationObjective = 1000
	MaxOpenInvestigationQuestion  = 500
	MaxOpenInvestigationIDLen     = 64
)

var openInvestigationIDPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.:-]*$`)

var openInvestigationMu sync.Mutex

// OpenEnvironmentInvestigation opens (or returns the existing) investigation case of the conversation's
// environment. It is idempotent per (environment, case_id): a repeat returns the existing case and, if it is still
// open, binds it to this conversation too. It only records a plan; it runs nothing.
func (db *DB) OpenEnvironmentInvestigation(environmentID, conversationID, caseID, title, objective string, checks []CheckSpec) (inv *Investigation, created bool, err error) {
	environmentID = strings.TrimSpace(environmentID)
	conversationID = strings.TrimSpace(conversationID)
	caseID = strings.TrimSpace(caseID)
	title = strings.TrimSpace(title)
	objective = strings.TrimSpace(objective)
	if environmentID == "" || conversationID == "" {
		return nil, false, errors.New("an environment and a conversation are required")
	}
	if caseID == "" {
		caseID = "case-" + uuid.NewString()[:8]
	}
	if len(caseID) > MaxOpenInvestigationIDLen || !openInvestigationIDPattern.MatchString(caseID) {
		return nil, false, fmt.Errorf("case_id must be 1-%d characters of letters, digits, '_', '.', ':' or '-'", MaxOpenInvestigationIDLen)
	}
	if title == "" || utf8.RuneCountInString(title) > MaxOpenInvestigationTitle {
		return nil, false, fmt.Errorf("title is required and must be at most %d characters", MaxOpenInvestigationTitle)
	}
	if utf8.RuneCountInString(objective) > MaxOpenInvestigationObjective {
		return nil, false, fmt.Errorf("objective must be at most %d characters", MaxOpenInvestigationObjective)
	}
	if len(checks) == 0 || len(checks) > MaxOpenInvestigationChecks {
		return nil, false, fmt.Errorf("checks must contain 1-%d items", MaxOpenInvestigationChecks)
	}
	seen := map[string]bool{}
	clean := make([]CheckSpec, 0, len(checks))
	for _, c := range checks {
		c.CheckID, c.Question = strings.TrimSpace(c.CheckID), strings.TrimSpace(c.Question)
		if len(c.CheckID) > MaxOpenInvestigationIDLen || !openInvestigationIDPattern.MatchString(c.CheckID) {
			return nil, false, fmt.Errorf("check_id %q is invalid: use 1-%d characters of letters, digits, '_', '.', ':' or '-'", c.CheckID, MaxOpenInvestigationIDLen)
		}
		if c.Question == "" || utf8.RuneCountInString(c.Question) > MaxOpenInvestigationQuestion {
			return nil, false, fmt.Errorf("check %q needs a question of at most %d characters", c.CheckID, MaxOpenInvestigationQuestion)
		}
		if seen[c.CheckID] {
			return nil, false, fmt.Errorf("duplicate check_id %q", c.CheckID)
		}
		seen[c.CheckID] = true
		clean = append(clean, c)
	}

	openInvestigationMu.Lock()
	defer openInvestigationMu.Unlock()
	existing, err := db.ListEnvironmentInvestigations(environmentID)
	if err != nil {
		return nil, false, err
	}
	for _, e := range existing {
		if e.CaseID != caseID {
			continue
		}
		if e.Status == InvestigationStatusPending || e.Status == InvestigationStatusRunning {
			if e, err = db.ResumeInvestigationForConversation(environmentID, e.ID, conversationID, "model"); err != nil {
				return nil, false, err
			}
		}
		return e, false, nil
	}
	inv, err = db.CreateInvestigation(&Investigation{ConversationID: conversationID, CaseID: caseID, Title: title, Objective: objective}, clean)
	if err != nil {
		return nil, false, err
	}
	if inv.EnvironmentID != environmentID {
		return nil, false, errors.New("conversation does not belong to this environment")
	}
	_ = db.AppendInvestigationEvent(&InvestigationEvent{InvestigationID: inv.ID, Type: "InvestigationOpened", Source: "agent",
		CorrelationID: "open-" + inv.ID,
		PayloadJSON:   fmt.Sprintf(`{"case_id":%q,"conversation_id":%q,"checks":%d}`, caseID, conversationID, len(clean))})
	return inv, true, nil
}
