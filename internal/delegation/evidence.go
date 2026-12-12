package delegation

import (
	"strconv"
	"strings"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
)

const (
	evidenceItemChars  = 6000
	evidenceTotalChars = 24000
)

func stripRefPrefix(ref string) string {
	ref = strings.TrimSpace(ref)
	for _, p := range []string{"mcp_execution:", "execution:", "evidence:", "artifact:"} {
		if strings.HasPrefix(strings.ToLower(ref), p) {
			return strings.TrimSpace(ref[len(p):])
		}
	}
	return ref
}

// resolveEvidence checks that every reference belongs to the SAME environment as the conversation, is readable by the
// user, and returns its bounded content. A reference that does not exist and one that belongs to another environment
// are indistinguishable to the caller (evidence_not_in_environment), so ids of other environments are not probed.
func (s *Service) resolveEvidence(envID string, p authctx.Principal, refs []string) ([]EvidenceItem, *Denial) {
	if len(refs) == 0 {
		return nil, nil
	}
	if !s.DB.EnvironmentAccessibleBy(envID, p.UserID, p.ScopeFor("chat:write")) {
		return nil, deny(CodeEvidenceNotInEnv, "the environment is not readable by you")
	}
	store := &database.EvidenceStore{Root: s.EvidenceRoot}
	out := make([]EvidenceItem, 0, len(refs))
	budget := evidenceTotalChars
	for _, raw := range refs {
		ref := stripRefPrefix(raw)
		item, ok := s.resolveOne(envID, ref, store)
		if !ok {
			return nil, deny(CodeEvidenceNotInEnv, "evidence reference %q was not found in this environment", truncate(raw, 80))
		}
		limit := evidenceItemChars
		if limit > budget {
			limit = budget
		}
		if r := []rune(item.Content); len(r) > limit {
			item.Content, item.Truncated = string(r[:limit]), true
		}
		budget -= len([]rune(item.Content))
		if budget < 0 {
			budget = 0
		}
		out = append(out, item)
	}
	return out, nil
}

func (s *Service) conversationEnvironment(conversationID string) string {
	if strings.TrimSpace(conversationID) == "" {
		return ""
	}
	env, err := s.DB.ResolveEnvironmentForConversation(conversationID)
	if err != nil || env == nil {
		return ""
	}
	return env.ID
}

func (s *Service) resolveOne(envID, ref string, store *database.EvidenceStore) (EvidenceItem, bool) {
	if ref == "" {
		return EvidenceItem{}, false
	}
	// A recorded tool execution.
	if exec, err := s.DB.GetToolExecution(ref); err == nil && exec != nil {
		var owner string
		_ = s.DB.QueryRow(`SELECT COALESCE(environment_id,'') FROM tool_executions WHERE id = ?`, ref).Scan(&owner)
		if owner = strings.TrimSpace(owner); owner == "" {
			owner = s.conversationEnvironment(exec.ConversationID)
		}
		if owner != envID {
			return EvidenceItem{}, false
		}
		var text strings.Builder
		if exec.Result != nil {
			for _, c := range exec.Result.Content {
				text.WriteString(c.Text)
				text.WriteString("\n")
			}
		}
		if text.Len() == 0 && exec.Error != "" {
			text.WriteString("error: " + exec.Error)
		}
		return EvidenceItem{Ref: ref, Kind: "tool_execution", Title: exec.ToolName + " (" + exec.Status + ")", Content: strings.TrimSpace(text.String())}, true
	}
	// Stored evidence.
	if ev, err := s.DB.GetEvidence(ref); err == nil && ev != nil {
		owner := strings.TrimSpace(ev.EnvironmentID)
		if owner == "" {
			owner = s.engagementEnvironment(ev.EngagementID)
		}
		if owner != envID {
			return EvidenceItem{}, false
		}
		item := EvidenceItem{Ref: ref, Kind: "evidence", Title: strings.TrimSpace(ev.Title + " [" + ev.Kind + "]")}
		if database.IsTextEvidenceKind(ev.Kind) {
			if data, rerr := store.Read(ev); rerr == nil {
				item.Content = string(data)
			} else {
				item.Content = "(stored output unavailable: " + rerr.Error() + ")"
			}
		} else {
			item.Content = "(non-text evidence; content not included)"
		}
		return item, true
	}
	// An environment artifact: only its description is projected, never its bytes.
	if a, err := s.DB.GetEnvironmentArtifact(envID, ref); err == nil && a != nil {
		title := strings.TrimSpace(a.Title)
		if title == "" {
			title = a.Kind
		}
		return EvidenceItem{Ref: ref, Kind: "artifact", Title: title,
			Content: "artifact " + a.Kind + " (" + a.ContentType + ", " + strconv.FormatInt(a.SizeBytes, 10) + " bytes); content not included, the delegate may use read_evidence if it is readable evidence"}, true
	}
	return EvidenceItem{}, false
}

func (s *Service) engagementEnvironment(engagementID string) string {
	if strings.TrimSpace(engagementID) == "" {
		return ""
	}
	var env string
	_ = s.DB.QueryRow(`SELECT COALESCE(environment_id,'') FROM engagements WHERE id = ?`, engagementID).Scan(&env)
	return strings.TrimSpace(env)
}
