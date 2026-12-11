package database

import (
	"errors"
	"fmt"
	"strings"
	"time"
)

// Context retrieval is the controlled way an agent asks the environment for
// relevant state. It is not a dump: callers choose kinds, a query and a token
// budget, and every item carries provenance so a model can decide what to trust.

// RetrievedItem is one bounded piece of environment memory.
type RetrievedItem struct {
	Kind           string    `json:"kind"`
	ID             string    `json:"id"`
	Title          string    `json:"title"`
	Summary        string    `json:"summary,omitempty"`
	Status         string    `json:"status,omitempty"`
	Provenance     string    `json:"provenance,omitempty"`
	Confidence     string    `json:"confidence,omitempty"`
	ConversationID string    `json:"conversation_id,omitempty"`
	CreatedAt      time.Time `json:"created_at,omitempty"`
}

// EnvironmentContextPack is a token-bounded retrieval result.
type EnvironmentContextPack struct {
	EnvironmentID   string          `json:"environment_id"`
	Purpose         string          `json:"purpose,omitempty"`
	Query           string          `json:"query,omitempty"`
	Items           []RetrievedItem `json:"items"`
	Counts          map[string]int  `json:"counts"`
	Omitted         int             `json:"omitted"`
	EstimatedTokens int             `json:"estimated_tokens"`
	TokenBudget     int             `json:"token_budget"`
	GeneratedAt     time.Time       `json:"generated_at"`
}

type RetrievalOptions struct {
	Purpose          string
	Query            string
	Kinds            []string
	Limit            int
	TokenBudget      int
	IncludeClosed    bool
	IncludeInferred  bool
	IncludeSensitive bool
	ActorScope       string
	Since            time.Time
}

var retrievalKinds = []string{"work", "objective", "investigation", "evidence", "fact", "hypothesis", "work_event", "activity", "capability", "observation", "link"}

func validRetrievalKinds(kinds []string) (map[string]bool, error) {
	allowed := map[string]bool{}
	for _, k := range retrievalKinds {
		allowed[k] = true
	}
	if len(kinds) == 0 {
		return allowed, nil
	}
	out := map[string]bool{}
	for _, kind := range kinds {
		kind = strings.ToLower(strings.TrimSpace(kind))
		if !allowed[kind] {
			return nil, errors.New("unknown context kind: " + kind)
		}
		out[kind] = true
	}
	return out, nil
}

func estimateTokens(text string) int {
	runes := len([]rune(text))
	return (runes+3)/4 + 8
}

// RetrieveEnvironmentContext returns relevant, provenance-tagged environment
// state within a token budget. It records a governance audit event.
func (db *DB) RetrieveEnvironmentContext(environmentID string, opts RetrievalOptions, actor, conversationID string) (*EnvironmentContextPack, error) {
	environmentID = strings.TrimSpace(environmentID)
	if environmentID == "" {
		return nil, errors.New("environment_id is required")
	}
	if _, err := db.GetEnvironment(environmentID); err != nil {
		return nil, err
	}
	kinds, err := validRetrievalKinds(opts.Kinds)
	if err != nil {
		return nil, err
	}
	limit := opts.Limit
	if limit <= 0 {
		limit = 20
	}
	if limit > 100 {
		limit = 100
	}
	budget := opts.TokenBudget
	if budget <= 0 {
		budget = 2000
	}
	if budget > 16000 {
		budget = 16000
	}
	query := strings.TrimSpace(opts.Query)
	like := "%" + strings.ToLower(query) + "%"
	since := opts.Since.UTC()
	sinceSQL := formatSQLiteUTC(since)
	pack := &EnvironmentContextPack{
		EnvironmentID: environmentID, Purpose: strings.TrimSpace(opts.Purpose), Query: query,
		Items: []RetrievedItem{}, Counts: map[string]int{}, TokenBudget: budget, GeneratedAt: time.Now().UTC(),
	}
	var candidates []RetrievedItem
	add := func(kind string, items []RetrievedItem) {
		pack.Counts[kind] = len(items)
		candidates = append(candidates, items...)
	}

	if kinds["work"] {
		filter := WorkItemFilter{Status: []string{WorkStatusOpen, WorkStatusClaimed, WorkStatusBlocked}, Limit: limit}
		if opts.IncludeClosed && query == "" {
			filter = WorkItemFilter{Limit: limit}
		}
		items, err := db.ListEnvironmentWorkItems(environmentID, filter, actor, conversationID)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for _, w := range items {
			if query != "" && !strings.Contains(strings.ToLower(w.Title+" "+w.Description+" "+w.BlockedReason), strings.ToLower(query)) {
				continue
			}
			summary := w.Description
			if w.BlockedReason != "" {
				summary = strings.TrimSpace(summary + " blocked: " + w.BlockedReason)
			}
			out = append(out, RetrievedItem{Kind: "work", ID: w.ID, Title: w.Title, Summary: trimRetrievalText(summary, 240),
				Status: w.Status, Provenance: "work_item", ConversationID: w.ClaimedByConversation, CreatedAt: w.CreatedAt})
		}
		add("work", out)
	}

	if kinds["objective"] {
		status := ""
		items, err := db.ListEnvironmentObjectives(environmentID, status, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for _, o := range items {
			if !opts.IncludeClosed && (o.Status == ObjectiveStatusAchieved || o.Status == ObjectiveStatusAbandoned) {
				continue
			}
			if query != "" && !strings.Contains(strings.ToLower(o.Title+" "+o.Description), strings.ToLower(query)) {
				continue
			}
			out = append(out, RetrievedItem{Kind: "objective", ID: o.ID, Title: o.Title, Summary: trimRetrievalText(o.Description, 240),
				Status: o.Status, Provenance: "objective", ConversationID: o.ConversationID, CreatedAt: o.CreatedAt})
		}
		add("objective", out)
	}

	if kinds["investigation"] {
		rows, err := db.Query(`SELECT id, title, status, conversation_id, created_at FROM investigations
			WHERE environment_id=? AND (? = '' OR lower(title) LIKE ?) ORDER BY created_at DESC LIMIT ?`,
			environmentID, query, like, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for rows.Next() {
			var it RetrievedItem
			var created string
			if err := rows.Scan(&it.ID, &it.Title, &it.Status, &it.ConversationID, &created); err != nil {
				rows.Close()
				return nil, err
			}
			it.Kind, it.Provenance = "investigation", "investigation"
			it.CreatedAt, _ = parseActivityTime(created)
			out = append(out, it)
		}
		rows.Close()
		add("investigation", out)
	}

	if kinds["evidence"] {
		rows, err := db.Query(`SELECT id, title, kind, source_tool, created_at FROM evidence
			WHERE environment_id=? AND (? = '' OR lower(title) LIKE ?) AND created_at >= ?
			ORDER BY created_at DESC LIMIT ?`, environmentID, query, like, sinceSQL, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for rows.Next() {
			var it RetrievedItem
			var created, sourceTool string
			if err := rows.Scan(&it.ID, &it.Title, &it.Status, &sourceTool, &created); err != nil {
				rows.Close()
				return nil, err
			}
			it.Kind, it.Provenance = "evidence", "evidence"
			if sourceTool != "" {
				it.Provenance += ":" + sourceTool
			}
			it.CreatedAt, _ = parseActivityTime(created)
			out = append(out, it)
		}
		rows.Close()
		add("evidence", out)
	}

	if kinds["fact"] {
		rows, err := db.Query(`SELECT fact_key, summary, confidence, source_conversation_id, created_at FROM project_facts
			WHERE environment_id=? AND confidence IN ('confirmed','tentative') AND (? = '' OR lower(fact_key) LIKE ? OR lower(summary) LIKE ?)
			ORDER BY CASE confidence WHEN 'confirmed' THEN 0 ELSE 1 END, updated_at DESC LIMIT ?`,
			environmentID, query, like, like, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for rows.Next() {
			var it RetrievedItem
			var created string
			if err := rows.Scan(&it.Title, &it.Summary, &it.Confidence, &it.ConversationID, &created); err != nil {
				rows.Close()
				return nil, err
			}
			it.Kind, it.Provenance = "fact", "fact"
			it.CreatedAt, _ = parseActivityTime(created)
			out = append(out, it)
		}
		rows.Close()
		add("fact", out)
	}

	if kinds["hypothesis"] {
		rows, err := db.Query(`SELECT id, title, status, conversation_id, created_at FROM hypotheses
			WHERE environment_id=? AND (? = '' OR lower(title) LIKE ?) ORDER BY created_at DESC LIMIT ?`,
			environmentID, query, like, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for rows.Next() {
			var it RetrievedItem
			var created string
			if err := rows.Scan(&it.ID, &it.Title, &it.Status, &it.ConversationID, &created); err != nil {
				rows.Close()
				return nil, err
			}
			it.Kind, it.Provenance = "hypothesis", "hypothesis"
			it.CreatedAt, _ = parseActivityTime(created)
			out = append(out, it)
		}
		rows.Close()
		add("hypothesis", out)
	}

	if kinds["work_event"] {
		events, err := db.ListEnvironmentWorkEvents(environmentID, "", limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for _, e := range events {
			if query != "" && !strings.Contains(strings.ToLower(e.EventType+" "+e.DetailJSON), strings.ToLower(query)) {
				continue
			}
			out = append(out, RetrievedItem{Kind: "work_event", ID: e.ID, Title: e.EventType, Summary: trimRetrievalText(e.DetailJSON, 200),
				Provenance: "work_event", ConversationID: e.ConversationID, CreatedAt: e.CreatedAt})
		}
		add("work_event", out)
	}

	if kinds["activity"] {
		activity, err := db.ListEnvironmentActivity(environmentID, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for _, a := range activity {
			if query != "" && !strings.Contains(strings.ToLower(a.ToolName+" "+a.Arguments+" "+a.Error), strings.ToLower(query)) {
				continue
			}
			out = append(out, RetrievedItem{Kind: "activity", ID: a.ID, Title: a.ToolName, Status: a.Status,
				Summary: trimRetrievalText(a.Error, 200), Provenance: "tool_execution", ConversationID: a.ConversationID, CreatedAt: a.StartTime})
		}
		add("activity", out)
	}

	if kinds["capability"] {
		caps, err := db.ListEnvironmentCapabilities(environmentID, "", limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for _, c := range caps {
			if query != "" && !strings.Contains(strings.ToLower(c.ToolName+" "+c.State+" "+c.Source), strings.ToLower(query)) {
				continue
			}
			out = append(out, RetrievedItem{Kind: "capability", ID: c.ToolName, Title: c.ToolName, Status: c.State,
				Summary: strings.TrimSpace(c.Source + " " + c.ImplementationVersion), Provenance: "capability", CreatedAt: c.UpdatedAt})
		}
		add("capability", out)
	}

	if kinds["observation"] {
		access, accessErr := db.ObservationAccess(environmentID, actor, opts.ActorScope)
		if accessErr != nil {
			return nil, accessErr
		}
		states := "'OBSERVED','VALIDATED'"
		if opts.IncludeInferred && access.CanInferred {
			states += ",'INFERRED'"
		}
		q := `SELECT id, artifact_id, subject, predicate, COALESCE(object,''), confidence, epistemic_state, sensitivity, created_at
			FROM environment_artifact_observations
			WHERE environment_id=? AND status='active' AND epistemic_state IN (` + states + `)
			AND (? = '' OR lower(subject) LIKE ? OR lower(predicate) LIKE ? OR lower(object) LIKE ?)`
		if !opts.IncludeSensitive || !access.CanSensitive {
			q += ` AND sensitivity NOT IN ('secret','restricted')`
		}
		q += ` ORDER BY confidence DESC, created_at DESC LIMIT ?`
		rows, err := db.Query(q, environmentID, query, like, like, like, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for rows.Next() {
			var it RetrievedItem
			var subject, predicate, object, state, sensitivity, created string
			var confidence float64
			if err := rows.Scan(&it.ID, &it.Provenance, &subject, &predicate, &object, &confidence, &state, &sensitivity, &created); err != nil {
				rows.Close()
				return nil, err
			}
			it.Kind = "observation"
			it.Title = strings.TrimSpace(subject + " " + predicate + " " + object)
			it.Status = state
			it.Provenance = "artifact_observation:" + it.Provenance
			it.Confidence = fmt.Sprintf("%.2f", confidence)
			it.CreatedAt, _ = parseActivityTime(created)
			out = append(out, it)
		}
		rows.Close()
		add("observation", out)
	}

	if kinds["link"] {
		access, accessErr := db.ObservationAccess(environmentID, actor, opts.ActorScope)
		if accessErr != nil {
			return nil, accessErr
		}
		states := "'OBSERVED','HYPOTHESIS'"
		if opts.IncludeInferred && access.CanInferred {
			states += ",'INFERRED'"
		}
		q := `SELECT id, from_kind, from_id, to_kind, to_id, relation, epistemic_state, confidence, created_at
			FROM environment_knowledge_links
			WHERE environment_id=? AND epistemic_state IN (` + states + `)
			AND (? = '' OR lower(relation) LIKE ? OR lower(from_id) LIKE ? OR lower(to_id) LIKE ?)`
		q += ` ORDER BY confidence DESC, created_at DESC LIMIT ?`
		rows, err := db.Query(q, environmentID, query, like, like, like, limit)
		if err != nil {
			return nil, err
		}
		var out []RetrievedItem
		for rows.Next() {
			var it RetrievedItem
			var fromKind, fromID, toKind, toID, relation, state, created string
			var confidence float64
			if err := rows.Scan(&it.ID, &fromKind, &fromID, &toKind, &toID, &relation, &state, &confidence, &created); err != nil {
				rows.Close()
				return nil, err
			}
			it.Kind = "link"
			it.Title = relation + ": " + fromKind + ":" + fromID + " -> " + toKind + ":" + toID
			it.Status = state
			it.Provenance = "knowledge_link"
			it.Confidence = fmt.Sprintf("%.2f", confidence)
			it.CreatedAt, _ = parseActivityTime(created)
			out = append(out, it)
		}
		rows.Close()
		add("link", out)
	}

	total := len(candidates)
	used := 0
	for _, item := range candidates {
		cost := estimateTokens(item.Title + item.Summary + item.Provenance)
		if used+cost > budget {
			continue
		}
		used += cost
		pack.Items = append(pack.Items, item)
	}
	pack.Omitted = total - len(pack.Items)
	pack.EstimatedTokens = used

	detail := mustMarshalString(map[string]interface{}{
		"purpose": pack.Purpose, "query": pack.Query, "kinds": opts.Kinds,
		"items": len(pack.Items), "omitted": pack.Omitted, "tokens": used, "budget": budget,
	})
	_ = db.AppendEnvironmentAudit(environmentID, actor, "context.retrieved", "", detail)
	return pack, nil
}

func trimRetrievalText(s string, limit int) string {
	s = strings.TrimSpace(s)
	if limit <= 0 || len([]rune(s)) <= limit {
		return s
	}
	r := []rune(s)
	return string(r[:limit]) + "…"
}
