package database

import (
	"strings"
	"time"
)

// Environment is the persistent context within which all investigations, executions,
// and knowledge accumulate. It is built on top of a Project and organises its state
// into five domains:
//
//   - System Memory:   what the environment knows about its structure and architecture
//   - Knowledge Memory: verified facts, hypotheses, evidence, and attack chains
//   - Work Memory:     active investigations, plans, executions, and checklists
//   - Capabilities:   tools, skills, and agents available to work within it
//   - Governance:     permissions, budgets, audit events, and human approvals
//
// A Project is the durable identity; Environment is the domain-aware view of it.
// Multiple agents, models, and sessions can operate within the same environment
// without sharing a conversation — the state they produce persists independently of
// whichever runtime produced it.
type Environment struct {
	ID          string    `json:"id"`
	Name        string    `json:"name"`
	Description string    `json:"description,omitempty"`
	Status      string    `json:"status"` // active | archived
	CreatedAt   time.Time `json:"created_at"`
	UpdatedAt   time.Time `json:"updated_at"`
}

// EnvironmentSummary is an at-a-glance view of an environment's state across domains.
type EnvironmentSummary struct {
	Environment Environment `json:"environment"`

	// System Memory
	FactCount int `json:"fact_count"` // confirmed + tentative project facts

	// Knowledge Memory
	EvidenceCount     int `json:"evidence_count"`
	HypothesisCount   int `json:"hypothesis_count"`
	VulnerabilityCount int `json:"vulnerability_count"`
	AttackChainNodes  int `json:"attack_chain_nodes"`

	// Work Memory
	ActiveInvestigations int `json:"active_investigations"`
	RunningPlanSteps     int `json:"running_plan_steps"`
	OpenEngagements      int `json:"open_engagements"`

	// Capabilities (what has been used in this environment)
	ToolExecutionCount int `json:"tool_execution_count"`

	// Governance
	ActiveBudgetTokens int `json:"active_budget_tokens,omitempty"` // sum of budgets across active investigations
}

// GetEnvironment returns the environment for a given project ID.
// An environment is backed 1:1 by a project — the project is the durable record.
func (db *DB) GetEnvironment(projectID string) (*Environment, error) {
	p, err := db.GetProject(projectID)
	if err != nil {
		return nil, err
	}
	return environmentFromProject(p), nil
}

// ListEnvironments returns all environments (active projects), ordered by name.
func (db *DB) ListEnvironments(status string) ([]*Environment, error) {
	if strings.TrimSpace(status) == "" {
		status = "active"
	}
	projects, err := db.ListProjects(status, "", 500, 0)
	if err != nil {
		return nil, err
	}
	out := make([]*Environment, len(projects))
	for i, p := range projects {
		out[i] = environmentFromProject(p)
	}
	return out, nil
}

// GetEnvironmentSummary returns an at-a-glance domain summary for an environment.
func (db *DB) GetEnvironmentSummary(projectID string) (*EnvironmentSummary, error) {
	env, err := db.GetEnvironment(projectID)
	if err != nil {
		return nil, err
	}
	s := &EnvironmentSummary{Environment: *env}

	// System Memory: project facts (confirmed + tentative)
	db.QueryRow(`SELECT COUNT(*) FROM project_facts WHERE project_id=? AND confidence IN ('confirmed','tentative')`,
		projectID).Scan(&s.FactCount)

	// Knowledge Memory: evidence, hypotheses, vulnerabilities, attack chain nodes
	db.QueryRow(`SELECT COUNT(*) FROM evidence WHERE engagement_id IN (SELECT id FROM engagements WHERE project_id=?)`,
		projectID).Scan(&s.EvidenceCount)
	db.QueryRow(`SELECT COUNT(*) FROM hypotheses WHERE engagement_id IN (SELECT id FROM engagements WHERE project_id=?)`,
		projectID).Scan(&s.HypothesisCount)
	db.QueryRow(`SELECT COUNT(*) FROM vulnerabilities WHERE project_id=? OR engagement_id IN (SELECT id FROM engagements WHERE project_id=?)`,
		projectID, projectID).Scan(&s.VulnerabilityCount)
	db.QueryRow(`SELECT COUNT(*) FROM attack_chain_nodes WHERE conversation_id IN (SELECT id FROM conversations WHERE project_id=?)`,
		projectID).Scan(&s.AttackChainNodes)

	// Work Memory: active investigations, running plan steps, open engagements
	db.QueryRow(`SELECT COUNT(*) FROM investigations WHERE project_id=? AND status IN ('pending','running')`,
		projectID).Scan(&s.ActiveInvestigations)
	db.QueryRow(`SELECT COUNT(*) FROM investigation_plan_steps WHERE investigation_id IN (SELECT id FROM investigations WHERE project_id=?) AND status='running'`,
		projectID).Scan(&s.RunningPlanSteps)
	db.QueryRow(`SELECT COUNT(*) FROM engagements WHERE project_id=? AND status NOT IN ('done','archived','cancelled')`,
		projectID).Scan(&s.OpenEngagements)

	// Capabilities: tool executions within this environment
	db.QueryRow(`SELECT COUNT(*) FROM tool_executions WHERE conversation_id IN (SELECT id FROM conversations WHERE project_id=?)`,
		projectID).Scan(&s.ToolExecutionCount)

	// Governance: sum of active investigation budgets
	db.QueryRow(`SELECT COALESCE(SUM(budget_tokens),0) FROM investigations WHERE project_id=? AND status IN ('pending','running') AND budget_tokens > 0`,
		projectID).Scan(&s.ActiveBudgetTokens)

	return s, nil
}

func environmentFromProject(p *Project) *Environment {
	if p == nil {
		return nil
	}
	return &Environment{
		ID:          p.ID,
		Name:        p.Name,
		Description: p.Description,
		Status:      p.Status,
		CreatedAt:   p.CreatedAt,
		UpdatedAt:   p.UpdatedAt,
	}
}
