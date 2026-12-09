// Package investigation defines the domain-independent state of an investigation. It does not
// know about VeritySec tools, Eino, a database or a model provider.
package investigation

import "time"

type Status string

const (
	StatusActive     Status = "active"
	StatusPaused     Status = "paused"
	StatusConcluded  Status = "concluded"
	StatusIncomplete Status = "incomplete"
)

type CheckStatus string

const (
	CheckPending      CheckStatus = "pending"
	CheckPass         CheckStatus = "pass"
	CheckFail         CheckStatus = "fail"
	CheckInconclusive CheckStatus = "inconclusive"
	CheckNotTested    CheckStatus = "not_tested"
)

type ResourceUsage struct {
	TokensUsed       int     `json:"tokens_used"`
	TokenBudget      int     `json:"token_budget"`
	ExecutionSeconds int     `json:"execution_seconds"`
	CostUSD          float64 `json:"cost_usd"`
}

func (r ResourceUsage) TokensRemaining() int {
	if r.TokenBudget <= 0 {
		return 0
	}
	left := r.TokenBudget - r.TokensUsed
	if left < 0 {
		return 0
	}
	return left
}

type Observation struct {
	ID          string    `json:"id"`
	Kind        string    `json:"kind"`
	Subject     string    `json:"subject"`
	Value       string    `json:"value"`
	ExecutionID string    `json:"execution_id,omitempty"`
	EvidenceID  string    `json:"evidence_id,omitempty"`
	CreatedAt   time.Time `json:"created_at"`
}

type Hypothesis struct {
	ID        string `json:"id"`
	Statement string `json:"statement"`
	Status    string `json:"status"`
	Supports  int    `json:"supports"`
	Refutes   int    `json:"refutes"`
}

type EvidenceRef struct {
	ID          string `json:"id"`
	ExecutionID string `json:"execution_id,omitempty"`
	Kind        string `json:"kind"`
	SHA256      string `json:"sha256,omitempty"`
}

type ActionRecord struct {
	ID         string    `json:"id"`
	Name       string    `json:"name"`
	ArgsHash   string    `json:"args_hash"`
	Outcome    string    `json:"outcome"`
	EvidenceID string    `json:"evidence_id,omitempty"`
	CreatedAt  time.Time `json:"created_at"`
}

type Check struct {
	ID       string      `json:"id"`
	Question string      `json:"question"`
	Required bool        `json:"required"`
	Status   CheckStatus `json:"status"`
	Evidence string      `json:"evidence,omitempty"`
}

type Objective struct {
	ID       string `json:"id"`
	ParentID string `json:"parent_id,omitempty"`
	Title    string `json:"title"`
	Question string `json:"question"`
	Source   string `json:"source"`
	Status   string `json:"status"`
	Priority int    `json:"priority"`
}

// State is the durable representation of what the investigation currently knows. It is not the
// conversation transcript.
type State struct {
	InvestigationID string         `json:"investigation_id"`
	Objective       string         `json:"objective"`
	Status          Status         `json:"status"`
	KnownHosts      []string       `json:"known_hosts,omitempty"`
	Technologies    []string       `json:"identified_technologies,omitempty"`
	Endpoints       []string       `json:"discovered_endpoints,omitempty"`
	Hypotheses      []Hypothesis   `json:"hypotheses,omitempty"`
	Observations    []Observation  `json:"observations,omitempty"`
	Evidence        []EvidenceRef  `json:"evidence,omitempty"`
	Unresolved      []string       `json:"unresolved_questions,omitempty"`
	Actions         []ActionRecord `json:"completed_actions,omitempty"`
	Checks          []Check        `json:"checks,omitempty"`
	Objectives      []Objective    `json:"objectives,omitempty"`
	Usage           ResourceUsage  `json:"resource_usage"`
}

func (s *State) AllRequiredChecksTerminal() bool {
	required := 0
	for _, c := range s.Checks {
		if !c.Required {
			continue
		}
		required++
		if c.Status == CheckPending || c.Status == "" {
			return false
		}
	}
	return required > 0
}

type PlanStep struct {
	ID       string `json:"id"`
	Title    string `json:"title"`
	Agent    string `json:"agent,omitempty"`
	Tool     string `json:"tool,omitempty"`
	Status   string `json:"status"`
	Priority int    `json:"priority"`
}

type Plan struct {
	ID        string     `json:"id"`
	Objective string     `json:"objective"`
	Reason    string     `json:"reason,omitempty"`
	Steps     []PlanStep `json:"steps"`
}

type ProgressAssessment struct {
	Progress            string `json:"progress"` // high | moderate | low | stalled
	InformationGain     string `json:"information_gain"`
	RepeatedActions     bool   `json:"repeated_actions"`
	NewEvidence         int    `json:"new_evidence"`
	FailedActions       int    `json:"failed_actions"`
	UnresolvedQuestions int    `json:"unresolved_questions"`
	TokensUsed          int    `json:"tokens_used"`
	TokensRemaining     int    `json:"tokens_remaining"`
	RecommendedAction   string `json:"recommended_action"` // continue | replan | conclude | request_human
	Reason              string `json:"reason"`
}

type Decision struct {
	Action string `json:"action"` // continue | replan | conclude | request_human
	Plan   *Plan  `json:"plan,omitempty"`
	Reason string `json:"reason"`
}
