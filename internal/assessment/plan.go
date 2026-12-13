package assessment

import (
	"strings"
	"time"

	"github.com/google/uuid"
)

type PlanStatus string

const (
	PlanPending    PlanStatus = "pending"
	PlanActive     PlanStatus = "active"
	PlanCompleted  PlanStatus = "completed"
	PlanBlocked    PlanStatus = "blocked"
)

type ObjectiveStatus string

const (
	ObjPending      ObjectiveStatus = "pending"
	ObjInProgress   ObjectiveStatus = "in_progress"
	ObjCompleted    ObjectiveStatus = "completed"
	ObjBlocked      ObjectiveStatus = "blocked"
	ObjNotTested    ObjectiveStatus = "not_tested"
	ObjInconclusive ObjectiveStatus = "inconclusive"
)

type Plan struct {
	ID            string           `json:"id"`
	EngagementID  string           `json:"engagement_id"`
	Domains       []string         `json:"domains"`
	Objectives    []PlanObjective  `json:"objectives"`
	Coverage      CoverageReport   `json:"coverage"`
	CreatedAt     time.Time        `json:"created_at"`
	UpdatedAt     time.Time        `json:"updated_at"`
}

type PlanObjective struct {
	ID          string          `json:"id"`
	DomainID    string          `json:"domain_id"`
	Title       string          `json:"title"`
	Description string          `json:"description"`
	Stage       string          `json:"stage"`
	Status      ObjectiveStatus `json:"status"`
	Checks      []PlanCheck     `json:"checks"`
	BlockReason string          `json:"block_reason,omitempty"`
	Requires    []string        `json:"requires,omitempty"`
	ExpandsTo   string          `json:"expands_to,omitempty"`
}

type PlanCheck struct {
	ID       string          `json:"id"`
	Question string          `json:"question"`
	Required bool            `json:"required"`
	Status   ObjectiveStatus `json:"status"`
	Answer   string          `json:"answer,omitempty"`
}

type CoverageReport struct {
	TotalObjectives int      `json:"total_objectives"`
	Completed       int      `json:"completed"`
	InProgress      int      `json:"in_progress"`
	Blocked         int      `json:"blocked"`
	NotTested       int      `json:"not_tested"`
	Inconclusive    int      `json:"inconclusive"`
	Pending         int      `json:"pending"`
	BlockedReasons  []string `json:"blocked_reasons,omitempty"`
	NotTestedIDs    []string `json:"not_tested_ids,omitempty"`
}

type Planner struct {
	registry *Registry
}

func NewPlanner(reg *Registry) *Planner {
	return &Planner{registry: reg}
}

func (p *Planner) GeneratePlan(engagementID string, domainIDs []string, platform string) *Plan {
	now := time.Now().UTC()
	plan := &Plan{
		ID:           uuid.New().String(),
		EngagementID: engagementID,
		Domains:      domainIDs,
		CreatedAt:    now,
		UpdatedAt:    now,
	}

	for _, domainID := range domainIDs {
		domain, ok := p.registry.Get(domainID)
		if !ok {
			continue
		}
		for _, obj := range domain.Objectives {
			planObj := PlanObjective{
				ID:          obj.ID,
				DomainID:    domain.ID,
				Title:       obj.Title,
				Description: obj.Description,
				Stage:       obj.Stage,
				Status:      ObjPending,
				Requires:    obj.Requires,
				ExpandsTo:   obj.ExpandsTo,
			}
			for _, check := range obj.Checks {
				if !platformMatch(check.Platforms, platform) {
					continue
				}
				planObj.Checks = append(planObj.Checks, PlanCheck{
					ID:       check.ID,
					Question: check.Question,
					Required: check.Required,
					Status:   ObjPending,
				})
			}
			if len(planObj.Checks) > 0 {
				plan.Objectives = append(plan.Objectives, planObj)
			}
		}
	}

	plan.Coverage = p.computeCoverage(plan)
	return plan
}

func (p *Planner) IdentifyBlockers(plan *Plan, availableCapabilities map[string]bool) []string {
	var blockers []string
	for i, obj := range plan.Objectives {
		for _, req := range obj.Requires {
			if !availableCapabilities[req] {
				plan.Objectives[i].Status = ObjBlocked
				plan.Objectives[i].BlockReason = "requires: " + req
				blockers = append(blockers, obj.ID+": requires "+req)
			}
		}
	}
	return blockers
}

func (p *Planner) ExpandDiscoveries(plan *Plan, discoveries []string) []PlanObjective {
	var added []PlanObjective
	for _, disc := range discoveries {
		domain, ok := p.registry.Resolve(disc)
		if !ok {
			continue
		}
		already := false
		for _, d := range plan.Domains {
			if d == domain.ID {
				already = true
				break
			}
		}
		if already {
			continue
		}
		plan.Domains = append(plan.Domains, domain.ID)
		for _, obj := range domain.Objectives {
			planObj := PlanObjective{
				ID:          obj.ID,
				DomainID:    domain.ID,
				Title:       obj.Title,
				Description: obj.Description,
				Stage:       obj.Stage,
				Status:      ObjPending,
				Requires:    obj.Requires,
				ExpandsTo:   obj.ExpandsTo,
			}
			for _, check := range obj.Checks {
				planObj.Checks = append(planObj.Checks, PlanCheck{
					ID:       check.ID,
					Question: check.Question,
					Required: check.Required,
					Status:   ObjPending,
				})
			}
			if len(planObj.Checks) > 0 {
				plan.Objectives = append(plan.Objectives, planObj)
				added = append(added, planObj)
			}
		}
	}
	plan.Coverage = p.computeCoverage(plan)
	return added
}

func (p *Planner) computeCoverage(plan *Plan) CoverageReport {
	c := CoverageReport{TotalObjectives: len(plan.Objectives)}
	for _, obj := range plan.Objectives {
		switch obj.Status {
		case ObjCompleted:
			c.Completed++
		case ObjInProgress:
			c.InProgress++
		case ObjBlocked:
			c.Blocked++
			c.BlockedReasons = append(c.BlockedReasons, obj.ID+": "+obj.BlockReason)
		case ObjNotTested:
			c.NotTested++
			c.NotTestedIDs = append(c.NotTestedIDs, obj.ID)
		case ObjInconclusive:
			c.Inconclusive++
		default:
			c.Pending++
		}
	}
	return c
}

func platformMatch(platforms []string, target string) bool {
	if len(platforms) == 0 || target == "" {
		return true
	}
	lower := strings.ToLower(target)
	for _, p := range platforms {
		if strings.ToLower(p) == lower {
			return true
		}
	}
	return false
}
