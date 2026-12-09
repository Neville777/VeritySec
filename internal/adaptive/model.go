package adaptive

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"veritysec/internal/investigation"
)

// Completer is the only model dependency of the adaptive layer. A provider gateway can implement
// it without this package importing OpenAI, Eino or any specific SDK.
type Completer interface {
	Complete(ctx context.Context, system, user string) (string, error)
}

const adaptivePromptMaxStateBytes = 24000

// ModelProgressEvaluator asks a model for a structured progress assessment. The platform still
// owns the decision; this only supplies an assessment.
type ModelProgressEvaluator struct {
	Model Completer
}

func (e ModelProgressEvaluator) EvaluateProgress(ctx context.Context, state *investigation.State) (*investigation.ProgressAssessment, error) {
	if e.Model == nil {
		return nil, fmt.Errorf("adaptive: model is required")
	}
	payload, err := compactStateJSON(state)
	if err != nil {
		return nil, err
	}
	system := `You evaluate investigation progress. Return ONLY a JSON object with keys: progress (high|moderate|low|stalled), information_gain (high|moderate|minimal|none), repeated_actions (bool), recommended_action (continue|replan|conclude|request_human), reason (short string). Do not claim a vulnerability. Base the assessment on new information, evidence, unresolved questions, repeated actions and remaining budget.`
	raw, err := e.Model.Complete(ctx, system, "Investigation state:\n"+payload)
	if err != nil {
		return nil, err
	}
	var a investigation.ProgressAssessment
	if err := json.Unmarshal([]byte(extractJSONObject(raw)), &a); err != nil {
		return nil, fmt.Errorf("adaptive: invalid evaluator response: %w", err)
	}
	switch a.RecommendedAction {
	case "continue", "replan", "conclude", "request_human":
	default:
		return nil, fmt.Errorf("adaptive: invalid recommended_action %q", a.RecommendedAction)
	}
	a.UnresolvedQuestions = len(state.Unresolved)
	a.TokensUsed = state.Usage.TokensUsed
	a.TokensRemaining = state.Usage.TokensRemaining()
	a.NewEvidence = len(state.Evidence)
	return &a, nil
}

// ModelPlanner proposes a bounded plan from the current state. The governor still authorizes
// actions; the planner cannot grant itself resources.
type ModelPlanner struct {
	Model    Completer
	MaxSteps int
}

func (p ModelPlanner) GeneratePlan(ctx context.Context, state *investigation.State) (*investigation.Plan, error) {
	if p.Model == nil {
		return nil, fmt.Errorf("adaptive: model is required")
	}
	payload, err := compactStateJSON(state)
	if err != nil {
		return nil, err
	}
	maxSteps := p.MaxSteps
	if maxSteps <= 0 {
		maxSteps = 6
	}
	system := fmt.Sprintf(`You are an adaptive investigation planner. Return ONLY JSON: {"reason":string,"steps":[{"id":string,"title":string,"agent":string,"tool":string,"priority":number}]}. Propose at most %d steps. Do not claim findings. Prefer actions that produce new evidence and reduce unresolved questions.`, maxSteps)
	raw, err := p.Model.Complete(ctx, system, "Investigation state:\n"+payload)
	if err != nil {
		return nil, err
	}
	var plan investigation.Plan
	if err := json.Unmarshal([]byte(extractJSONObject(raw)), &plan); err != nil {
		return nil, fmt.Errorf("adaptive: invalid planner response: %w", err)
	}
	if len(plan.Steps) == 0 {
		return nil, fmt.Errorf("adaptive: planner returned no steps")
	}
	if len(plan.Steps) > maxSteps {
		plan.Steps = plan.Steps[:maxSteps]
	}
	for i := range plan.Steps {
		if strings.TrimSpace(plan.Steps[i].ID) == "" {
			plan.Steps[i].ID = fmt.Sprintf("step-%d", i+1)
		}
	}
	return &plan, nil
}

func compactStateJSON(state *investigation.State) (string, error) {
	b, err := json.Marshal(state)
	if err != nil {
		return "", err
	}
	if len(b) > adaptivePromptMaxStateBytes {
		b = b[:adaptivePromptMaxStateBytes]
	}
	return string(b), nil
}

func extractJSONObject(raw string) string {
	start := strings.Index(raw, "{")
	end := strings.LastIndex(raw, "}")
	if start >= 0 && end > start {
		return raw[start : end+1]
	}
	return raw
}
