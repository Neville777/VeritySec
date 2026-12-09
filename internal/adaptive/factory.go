package adaptive

import (
	"veritysec/internal/config"

	"go.uber.org/zap"
)

// NewController returns a DefaultController wired for the given configuration.
//
// When cfg supplies a usable model (non-empty API key and model name), the controller uses
// ModelProgressEvaluator and ModelPlanner — model-driven assessment and replanning.
// When cfg is nil or incomplete, it falls back to DeterministicEvaluator and no planner, which
// is safe and self-contained.
//
// DeterministicGovernor is always used: the model never grants itself resources or permissions.
func NewController(cfg *config.OpenAIConfig, logger *zap.Logger) *DefaultController {
	completer := NewProviderCompleter(cfg, logger)
	c := &DefaultController{
		Governor: DeterministicGovernor{},
	}
	if completer != nil {
		c.Evaluator = ModelProgressEvaluator{Model: completer}
		c.Planner = ModelPlanner{Model: completer, MaxSteps: 6}
	} else {
		c.Evaluator = DeterministicEvaluator{}
	}
	return c
}
