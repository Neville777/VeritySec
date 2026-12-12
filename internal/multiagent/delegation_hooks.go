package multiagent

import (
	"context"
	"strings"

	"veritysec/internal/agent"
	"veritysec/internal/config"
	"veritysec/internal/delegation"
	"veritysec/internal/mcp/builtin"
)

type runTokenCapKey struct{}

// WithRunTokenCap caps the cumulative tokens of one run (a delegate run). It can only lower the budget the run would
// otherwise get from agent.run_token_budget, the investigation budget or the environment.
func WithRunTokenCap(ctx context.Context, tokens int) context.Context {
	if tokens <= 0 {
		return ctx
	}
	return context.WithValue(ctx, runTokenCapKey{}, tokens)
}

func applyRunTokenCap(ctx context.Context, cfg *config.Config) *config.Config {
	if ctx == nil || cfg == nil {
		return cfg
	}
	capTokens, _ := ctx.Value(runTokenCapKey{}).(int)
	if capTokens <= 0 || (cfg.Agent.RunTokenBudget > 0 && cfg.Agent.RunTokenBudget <= capTokens) {
		return cfg
	}
	cp := *cfg
	cp.Agent.RunTokenBudget = capTokens
	cp.Agent.RunTokenWarningBudget = capTokens * 7 / 10
	cp.Agent.RunTokenPauseBudget = capTokens * 84 / 100
	return &cp
}

// filterDelegateTool decides per turn whether the model is offered delegate_task. It is removed when delegation is
// disabled, in a delegate run (a delegate cannot delegate), and for a role with framework tools disabled that does not
// list it explicitly (light-chat, environment-continuity and similar bookkeeping roles never get it by default).
func filterDelegateTool(ctx context.Context, defs []agent.Tool, roleTools []string, profile RoleProfile, cfg *config.Config) []agent.Tool {
	explicit := false
	for _, t := range roleTools {
		if strings.EqualFold(strings.TrimSpace(t), builtin.ToolDelegateTask) {
			explicit = true
		}
	}
	drop := delegation.IsDelegateRun(ctx) || (cfg != nil && !cfg.Delegation.IsEnabled()) || (profile.DisableFrameworkTools && !explicit)
	if !drop {
		return defs
	}
	out := make([]agent.Tool, 0, len(defs))
	for _, d := range defs {
		if d.Function.Name != builtin.ToolDelegateTask {
			out = append(out, d)
		}
	}
	return out
}

// DelegateResponseText returns the model's own text of a finished run and whether the run was stopped by its token
// budget. The platform's budget explanation is appended to the response by the run and is stripped here: it must not
// be stored or replayed as the delegate model's words.
func DelegateResponseText(res *RunResult) (text string, budgetStopped bool) {
	if res == nil {
		return "", false
	}
	text = res.Response
	if res.Status == RunStatusTokenBudgetExhausted || res.Status == RunStatusTokenBudgetPaused {
		budgetStopped = true
		for _, marker := range []string{"Run stopped: the token budget", "Run paused: token consumption"} {
			if i := strings.Index(text, marker); i >= 0 {
				text = text[:i]
			}
		}
	}
	return strings.TrimSpace(text), budgetStopped
}

// FilterDelegateToolForTesting exposes filterDelegateTool to handler-level tests.
func FilterDelegateToolForTesting(ctx context.Context, defs []agent.Tool, roleTools []string, profile RoleProfile, cfg *config.Config) []agent.Tool {
	return filterDelegateTool(ctx, defs, roleTools, profile, cfg)
}
