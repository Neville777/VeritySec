package multiagent

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"

	"veritysec/internal/config"
	"veritysec/internal/database"

	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/adk/prebuilt/planexecute"
	"github.com/cloudwego/eino/schema"
	"github.com/google/uuid"
	"go.uber.org/zap"
)

// runBudgetReserveTokens is held back for final reporting/checkpointing. The guard trips before
// the investigation can knowingly spend the reserve on another full model call.
const runBudgetReserveTokens = 8192

// investigationBudgetConfig applies the remaining investigation-wide budget to a run segment. A
// continuation therefore consumes from the same investigation budget instead of resetting it.
func investigationBudgetConfig(cfg *config.Config, db *database.DB, conversationID string) *config.Config {
	if cfg == nil || db == nil {
		return cfg
	}
	budget, used, ok := db.InvestigationRemainingBudget(conversationID)
	if !ok {
		return cfg
	}
	remaining := budget - used
	if remaining < 1 {
		remaining = 1
	}
	cp := *cfg
	cp.Agent.RunTokenBudget = remaining
	cp.Agent.RunTokenWarningBudget = remaining * 7 / 10
	cp.Agent.RunTokenPauseBudget = remaining * 84 / 100
	return &cp
}

// runBudgetCommit reconciles a token reservation with actual usage once.
type runBudgetCommit struct {
	db            *database.DB
	reservationID string
	granted       int
	done          atomic.Bool
}

func (c *runBudgetCommit) commit(used int) {
	if c == nil || c.db == nil || !c.done.CompareAndSwap(false, true) {
		return
	}
	if used > c.granted {
		used = c.granted
	}
	c.db.CommitEnvironmentTokens(c.reservationID, used)
}

type runBudgetCommitCtxKey struct{}

func withRunBudgetCommit(ctx context.Context, c *runBudgetCommit) context.Context {
	if ctx == nil {
		ctx = context.Background()
	}
	return context.WithValue(ctx, runBudgetCommitCtxKey{}, c)
}

func runBudgetCommitFrom(ctx context.Context) *runBudgetCommit {
	if ctx == nil {
		return nil
	}
	c, _ := ctx.Value(runBudgetCommitCtxKey{}).(*runBudgetCommit)
	return c
}

// environmentBudgetConfig narrows the run budget to the cap owned by the
// conversation's environment. A zero environment budget means "inherit the
// application budget". The environment can only lower the budget, never raise
// it. When the environment has a shared token pool, the run atomically reserves
// its budget from that pool; the returned commit function reconciles actual
// usage (call it with 0 via defer if no usage summary is produced).
func environmentBudgetConfig(ctx context.Context, cfg *config.Config, db *database.DB, conversationID string) (context.Context, *config.Config, func(int), error) {
	noop := func(int) {}
	if cfg == nil || db == nil || strings.TrimSpace(conversationID) == "" {
		return ctx, cfg, noop, nil
	}
	env, err := db.ResolveEnvironmentForConversation(conversationID)
	if err != nil || env == nil {
		return ctx, cfg, noop, nil
	}
	policy, err := db.EnsureDefaultPolicy(env.ID, database.DefaultPolicyDefaults{
		RunTokenBudget: cfg.Agent.RunTokenBudget,
	})
	if err != nil {
		return ctx, cfg, noop, err
	}
	budget := policy.RunTokenBudget
	if budget > 0 && (cfg.Agent.RunTokenBudget <= 0 || budget < cfg.Agent.RunTokenBudget) {
		cp := *cfg
		cp.Agent.RunTokenBudget = budget
		cp.Agent.RunTokenWarningBudget = budget * 6 / 10
		cp.Agent.RunTokenPauseBudget = budget * 8 / 10
		cfg = &cp
	}
	if policy.BudgetTokensTotal <= 0 {
		return ctx, cfg, noop, nil
	}
	requested := cfg.Agent.RunTokenBudget
	if requested <= 0 {
		requested = policy.BudgetTokensTotal
	}
	reservationID, granted, err := db.ReserveEnvironmentTokens(env.ID, conversationID, conversationID+"-"+uuid.NewString(), requested)
	if err != nil {
		return ctx, cfg, noop, err
	}
	if reservationID == "" {
		return ctx, cfg, noop, nil
	}
	if granted < requested || cfg.Agent.RunTokenBudget <= 0 {
		cp := *cfg
		cp.Agent.RunTokenBudget = granted
		cp.Agent.RunTokenWarningBudget = granted * 6 / 10
		cp.Agent.RunTokenPauseBudget = granted * 8 / 10
		cfg = &cp
	}
	commit := &runBudgetCommit{db: db, reservationID: reservationID, granted: granted}
	return withRunBudgetCommit(ctx, commit), cfg, commit.commit, nil
}

// RunStatusTokenBudgetExhausted is the RunResult.Status / progress event name used when a run is
// ended because its cumulative provider-reported tokens exceeded agent.run_token_budget.
const RunStatusTokenBudgetExhausted = "token_budget_exhausted"

// RunStatusTokenBudgetPaused ends a run when consumption is high and tool-result progress has
// stalled for several consecutive model calls. It is recoverable: the user can continue the run.
const RunStatusTokenBudgetPaused = "token_budget_paused"

var errRunTokenBudgetExhausted = errors.New("run token budget exhausted")
var errRunTokenBudgetPaused = errors.New("run paused: token consumption is high and investigation progress has stalled")

// budgetWrapUpInstruction is injected as a system message on the first model call after the warn
// budget is crossed. It asks the model to write a structured status report so that a continuation
// or a human reader knows what was accomplished and what remains.
const budgetWrapUpInstruction = `[SYSTEM — TOKEN BUDGET WARNING]
Your token budget for this run is running low. You have enough tokens for approximately one more response.

**You MUST use your next response to write a status report instead of continuing work.** Do NOT call any more tools. Write the report now.

Format your response exactly like this:

## Status Report

### Completed
- (list each task/step you finished, with key results or evidence IDs)

### In Progress
- (anything you started but did not finish)

### Remaining
- (what still needs to be done)

### Key Findings So Far
- (important results, with evidence references)

### How to Continue
- (specific next step for whoever picks this up — what command to run, what to investigate, what decision to make)

This report will be shown to the user so they can click "continue" with full context. Be specific and cite evidence IDs, tool names, and concrete results — not vague summaries.`

const iterationLimitWrapUpInstruction = `[SYSTEM — ITERATION LIMIT WARNING]
You are approaching the maximum number of agent iterations for this run. Stop calling tools and use your next response to write the final status report now.

Format your response exactly like this:

## Status Report

### Completed
- (list each task/step you finished, with key results or evidence IDs)

### In Progress
- (anything you started but did not finish)

### Remaining
- (what still needs to be done)

### Key Findings So Far
- (important results, with evidence references)

### How to Continue
- (the specific next step for whoever picks this up)

Be specific and cite evidence IDs, tool names, and concrete results.`

const noEvidenceReplanInstruction = `[SYSTEM — NO NEW EVIDENCE]
Your recent tool actions repeated the same request, failed, or produced no new evidence. Do not repeat them.

Change strategy: use a different tool, a narrower query, or a different target. If there is no useful next step left, stop calling tools and write the status report (Completed / In Progress / Remaining / Key Findings / How to Continue) now.`

// runTokenGuard enforces agent.run_token_budget. One guard exists per run; it reads the run's
// einoRunUsageAccumulator (provider-reported usage, never estimated from characters), which the
// run loop binds once the event drain exists. All methods are nil-safe (nil = budget off).
type runTokenGuard struct {
	budget         int
	warnBudget     int
	pauseBudget    int
	maxIterations  int
	logger         *zap.Logger
	usage          atomic.Pointer[einoRunUsageAccumulator]
	tripped        atomic.Bool
	paused         atomic.Bool
	used           atomic.Int64
	warned         atomic.Bool
	wrapUpInjected atomic.Bool
	observedOnce   bool
	lastProgress   int
	stagnant       int
}

// newRunTokenGuard returns nil when agent.run_token_budget is 0 (off) or unset.
func newRunTokenGuard(appCfg *config.Config, logger *zap.Logger) *runTokenGuard {
	if appCfg == nil || appCfg.Agent.RunTokenBudget <= 0 {
		return nil
	}
	return &runTokenGuard{
		budget:      appCfg.Agent.RunTokenBudget,
		warnBudget:  appCfg.Agent.RunTokenWarningBudget,
		pauseBudget: appCfg.Agent.RunTokenPauseBudget,
		logger:      logger,
	}
}

func (g *runTokenGuard) Bind(acc *einoRunUsageAccumulator) {
	if g != nil {
		g.usage.Store(acc)
	}
}

// SetMaxIterations lets the middleware request a wrap-up before the agent's
// hard iteration ceiling is reached. Nil-safe.
func (g *runTokenGuard) SetMaxIterations(maxIter int) {
	if g != nil {
		g.maxIterations = maxIter
	}
}

// UsedTokens returns the provider-reported cumulative total for this run.
func (g *runTokenGuard) UsedTokens() int {
	if g == nil {
		return 0
	}
	acc := g.usage.Load()
	if acc == nil {
		return 0
	}
	return acc.Summary().TotalTokens
}

// Check returns errRunTokenBudgetExhausted (wrapped) when the cumulative provider-reported total
// tokens of this run already exceed the budget; it is called before every model call.
func (g *runTokenGuard) Check() error {
	return g.check(-1)
}

// CheckWithProgress is Check plus a monotonic progress signal. Progress resets the stagnation
// counter; repeated calls without new progress while above the pause budget pause the run
// instead of silently burning tokens.
func (g *runTokenGuard) CheckWithProgress(progress int) error {
	if g == nil {
		return nil
	}
	delta := -1
	if progress >= 0 {
		if progress > g.lastProgress {
			delta = progress - g.lastProgress
			g.lastProgress = progress
		} else {
			delta = 0
		}
	}
	return g.check(delta)
}

// CheckWithProgressDelta is Check plus an incremental progress count. The middleware passes
// the number of newly observed, non-duplicate, successful tool outputs since its previous
// model call: delta > 0 means new evidence, delta == 0 means no new evidence.
func (g *runTokenGuard) CheckWithProgressDelta(delta int) error {
	return g.check(delta)
}

func (g *runTokenGuard) check(delta int) error {
	if g == nil {
		return nil
	}
	if g.tripped.Load() {
		return fmt.Errorf("%w: used %d of %d tokens", errRunTokenBudgetExhausted, g.used.Load(), g.budget)
	}
	if g.paused.Load() {
		return errRunTokenBudgetPaused
	}
	acc := g.usage.Load()
	if acc == nil {
		return nil
	}
	total := acc.Summary().TotalTokens
	limit := g.budget - runBudgetReserveTokens
	if limit < 1 {
		limit = 1
	}
	if total >= limit {
		g.used.Store(int64(total))
		g.tripped.Store(true)
		return fmt.Errorf("%w: used %d of %d tokens", errRunTokenBudgetExhausted, total, g.budget)
	}

	// The first observation establishes the baseline (history results are not
	// progress from this run). After that, only actually new evidence resets the
	// stagnation counter; failed or duplicate tool results advance it.
	if delta >= 0 {
		if !g.observedOnce {
			g.observedOnce = true
		} else if delta > 0 {
			g.stagnant = 0
		} else {
			g.stagnant++
		}
	}
	if g.warnBudget > 0 && total >= g.warnBudget && g.warned.CompareAndSwap(false, true) && g.logger != nil {
		g.logger.Warn("run token budget warning",
			zap.Int("tokens_used", total),
			zap.Int("warn_budget", g.warnBudget),
			zap.Int("run_token_budget", g.budget),
			zap.Int("stagnant_calls", g.stagnant),
		)
	}
	if g.pauseBudget > 0 && total >= g.pauseBudget && g.stagnant >= 3 {
		g.used.Store(int64(total))
		g.paused.Store(true)
		if g.logger != nil {
			g.logger.Warn("run paused: high token use without investigation progress",
				zap.Int("tokens_used", total),
				zap.Int("pause_budget", g.pauseBudget),
				zap.Int("stagnant_calls", g.stagnant),
			)
		}
		return errRunTokenBudgetPaused
	}
	return nil
}

// shouldInjectWrapUp returns true exactly once: when usage reaches 90% of the hard run budget.
// Warning and pause budgets remain separate signals: a warning is informational and a pause only
// triggers after sustained stagnation, so neither should force the model to stop while it is still
// making progress.
func (g *runTokenGuard) shouldInjectWrapUp() bool {
	if g == nil || g.budget <= 0 {
		return false
	}
	acc := g.usage.Load()
	if acc == nil {
		return false
	}
	wrapUpThreshold := g.budget * 9 / 10
	hardLimit := g.budget - runBudgetReserveTokens
	if hardLimit < 1 {
		hardLimit = 1
	}
	if wrapUpThreshold > hardLimit {
		wrapUpThreshold = hardLimit
	}
	total := acc.Summary().TotalTokens
	if total >= wrapUpThreshold && g.wrapUpInjected.CompareAndSwap(false, true) {
		if g.logger != nil {
			g.logger.Info("injecting budget wrap-up instruction",
				zap.Int("tokens_used", total),
				zap.Int("wrap_up_threshold", wrapUpThreshold),
				zap.Int("run_token_budget", g.budget),
			)
		}
		return true
	}
	return false
}

// shouldInjectIterationWrapUp returns true once, shortly before the hard
// max_iterations ceiling, so the model spends its last iterations writing a
// status report instead of starting new tool work.
func (g *runTokenGuard) shouldInjectIterationWrapUp(modelCalls int) bool {
	if g == nil || g.maxIterations <= 0 || modelCalls <= 0 {
		return false
	}
	margin := g.maxIterations / 10
	if margin < 3 {
		margin = 3
	}
	threshold := g.maxIterations - margin
	if threshold < 1 {
		threshold = 1
	}
	if modelCalls < threshold {
		return false
	}
	return g.wrapUpInjected.CompareAndSwap(false, true)
}

// Tripped reports whether the budget stopped the run, with the used/budget numbers.
func (g *runTokenGuard) Tripped() (used, budget int, ok bool) {
	if g == nil || !g.tripped.Load() {
		return 0, 0, false
	}
	return int(g.used.Load()), g.budget, true
}

// Paused reports whether high usage with stalled progress paused the run.
func (g *runTokenGuard) Paused() (used, budget int, ok bool) {
	if g == nil || !g.paused.Load() {
		return 0, 0, false
	}
	return int(g.used.Load()), g.pauseBudget, true
}

// Middleware returns the agentic handler that calls Check in BeforeModelRewriteState (i.e. before
// every model call of the agent it is mounted on); nil when the budget is off.
func (g *runTokenGuard) Middleware() adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage] {
	if g == nil {
		return nil
	}
	return &runTokenGuardMiddleware{
		TypedBaseChatModelAgentMiddleware: &adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]{},
		guard:                             g,
		evidence:                          newRunEvidenceTracker(),
	}
}

type runTokenGuardMiddleware struct {
	*adk.TypedBaseChatModelAgentMiddleware[*schema.AgenticMessage]
	guard          *runTokenGuard
	evidence       *runEvidenceTracker
	modelCalls     int
	replanStreak   int
	replanInjected bool
}

func (m *runTokenGuardMiddleware) BeforeModelRewriteState(
	ctx context.Context,
	state *adk.TypedChatModelAgentState[*schema.AgenticMessage],
	mc *adk.TypedModelContext[*schema.AgenticMessage],
) (context.Context, *adk.TypedChatModelAgentState[*schema.AgenticMessage], error) {
	_ = mc
	if m == nil || m.guard == nil || state == nil {
		return ctx, state, nil
	}
	m.modelCalls++
	snapshot := m.evidence.Observe(state.Messages)
	if err := m.guard.CheckWithProgressDelta(snapshot.NewEvidenceSinceLast); err != nil {
		return ctx, state, err
	}
	if action, reason := snapshot.adaptiveAction(ctx, m.guard.UsedTokens(), m.guard.budget); action == "replan" {
		m.replanStreak++
		if !m.replanInjected {
			state.Messages = append(state.Messages, schema.SystemAgenticMessage(noEvidenceReplanInstruction))
			m.replanInjected = true
			if m.guard.logger != nil {
				m.guard.logger.Warn("injecting no-evidence replan instruction",
					zap.Int("model_calls", m.modelCalls),
					zap.Int("replan_streak", m.replanStreak),
					zap.String("reason", reason))
			}
		}
	} else {
		m.replanStreak = 0
		m.replanInjected = false
	}
	if m.guard.shouldInjectWrapUp() {
		state.Messages = append(state.Messages, schema.SystemAgenticMessage(budgetWrapUpInstruction))
	} else if m.guard.shouldInjectIterationWrapUp(m.modelCalls) {
		state.Messages = append(state.Messages, schema.SystemAgenticMessage(iterationLimitWrapUpInstruction))
	}
	return ctx, state, nil
}

func runTokenBudgetExplanation(used, budget int) string {
	return fmt.Sprintf("\n\n---\n**Run stopped** — token budget exhausted (%dk of %dk tokens used). "+
		"The status report above (if present) describes what was completed and what remains. "+
		"Send a follow-up message to continue from where this left off, or raise `run_token_budget` in the environment policy.",
		used/1000, budget/1000)
}

// capMaxTotalTokens applies agent.max_input_tokens_per_call (0 = off) as an upper bound on the
// per-call input window used by summarization / compaction (OpenAI.MaxTotalTokens).
func capMaxTotalTokens(appCfg *config.Config) *config.Config {
	if appCfg == nil || appCfg.Agent.MaxInputTokensPerCall <= 0 {
		return appCfg
	}
	cur := appCfg.OpenAI.MaxTotalTokens
	if cur > 0 && cur <= appCfg.Agent.MaxInputTokensPerCall {
		return appCfg
	}
	cp := *appCfg
	cp.OpenAI.MaxTotalTokens = appCfg.Agent.MaxInputTokensPerCall
	return &cp
}

// tokenGuardedPlannerGenInput / tokenGuardedReplannerGenInput check the run token budget before the
// plan_execute planner and replanner model calls (they are not ChatModelAgents with middleware chains).
func tokenGuardedPlannerGenInput(g *runTokenGuard, fn planexecute.GenPlannerModelInputFn) planexecute.GenPlannerModelInputFn {
	if g == nil || fn == nil {
		return fn
	}
	return func(ctx context.Context, userInput []adk.Message) ([]adk.Message, error) {
		if err := g.Check(); err != nil {
			return nil, err
		}
		return fn(ctx, userInput)
	}
}

func tokenGuardedReplannerGenInput(g *runTokenGuard, fn planexecute.GenModelInputFn) planexecute.GenModelInputFn {
	if g == nil || fn == nil {
		return fn
	}
	return func(ctx context.Context, in *planexecute.ExecutionContext) ([]adk.Message, error) {
		if err := g.Check(); err != nil {
			return nil, err
		}
		return fn(ctx, in)
	}
}
