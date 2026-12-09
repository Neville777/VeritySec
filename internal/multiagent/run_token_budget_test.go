package multiagent

import (
	"errors"
	"testing"

	"github.com/cloudwego/eino/schema"
)

func TestTokenGuardStopsBeforeSpendingReportReserve(t *testing.T) {
	g := &runTokenGuard{budget: 10000}
	acc := newEinoRunUsageAccumulator("conv")
	acc.AddUsage(&schema.TokenUsage{TotalTokens: 2000})
	g.Bind(acc)
	if err := g.Check(); !errors.Is(err, errRunTokenBudgetExhausted) {
		t.Fatalf("expected reserve trip, got %v", err)
	}
}
