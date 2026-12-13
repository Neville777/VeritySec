package delegation

import (
	"context"
	"fmt"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp/builtin"
)

// TestWhoAsksMatrix covers every combination of conversation HITL, delegation policy, provider relation, environment
// allowlist and environment approval hold, and asserts how many human prompts the whole pipeline produces:
// interceptor (conversation HITL) -> environment gate (permitted? approval hold) -> delegation approval.
func TestWhoAsksMatrix(t *testing.T) {
	type allow struct {
		name   string
		tools  []string
		permit bool
	}
	allowlists := []allow{
		{"empty", nil, true},
		{"lists delegate_task", []string{"nmap", builtin.ToolDelegateTask}, true},
		{"omits delegate_task", []string{"nmap"}, false},
	}
	for _, convHITL := range []bool{false, true} {
		for _, policy := range []string{config.DelegationPolicyAsk, config.DelegationPolicyAllow, config.DelegationPolicyDeny} {
			for _, cross := range []bool{false, true} {
				for _, al := range allowlists {
					for _, hold := range []bool{false, true} {
						name := fmt.Sprintf("hitl=%v/policy=%s/cross=%v/allowlist=%s/hold=%v", convHITL, policy, cross, al.name, hold)
						t.Run(name, func(t *testing.T) {
							f := newFx(t)
							f.cfg.Default = policy
							mode := ""
							if hold {
								mode = database.EnvironmentApprovalRequired
							}
							if _, err := f.db.UpdateEnvironmentPolicy(&database.EnvironmentPolicy{EnvironmentID: f.env, AllowedTools: al.tools, ApprovalMode: mode}, "t", -1); err != nil {
								t.Fatal(err)
							}
							target := "sonnet-ch"
							if cross {
								target = "gpt-ch"
							}
							owner := f.svc.ApprovalOwner(f.ctx(), map[string]interface{}{"target": target, "objective": "x"}, convHITL)

							prompts := 0
							if convHITL && !owner.SuppressesConversationHITL() {
								prompts++ // generic conversation tool HITL
							}
							envAllows, _ := f.db.EnvironmentToolAllowed(f.env, builtin.ToolDelegateTask)
							if envAllows != al.permit {
								t.Fatalf("EnvironmentToolAllowed = %v, want %v", envAllows, al.permit)
							}
							var o *Outcome
							if envAllows {
								if hold && !owner.SuppressesEnvironmentHold() {
									prompts++ // environment approval hold
								}
								o = f.delegate(Args{Target: target})
								prompts += f.ap.calls // delegation's own approval
							}
							want := 0
							switch {
							case !al.permit || policy == config.DelegationPolicyDeny:
								want = 0
							case policy == config.DelegationPolicyAsk:
								want = 1
							default: // allow
								if convHITL || hold {
									want = 1
								}
							}
							if prompts != want {
								t.Fatalf("human prompts = %d, want %d (owner=%s, delegation asks=%d)", prompts, want, owner, f.ap.calls)
							}
							if owner.Prompts() != want {
								t.Fatalf("owner %s stands for %d prompts, want %d", owner, owner.Prompts(), want)
							}
							if want == 0 && (f.ap.calls != 0) {
								t.Fatalf("a call that must not prompt asked the delegation approver")
							}
							if policy == config.DelegationPolicyDeny || !al.permit {
								if o != nil && o.Status != database.DelegationDenied {
									t.Fatalf("deny must deny, got %s", o.Status)
								}
								if owner != AskNobody {
									t.Fatalf("deny/not-permitted must never prompt, owner=%s", owner)
								}
							}
							if o != nil && policy != config.DelegationPolicyDeny && o.Status != database.DelegationCompleted {
								t.Fatalf("approved delegation must complete, got %s %s", o.Status, o.Code)
							}
						})
					}
				}
			}
		}
	}
}

func TestWhoAsksPureAndUndetermined(t *testing.T) {
	if got := WhoAsks(ApprovalInputs{ToolPermitted: true, Enabled: false, Policy: "ask", ConversationHITL: true}); got != AskNobody {
		t.Fatalf("disabled -> %s", got)
	}
	if got := WhoAsks(ApprovalInputs{ToolPermitted: true, Enabled: true, Policy: "", ConversationHITL: true}); got != AskDelegation {
		t.Fatalf("unknown policy must fail closed to ask, got %s", got)
	}
	f := newFx(t)
	// No conversation in the context, or an unusable service: nothing is suppressed.
	if got := f.svc.ApprovalOwner(nil2ctx(), nil, true); got != AskUndetermined || got.SuppressesConversationHITL() || got.SuppressesEnvironmentHold() {
		t.Fatalf("undetermined must suppress nothing, got %s", got)
	}
	var nilSvc *Service
	if got := nilSvc.ApprovalOwner(f.ctx(), nil, true); got != AskUndetermined {
		t.Fatalf("nil service -> %s", got)
	}
}

func TestNoApprovalMechanismFailsClosed(t *testing.T) {
	f := newFx(t)
	f.svc.Approver = nil // policy ask (default) but nobody can ask
	o := f.delegate(Args{Target: "gpt-ch"})
	if o.Status != database.DelegationDenied || o.Code != CodeApprovalDenied || f.run.calls != 0 {
		t.Fatalf("outcome = %s %s runs=%d", o.Status, o.Code, f.run.calls)
	}
}

func nil2ctx() context.Context { return context.Background() }
