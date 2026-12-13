package delegation

import (
	"strings"
	"testing"

	"veritysec/internal/database"
)

// A channel reconfigured between approval and start (provider or model) invalidates the approval.
func TestApprovalStaleWhenTargetProviderOrModelChanges(t *testing.T) {
	cases := []struct {
		name   string
		target string
		change func(*Target)
	}{
		{"cross provider swapped for another provider", "gpt-ch", func(t *Target) { t.Provider = "azure" }},
		{"cross provider model changed", "gpt-ch", func(t *Target) { t.Model = "gpt-6" }},
		{"cross provider reconfigured to the requester's provider", "gpt-ch", func(t *Target) { t.Provider = "claude" }},
		{"same provider reconfigured to another provider", "sonnet-ch", func(t *Target) { t.Provider = "openai" }},
		{"same provider model changed", "sonnet-ch", func(t *Target) { t.Model = "haiku" }},
		{"provider case-only change is still a different request", "gpt-ch", func(t *Target) { t.Provider = "OpenAI-compatible" }},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newFx(t)
			f.ap.result = func(ApprovalRequest) ApprovalResult {
				f.ch.mutate = c.change // the channel is reconfigured while the human decides
				return ApprovalResult{Approved: true, ApprovalID: "h", DecidedBy: "human"}
			}
			o := f.delegate(Args{Target: c.target})
			if o.Status != database.DelegationExpired || o.Code != CodeApprovalStale || f.run.calls != 0 {
				t.Fatalf("outcome = %s %s runs=%d", o.Status, o.Code, f.run.calls)
			}
			if n, _ := f.delegateMessages(); n != 0 {
				t.Fatalf("nothing may be sent or created after a stale approval (%d messages)", n)
			}
		})
	}
}

// The approval prompt always names the exact provider and model and the cited evidence refs.
func TestApprovalPromptNamesTargetAndEvidence(t *testing.T) {
	for _, target := range []string{"gpt-ch", "sonnet-ch"} {
		t.Run(target, func(t *testing.T) {
			f := newFx(t)
			f.exec("exec-aaaa1111", f.env, "out one")
			f.exec("exec-bbbb2222", f.env, "out two")
			var shown ApprovalRequest
			var notice string
			f.ap.result = func(req ApprovalRequest) ApprovalResult {
				shown, notice = req, EgressNotice(req)
				return ApprovalResult{Approved: true, ApprovalID: "h", DecidedBy: "human"}
			}
			o := f.delegate(Args{Target: target, EvidenceRefs: []string{"exec-aaaa1111", "exec-bbbb2222"}})
			if o.Status != database.DelegationCompleted {
				t.Fatalf("%s %s", o.Status, o.Code)
			}
			for _, want := range []string{shown.Target.Provider, shown.Target.Model, "exec-aaaa1111", "exec-bbbb2222"} {
				if want == "" || !strings.Contains(notice, want) {
					t.Fatalf("notice %q must name %q", notice, want)
				}
			}
			if cross := target == "gpt-ch"; cross != strings.Contains(notice, "DATA EGRESS") || cross == shown.SameProvider {
				t.Fatalf("egress flag wrong for %s: %q (sameProvider=%v)", target, notice, shown.SameProvider)
			}
		})
	}
	// No evidence: the notice says so instead of omitting it.
	f := newFx(t)
	var notice string
	f.ap.result = func(req ApprovalRequest) ApprovalResult {
		notice = EgressNotice(req)
		return ApprovalResult{Approved: true, ApprovalID: "h", DecidedBy: "human"}
	}
	f.delegate(Args{Target: "gpt-ch"})
	if !strings.Contains(notice, "no evidence references") || !strings.Contains(notice, "openai") || !strings.Contains(notice, "gpt-5") {
		t.Fatalf("notice = %q", notice)
	}
}
