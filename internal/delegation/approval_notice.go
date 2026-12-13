package delegation

import (
	"fmt"
	"strings"
)

// EgressNotice is the text of the approval prompt that says what leaves: always the exact target provider and model
// (and channel), the objective, and the cited evidence references, whether or not the provider is the requester's own.
func EgressNotice(req ApprovalRequest) string {
	t := req.Target
	target := fmt.Sprintf("%s (model %s, channel %s)", orUnknown(t.Provider), orUnknown(t.Model), orUnknown(firstNonEmpty(t.ChannelName, t.ChannelID)))
	refs := "no evidence references"
	if d := req.Delegation; d != nil && len(d.EvidenceRefs) > 0 {
		refs = fmt.Sprintf("%d evidence reference(s): %s", len(d.EvidenceRefs), strings.Join(d.EvidenceRefs, ", "))
	}
	if req.SameProvider {
		return fmt.Sprintf("The task objective, a handover brief and %s will be sent to %s, which runs on the same provider as the requester.", refs, target)
	}
	return fmt.Sprintf("DATA EGRESS: the task objective, a handover brief and %s will be sent to ANOTHER provider: %s.", refs, target)
}

func orUnknown(s string) string {
	if strings.TrimSpace(s) == "" {
		return "unknown"
	}
	return s
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}
