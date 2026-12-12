package delegation

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"sort"

	"veritysec/internal/config"
	"veritysec/internal/redact"
)

// Permissions is the fixed capability block of a delegate. It comes from server policy only; no model argument can
// change it.
type Permissions struct {
	ReadSharedEvidence bool `json:"read_shared_evidence"`
	ExecuteTools       bool `json:"execute_tools"`
	WriteSharedFiles   bool `json:"write_shared_files"`
	Delegate           bool `json:"delegate"`
}

// DelegatePermissions is what every delegate gets: read the referenced/recorded evidence, nothing else.
func DelegatePermissions() Permissions { return Permissions{ReadSharedEvidence: true} }

// ContextPackage is exactly what the delegate receives (and what GET /api/delegations/:id shows).
type ContextPackage struct {
	Objective      string         `json:"objective"`
	Reason         string         `json:"reason,omitempty"`
	ExpectedOutput []string       `json:"expected_output,omitempty"`
	Evidence       []EvidenceItem `json:"evidence"`
	Brief          string         `json:"brief,omitempty"`
	Tools          []string       `json:"tools"`
	Permissions    Permissions    `json:"permissions"`
	Limits         Budget         `json:"limits"`
	// Redacted is set on the stored copy: secrets were masked with internal/redact before it was persisted.
	Redacted  bool           `json:"redacted,omitempty"`
	Findings  map[string]int `json:"redaction_findings,omitempty"`
	Truncated bool           `json:"truncated,omitempty"`
}

const maxStoredContextBytes = 64 * 1024

func sha(b []byte) string { h := sha256.Sum256(b); return hex.EncodeToString(h[:]) }

// policyVersion hashes everything that governs this delegation besides the request itself: the effective delegation
// config, the resolved approval policy and the environment policy.
func (s *Service) policyVersion(envID string, cfg config.DelegationConfig, policy string) string {
	v := map[string]interface{}{"delegation": cfg, "approvalPolicy": policy}
	if p, err := s.DB.GetEnvironmentPolicy(envID); err == nil && p != nil {
		// Only the governing fields: usage counters and timestamps change with every run.
		v["environment"] = map[string]interface{}{"runTokenBudget": p.RunTokenBudget, "budgetTokensTotal": p.BudgetTokensTotal,
			"maxConcurrent": p.MaxConcurrentExecutions, "approvalMode": p.ApprovalMode, "allowedTools": p.AllowedTools, "version": p.Version}
	}
	b, _ := json.Marshal(v)
	return sha(b)
}

// requestDigest binds an approval to the exact request shown to the user: objective, target, the cited evidence with
// a hash of each item's content, the permission/limits block and the policy version.
func requestDigest(objective string, t Target, evidence []EvidenceItem, perms Permissions, limits Budget, policyVersion string) string {
	type ev struct {
		Ref  string `json:"ref"`
		Kind string `json:"kind"`
		Hash string `json:"hash"`
	}
	evs := make([]ev, 0, len(evidence))
	for _, e := range evidence {
		evs = append(evs, ev{e.Ref, e.Kind, sha([]byte(e.Content))})
	}
	sort.Slice(evs, func(i, j int) bool { return evs[i].Ref < evs[j].Ref })
	b, _ := json.Marshal(map[string]interface{}{
		"objective": objective, "channel": t.ChannelID, "provider": t.Provider, "model": t.Model,
		"evidence": evs, "permissions": perms, "limits": limits, "policy": policyVersion,
	})
	return sha(b)
}

// storedContext renders the package for persistence: secrets redacted, size capped.
func storedContext(p ContextPackage) string {
	findings := map[string]int{}
	red := func(s string) string {
		out, fs := redact.Redact(s)
		redact.Add(findings, fs)
		return out
	}
	cp := p
	cp.Objective, cp.Reason, cp.Brief = red(p.Objective), red(p.Reason), red(p.Brief)
	cp.Evidence = make([]EvidenceItem, len(p.Evidence))
	for i, e := range p.Evidence {
		e.Content = red(e.Content)
		cp.Evidence[i] = e
	}
	cp.Redacted, cp.Findings = true, findings
	b, _ := json.Marshal(cp)
	if len(b) > maxStoredContextBytes {
		cp.Truncated = true
		for i := range cp.Evidence {
			cp.Evidence[i].Content = truncate(cp.Evidence[i].Content, 1500)
			cp.Evidence[i].Truncated = true
		}
		cp.Brief = truncate(cp.Brief, 2000)
		b, _ = json.Marshal(cp)
		if len(b) > maxStoredContextBytes {
			cp.Evidence, cp.Brief = nil, ""
			b, _ = json.Marshal(cp)
		}
	}
	return string(b)
}
