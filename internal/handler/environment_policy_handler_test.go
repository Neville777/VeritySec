package handler

import (
	"encoding/json"
	"net/http"
	"testing"
	"time"

	"veritysec/internal/database"
)

func TestEnvironmentApprovalAuthorization(t *testing.T) {
	f := newEnvAuthFixture(t)
	adminConv := createOwnedConversation(t, f.db, "approval admin conversation", f.admin.ID)
	env, err := f.db.ResolveEnvironmentForConversation(adminConv.ID)
	if err != nil {
		t.Fatal(err)
	}
	req, _, err := f.db.RequestEnvironmentApproval(env.ID, adminConv.ID, f.admin.ID, "nmap", "hash", 0, 0, 0, time.Now().UTC(), time.Hour)
	if err != nil {
		t.Fatal(err)
	}

	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/approvals", nil), http.StatusForbidden, "non-member list approvals")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+env.ID+"/approvals/"+req.ID+"/approve", map[string]string{}), http.StatusForbidden, "non-member approve")

	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPost, "/api/environments/"+env.ID+"/members",
		map[string]string{"user_id": f.operator.ID, "role": "viewer"}), http.StatusOK, "admin adds viewer")
	// A viewer can read pending approvals but cannot decide them.
	w := serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/approvals", nil)
	wantStatus(t, w, http.StatusOK, "viewer list approvals")
	var listed struct {
		Approvals []*database.EnvironmentApproval `json:"approvals"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &listed); err != nil {
		t.Fatal(err)
	}
	if len(listed.Approvals) != 1 || listed.Approvals[0].ID != req.ID {
		t.Fatalf("approvals = %+v", listed.Approvals)
	}
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPost, "/api/environments/"+env.ID+"/approvals/"+req.ID+"/approve", map[string]string{}), http.StatusForbidden, "viewer approve")

	// Approving is a governance write reserved for editors and owners.
	w = serveJSON(t, f.adminHTTP, http.MethodPost, "/api/environments/"+env.ID+"/approvals/"+req.ID+"/approve", map[string]string{})
	wantStatus(t, w, http.StatusOK, "owner approve")
	if ok, _, err := f.db.ConsumeEnvironmentApproval(env.ID, adminConv.ID, f.admin.ID, "nmap", "hash", 0, 0, 0, "exec-handler", time.Now().UTC()); err != nil || !ok {
		t.Fatalf("approved request must be consumable: ok=%v err=%v", ok, err)
	}
	// A second decision is a conflict, not a silent overwrite.
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPost, "/api/environments/"+env.ID+"/approvals/"+req.ID+"/deny", map[string]string{}), http.StatusConflict, "decide twice")

	w = serveJSON(t, f.adminHTTP, http.MethodGet, "/api/environments/"+env.ID+"/audit", nil)
	wantStatus(t, w, http.StatusOK, "owner read approval audit")
	var audit struct {
		Events []*database.EnvironmentAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range audit.Events {
		seen[e.EventType] = true
	}
	if !seen["approval.approved"] {
		t.Fatalf("approval decision not audited: %+v", audit.Events)
	}
}

func TestEnvironmentPolicyCapabilityAndAuditAuthorization(t *testing.T) {
	f := newEnvAuthFixture(t)
	adminConv := createOwnedConversation(t, f.db, "policy admin conversation", f.admin.ID)
	env, err := f.db.ResolveEnvironmentForConversation(adminConv.ID)
	if err != nil {
		t.Fatal(err)
	}

	// Without membership the operator cannot read the policy or its capabilities.
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/policy", nil), http.StatusForbidden, "non-member read policy")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/capabilities", nil), http.StatusForbidden, "non-member read capabilities")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/audit", nil), http.StatusForbidden, "non-member read audit")

	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPost, "/api/environments/"+env.ID+"/members",
		map[string]string{"user_id": f.operator.ID, "role": "viewer"}), http.StatusOK, "admin adds viewer")

	// A viewer can read the policy but cannot change it.
	w := serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/policy", nil)
	wantStatus(t, w, http.StatusOK, "viewer read policy")
	var got struct {
		Policy *database.EnvironmentPolicy `json:"policy"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &got); err != nil {
		t.Fatal(err)
	}
	if got.Policy == nil || got.Policy.EnvironmentID != env.ID || got.Policy.ApprovalMode != database.EnvironmentApprovalInherit {
		t.Fatalf("default policy = %+v", got.Policy)
	}
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPut, "/api/environments/"+env.ID+"/policy",
		map[string]any{"run_token_budget": 50000}), http.StatusForbidden, "viewer update policy")
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodPut, "/api/environments/"+env.ID+"/capabilities/nmap",
		map[string]string{"status": "disabled"}), http.StatusForbidden, "viewer update capability")

	// The owner can set a policy and the change is audited.
	budget := 50000
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPut, "/api/environments/"+env.ID+"/policy",
		map[string]any{"run_token_budget": budget, "approval_mode": "required", "allowed_tools": []string{"ffuf", "nmap"}}), http.StatusOK, "owner update policy")
	policy, err := f.db.GetEnvironmentPolicy(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if policy.RunTokenBudget != budget || policy.ApprovalMode != database.EnvironmentApprovalRequired {
		t.Fatalf("stored policy = %+v", policy)
	}
	// A stale version is rejected instead of silently overwriting the change.
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPut, "/api/environments/"+env.ID+"/policy",
		map[string]any{"run_token_budget": 1, "if_version": policy.Version - 1}), http.StatusConflict, "stale policy version")
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPut, "/api/environments/"+env.ID+"/policy",
		map[string]any{"run_token_budget": 1, "if_version": policy.Version}), http.StatusOK, "current policy version")

	// Capability overrides are environment-scoped and audited too.
	wantStatus(t, serveJSON(t, f.adminHTTP, http.MethodPut, "/api/environments/"+env.ID+"/capabilities/nmap",
		map[string]string{"status": "disabled", "note": "maintenance"}), http.StatusOK, "owner disables capability")
	caps, err := f.db.ListEnvironmentCapabilities(env.ID, "", 10)
	if err != nil || len(caps) != 1 || caps[0].ToolName != "nmap" || caps[0].Status != database.EnvironmentCapabilityDisabled {
		t.Fatalf("capabilities = %+v err=%v", caps, err)
	}

	w = serveJSON(t, f.adminHTTP, http.MethodGet, "/api/environments/"+env.ID+"/audit", nil)
	wantStatus(t, w, http.StatusOK, "owner read audit")
	var audit struct {
		Events []*database.EnvironmentAuditEvent `json:"events"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &audit); err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, e := range audit.Events {
		seen[e.EventType] = true
	}
	for _, action := range []string{"membership.changed", "policy.updated", "capability.updated"} {
		if !seen[action] {
			t.Fatalf("audit missing %s: %+v", action, audit.Events)
		}
	}
}

func TestEnvironmentAuditVerifyEndpointDetectsTampering(t *testing.T) {
	f := newEnvAuthFixture(t)
	conv := createOwnedConversation(t, f.db, "audit verify conversation", f.admin.ID)
	env, err := f.db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if err := f.db.AppendEnvironmentAudit(env.ID, f.admin.ID, "policy.updated", "", "{}"); err != nil {
		t.Fatal(err)
	}
	if err := f.db.AppendEnvironmentAudit(env.ID, f.admin.ID, "capability.updated", "nmap", "{}"); err != nil {
		t.Fatal(err)
	}
	wantStatus(t, serveJSON(t, f.opHTTP, http.MethodGet, "/api/environments/"+env.ID+"/audit/verify", nil), http.StatusForbidden, "non-member verify")
	w := serveJSON(t, f.adminHTTP, http.MethodGet, "/api/environments/"+env.ID+"/audit/verify", nil)
	wantStatus(t, w, http.StatusOK, "owner verify")
	var result struct {
		OK       bool   `json:"ok"`
		BrokenAt string `json:"broken_at"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if !result.OK {
		t.Fatalf("fresh chain not ok: %s", w.Body.String())
	}
	events, err := f.db.ListEnvironmentAudit(env.ID, 10)
	if err != nil || len(events) != 2 {
		t.Fatalf("events=%d err=%v", len(events), err)
	}
	if _, err := f.db.Exec(`UPDATE environment_audit_events SET actor='tampered' WHERE id=?`, events[0].ID); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, f.adminHTTP, http.MethodGet, "/api/environments/"+env.ID+"/audit/verify", nil)
	wantStatus(t, w, http.StatusOK, "verify tampered")
	if err := json.Unmarshal(w.Body.Bytes(), &result); err != nil {
		t.Fatal(err)
	}
	if result.OK || result.BrokenAt != events[0].ID {
		t.Fatalf("tamper result = %+v", result)
	}
}
