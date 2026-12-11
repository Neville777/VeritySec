package database

import (
	"testing"
	"time"
)

func TestApprovalBindsEgressRevision(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("", "approval egress", "")
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash := HashApprovalArguments(map[string]interface{}{"target": "10.0.0.1"})
	req, created, err := db.RequestEnvironmentApproval(env.ID, "", "user-a", "nmap", hash, 1, 0, 4, now, time.Hour)
	if err != nil || !created {
		t.Fatalf("request: %v created=%v", err, created)
	}
	if req.EgressVersion != 4 {
		t.Fatalf("egress version not recorded: %+v", req)
	}
	if err := db.ApproveForTest(req.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := db.ConsumeEnvironmentApproval(env.ID, "", "user-a", "nmap", hash, 1, 0, 5, "exec-new-egress", now); err != nil || ok {
		t.Fatalf("approval from revision 4 must not authorize revision 5: ok=%v err=%v", ok, err)
	}
	fresh, created, err := db.RequestEnvironmentApproval(env.ID, "", "user-a", "nmap", hash, 1, 0, 5, now, time.Hour)
	if err != nil || !created || fresh.EgressVersion != 5 {
		t.Fatalf("fresh request for new revision: %+v created=%v err=%v", fresh, created, err)
	}
	old, err := db.GetEnvironmentApproval(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if old.Status != EnvironmentApprovalInvalid {
		t.Fatalf("superseded approval is still %s", old.Status)
	}
	if ok, _, err := db.ConsumeEnvironmentApproval(env.ID, "", "user-a", "nmap", hash, 1, 0, 5, "exec-new-egress", now); err != nil || ok {
		t.Fatalf("new revision should still need approval: ok=%v err=%v", ok, err)
	}
	if err := db.ApproveForTest(fresh.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := db.ConsumeEnvironmentApproval(env.ID, "", "user-a", "nmap", hash, 1, 0, 5, "exec-new-egress", now); err != nil || !ok {
		t.Fatalf("approval for revision 5 did not consume: ok=%v err=%v", ok, err)
	}
}

func TestCapabilityQuarantineInvalidatesApprovals(t *testing.T) {
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("", "quarantine approvals", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DiscoverEnvironmentCapability(env.ID, "ffuf", "builtin", "builtin:ffuf", "2.1", "sha256:ffuf", nil, "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InstallEnvironmentCapability(env.ID, "ffuf", "sha256:ffuf", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.BeginEnvironmentCapabilityValidation(env.ID, "ffuf", "alice"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.RecordEnvironmentCapabilityValidation(env.ID, "ffuf", true, "ok", "validator"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.PromoteEnvironmentCapability(env.ID, "ffuf", "promoter"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ApproveEnvironmentCapability(env.ID, "ffuf", "ok", "approver"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash := HashApprovalArguments(map[string]interface{}{"url": "https://example.com"})
	req, _, err := db.RequestEnvironmentApproval(env.ID, "", "user-a", "ffuf", hash, 1, db.EnvironmentCapabilityVersion(env.ID, "ffuf"), 0, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApproveForTest(req.ID, "approver"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.QuarantineEnvironmentCapability(env.ID, "ffuf", "unexpected behavior", "admin"); err != nil {
		t.Fatal(err)
	}
	after, err := db.GetEnvironmentApproval(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != EnvironmentApprovalInvalid || after.DecisionReason != "capability quarantined" {
		t.Fatalf("quarantine did not invalidate approval: %+v", after)
	}
	events, err := db.ListEnvironmentAudit(env.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawInvalidated := false
	for _, event := range events {
		if event.EventType == "approval.invalidated" && event.Subject == "ffuf" {
			sawInvalidated = true
		}
	}
	if !sawInvalidated {
		t.Fatalf("invalidation not audited: %+v", events)
	}
}

func TestMembershipRemovalInvalidatesUsersApprovals(t *testing.T) {
	db := newEnvTestDB(t)
	owner, err := db.CreateRBACUser("owner", "Owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	member, err := db.CreateRBACUser("member", "Member", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(owner.ID, "membership approvals", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, member.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	hash := HashApprovalArguments(map[string]interface{}{"target": "10.0.0.1"})
	req, _, err := db.RequestEnvironmentApproval(env.ID, "", member.ID, "nmap", hash, 1, 0, 0, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApproveForTest(req.ID, owner.ID); err != nil {
		t.Fatal(err)
	}
	if err := db.RemoveEnvironmentMember(env.ID, member.ID); err != nil {
		t.Fatal(err)
	}
	after, err := db.GetEnvironmentApproval(req.ID)
	if err != nil {
		t.Fatal(err)
	}
	if after.Status != EnvironmentApprovalInvalid || after.DecisionReason != "membership revoked" {
		t.Fatalf("membership removal did not invalidate approval: %+v", after)
	}
}
