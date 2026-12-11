package database

import (
	"path/filepath"
	"sync"
	"testing"
	"time"

	"go.uber.org/zap"
)

func approvalFixture(t *testing.T) (*DB, string, string) {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "env-approvals.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	conv, err := db.CreateConversation("approval chat", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	return db, env.ID, conv.ID
}

func TestEnvironmentApprovalBoundToRequestContext(t *testing.T) {
	db, envID, convID := approvalFixture(t)
	now := time.Now().UTC()
	hash := HashApprovalArguments(map[string]interface{}{"target": "example.test"})

	first, created, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "http_probe", hash, 3, 1, 0, now, time.Hour)
	if err != nil || !created {
		t.Fatalf("first request created=%v err=%v", created, err)
	}
	again, created, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "http_probe", hash, 3, 1, 0, now, time.Hour)
	if err != nil || created || again.ID != first.ID {
		t.Fatalf("identical request should reuse: id=%s created=%v err=%v", again.ID, created, err)
	}
	if err := db.ApproveForTest(first.ID, "admin-1"); err != nil {
		t.Fatal(err)
	}

	// A different capability version (quarantine/re-trust) cannot replay it.
	ok, _, err := db.ConsumeEnvironmentApproval(envID, convID, "user-a", "http_probe", hash, 3, 2, 0, "exec-1", now)
	if err != nil || ok {
		t.Fatalf("changed capability version consumed an old approval: ok=%v err=%v", ok, err)
	}
	fresh, _, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "http_probe", hash, 3, 2, 0, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if old, _ := db.GetEnvironmentApproval(first.ID); old.Status != EnvironmentApprovalInvalid {
		t.Fatalf("superseded approval status = %q", old.Status)
	}
	if err := db.ApproveForTest(fresh.ID, "admin-1"); err != nil {
		t.Fatal(err)
	}
	// A different requester or conversation cannot use it either.
	if ok, _, _ := db.ConsumeEnvironmentApproval(envID, convID, "user-b", "http_probe", hash, 3, 2, 0, "exec-x", now); ok {
		t.Fatal("another user consumed the approval")
	}
	if ok, _, _ := db.ConsumeEnvironmentApproval(envID, "other-conv", "user-a", "http_probe", hash, 3, 2, 0, "exec-x", now); ok {
		t.Fatal("another conversation consumed the approval")
	}
	ok, used, err := db.ConsumeEnvironmentApproval(envID, convID, "user-a", "http_probe", hash, 3, 2, 0, "exec-2", now)
	if err != nil || !ok || used.UsedByExecutionID != "exec-2" {
		t.Fatalf("matching approval should be consumed: ok=%v used=%+v err=%v", ok, used, err)
	}
}

func TestEnvironmentApprovalConsumedOnceConcurrently(t *testing.T) {
	db, envID, convID := approvalFixture(t)
	now := time.Now().UTC()
	hash := HashApprovalArguments(map[string]interface{}{"url": "http://127.0.0.1"})
	req, _, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "curl", hash, 1, 0, 0, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApproveForTest(req.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	const workers = 8
	var wg sync.WaitGroup
	results := make([]bool, workers)
	for i := 0; i < workers; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			ok, _, _ := db.ConsumeEnvironmentApproval(envID, convID, "user-a", "curl", hash, 1, 0, 0, "exec-"+string(rune('a'+i)), now)
			results[i] = ok
		}(i)
	}
	wg.Wait()
	consumed := 0
	for _, ok := range results {
		if ok {
			consumed++
		}
	}
	if consumed != 1 {
		t.Fatalf("concurrent consumers = %d, want exactly 1", consumed)
	}
}

func TestEnvironmentApprovalExpires(t *testing.T) {
	db, envID, convID := approvalFixture(t)
	now := time.Now().UTC()
	req, _, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "nmap", "h", 1, 0, 0, now, time.Minute)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.DecideEnvironmentApproval(req.ID, true, "admin", "", now, time.Minute); err != nil {
		t.Fatal(err)
	}
	later := now.Add(2 * time.Minute)
	if ok, _, _ := db.ConsumeEnvironmentApproval(envID, convID, "user-a", "nmap", "h", 1, 0, 0, "exec", later); ok {
		t.Fatal("expired approval was consumed")
	}
}

func TestApprovalSupersededByPolicyVersionChange(t *testing.T) {
	db, envID, convID := approvalFixture(t)
	now := time.Now().UTC()
	if _, err := db.UpdateEnvironmentPolicy(&EnvironmentPolicy{EnvironmentID: envID, ApprovalMode: EnvironmentApprovalRequired}, "admin", -1); err != nil {
		t.Fatal(err)
	}
	policy, _ := db.GetEnvironmentPolicy(envID)
	req, _, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "nmap", "h", policy.Version, 0, 0, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if err := db.ApproveForTest(req.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentPolicy(&EnvironmentPolicy{EnvironmentID: envID, ApprovalMode: EnvironmentApprovalRequired, AllowedTools: []string{"nmap"}}, "admin", -1); err != nil {
		t.Fatal(err)
	}
	newPolicy, _ := db.GetEnvironmentPolicy(envID)
	if ok, _, _ := db.ConsumeEnvironmentApproval(envID, convID, "user-a", "nmap", "h", newPolicy.Version, 0, 0, "exec", now); ok {
		t.Fatal("approval granted under an older policy version was consumed")
	}
	fresh, _, err := db.RequestEnvironmentApproval(envID, convID, "user-a", "nmap", "h", newPolicy.Version, 0, 0, now, time.Hour)
	if err != nil {
		t.Fatal(err)
	}
	if old, _ := db.GetEnvironmentApproval(req.ID); old.Status != EnvironmentApprovalInvalid {
		t.Fatalf("old policy approval status = %q", old.Status)
	}
	if err := db.ApproveForTest(fresh.ID, "admin"); err != nil {
		t.Fatal(err)
	}
	if ok, _, err := db.ConsumeEnvironmentApproval(envID, convID, "user-a", "nmap", "h", newPolicy.Version, 0, 0, "exec", now); err != nil || !ok {
		t.Fatalf("fresh approval should consume: %v", err)
	}
}
