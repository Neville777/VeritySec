package database

import (
	"errors"
	"testing"
	"time"
)

func newWorkEnv(t *testing.T) (*DB, *Environment, *Conversation, *Conversation) {
	t.Helper()
	db := newEnvTestDB(t)
	env, err := db.CreateEnvironment("alice", "work-memory", "")
	if err != nil {
		t.Fatal(err)
	}
	first, err := db.CreateConversation("conversation A", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.CreateConversation("conversation B", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.AttachConversationToEnvironment(first.ID, env.ID, "alice"); err != nil {
		t.Fatal(err)
	}
	return db, env, first, second
}

func TestEnvironmentWorkClaimIsOwnedByOneConversation(t *testing.T) {
	db, env, first, second := newWorkEnv(t)
	item, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "map attack surface", Kind: WorkKindInvestigation}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	claimed, err := db.ClaimEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "", time.Minute)
	if err != nil {
		t.Fatalf("claim: %v", err)
	}
	if claimed.Status != WorkStatusClaimed || claimed.ClaimedByConversation != first.ID {
		t.Fatalf("unexpected claim state: %+v", claimed)
	}
	if _, err := db.ClaimEnvironmentWorkItem(env.ID, item.ID, "alice", second.ID, "", time.Minute); !errors.Is(err, ErrWorkItemLeased) {
		t.Fatalf("second conversation claim error = %v, want ErrWorkItemLeased", err)
	}
	if _, err := db.CompleteEnvironmentWorkItem(env.ID, item.ID, "alice", second.ID, "done", nil); !errors.Is(err, ErrWorkItemWrongClaimer) {
		t.Fatalf("complete by other conversation = %v, want ErrWorkItemWrongClaimer", err)
	}
	done, err := db.CompleteEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "identified 4 services", []string{"evidence-1"})
	if err != nil {
		t.Fatalf("complete: %v", err)
	}
	if done.Status != WorkStatusDone || done.ResultSummary == "" {
		t.Fatalf("unexpected completed item: %+v", done)
	}
}

func TestEnvironmentWorkDependencyGatesReadiness(t *testing.T) {
	db, env, first, _ := newWorkEnv(t)
	parent, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "recon"}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	child, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "exploit", Dependencies: []string{parent.ID}}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := db.GetEnvironmentWorkItem(env.ID, child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Ready {
		t.Fatal("dependent item must not be ready before its dependency completes")
	}
	if _, err := db.ClaimEnvironmentWorkItem(env.ID, child.ID, "alice", first.ID, "", time.Minute); !errors.Is(err, ErrWorkItemNotReady) {
		t.Fatalf("claim unready item = %v, want ErrWorkItemNotReady", err)
	}
	if _, err := db.ClaimEnvironmentWorkItem(env.ID, parent.ID, "alice", first.ID, "", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.CompleteEnvironmentWorkItem(env.ID, parent.ID, "alice", first.ID, "done", nil); err != nil {
		t.Fatal(err)
	}
	ready, err := db.GetEnvironmentWorkItem(env.ID, child.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !ready.Ready {
		t.Fatal("dependent item must become ready once its dependency completes")
	}
	readyOnly, err := db.ListEnvironmentWorkItems(env.ID, WorkItemFilter{ReadyOnly: true}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(readyOnly) != 1 || readyOnly[0].ID != child.ID {
		t.Fatalf("ready list = %+v, want only the child item", readyOnly)
	}
}

func TestEnvironmentWorkReclaimsExpiredLease(t *testing.T) {
	db, env, first, second := newWorkEnv(t)
	item, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "slow scan"}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "", 10*time.Millisecond); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	items, err := db.ListEnvironmentWorkItems(env.ID, WorkItemFilter{}, "alice", second.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(items) != 1 || items[0].Status != WorkStatusOpen {
		t.Fatalf("expired lease was not reclaimed: %+v", items)
	}
	claimed, err := db.ClaimEnvironmentWorkItem(env.ID, item.ID, "alice", second.ID, "", time.Minute)
	if err != nil {
		t.Fatalf("second worker claim after expiry: %v", err)
	}
	if claimed.ClaimedByConversation != second.ID || claimed.ClaimCount != 2 {
		t.Fatalf("unexpected reclaim state: %+v", claimed)
	}
	events, err := db.ListEnvironmentWorkEvents(env.ID, item.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	sawExpiry := false
	for _, e := range events {
		if e.EventType == "work.lease_expired" {
			sawExpiry = true
		}
	}
	if !sawExpiry {
		t.Fatal("lease expiry must leave a durable event")
	}
}

func TestEnvironmentWorkBlockReleaseCancelAndStats(t *testing.T) {
	db, env, first, _ := newWorkEnv(t)
	objective, err := db.CreateEnvironmentObjective(env.ID, CreateObjectiveInput{Title: "assess Acme"}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	item, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "verify auth", ObjectiveID: objective.ID}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	blocked, err := db.BlockEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "needs credentials")
	if err != nil {
		t.Fatal(err)
	}
	if blocked.Status != WorkStatusBlocked || blocked.BlockedReason == "" {
		t.Fatalf("unexpected blocked item: %+v", blocked)
	}
	if _, err := db.UnblockEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "credentials received"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "", time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, err := db.ReleaseEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "handing off"); err != nil {
		t.Fatal(err)
	}
	stats, err := db.EnvironmentWorkStats(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if stats.OpenObjectives != 1 || stats.OpenWorkItems != 1 || stats.ReadyWorkItems != 1 {
		t.Fatalf("unexpected stats: %+v", stats)
	}
	if _, err := db.CancelEnvironmentWorkItem(env.ID, item.ID, "alice", first.ID, "out of scope"); err != nil {
		t.Fatal(err)
	}
	events, err := db.ListEnvironmentWorkEvents(env.ID, item.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 5 {
		t.Fatalf("expected a full event trail, got %d events", len(events))
	}
}

func TestEnvironmentWorkItemsAreEnvironmentScoped(t *testing.T) {
	db, env, first, _ := newWorkEnv(t)
	other, err := db.CreateEnvironment("bob", "other", "")
	if err != nil {
		t.Fatal(err)
	}
	item, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "scoped"}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.GetEnvironmentWorkItem(other.ID, item.ID); !errors.Is(err, ErrWorkItemNotFound) {
		t.Fatalf("cross-environment read = %v, want ErrWorkItemNotFound", err)
	}
	if _, err := db.ClaimEnvironmentWorkItem(other.ID, item.ID, "alice", first.ID, "", time.Minute); !errors.Is(err, ErrWorkItemNotFound) {
		t.Fatalf("cross-environment claim = %v, want ErrWorkItemNotFound", err)
	}
}

func TestSweepExpiredWorkItemsAcrossEnvironments(t *testing.T) {
	db := newEnvTestDB(t)
	first, err := db.CreateEnvironment("alice", "sweep-a", "")
	if err != nil {
		t.Fatal(err)
	}
	second, err := db.CreateEnvironment("bob", "sweep-b", "")
	if err != nil {
		t.Fatal(err)
	}
	conversation, err := db.CreateConversation("sweeper", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	var items []*EnvironmentWorkItem
	for _, env := range []*Environment{first, second} {
		item, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{Title: "expired lease"}, "alice", conversation.ID)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := db.ClaimEnvironmentWorkItem(env.ID, item.ID, "alice", conversation.ID, "", 10*time.Millisecond); err != nil {
			t.Fatal(err)
		}
		items = append(items, item)
	}
	live, err := db.CreateEnvironmentWorkItem(first.ID, CreateWorkItemInput{Title: "live lease"}, "alice", conversation.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ClaimEnvironmentWorkItem(first.ID, live.ID, "alice", conversation.ID, "", time.Hour); err != nil {
		t.Fatal(err)
	}
	time.Sleep(30 * time.Millisecond)
	reclaimed, err := db.SweepExpiredWorkItems()
	if err != nil {
		t.Fatal(err)
	}
	if reclaimed != 2 {
		t.Fatalf("swept %d items, want 2", reclaimed)
	}
	for _, item := range items {
		loaded, err := db.GetEnvironmentWorkItem(item.EnvironmentID, item.ID)
		if err != nil {
			t.Fatal(err)
		}
		if loaded.Status != WorkStatusOpen || loaded.LeaseExpiresAt != nil {
			t.Fatalf("expired item not reclaimed: %+v", loaded)
		}
		events, err := db.ListEnvironmentWorkEvents(item.EnvironmentID, item.ID, 20)
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, e := range events {
			if e.EventType == "work.lease_expired" && e.Actor == "system:lease-sweeper" {
				found = true
			}
		}
		if !found {
			t.Fatalf("sweep did not record its provenance: %+v", events)
		}
	}
	loaded, err := db.GetEnvironmentWorkItem(first.ID, live.ID)
	if err != nil {
		t.Fatal(err)
	}
	if loaded.Status != WorkStatusClaimed {
		t.Fatalf("live lease was reclaimed: %+v", loaded)
	}
}
