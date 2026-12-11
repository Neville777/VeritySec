package database

import (
	"strings"
	"testing"
)

func seedRetrievalEnv(t *testing.T) (*DB, *Environment, *Conversation) {
	t.Helper()
	db, env, first, _ := newWorkEnv(t)
	objective, err := db.CreateEnvironmentObjective(env.ID, CreateObjectiveInput{
		Title: "Assess Acme external surface", Description: "Map reachable services", ConversationID: first.ID,
	}, "alice")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.CreateEnvironmentWorkItem(env.ID, CreateWorkItemInput{
		Title: "Enumerate subdomains", Description: "crt.sh and DNS", ObjectiveID: objective.ID,
	}, "alice", first.ID); err != nil {
		t.Fatal(err)
	}
	return db, env, first
}

func TestRetrieveEnvironmentContextRespectsKinds(t *testing.T) {
	db, env, first := seedRetrievalEnv(t)
	pack, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"work"}}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Items) != 1 || pack.Items[0].Kind != "work" {
		t.Fatalf("kinds=work returned %+v", pack.Items)
	}
	if pack.Items[0].Provenance != "work_item" {
		t.Fatalf("retrieved item lacks provenance: %+v", pack.Items[0])
	}
	if pack.Counts["objective"] != 0 {
		t.Fatalf("objective kind must not be retrieved when excluded: %+v", pack.Counts)
	}
	if _, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"nonsense"}}, "alice", first.ID); err == nil {
		t.Fatal("unknown kind must be rejected")
	}
}

func TestRetrieveEnvironmentContextEnforcesTokenBudget(t *testing.T) {
	db, env, first := seedRetrievalEnv(t)
	objective, err := db.GetEnvironmentObjective(env.ID, mustObjectiveID(t, db, env.ID))
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.UpdateEnvironmentObjective(env.ID, objective.ID, ObjectiveStatusActive, objective.Title,
		strings.Repeat("detailed description ", 200), nil, 0, "alice", first.ID); err != nil {
		t.Fatal(err)
	}
	pack, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"objective"}, TokenBudget: 40}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if pack.EstimatedTokens > 40 {
		t.Fatalf("pack exceeded budget: %d > 40", pack.EstimatedTokens)
	}
	if pack.TokenBudget != 40 {
		t.Fatalf("pack does not report the caller's budget: %d", pack.TokenBudget)
	}
}

func TestRetrieveEnvironmentContextAuditsTheRead(t *testing.T) {
	db, env, first := seedRetrievalEnv(t)
	if _, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Purpose: "resume investigation"}, "alice", first.ID); err != nil {
		t.Fatal(err)
	}
	events, err := db.ListEnvironmentAudit(env.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, e := range events {
		if e.EventType == "context.retrieved" {
			found = true
		}
	}
	if !found {
		t.Fatal("retrieval must leave a governance audit event")
	}
	ok, msg, err := db.VerifyEnvironmentAudit(env.ID)
	if err != nil || !ok {
		t.Fatalf("audit chain broken after retrieval: ok=%v msg=%s err=%v", ok, msg, err)
	}
}

func TestRetrieveEnvironmentContextFiltersByQuery(t *testing.T) {
	db, env, first := seedRetrievalEnv(t)
	pack, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"work"}, Query: "subdomains"}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Items) != 1 {
		t.Fatalf("query match = %+v", pack.Items)
	}
	pack, err = db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"work"}, Query: "nonexistent-term"}, "alice", first.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Items) != 0 {
		t.Fatalf("non-matching query returned %+v", pack.Items)
	}
}

func mustObjectiveID(t *testing.T, db *DB, environmentID string) string {
	t.Helper()
	objectives, err := db.ListEnvironmentObjectives(environmentID, "", 10)
	if err != nil || len(objectives) == 0 {
		t.Fatalf("list objectives: %v", err)
	}
	return objectives[0].ID
}
