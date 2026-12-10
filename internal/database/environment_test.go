package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestGetEnvironmentReturnsProjectAsEnvironment(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "env.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p, err := db.CreateProject(&Project{Name: "Riana Security", Description: "pentest environment"})
	if err != nil {
		t.Fatal(err)
	}

	env, err := db.GetEnvironment(p.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if env.ID != p.ID || env.Name != p.Name {
		t.Fatalf("environment ID/name mismatch: got %s/%s, want %s/%s", env.ID, env.Name, p.ID, p.Name)
	}
	if env.Status != "active" {
		t.Fatalf("expected active, got %q", env.Status)
	}
}

func TestGetEnvironmentSummaryAggregatesDomains(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "env-summary.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	p, _ := db.CreateProject(&Project{Name: "Test Environment"})

	// Add a project fact (System Memory).
	_, _ = db.UpsertProjectFact(&ProjectFact{
		ProjectID:  p.ID,
		FactKey:    "recon/domain",
		Summary:    "example.com discovered",
		Body:       "example.com",
		Confidence: "confirmed",
	})

	// Add an investigation (Work Memory).
	conv, _ := db.CreateConversation("test conv", ConversationCreateMeta{ProjectID: p.ID})
	_, _ = db.CreateInvestigation(
		&Investigation{ConversationID: conv.ID, CaseID: "case-1", Title: "Test", ProjectID: p.ID},
		[]CheckSpec{{CheckID: "A", Question: "q", Required: true}},
	)

	summary, err := db.GetEnvironmentSummary(p.ID)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if summary.Environment.ID != p.ID {
		t.Fatalf("environment ID mismatch in summary")
	}
	if summary.FactCount != 1 {
		t.Fatalf("expected 1 fact, got %d", summary.FactCount)
	}
	if summary.ActiveInvestigations != 1 {
		t.Fatalf("expected 1 active investigation, got %d", summary.ActiveInvestigations)
	}
}

func TestListEnvironmentsReturnsActiveProjects(t *testing.T) {
	db, err := NewDB(filepath.Join(t.TempDir(), "env-list.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	db.CreateProject(&Project{Name: "Env A"})
	db.CreateProject(&Project{Name: "Env B"})
	p3, _ := db.CreateProject(&Project{Name: "Env C"})
	p3.Status = "archived"
	db.UpdateProject(p3)

	envs, err := db.ListEnvironments("active")
	if err != nil {
		t.Fatal(err)
	}
	if len(envs) < 2 {
		t.Fatalf("expected at least 2 active environments, got %d", len(envs))
	}
	for _, e := range envs {
		if e.Status != "active" {
			t.Errorf("ListEnvironments returned non-active environment: %s", e.Status)
		}
	}
}
