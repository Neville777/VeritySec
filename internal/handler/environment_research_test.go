package handler

import (
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestEnvironmentResearchBlockIncludesPinnedResearch(t *testing.T) {
	t.Parallel()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "research.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	env, err := db.CreateEnvironment("", "research-env", "")
	if err != nil {
		t.Fatal(err)
	}
	proj, err := db.CreateProject(&database.Project{Name: "research-proj"})
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if _, err := db.Exec(`INSERT INTO project_facts
		(id, project_id, environment_id, fact_key, category, summary, body, confidence, pinned, created_at, updated_at)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?)`,
		"fact-1", proj.ID, env.ID, "research/breaches", "research", "vishing to SaaS export", "step one: call helpdesk", "confirmed", now, now); err != nil {
		t.Fatal(err)
	}

	h := &AgentHandler{db: db}
	block := h.environmentResearchBlock(env.ID)
	if !strings.Contains(block, "research/breaches") || !strings.Contains(block, "step one: call helpdesk") {
		t.Fatalf("research block missing fact: %q", block)
	}
	if got := h.environmentResearchBlock("missing-env"); got != "" {
		t.Fatalf("expected empty block for unknown env, got %q", got)
	}
}
