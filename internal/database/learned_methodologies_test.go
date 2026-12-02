package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestMethodologyCRUD(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "meth.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	m, err := db.CreateMethodology(&LearnedMethodology{
		Title:       "JWT None Algorithm Bypass",
		Category:    "authentication",
		Technique:   "jwt_none_algorithm",
		Description: "Modify JWT header to use 'none' algorithm and strip signature",
		Steps:       []string{"Decode the JWT", "Change alg to none", "Remove signature", "Submit modified token"},
		Preconditions:     "Target uses JWT for auth and does not validate algorithm",
		SuccessIndicators: "Server accepts the modified token and returns authorized response",
	})
	if err != nil {
		t.Fatal(err)
	}
	if m.ID == "" {
		t.Fatal("expected an ID")
	}
	if m.TrustLevel != "provisional" {
		t.Fatalf("trust_level = %q, want provisional", m.TrustLevel)
	}

	got, err := db.GetMethodology(m.ID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Title != "JWT None Algorithm Bypass" {
		t.Fatalf("title = %q", got.Title)
	}
	if len(got.Steps) != 4 {
		t.Fatalf("steps count = %d, want 4", len(got.Steps))
	}
}

func TestMethodologySearch(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "search.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	db.CreateMethodology(&LearnedMethodology{
		Title: "SQL Time-Based Blind", Category: "injection", Technique: "sql_time_blind",
		Description: "Use SLEEP/WAITFOR to detect blind SQL injection", Steps: []string{"Inject time delay"},
	})
	db.CreateMethodology(&LearnedMethodology{
		Title: "XSS Reflected via Search", Category: "injection", Technique: "xss_reflected",
		Description: "Inject script tag in search parameter", Steps: []string{"Find unescaped input"},
	})
	db.CreateMethodology(&LearnedMethodology{
		Title: "IDOR via UUID Enumeration", Category: "idor", Technique: "uuid_enum",
		Description: "Enumerate sequential UUIDs to access other users' data", Steps: []string{"Collect UUIDs"},
	})

	results, err := db.SearchMethodologies("injection", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 2 {
		t.Fatalf("category filter: got %d results, want 2", len(results))
	}

	results, err = db.SearchMethodologies("", "sql", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("technique filter: got %d results, want 1", len(results))
	}

	results, err = db.SearchMethodologies("", "", "UUID", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("query filter: got %d results, want 1", len(results))
	}
}

func TestMethodologyTrustPromotion(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "trust.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	m, _ := db.CreateMethodology(&LearnedMethodology{
		Title: "Test Method", Description: "test", Steps: []string{"step1"},
	})

	for i := 0; i < 3; i++ {
		if err := db.RateMethodology(m.ID, true); err != nil {
			t.Fatal(err)
		}
	}

	got, _ := db.GetMethodology(m.ID)
	if got.TrustLevel != "trusted" {
		t.Fatalf("after 3 successes trust_level = %q, want trusted", got.TrustLevel)
	}
	if got.SuccessCount != 3 {
		t.Fatalf("success_count = %d, want 3", got.SuccessCount)
	}
}

func TestMethodologyRatingProvenance(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "prov.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	m, _ := db.CreateMethodology(&LearnedMethodology{
		Title: "Test Method", Description: "test", Steps: []string{"step1"},
	})

	// Rating with fake engagement should fail
	err = db.RateMethodologyWithContext(m.ID, &MethodologyRating{
		EngagementID: "fake-engagement-id",
		Success:      true,
	})
	if err == nil {
		t.Fatal("expected error for nonexistent engagement")
	}

	// Rating with fake execution should fail
	eng := createTestEngagement(t, db)
	err = db.RateMethodologyWithContext(m.ID, &MethodologyRating{
		EngagementID:    eng.ID,
		Success:         true,
		ToolExecutionID: "fake-execution-id",
	})
	if err == nil {
		t.Fatal("expected error for nonexistent tool execution")
	}

	// Rating with fake evidence should fail
	err = db.RateMethodologyWithContext(m.ID, &MethodologyRating{
		EngagementID: eng.ID,
		Success:      true,
		EvidenceID:   "fake-evidence-id",
	})
	if err == nil {
		t.Fatal("expected error for nonexistent evidence")
	}

	// Rating with just engagement (no exec/evidence) should work
	err = db.RateMethodologyWithContext(m.ID, &MethodologyRating{
		EngagementID: eng.ID,
		Success:      true,
	})
	if err != nil {
		t.Fatalf("simple engagement rating failed: %v", err)
	}
}

func createTestEngagement(t *testing.T, db *DB) *Engagement {
	t.Helper()
	eng, err := db.CreateEngagement(&Engagement{
		Name:   "test-engagement",
		Target: "example.com",
		Status: "active",
	})
	if err != nil {
		t.Fatal(err)
	}
	return eng
}

func TestMethodologyNotFound(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "nf.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, err = db.GetMethodology("nonexistent")
	if err != ErrMethodologyNotFound {
		t.Fatalf("expected ErrMethodologyNotFound, got %v", err)
	}

	err = db.RateMethodology("nonexistent", true)
	if err != ErrMethodologyNotFound {
		t.Fatalf("expected ErrMethodologyNotFound from rate, got %v", err)
	}
}
