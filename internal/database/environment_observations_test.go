package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func newObservationDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "observations.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func createObservedArtifact(t *testing.T, db *DB, envID, id string) *EnvironmentArtifact {
	t.Helper()
	a := &EnvironmentArtifact{ID: id, EnvironmentID: envID, ExecutionID: "exec-" + id, ToolName: "pg_dump", Sensitivity: EnvironmentArtifactSensitivityRestricted}
	if err := db.BeginEnvironmentArtifact(a); err != nil {
		t.Fatal(err)
	}
	if err := db.FinishEnvironmentArtifact(id, "sha-"+id, "objects/"+id, EnvironmentArtifactKindDBDump, "sql", EnvironmentArtifactSensitivityRestricted, "application/sql", EnvironmentArtifactComplete, "", 100, false); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetEnvironmentArtifact(envID, id)
	if err != nil {
		t.Fatal(err)
	}
	return got
}

func testObservation(subject, predicate, object string) NewEnvironmentObservation {
	return NewEnvironmentObservation{
		Type: ObservationStructure, Subject: subject, Predicate: predicate, Object: object,
		Confidence: 0.9, EpistemicState: EpistemicObserved,
	}
}

func TestInsertArtifactObservationsIsIdempotent(t *testing.T) {
	db := newObservationDB(t)
	env, err := db.CreateEnvironment("owner-1", "Observations", "")
	if err != nil {
		t.Fatal(err)
	}
	art := createObservedArtifact(t, db, env.ID, "art-idem")
	obs := []NewEnvironmentObservation{
		testObservation("database", "contains_table", "users"),
		testObservation("table.users", "contains_column", "password_hash"),
	}
	n, err := db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", obs)
	if err != nil || n != 2 {
		t.Fatalf("first insert=%d err=%v", n, err)
	}
	n, err = db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", obs)
	if err != nil || n != 0 {
		t.Fatalf("second insert=%d err=%v", n, err)
	}
	rows, err := db.ListEnvironmentObservations(env.ID, ObservationFilter{})
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	if rows[0].ArtifactID != art.ID || rows[0].ExecutionID != art.ExecutionID || rows[0].Parser != "format.sql" || rows[0].ParserVersion != "2" {
		t.Fatalf("provenance = %+v", rows[0])
	}
	if rows[0].Status != ObservationStatusActive || rows[0].EpistemicState != EpistemicObserved {
		t.Fatalf("state/status = %s/%s", rows[0].EpistemicState, rows[0].Status)
	}
}

func TestObservationValidationAndEnvironmentOwnership(t *testing.T) {
	db := newObservationDB(t)
	env, _ := db.CreateEnvironment("owner-2", "Obs validation", "")
	other, _ := db.CreateEnvironment("owner-3", "Other", "")
	art := createObservedArtifact(t, db, env.ID, "art-valid")

	obs := []NewEnvironmentObservation{
		testObservation("", "contains_table", "users"),
		{Type: "NONSENSE", Subject: "database", Predicate: "contains_table", Object: "x"},
		{Type: ObservationSecurity, Subject: "table.users", Predicate: "contains_credential_column", Object: "password_hash", Confidence: 4, EpistemicState: EpistemicObserved},
	}
	n, err := db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", obs)
	if err != nil || n != 1 {
		t.Fatalf("inserted=%d err=%v", n, err)
	}
	rows, _ := db.ListEnvironmentObservations(env.ID, ObservationFilter{})
	if len(rows) != 1 || rows[0].Confidence != 1 {
		t.Fatalf("rows=%+v", rows)
	}

	if _, err := db.InsertArtifactObservations(other.ID, art.ID, "", "format.sql", "2", obs); err == nil {
		t.Fatal("artifact from another environment was accepted")
	}
}

func TestSupersedingParserVersionKeepsHistory(t *testing.T) {
	db := newObservationDB(t)
	env, _ := db.CreateEnvironment("owner-4", "Supersede", "")
	art := createObservedArtifact(t, db, env.ID, "art-super")
	obs := []NewEnvironmentObservation{testObservation("database", "contains_table", "users")}
	if _, err := db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "1", obs); err != nil {
		t.Fatal(err)
	}
	if _, err := db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", obs); err != nil {
		t.Fatal(err)
	}
	superseded, err := db.SupersedeArtifactObservations(art.ID, "format.sql", "2")
	if err != nil || superseded != 1 {
		t.Fatalf("superseded=%d err=%v", superseded, err)
	}
	rows, _ := db.ListEnvironmentObservations(env.ID, ObservationFilter{ArtifactID: art.ID, IncludeClosed: true, Limit: 10})
	if len(rows) != 2 {
		t.Fatalf("history rows = %d", len(rows))
	}
	for _, o := range rows {
		switch o.ParserVersion {
		case "1":
			if o.Status != ObservationStatusSuperseded || o.EpistemicState != EpistemicStale || o.SupersededAt == nil {
				t.Fatalf("older version = %+v", o)
			}
		case "2":
			if o.Status != ObservationStatusActive {
				t.Fatalf("current version = %+v", o)
			}
		}
	}
	active, _ := db.ListEnvironmentObservations(env.ID, ObservationFilter{ArtifactID: art.ID})
	if len(active) != 1 || active[0].ParserVersion != "2" {
		t.Fatalf("active = %+v", active)
	}
}

func TestListObservationsScopeAndQuery(t *testing.T) {
	db := newObservationDB(t)
	envA, _ := db.CreateEnvironment("owner-a", "A", "")
	envB, _ := db.CreateEnvironment("owner-b", "B", "")
	artA := createObservedArtifact(t, db, envA.ID, "art-a")
	artB := createObservedArtifact(t, db, envB.ID, "art-b")
	_, _ = db.InsertArtifactObservations(envA.ID, artA.ID, "", "format.sql", "2", []NewEnvironmentObservation{{
		Type: ObservationSecurity, Subject: "table.users", Predicate: "contains_credential_column", Object: "password_hash", Confidence: 0.95, EpistemicState: EpistemicObserved,
	}})
	_, _ = db.InsertArtifactObservations(envB.ID, artB.ID, "", "format.sql", "2", []NewEnvironmentObservation{testObservation("table.orders", "contains_column", "id")})

	if rows, _ := db.ListEnvironmentObservations(envA.ID, ObservationFilter{}); len(rows) != 1 || rows[0].ArtifactID != artA.ID {
		t.Fatalf("env A leaked: %+v", rows)
	}
	if rows, _ := db.ListEnvironmentObservations(envB.ID, ObservationFilter{}); len(rows) != 1 || rows[0].ArtifactID != artB.ID {
		t.Fatalf("env B leaked: %+v", rows)
	}
	if rows, _ := db.ListEnvironmentObservations(envA.ID, ObservationFilter{Query: "nonexistent"}); len(rows) != 0 {
		t.Fatalf("query matched %d", len(rows))
	}
	if rows, _ := db.ListEnvironmentObservations(envA.ID, ObservationFilter{Type: ObservationSecurity}); len(rows) != 1 {
		t.Fatalf("type filter = %d", len(rows))
	}
}

func TestRetrievalSurfacesObservationsWithProvenance(t *testing.T) {
	db := newObservationDB(t)
	env, _ := db.CreateEnvironment("owner-r", "Retrieval", "")
	art := createObservedArtifact(t, db, env.ID, "art-retrieve")
	_, _ = db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", []NewEnvironmentObservation{
		testObservation("database", "contains_table", "users"),
		{Type: ObservationRelationship, Subject: "table.users.password_hash", Predicate: "named_like_reference", Object: "users", Confidence: 0.6, EpistemicState: EpistemicInferred},
	})
	_, _ = db.InsertArtifactObservations(env.ID, art.ID, "", "format.credential", "2", []NewEnvironmentObservation{
		func() NewEnvironmentObservation {
			o := testObservation("document", "contains_credential_field", "api_token")
			o.Sensitivity = EnvironmentArtifactSensitivitySecret
			return o
		}(),
	})

	pack, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"observation"}, Query: "users", IncludeSensitive: true}, "owner-r", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Items) != 1 {
		t.Fatalf("default retrieval items = %+v", pack.Items)
	}
	if pack.Items[0].Kind != "observation" || pack.Items[0].Provenance != "artifact_observation:"+art.ID || pack.Items[0].Confidence == "" {
		t.Fatalf("item = %+v", pack.Items[0])
	}

	pack, _ = db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"observation"}, Query: "password_hash", IncludeInferred: true, IncludeSensitive: true}, "owner-r", "")
	if len(pack.Items) != 1 || pack.Items[0].Status != EpistemicInferred {
		t.Fatalf("inferred items = %+v", pack.Items)
	}

	pack, _ = db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"observation"}, Query: "api_token", IncludeSensitive: true}, "owner-r", "")
	if len(pack.Items) != 1 {
		t.Fatalf("sensitive items = %+v", pack.Items)
	}
	pack, _ = db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"observation"}, Query: "api_token"}, "owner-r", "")
	if len(pack.Items) != 0 {
		t.Fatalf("secret observations should be opt-in: %+v", pack.Items)
	}
}

func TestObservationsInheritArtifactSensitivityAndGateRetrieval(t *testing.T) {
	db := newObservationDB(t)
	env, _ := db.CreateEnvironment("owner-sensitivity", "Sensitivity", "")
	art := createObservedArtifact(t, db, env.ID, "art-restricted")
	if _, err := db.InsertArtifactObservations(env.ID, art.ID, "", "format.sql", "2", []NewEnvironmentObservation{
		testObservation("database", "contains_table", "users"),
	}); err != nil {
		t.Fatal(err)
	}
	rows, _ := db.ListEnvironmentObservations(env.ID, ObservationFilter{})
	if len(rows) != 1 || rows[0].Sensitivity != EnvironmentArtifactSensitivityRestricted {
		t.Fatalf("inherited sensitivity = %+v", rows)
	}
	if hidden, _ := db.ListEnvironmentObservations(env.ID, ObservationFilter{ExcludeSensitive: true}); len(hidden) != 0 {
		t.Fatalf("restricted observation leaked: %+v", hidden)
	}
	pack, _ := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"observation"}, Query: "users"}, "owner-sensitivity", "")
	if len(pack.Items) != 0 {
		t.Fatalf("restricted retrieval leaked: %+v", pack.Items)
	}
	pack, _ = db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"observation"}, Query: "users", IncludeSensitive: true}, "owner-sensitivity", "")
	if len(pack.Items) != 1 {
		t.Fatalf("included retrieval = %+v", pack.Items)
	}
}
