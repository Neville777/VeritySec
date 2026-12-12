package database

import (
	"strings"
	"testing"
)

func TestObservationPolicyGatesSensitiveAccess(t *testing.T) {
	db := newObservationDB(t)
	if err := db.BootstrapRBAC("hash", nil); err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment("owner-policy", "policy", "")
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := db.CreateRBACUser("viewer-policy", "Viewer", "hash", true, []string{RBACSystemRoleViewer})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, viewer.ID, "viewer"); err != nil {
		t.Fatal(err)
	}

	access, err := db.ObservationAccess(env.ID, viewer.ID, RBACScopeAssigned)
	if err != nil || !access.CanSensitive || !access.CanInferred {
		t.Fatalf("default policy should allow members: %+v err=%v", access, err)
	}
	if _, err := db.SetObservationPolicy(env.ID, ObservationAccessManagers, ObservationAccessManagers, "owner-policy"); err != nil {
		t.Fatal(err)
	}
	access, _ = db.ObservationAccess(env.ID, viewer.ID, RBACScopeAssigned)
	if access.CanSensitive || access.CanInferred {
		t.Fatalf("viewer must lose sensitive/inferred: %+v", access)
	}
	access, _ = db.ObservationAccess(env.ID, "owner-policy", RBACScopeAssigned)
	if !access.CanSensitive || !access.CanInferred {
		t.Fatalf("owner must retain access: %+v", access)
	}
	access, _ = db.ObservationAccess(env.ID, "someone", RBACScopeAll)
	if !access.CanSensitive {
		t.Fatal("scope-all admin must retain access")
	}
	if admin, err := db.GetRBACUserByUsername("admin"); err == nil {
		access, _ = db.ObservationAccess(env.ID, admin.ID, "")
		if !access.CanSensitive {
			t.Fatal("admin scope must be resolved when the caller does not pass one")
		}
	}
	if _, err := db.SetObservationPolicy(env.ID, ObservationAccessDisabled, ObservationAccessDisabled, "owner-policy"); err != nil {
		t.Fatal(err)
	}
	access, _ = db.ObservationAccess(env.ID, "owner-policy", RBACScopeAll)
	if access.CanSensitive || access.CanInferred {
		t.Fatalf("disabled policy leaked: %+v", access)
	}
	if _, err := db.SetObservationPolicy(env.ID, "nonsense", ObservationAccessMembers, "owner-policy"); err == nil {
		t.Fatal("invalid mode accepted")
	}
}

func TestObservationReviewRequiresTransitionAndEvidence(t *testing.T) {
	db := newObservationDB(t)
	env, _ := db.CreateEnvironment("owner-review", "review", "")
	art := createObservedArtifact(t, db, env.ID, "art-review-evidence")
	art2 := createObservedArtifact(t, db, env.ID, "art-review-observation")
	if _, err := db.InsertArtifactObservations(env.ID, art2.ID, "", "format.sql", "2", []NewEnvironmentObservation{
		testObservation("database", "contains_table", "users"),
	}); err != nil {
		t.Fatal(err)
	}
	obs, _ := db.ListEnvironmentObservations(env.ID, ObservationFilter{ArtifactID: art2.ID})

	if _, err := db.ReviewEnvironmentObservation(env.ID, obs[0].ID, EpistemicStale, "artifact:"+art.ID, "", "owner-review"); err == nil {
		t.Fatal("OBSERVED->STALE should be rejected")
	}
	if _, err := db.ReviewEnvironmentObservation(env.ID, obs[0].ID, EpistemicValidated, "", "", "owner-review"); err == nil {
		t.Fatal("validation without evidence was accepted")
	}
	if _, err := db.ReviewEnvironmentObservation(env.ID, obs[0].ID, EpistemicValidated, "artifact:missing", "", "owner-review"); err == nil {
		t.Fatal("cross/missing evidence was accepted")
	}
	if _, err := db.ReviewEnvironmentObservation(env.ID, obs[0].ID, EpistemicValidated, "observation:"+obs[0].ID, "", "owner-review"); err == nil {
		t.Fatal("self-evidence was accepted")
	}
	updated, err := db.ReviewEnvironmentObservation(env.ID, obs[0].ID, EpistemicValidated, "artifact:"+art.ID, "verified", "owner-review")
	if err != nil || updated.EpistemicState != EpistemicValidated {
		t.Fatalf("review = %+v err=%v", updated, err)
	}
	reviews, err := db.ListObservationReviews(env.ID, obs[0].ID, 10)
	if err != nil || len(reviews) != 1 || reviews[0].EvidenceRef != "artifact:"+art.ID {
		t.Fatalf("reviews = %+v err=%v", reviews, err)
	}
	events, _ := db.ListEnvironmentAudit(env.ID, 20)
	found := false
	for _, e := range events {
		if e.EventType == "observation.reviewed" {
			found = true
		}
	}
	if !found {
		t.Fatal("review was not audited")
	}
	if _, err := db.ReviewEnvironmentObservation(env.ID, obs[0].ID, EpistemicObserved, "", "", "owner-review"); err == nil {
		t.Fatal("VALIDATED->OBSERVED should be rejected")
	}
}

func TestKnowledgeLinksStayEnvironmentScoped(t *testing.T) {
	db := newObservationDB(t)
	env, _ := db.CreateEnvironment("owner-link", "links", "")
	other, _ := db.CreateEnvironment("owner-other", "other", "")
	a := createObservedArtifact(t, db, env.ID, "art-link-a")
	b := createObservedArtifact(t, db, env.ID, "art-link-b")
	foreign := createObservedArtifact(t, db, other.ID, "art-foreign")

	link, err := db.CreateKnowledgeLink(env.ID, CreateKnowledgeLinkInput{
		FromKind: "artifact", FromID: a.ID, ToKind: "artifact", ToID: b.ID,
		Relation: "supports", Epistemic: KnowledgeLinkInferred, Confidence: 0.6,
	}, "owner-link")
	if err != nil || link.Epistemic != KnowledgeLinkInferred {
		t.Fatalf("link = %+v err=%v", link, err)
	}
	rows, err := db.ListKnowledgeLinks(env.ID, 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("links = %+v err=%v", rows, err)
	}
	if _, err := db.CreateKnowledgeLink(env.ID, CreateKnowledgeLinkInput{
		FromKind: "artifact", FromID: a.ID, ToKind: "artifact", ToID: foreign.ID, Relation: "supports",
	}, "owner-link"); err == nil {
		t.Fatal("foreign endpoint accepted")
	}
	if _, err := db.CreateKnowledgeLink(env.ID, CreateKnowledgeLinkInput{
		FromKind: "artifact", FromID: a.ID, ToKind: "artifact", ToID: b.ID, Relation: "supports",
	}, "owner-link"); err == nil || !strings.Contains(err.Error(), "UNIQUE") {
		t.Fatalf("duplicate link error = %v", err)
	}
	events, _ := db.ListEnvironmentAudit(env.ID, 20)
	count := 0
	for _, e := range events {
		if e.EventType == "knowledge.link_created" {
			count++
		}
	}
	if count != 1 {
		t.Fatalf("link audit count = %d", count)
	}
	pack, err := db.RetrieveEnvironmentContext(env.ID, RetrievalOptions{Kinds: []string{"link"}, Query: "supports", IncludeInferred: true}, "owner-link", "")
	if err != nil {
		t.Fatal(err)
	}
	if len(pack.Items) != 1 || pack.Items[0].Kind != "link" || pack.Items[0].Provenance != "knowledge_link" {
		t.Fatalf("retrieved links = %+v", pack.Items)
	}
}
