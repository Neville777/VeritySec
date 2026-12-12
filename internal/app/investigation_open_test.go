package app

import (
	"context"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"

	"veritysec/internal/authctx"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
)

type openFixture struct {
	db   *database.DB
	srv  *mcp.Server
	user *database.RBACUser
}

func newOpenFixture(t *testing.T) *openFixture {
	t.Helper()
	db, err := database.NewDB(filepath.Join(t.TempDir(), "open.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	user, err := db.CreateRBACUser("open-user", "Open User", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	srv := mcp.NewServer(zap.NewNop())
	registerEnvironmentTools(srv, db)
	registerInvestigationTools(srv, db)
	srv.SetToolAuthorizer(mcpToolAuthorizer(db))
	return &openFixture{db: db, srv: srv, user: user}
}

func (f *openFixture) ctx(conv string, perms ...string) context.Context {
	m := map[string]bool{}
	for _, p := range perms {
		m[p] = true
	}
	p := authctx.NewPrincipal(f.user.ID, f.user.Username, database.RBACScopeAll, m)
	return authctx.WithPrincipal(mcp.WithMCPConversationID(context.Background(), conv), p)
}

func (f *openFixture) call(ctx context.Context, tool string, args map[string]interface{}) (string, bool) {
	res, _, err := f.srv.CallTool(ctx, tool, args)
	if err != nil {
		return err.Error(), true
	}
	var b strings.Builder
	for _, c := range res.Content {
		b.WriteString(c.Text)
	}
	return b.String(), res.IsError
}

func openArgs(caseID string) map[string]interface{} {
	return map[string]interface{}{
		"action": "open", "case_id": caseID, "title": "demo case",
		"checks": []interface{}{
			map[string]interface{}{"check_id": "a-recorded", "question": "Did A record?", "required": true},
			map[string]interface{}{"check_id": "b-recorded", "question": "Did B record?"},
		},
	}
}

func TestEnvironmentInvestigationsOpenIsIdempotentAndBound(t *testing.T) {
	f := newOpenFixture(t)
	conv, _ := f.db.CreateConversation("c", database.ConversationCreateMeta{})
	ctx := f.ctx(conv.ID, "project:read", "project:write")
	out, isErr := f.call(ctx, "environment_investigations", openArgs("CASE-1"))
	if isErr || !strings.Contains(out, "Opened investigation") || !strings.Contains(out, "a-recorded") || !strings.Contains(out, "b-recorded") {
		t.Fatalf("open = %q err=%v", out, isErr)
	}
	inv, err := f.db.ActiveInvestigationForConversation(conv.ID)
	if err != nil || inv == nil || inv.CaseID != "CASE-1" || inv.ConversationID != conv.ID {
		t.Fatalf("not bound to conversation: %+v %v", inv, err)
	}
	checks, _ := f.db.ListInvestigationChecks(inv.ID)
	if len(checks) != 2 || !checks[0].Required || !checks[1].Required {
		t.Fatalf("checks default required=true: %+v", checks)
	}
	out, isErr = f.call(ctx, "environment_investigations", openArgs("CASE-1"))
	if isErr || !strings.Contains(out, "already exists") || !strings.Contains(out, inv.ID) {
		t.Fatalf("repeat = %q", out)
	}
	list, _ := f.db.ListEnvironmentInvestigations(inv.EnvironmentID)
	if len(list) != 1 {
		t.Fatalf("repeat created a duplicate: %d", len(list))
	}
	// Missing case_id is generated.
	args := openArgs("")
	delete(args, "case_id")
	if out, isErr = f.call(ctx, "environment_investigations", args); isErr || !strings.Contains(out, "case-") {
		t.Fatalf("generated case id: %q", out)
	}
}

func TestEnvironmentInvestigationsOpenRejections(t *testing.T) {
	f := newOpenFixture(t)
	conv, _ := f.db.CreateConversation("c", database.ConversationCreateMeta{})
	// Read-only principal cannot open (same project:write requirement as the REST path).
	if out, isErr := f.call(f.ctx(conv.ID, "project:read"), "environment_investigations", openArgs("X")); !isErr {
		t.Fatalf("read-only caller must be denied: %q", out)
	}
	// Unknown conversation (no environment) is rejected.
	if out, isErr := f.call(f.ctx("no-such-conversation", "project:read", "project:write"), "environment_investigations", openArgs("X")); !isErr {
		t.Fatalf("no environment must be rejected: %q", out)
	}
	ctx := f.ctx(conv.ID, "project:read", "project:write")
	many := make([]interface{}, 0, 26)
	for i := 0; i < 26; i++ {
		many = append(many, map[string]interface{}{"check_id": "c" + strings.Repeat("x", i), "question": "q"})
	}
	bad := map[string]map[string]interface{}{
		"no title":      {"action": "open", "checks": openArgs("")["checks"]},
		"no checks":     {"action": "open", "title": "t"},
		"too many":      {"action": "open", "title": "t", "checks": many},
		"bad case id":   {"action": "open", "title": "t", "case_id": "has space", "checks": openArgs("")["checks"]},
		"bad check id":  {"action": "open", "title": "t", "checks": []interface{}{map[string]interface{}{"check_id": "a b", "question": "q"}}},
		"empty q":       {"action": "open", "title": "t", "checks": []interface{}{map[string]interface{}{"check_id": "a", "question": " "}}},
		"duplicate ids": {"action": "open", "title": "t", "checks": []interface{}{map[string]interface{}{"check_id": "a", "question": "q"}, map[string]interface{}{"check_id": "a", "question": "q"}}},
		"long title":    {"action": "open", "title": strings.Repeat("t", 201), "checks": openArgs("")["checks"]},
		"non-object":    {"action": "open", "title": "t", "checks": []interface{}{"a"}},
	}
	for name, args := range bad {
		if out, isErr := f.call(ctx, "environment_investigations", args); !isErr {
			t.Errorf("%s: expected rejection, got %q", name, out)
		}
	}
	if inv, _ := f.db.ActiveInvestigationForConversation(conv.ID); inv != nil {
		t.Fatalf("rejected opens must create nothing: %+v", inv)
	}
}

// Two conversations record two required checks of one investigation through the direct tool; the investigation
// concludes (persisted) with the second, exactly once, and a late re-record cannot resurrect it.
func TestInvestigationCompletesAcrossTwoConversations(t *testing.T) {
	f := newOpenFixture(t)
	conv1, _ := f.db.CreateConversation("c1", database.ConversationCreateMeta{})
	ctx1 := f.ctx(conv1.ID, "project:read", "project:write")
	if out, isErr := f.call(ctx1, "environment_investigations", openArgs("CASE-2")); isErr {
		t.Fatal(out)
	}
	inv, _ := f.db.ActiveInvestigationForConversation(conv1.ID)
	// b-recorded is optional in openArgs; make it required for this scenario.
	if _, err := f.db.Exec(`UPDATE investigation_checks SET required=1`); err != nil {
		t.Fatal(err)
	}
	if out, isErr := f.call(ctx1, "investigation_check", map[string]interface{}{"check_id": "a-recorded", "status": "pass", "evidence": "exec-1"}); isErr || strings.Contains(out, "concluded") {
		t.Fatalf("first check: %q", out)
	}
	if got, _ := f.db.GetInvestigation(inv.ID); got.Status != database.InvestigationStatusRunning {
		t.Fatalf("status after first = %s", got.Status)
	}
	conv2, _ := f.db.CreateConversation("c2", database.ConversationCreateMeta{})
	if _, err := f.db.AttachConversationToEnvironment(conv2.ID, inv.EnvironmentID, f.user.ID); err != nil {
		t.Fatal(err)
	}
	ctx2 := f.ctx(conv2.ID, "project:read", "project:write")
	if out, isErr := f.call(ctx2, "environment_investigations", map[string]interface{}{"action": "resume", "investigation_id": inv.ID}); isErr {
		t.Fatal(out)
	}
	out, isErr := f.call(ctx2, "investigation_check", map[string]interface{}{"check_id": "b-recorded", "status": "pass", "evidence": "exec-2"})
	if isErr || !strings.Contains(out, "concluded") || !strings.Contains(out, database.InvestigationStatusAnswered) {
		t.Fatalf("second check: %q", out)
	}
	got, _ := f.db.GetInvestigation(inv.ID)
	if got.Status != database.InvestigationStatusAnswered {
		t.Fatalf("status = %s, want answered", got.Status)
	}
	// Re-recording is refused and the investigation stays concluded (once).
	if out, isErr := f.call(ctx2, "investigation_check", map[string]interface{}{"check_id": "b-recorded", "status": "fail"}); !isErr {
		t.Fatalf("re-record after completion should be refused: %q", out)
	}
	if _, err := f.db.FinalizeInvestigation(inv.ID, "completed"); err != nil {
		t.Fatal(err)
	}
	events, _ := f.db.ListInvestigationEvents(inv.ID)
	n := 0
	for _, e := range events {
		if e.Type == "InvestigationConcluded" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("InvestigationConcluded events = %d, want 1", n)
	}
	// Resume of a concluded investigation is refused with a clear error.
	conv3, _ := f.db.CreateConversation("c3", database.ConversationCreateMeta{})
	if _, err := f.db.AttachConversationToEnvironment(conv3.ID, inv.EnvironmentID, f.user.ID); err != nil {
		t.Fatal(err)
	}
	if out, isErr := f.call(f.ctx(conv3.ID, "project:read", "project:write"), "environment_investigations", map[string]interface{}{"action": "resume", "investigation_id": inv.ID}); !isErr || !strings.Contains(out, "only pending or running") {
		t.Fatalf("resume of concluded: %q", out)
	}
}
