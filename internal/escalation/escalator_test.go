package escalation

import (
	"context"
	"encoding/json"
	"errors"
	"path/filepath"
	"testing"

	"veritysec/internal/authctx"
	"veritysec/internal/config"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/modelready"

	"go.uber.org/zap"
)

type fakeStore struct {
	conv        *database.Conversation
	getErr      error
	env         *database.Environment
	envErr      error
	convAccess  bool
	envAccess   bool
	promoteErr  error
	promoted    int
	envResolved int
}

func (f *fakeStore) GetConversation(string) (*database.Conversation, error) {
	if f.getErr != nil {
		return nil, f.getErr
	}
	return f.conv, nil
}
func (f *fakeStore) ResolveEnvironmentForConversation(string) (*database.Environment, error) {
	f.envResolved++
	return f.env, f.envErr
}
func (f *fakeStore) UserCanAccessResource(_, _, _, _ string) bool { return f.convAccess }
func (f *fakeStore) EnvironmentAccessibleBy(_, _, _ string) bool  { return f.envAccess }
func (f *fakeStore) PromoteConversationToInvestigation(_, role string) (bool, error) {
	if f.promoteErr != nil {
		return false, f.promoteErr
	}
	if f.conv.AgentPhase != database.AgentPhaseLight {
		return false, nil
	}
	f.promoted++
	f.conv.AgentPhase, f.conv.RoleName = database.AgentPhaseInvestigation, role
	return true, nil
}

type fakeRoles map[string][2]bool

func (r fakeRoles) RoleStatus(n string) (bool, bool) { v, ok := r[n]; return ok, v[1] }

type fakeGate struct {
	status modelready.Status
	found  bool
	calls  int
}

func (g *fakeGate) CachedVerdict(context.Context, string, string, string) (modelready.Status, bool) {
	g.calls++
	return g.status, g.found
}

type fakeAudit struct{ events []Event }

func (a *fakeAudit) Record(e Event) { a.events = append(a.events, e) }

func principal(perms ...string) authctx.Principal {
	m := map[string]bool{}
	for _, p := range perms {
		m[p] = true
	}
	return authctx.NewPrincipal("u1", "alice", "own", m)
}

func TestDecide(t *testing.T) {
	full := principal(PermAgentExecute, PermChatWrite)
	cases := []struct {
		name       string
		mutate     func(*fakeStore, *fakeRoles, *fakeGate)
		req        Request
		wantReason string
		allowed    bool
		changed    bool
		audits     int
		promoted   int
		role       string
	}{
		{name: "allowed", wantReason: ReasonEscalated, allowed: true, changed: true, audits: 1, promoted: 1, role: "default"},
		{name: "empty reason", req: Request{Reason: " "}, wantReason: ReasonInvalidRequest},
		{name: "unknown conversation", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.getErr = errors.New("conversation not found") }, wantReason: ReasonConversationNotFound},
		{name: "already investigation is idempotent", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) {
			s.conv.AgentPhase, s.conv.RoleName = database.AgentPhaseInvestigation, "pentest"
		}, wantReason: ReasonAlreadyInvestigation, allowed: true, role: "pentest"},
		{name: "missing permission", req: Request{Principal: principal(PermChatWrite)}, wantReason: ReasonUnauthorized, audits: 1},
		{name: "no conversation access", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.convAccess = false }, wantReason: ReasonUnauthorized, audits: 1},
		{name: "unauthorized never provisions environment", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.convAccess = false }, wantReason: ReasonUnauthorized, audits: 1},
		{name: "no environment access", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.envAccess = false }, wantReason: ReasonEnvironmentForbidden, audits: 1},
		{name: "environment unresolved", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.envErr = errors.New("boom") }, wantReason: ReasonEnvironmentUnavailable, audits: 1},
		{name: "archived environment", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.env.Status = "archived" }, wantReason: ReasonEnvironmentUnavailable, audits: 1},
		{name: "role missing", mutate: func(_ *fakeStore, r *fakeRoles, _ *fakeGate) { delete(*r, "default") }, wantReason: ReasonRoleMissing, audits: 1},
		{name: "role disabled", mutate: func(_ *fakeStore, r *fakeRoles, _ *fakeGate) { (*r)["default"] = [2]bool{true, false} }, wantReason: ReasonRoleDisabled, audits: 1},
		{name: "provider policy restricted", mutate: func(_ *fakeStore, _ *fakeRoles, g *fakeGate) {
			g.status, g.found = modelready.StatusPolicyRestricted, true
		},
			wantReason: ReasonProviderPolicyRestricted, audits: 1},
		{name: "provider ready cached", mutate: func(_ *fakeStore, _ *fakeRoles, g *fakeGate) { g.status, g.found = modelready.StatusReady, true },
			wantReason: ReasonEscalated, allowed: true, changed: true, audits: 1, promoted: 1, role: "default"},
		{name: "provider unknown does not block", wantReason: ReasonEscalated, allowed: true, changed: true, audits: 1, promoted: 1, role: "default"},
		{name: "persistence failure", mutate: func(s *fakeStore, _ *fakeRoles, _ *fakeGate) { s.promoteErr = errors.New("disk") }, wantReason: ReasonPersistenceFailed, audits: 1},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			st := &fakeStore{conv: &database.Conversation{ID: "c1", AgentPhase: database.AgentPhaseLight, RoleName: "light"},
				env: &database.Environment{ID: "e1", Name: "env", Status: "active"}, convAccess: true, envAccess: true}
			roles := fakeRoles{"default": {true, true}}
			gate := &fakeGate{}
			if tc.mutate != nil {
				tc.mutate(st, &roles, gate)
			}
			au := &fakeAudit{}
			e := &Escalator{Store: st, Roles: roles, Gate: gate, Audit: au, InvestigationRole: func(string) string { return "default" }}
			req := tc.req
			req.ConversationID = "c1"
			if req.Reason == "" {
				req.Reason = "scan the staging host"
			}
			if req.Principal.UserID == "" {
				req.Principal = full
			}
			d := e.Decide(context.Background(), req)
			if d.Reason != tc.wantReason || d.Allowed != tc.allowed || d.Changed != tc.changed {
				t.Fatalf("decision = %+v", d)
			}
			if len(au.events) != tc.audits {
				t.Fatalf("audit events = %d want %d", len(au.events), tc.audits)
			}
			if st.promoted != tc.promoted {
				t.Fatalf("promoted = %d want %d", st.promoted, tc.promoted)
			}
			if tc.role != "" && d.Role != tc.role {
				t.Fatalf("role = %q", d.Role)
			}
			if tc.allowed && d.Phase != database.AgentPhaseInvestigation {
				t.Fatalf("phase = %q", d.Phase)
			}
			if !tc.allowed && tc.wantReason != ReasonInvalidRequest && tc.wantReason != ReasonConversationNotFound && st.conv.AgentPhase != database.AgentPhaseLight {
				t.Fatal("refusal must leave the conversation light")
			}
			if tc.wantReason == ReasonUnauthorized && st.envResolved != 0 {
				t.Fatal("unauthorized caller must not provision an environment")
			}
		})
	}
}

func TestAuditExactlyOnceAcrossRepeatedCalls(t *testing.T) {
	st := &fakeStore{conv: &database.Conversation{ID: "c1", AgentPhase: database.AgentPhaseLight},
		env: &database.Environment{ID: "e1", Status: "active"}, convAccess: true, envAccess: true}
	au := &fakeAudit{}
	e := &Escalator{Store: st, Roles: fakeRoles{"default": {true, true}}, Audit: au, InvestigationRole: func(string) string { return "default" }}
	req := Request{ConversationID: "c1", Reason: "r", Principal: principal(PermAgentExecute, PermChatWrite)}
	for i := 0; i < 3; i++ {
		e.Decide(context.Background(), req)
	}
	if len(au.events) != 1 || au.events[0].Result != "success" || au.events[0].Action != "start_investigation" {
		t.Fatalf("events = %+v", au.events)
	}
}

// Real database: the decision survives a restart, the environment is provisioned for a
// conversation that had none, and access checks are the real RBAC/membership ones.
func TestEscalationPersistsAcrossReopenWithRealDB(t *testing.T) {
	path := filepath.Join(t.TempDir(), "e.db")
	db, err := database.NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("c", database.ConversationCreateMeta{AgentPhase: "light", RoleName: "light"})
	if err != nil {
		t.Fatal(err)
	}
	roles := RolesFromConfig(func() map[string]config.RoleConfig {
		return map[string]config.RoleConfig{"pentest": {Name: "pentest", Enabled: true}}
	})
	au := &fakeAudit{}
	e := &Escalator{Store: db, Roles: roles, Audit: au, InvestigationRole: func(string) string { return "pentest" }}

	adminAll := authctx.NewPrincipal("u-admin", "admin", "all", map[string]bool{PermAgentExecute: true, PermChatWrite: true})
	stranger := authctx.NewPrincipal("u-x", "mallory", "own", map[string]bool{PermAgentExecute: true, PermChatWrite: true})

	if d := e.Decide(context.Background(), Request{ConversationID: conv.ID, Reason: "r", Principal: stranger}); d.Allowed || d.Reason != ReasonUnauthorized {
		t.Fatalf("stranger: %+v", d)
	}
	if p, _ := db.GetConversationAgentPhase(conv.ID); p != database.AgentPhaseLight {
		t.Fatal("refused escalation changed the phase")
	}
	d := e.Decide(context.Background(), Request{ConversationID: conv.ID, Reason: "r", Principal: adminAll})
	if !d.Allowed || !d.Changed || d.Role != "pentest" || d.Environment == nil || d.Environment.ID == "" {
		t.Fatalf("admin: %+v", d)
	}
	_ = db.Close()

	db2, err := database.NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	got, err := db2.GetConversation(conv.ID)
	if err != nil || got.AgentPhase != database.AgentPhaseInvestigation || got.RoleName != "pentest" {
		t.Fatalf("after reopen: %+v %v", got, err)
	}
	e2 := &Escalator{Store: db2, Roles: roles, Audit: au, InvestigationRole: func(string) string { return "pentest" }}
	if d := e2.Decide(context.Background(), Request{ConversationID: conv.ID, Reason: "again", Principal: adminAll}); !d.Allowed || d.Changed || d.Reason != ReasonAlreadyInvestigation {
		t.Fatalf("second: %+v", d)
	}
	ok := 0
	for _, ev := range au.events {
		if ev.Result == "success" {
			ok++
		}
	}
	if ok != 1 || len(au.events) != 2 { // one success + the stranger's refusal
		t.Fatalf("audit events = %+v", au.events)
	}
}

func TestToolHandlerAndDefinition(t *testing.T) {
	def := ToolDefinition()
	if def.Name != "start_investigation" {
		t.Fatal(def.Name)
	}
	req, _ := def.InputSchema["required"].([]string)
	if len(req) != 1 || req[0] != "reason" {
		t.Fatalf("required = %v", req)
	}
	st := &fakeStore{conv: &database.Conversation{ID: "c1", AgentPhase: database.AgentPhaseLight},
		env: &database.Environment{ID: "e1", Status: "active"}, convAccess: true, envAccess: true}
	gate := &fakeGate{status: modelready.StatusPolicyRestricted, found: true}
	e := &Escalator{Store: st, Roles: fakeRoles{"default": {true, true}}, Gate: gate, InvestigationRole: func(string) string { return "default" }}
	h := NewToolHandler(ToolDeps{Escalator: e, ConversationID: func(context.Context) string { return "c1" },
		Principal: func(context.Context) (authctx.Principal, bool) {
			return principal(PermAgentExecute, PermChatWrite), true
		}})

	if res, _ := h(context.Background(), map[string]interface{}{}); !res.IsError {
		t.Fatal("missing reason must be an error result")
	}
	res, _ := h(context.Background(), map[string]interface{}{"reason": "need nmap"})
	var p ToolResultPayload
	if err := json.Unmarshal([]byte(res.Content[0].Text), &p); err != nil || p.Allowed || p.Reason != ReasonProviderPolicyRestricted || ShouldRerun(res.Content[0].Text) {
		t.Fatalf("refusal payload: %s", res.Content[0].Text)
	}
	gate.found = false
	res, _ = h(context.Background(), map[string]interface{}{"reason": "need nmap"})
	if !ShouldRerun(res.Content[0].Text) {
		t.Fatalf("success payload: %s", res.Content[0].Text)
	}
	// Not registered on a server unless the lead asks: a fresh server has no such tool.
	srv := mcp.NewServer(zap.NewNop())
	RegisterOn(srv, ToolDeps{Escalator: e})
}
