package database

import (
	"testing"
	"time"
)

func TestResumeInvestigationThroughEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	owner, err := db.CreateRBACUser("resume-owner", "Resume Owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	convA, err := db.CreateConversation("origin", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.ResolveEnvironmentForConversation(convA.ID)
	if err != nil {
		t.Fatal(err)
	}
	inv := seedInvestigation(t, db, convA.ID, "case-resume")

	convB, err := db.CreateConversation("new model", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	resumed, err := db.ResumeInvestigationForConversation(env.ID, inv.ID, convB.ID, owner.ID)
	if err != nil {
		t.Fatal(err)
	}
	if resumed.ID != inv.ID || resumed.ConversationID != convA.ID {
		t.Fatalf("resume must keep origin provenance: %+v", resumed)
	}
	active, err := db.ActiveInvestigationForConversation(convB.ID)
	if err != nil || active == nil || active.ID != inv.ID {
		t.Fatalf("conversation B active investigation = %#v err=%v", active, err)
	}
	if attached, err := db.activeEnvironmentForConversation(convB.ID); err != nil || attached == nil || attached.ID != env.ID {
		t.Fatalf("resumed conversation must be attached to environment: %#v err=%v", attached, err)
	}
	events, err := db.ListInvestigationEvents(inv.ID)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range events {
		if ev.Type == "InvestigationResumed" {
			found = true
		}
	}
	if !found {
		t.Fatalf("resume event missing: %+v", events)
	}

	otherConv, err := db.CreateConversation("unrelated", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	otherEnv, err := db.ResolveEnvironmentForConversation(otherConv.ID)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.ResumeInvestigationForConversation(otherEnv.ID, inv.ID, otherConv.ID, ""); err == nil {
		t.Fatal("resuming an investigation from a different environment must fail")
	}
}

func TestEnvironmentActivityIsScopedToTheEnvironment(t *testing.T) {
	db := newEnvTestDB(t)
	convA, err := db.CreateConversation("activity A", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	envA, err := db.ResolveEnvironmentForConversation(convA.ID)
	if err != nil {
		t.Fatal(err)
	}
	convB, err := db.CreateConversation("activity B", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	envB, err := db.ResolveEnvironmentForConversation(convB.ID)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	if _, err := db.Exec(`INSERT INTO tool_executions (id, environment_id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		"exec-a", envA.ID, "nmap", "{}", "completed", now, convA.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions (id, environment_id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?,?)`,
		"exec-b", envB.ID, "ffuf", "{}", "failed", now, convB.ID, now); err != nil {
		t.Fatal(err)
	}
	if _, err := db.Exec(`INSERT INTO tool_executions (id, tool_name, arguments, status, start_time, conversation_id, created_at) VALUES (?,?,?,?,?,?,?)`,
		"exec-legacy-a", "curl", "{}", "completed", now, convA.ID, now); err != nil {
		t.Fatal(err)
	}
	items, err := db.ListEnvironmentActivity(envA.ID, 50)
	if err != nil {
		t.Fatal(err)
	}
	seen := map[string]bool{}
	for _, item := range items {
		seen[item.ID] = true
	}
	if !seen["exec-a"] || !seen["exec-legacy-a"] || seen["exec-b"] {
		t.Fatalf("environment activity leaked or missed records: %+v", seen)
	}
}

func TestEnvironmentMembershipRules(t *testing.T) {
	db := newEnvTestDB(t)
	owner, err := db.CreateRBACUser("member-owner", "Member Owner", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	viewer, err := db.CreateRBACUser("member-viewer", "Member Viewer", "hash", true, nil)
	if err != nil {
		t.Fatal(err)
	}
	env, err := db.CreateEnvironment(owner.ID, "shared environment", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, viewer.ID, "editor"); err != nil {
		t.Fatal(err)
	}
	members, err := db.ListEnvironmentMembers(env.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 {
		t.Fatalf("members = %+v, want owner + editor", members)
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, owner.ID, "viewer"); err == nil {
		t.Fatal("downgrading the environment owner must fail")
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, viewer.ID, "superuser"); err == nil {
		t.Fatal("unknown role must fail")
	}
	if _, err := db.SetEnvironmentMemberRole(env.ID, "missing-user", "viewer"); err == nil {
		t.Fatal("unknown user must fail")
	}
	if err := db.RemoveEnvironmentMember(env.ID, owner.ID); err == nil {
		t.Fatal("removing the owner must fail")
	}
	if err := db.RemoveEnvironmentMember(env.ID, viewer.ID); err != nil {
		t.Fatal(err)
	}
	if db.EnvironmentRole(env.ID, viewer.ID) != "" {
		t.Fatal("revoked member still has a role")
	}
}
