package database

import (
	"encoding/json"
	"path/filepath"
	"strings"
	"testing"

	"go.uber.org/zap"
)

func authorTestDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "a.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })
	return db
}

func addAssistant(t *testing.T, db *DB, convID string) string {
	t.Helper()
	m, err := db.AddMessage(convID, "assistant", "Processing...", nil)
	if err != nil {
		t.Fatal(err)
	}
	return m.ID
}

var (
	claudeIn = ParticipantInput{ChannelID: "claude", ChannelName: "Claude", Provider: "claude", Model: "opus", RoleName: "default"}
	gptIn    = ParticipantInput{ChannelID: "gpt", ChannelName: "GPT", Provider: "openai", Model: "gpt-5", RoleName: "default"}
)

func TestParticipantsAreUniquePerChannelAndModelWithStableColours(t *testing.T) {
	db := authorTestDB(t)
	conv, _ := db.CreateConversation("c", ConversationCreateMeta{})
	a1, b1 := addAssistant(t, db, conv.ID), addAssistant(t, db, conv.ID)
	p1, err := db.AssignAssistantAuthor(a1, conv.ID, claudeIn)
	if err != nil || p1.ColorIndex != 0 {
		t.Fatalf("first participant: %+v %v", p1, err)
	}
	p2, err := db.AssignAssistantAuthor(b1, conv.ID, gptIn)
	if err != nil || p2.ColorIndex != 1 || p2.ID == p1.ID {
		t.Fatalf("second participant: %+v %v", p2, err)
	}
	// The same (channel, model) again reuses the participant and its colour.
	a2 := addAssistant(t, db, conv.ID)
	again, err := db.AssignAssistantAuthor(a2, conv.ID, claudeIn)
	if err != nil || again.ID != p1.ID || again.ColorIndex != 0 || again.MessageCount != 2 {
		t.Fatalf("reuse: %+v %v", again, err)
	}
	// Same channel, different model is a different participant.
	other := claudeIn
	other.Model = "sonnet"
	p3, _ := db.AssignAssistantAuthor(addAssistant(t, db, conv.ID), conv.ID, other)
	if p3.ID == p1.ID || p3.ColorIndex != 2 {
		t.Fatalf("model change: %+v", p3)
	}
	list, _ := db.ListParticipants(conv.ID)
	if len(list) != 3 || list[0].MessageCount != 2 || list[1].MessageCount != 1 {
		t.Fatalf("participants = %+v", list)
	}
	// Colours are per conversation: a second conversation starts again at 0.
	conv2, _ := db.CreateConversation("c2", ConversationCreateMeta{})
	q, _ := db.AssignAssistantAuthor(addAssistant(t, db, conv2.ID), conv2.ID, gptIn)
	if q.ColorIndex != 0 {
		t.Fatalf("colour index must restart per conversation: %+v", q)
	}
}

func TestReassigningAMessageMovesTheCount(t *testing.T) {
	db := authorTestDB(t)
	conv, _ := db.CreateConversation("c", ConversationCreateMeta{})
	id := addAssistant(t, db, conv.ID)
	p1, _ := db.AssignAssistantAuthor(id, conv.ID, claudeIn)
	p2, _ := db.AssignAssistantAuthor(id, conv.ID, gptIn) // failover served it
	l, _ := db.ListParticipants(conv.ID)
	counts := map[string]int{}
	for _, p := range l {
		counts[p.ID] = p.MessageCount
	}
	if counts[p1.ID] != 0 || counts[p2.ID] != 1 {
		t.Fatalf("counts = %v", counts)
	}
}

func TestMessageJSONCarriesAuthorOutcomeAndRetryLinks(t *testing.T) {
	db := authorTestDB(t)
	conv, _ := db.CreateConversation("c", ConversationCreateMeta{})
	user, _ := db.AddMessage(conv.ID, "user", "scan", nil)
	old := addAssistant(t, db, conv.ID)
	if _, err := db.AssignAssistantAuthor(old, conv.ID, claudeIn); err != nil {
		t.Fatal(err)
	}
	if err := db.SetMessageOutcome(old, CompletionRefused, NewMessageRefusal("cyber", "blocked"), false); err != nil {
		t.Fatal(err)
	}
	fresh := addAssistant(t, db, conv.ID)
	if _, err := db.AssignAssistantAuthor(fresh, conv.ID, gptIn); err != nil {
		t.Fatal(err)
	}
	_ = db.SetMessageRetryOf(fresh, old)
	_ = db.SetMessageOutcome(fresh, CompletionCompleted, nil, false)
	if err := db.MarkSuperseded(old, fresh); err != nil {
		t.Fatal(err)
	}

	for name, load := range map[string]func(string) ([]Message, error){"GetMessages": db.GetMessages, "GetMessagesLite": db.GetMessagesLite} {
		msgs, err := load(conv.ID)
		if err != nil || len(msgs) != 3 {
			t.Fatalf("%s: %v %d", name, err, len(msgs))
		}
		raw, _ := json.Marshal(msgs)
		var generic []map[string]any
		_ = json.Unmarshal(raw, &generic)
		u := generic[0]
		for _, k := range []string{"author", "completionStatus", "refusal", "excludedFromContext", "retryOfMessageId", "supersededBy"} {
			if _, ok := u[k]; ok {
				t.Errorf("%s: user message must omit %q", name, k)
			}
		}
		o, n := generic[1], generic[2]
		author := o["author"].(map[string]any)
		if author["channelId"] != "claude" || author["model"] != "opus" || author["colorIndex"].(float64) != 0 || author["participantId"] == "" || author["channelName"] != "Claude" {
			t.Errorf("%s: old author = %v", name, author)
		}
		ref := o["refusal"].(map[string]any)
		if o["completionStatus"] != "refused" || ref["reason"] != "provider_policy_refusal" || ref["category"] != "cyber" || ref["explanation"] != "blocked" {
			t.Errorf("%s: old = %v", name, o)
		}
		if o["excludedFromContext"] != true || o["supersededBy"] != fresh {
			t.Errorf("%s: old must be excluded and superseded: %v", name, o)
		}
		if n["retryOfMessageId"] != old || n["completionStatus"] != "completed" || n["author"].(map[string]any)["colorIndex"].(float64) != 1 {
			t.Errorf("%s: new = %v", name, n)
		}
		if _, ok := n["supersededBy"]; ok {
			t.Errorf("%s: the new message is not superseded", name)
		}
	}
	_ = user
	// A legacy row (no author columns set) has none of the new fields.
	legacy := addAssistant(t, db, conv.ID)
	msgs, _ := db.GetMessages(conv.ID)
	raw, _ := json.Marshal(msgs[len(msgs)-1])
	if msgs[len(msgs)-1].ID != legacy || strings.Contains(string(raw), "author") || strings.Contains(string(raw), "completionStatus") {
		t.Fatalf("legacy row JSON = %s", raw)
	}
}

func TestLastAssistantAuthorAndRefusalAlwaysExcluded(t *testing.T) {
	db := authorTestDB(t)
	conv, _ := db.CreateConversation("c", ConversationCreateMeta{})
	if p, _ := db.LastAssistantAuthor(conv.ID, ""); p != nil {
		t.Fatal("no author yet")
	}
	a := addAssistant(t, db, conv.ID)
	_, _ = db.AssignAssistantAuthor(a, conv.ID, claudeIn)
	b := addAssistant(t, db, conv.ID)
	_, _ = db.AssignAssistantAuthor(b, conv.ID, gptIn)
	if p, _ := db.LastAssistantAuthor(conv.ID, ""); p == nil || p.ChannelID != "gpt" {
		t.Fatalf("last author = %+v", p)
	}
	if p, _ := db.LastAssistantAuthor(conv.ID, b); p == nil || p.ChannelID != "claude" {
		t.Fatalf("author before b = %+v", p)
	}
	// A refusal is excluded from context even if the caller does not ask for it.
	if err := db.SetMessageOutcome(a, CompletionRefused, NewMessageRefusal("", ""), false); err != nil {
		t.Fatal(err)
	}
	metas, _ := db.ListMessageMeta(conv.ID)
	if !metas[0].ExcludedFromContext {
		t.Fatal("a refused message must be excluded from context")
	}
}

func TestModelCallUsageRecordsMessageID(t *testing.T) {
	db := authorTestDB(t)
	if err := db.ensureModelCallUsage(); err != nil {
		t.Fatal(err)
	}
	var n int
	if err := db.QueryRow(`SELECT COUNT(*) FROM pragma_table_info('model_call_usage') WHERE name='message_id'`).Scan(&n); err != nil || n != 1 {
		t.Fatalf("message_id column: %d %v", n, err)
	}
}

func TestLegacyDatabaseGainsAuthorColumnsAdditively(t *testing.T) {
	path := filepath.Join(t.TempDir(), "legacy.db")
	db, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	conv, _ := db.CreateConversation("old", ConversationCreateMeta{})
	old, _ := db.AddMessage(conv.ID, "assistant", "written before the feature", nil)
	for _, col := range []string{"channel_id", "provider", "model", "participant_id", "completion_status", "refusal_json", "excluded_from_context", "retry_of_message_id", "superseded_by"} {
		if _, err := db.Exec(`ALTER TABLE messages DROP COLUMN ` + col); err != nil {
			t.Fatalf("drop %s: %v", col, err)
		}
	}
	if _, err := db.Exec(`DROP TABLE conversation_participants`); err != nil {
		t.Fatal(err)
	}
	_ = db.Close()

	db2, err := NewDB(path, zap.NewNop())
	if err != nil {
		t.Fatalf("reopen: %v", err)
	}
	defer db2.Close()
	msgs, err := db2.GetMessages(conv.ID)
	if err != nil || len(msgs) != 1 || msgs[0].ID != old.ID || msgs[0].Content != "written before the feature" {
		t.Fatalf("existing rows must survive: %+v %v", msgs, err)
	}
	if msgs[0].Author != nil || msgs[0].CompletionStatus != "" || msgs[0].ExcludedFromContext {
		t.Fatalf("legacy rows have no author/outcome: %+v", msgs[0])
	}
	if _, err := db2.AssignAssistantAuthor(old.ID, conv.ID, claudeIn); err != nil {
		t.Fatalf("new columns usable: %v", err)
	}
}

func TestMessageAuthorRoleIsPerMessageAndParticipantKeepsLastRole(t *testing.T) {
	db := authorTestDB(t)
	conv, err := db.CreateConversation("t", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	in := claudeIn
	in.RoleName = "light-chat"
	m1 := addAssistant(t, db, conv.ID)
	if _, err := db.AssignAssistantAuthor(m1, conv.ID, in); err != nil {
		t.Fatal(err)
	}
	if err := db.SetMessageAuthorRole(m1, "inv-role"); err != nil {
		t.Fatal(err)
	}
	m2 := addAssistant(t, db, conv.ID)
	in.RoleName = "light-chat"
	if _, err := db.AssignAssistantAuthor(m2, conv.ID, in); err != nil {
		t.Fatal(err)
	}
	msgs, err := db.GetMessagesLite(conv.ID)
	if err != nil {
		t.Fatal(err)
	}
	roles := map[string]string{}
	for _, m := range msgs {
		if m.Author != nil {
			roles[m.ID] = m.Author.RoleName
		}
	}
	if roles[m1] != "inv-role" || roles[m2] != "light-chat" {
		t.Fatalf("per-message roles = %v", roles)
	}
	parts, _ := db.ListParticipants(conv.ID)
	if len(parts) != 1 || parts[0].RoleName != "light-chat" {
		t.Fatalf("participant keeps the last role used: %+v", parts)
	}
}
