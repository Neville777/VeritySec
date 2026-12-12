package database

import (
	"os"
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func TestDeleteConversationRemovesEinoScopedDirs(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conversations.db")
	db, err := NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	plantaskBase := filepath.Join(tmp, "skills", ".eino", "plantask")
	checkpointBase := filepath.Join(tmp, "eino-checkpoints")
	reductionBase := filepath.Join(tmp, "reduction")
	workspaceBase := filepath.Join(tmp, "workspace")
	db.SetEinoConversationDirs(plantaskBase, checkpointBase, reductionBase, workspaceBase)

	conv, err := db.CreateConversation("cleanup test", ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	convID := conv.ID
	seg := sanitizeConversationPathSegment(convID)
	for _, base := range []struct {
		root string
		file string
	}{
		{db.conversationArtifactsDir, "transcript.txt"},
		{plantaskBase, "task-1.json"},
		{checkpointBase, "runner-deep.ckpt"},
		{filepath.Join(reductionBase, "conversations"), "tool-output.txt"},
		{filepath.Join(workspaceBase, "conversations"), "page.html"},
	} {
		dir := filepath.Join(base.root, seg)
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, base.file), []byte("x"), 0o644); err != nil {
			t.Fatalf("write %s: %v", base.file, err)
		}
	}

	if err := db.DeleteConversation(convID); err != nil {
		t.Fatalf("DeleteConversation: %v", err)
	}

	for _, base := range []string{db.conversationArtifactsDir, plantaskBase, checkpointBase, filepath.Join(reductionBase, "conversations"), filepath.Join(workspaceBase, "conversations")} {
		dir := filepath.Join(base, seg)
		if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
			t.Fatalf("expected removed dir %s, stat err=%v", dir, statErr)
		}
	}
}

// chat_uploads has one more directory level than other artifacts (chat_uploads/<date>/<conversationID>).
// Historically, deleting a conversation only cleared the database row (ON DELETE CASCADE),
// leaving the files on disk permanently.
func TestDeleteConversationRemovesChatUploads(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conversations.db")
	db, err := NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	uploads := filepath.Join(tmp, "chat_uploads")
	db.SetChatUploadsDir(uploads)

	target, err := db.CreateConversation("uploads cleanup", ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	sibling, err := db.CreateConversation("sibling", ConversationCreateMeta{})
	if err != nil {
		t.Fatalf("CreateConversation: %v", err)
	}
	targetSeg := sanitizeConversationPathSegment(target.ID)
	siblingSeg := sanitizeConversationPathSegment(sibling.ID)

	// The same conversation has uploads under two date directories, and the other conversation's uploads must be preserved.
	for _, dir := range []string{
		filepath.Join(uploads, "2026-06-01", targetSeg),
		filepath.Join(uploads, "2026-06-02", targetSeg),
		filepath.Join(uploads, "2026-06-01", siblingSeg),
	} {
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatalf("mkdir %s: %v", dir, err)
		}
		if err := os.WriteFile(filepath.Join(dir, "report.pdf"), []byte("x"), 0o644); err != nil {
			t.Fatalf("write %s: %v", dir, err)
		}
	}

	if err := db.DeleteConversation(target.ID); err != nil {
		t.Fatalf("DeleteConversation: %v", err)
	}

	for _, date := range []string{"2026-06-01", "2026-06-02"} {
		dir := filepath.Join(uploads, date, targetSeg)
		if _, statErr := os.Stat(dir); !os.IsNotExist(statErr) {
			t.Errorf("expected removed dir %s, stat err=%v", dir, statErr)
		}
	}
	siblingDir := filepath.Join(uploads, "2026-06-01", siblingSeg)
	if _, statErr := os.Stat(filepath.Join(siblingDir, "report.pdf")); statErr != nil {
		t.Errorf("another conversation's uploads were incorrectly deleted: %v", statErr)
	}
	if _, statErr := os.Stat(uploads); statErr != nil {
		t.Errorf("chat_uploads root directory should not be deleted: %v", statErr)
	}
	if _, statErr := os.Stat(filepath.Join(uploads, "2026-06-01")); statErr != nil {
		t.Errorf("a date directory that still has data should not be deleted: %v", statErr)
	}
}

func TestDeleteProjectRemovesReductionDir(t *testing.T) {
	tmp := t.TempDir()
	dbPath := filepath.Join(tmp, "conversations.db")
	db, err := NewDB(dbPath, zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()

	reductionBase := filepath.Join(tmp, "reduction")
	workspaceBase := filepath.Join(tmp, "workspace")
	db.SetEinoConversationDirs("", "", reductionBase, workspaceBase)

	project, err := db.CreateProject(&Project{Name: "cleanup test"})
	if err != nil {
		t.Fatalf("CreateProject: %v", err)
	}
	seg := sanitizeConversationPathSegment(project.ID)
	reductionDir := filepath.Join(reductionBase, "projects", seg, "clear")
	if err := os.MkdirAll(reductionDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", reductionDir, err)
	}
	if err := os.WriteFile(filepath.Join(reductionDir, "call-1.txt"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write: %v", err)
	}
	workspaceDir := filepath.Join(workspaceBase, "projects", seg, "downloads")
	if err := os.MkdirAll(workspaceDir, 0o755); err != nil {
		t.Fatalf("mkdir %s: %v", workspaceDir, err)
	}
	if err := os.WriteFile(filepath.Join(workspaceDir, "app.js"), []byte("x"), 0o644); err != nil {
		t.Fatalf("write workspace: %v", err)
	}

	if err := db.DeleteProject(project.ID); err != nil {
		t.Fatalf("DeleteProject: %v", err)
	}

	projectReductionDir := filepath.Join(reductionBase, "projects", seg)
	if _, statErr := os.Stat(projectReductionDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected removed dir %s, stat err=%v", projectReductionDir, statErr)
	}
	projectWorkspaceDir := filepath.Join(workspaceBase, "projects", seg)
	if _, statErr := os.Stat(projectWorkspaceDir); !os.IsNotExist(statErr) {
		t.Fatalf("expected removed dir %s, stat err=%v", projectWorkspaceDir, statErr)
	}
}

func TestDeleteConversationRemovesParticipantDirs(t *testing.T) {
	tmp := t.TempDir()
	db, err := NewDB(filepath.Join(tmp, "conversations.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	defer db.Close()
	reductionBase := filepath.Join(tmp, "reduction")
	workspaceBase := filepath.Join(tmp, "workspace")
	db.SetEinoConversationDirs("", "", reductionBase, workspaceBase)

	put := func(dir string) {
		t.Helper()
		if err := os.MkdirAll(dir, 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "f.txt"), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	exists := func(dir string) bool { _, err := os.Stat(dir); return err == nil }

	// Conversation-bound: participant dirs live inside conversations/<id> and go with it.
	conv, err := db.CreateConversation("c", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	cp, err := db.EnsureParticipant(conv.ID, ParticipantInput{ChannelID: "ch", Model: "m1"})
	if err != nil {
		t.Fatal(err)
	}
	cseg := sanitizeConversationPathSegment(conv.ID)
	convPartWS := filepath.Join(workspaceBase, "conversations", cseg, "participants", cp.ID)
	convShared := filepath.Join(workspaceBase, "conversations", cseg, "shared")
	convPartRed := filepath.Join(reductionBase, "conversations", cseg, "participants", cp.ID, "trunc")
	put(convPartWS)
	put(convShared)
	put(convPartRed)
	if err := db.DeleteConversation(conv.ID); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{convPartWS, convShared, convPartRed} {
		if exists(d) {
			t.Fatalf("%s survived conversation delete", d)
		}
	}

	// Project-bound: only the deleted conversation's participant dirs go; the project tree, shared/ and the
	// sibling conversation's participants stay until the project is deleted.
	proj, err := db.CreateProject(&Project{Name: "p"})
	if err != nil {
		t.Fatal(err)
	}
	pseg := sanitizeConversationPathSegment(proj.ID)
	mk := func(title string) (*Conversation, *Participant) {
		c, err := db.CreateConversation(title, ConversationCreateMeta{ProjectID: proj.ID})
		if err != nil {
			t.Fatal(err)
		}
		p, err := db.EnsureParticipant(c.ID, ParticipantInput{ChannelID: "ch", Model: "m1"})
		if err != nil {
			t.Fatal(err)
		}
		return c, p
	}
	c1, p1 := mk("one")
	_, p2 := mk("two")
	wsOf := func(p *Participant) string {
		return filepath.Join(workspaceBase, "projects", pseg, "participants", p.ID)
	}
	redOf := func(p *Participant) string {
		return filepath.Join(reductionBase, "projects", pseg, "participants", p.ID, "clear")
	}
	projShared := filepath.Join(workspaceBase, "projects", pseg, "shared")
	for _, d := range []string{wsOf(p1), wsOf(p2), redOf(p1), redOf(p2), projShared} {
		put(d)
	}
	if err := db.DeleteConversation(c1.ID); err != nil {
		t.Fatal(err)
	}
	if exists(wsOf(p1)) || exists(redOf(p1)) {
		t.Fatal("deleted conversation's participant dirs survived")
	}
	for _, d := range []string{wsOf(p2), redOf(p2), projShared} {
		if !exists(d) {
			t.Fatalf("%s must survive a sibling conversation delete", d)
		}
	}
	if err := db.DeleteProject(proj.ID); err != nil {
		t.Fatal(err)
	}
	for _, d := range []string{filepath.Join(workspaceBase, "projects", pseg), filepath.Join(reductionBase, "projects", pseg)} {
		if exists(d) {
			t.Fatalf("%s survived project delete", d)
		}
	}
}
