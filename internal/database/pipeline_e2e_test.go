package database

import (
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

// TestEndToEndPipelineToolToEvidenceToFindingToResume exercises the complete pipeline:
// tool execution → evidence storage → observations → hypothesis → finding → run checkpoints → resume plan.
func TestEndToEndPipelineToolToEvidenceToFindingToResume(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "e2e.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Setup: engagement + conversation + message (run).
	eng, err := db.CreateEngagement(&Engagement{Name: "e2e-test", Status: "active", OwnerUserID: "u1"})
	if err != nil {
		t.Fatal(err)
	}
	conv, err := db.CreateConversation("e2e-test", ConversationCreateMeta{})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.AttachConversationToEngagement(eng.ID, conv.ID); err != nil {
		t.Fatal(err)
	}
	msg, err := db.AddMessage(conv.ID, "assistant", "Starting reconnaissance...", nil)
	if err != nil {
		t.Fatal(err)
	}

	// --- Phase 1: Tool execution and evidence ---

	now := time.Now()
	endTime := now.Add(10 * time.Second)
	exec := &mcp.ToolExecution{
		ID: "exec-nikto-001", ToolName: "nikto_scan", Status: "completed",
		StartTime: now, EndTime: &endTime,
		ConversationID: conv.ID, RunID: msg.ID,
	}
	if err := db.SaveToolExecution(exec); err != nil {
		t.Fatal(err)
	}

	store := &EvidenceStore{Root: filepath.Join(dir, "evidence")}
	content := []byte("+ Server: Apache/2.4.49\n+ OSVDB-3233: /icons/ directory listing\n+ CVE-2021-41773: Path traversal\n")
	ev := NewEvidenceRecord(eng.ID)
	ev.Kind = EvidenceToolOutput
	ev.Title = "nikto_scan"
	ev.SourceTool = "nikto_scan"
	ev.Origin = EvidenceOriginTool
	ev.ToolExecutionID = exec.ID
	rel, sum, size, err := store.Save(eng.ID, ev.ID, content)
	if err != nil {
		t.Fatal(err)
	}
	ev.StoragePath, ev.SHA256, ev.SizeBytes = rel, sum, size
	if err := db.InsertEvidence(ev); err != nil {
		t.Fatal(err)
	}

	// --- Phase 2: Observations ---

	obs := []ToolObservation{
		{Kind: "technology", Subject: "target:80", Attribute: "server", Value: "Apache/2.4.49"},
		{Kind: "other", Subject: "target:80", Attribute: "cve", Value: "CVE-2021-41773"},
	}
	if err := db.InsertToolObservations(exec.ID, ev.ID, eng.ID, obs); err != nil {
		t.Fatal(err)
	}
	readObs, err := db.ListToolObservations(exec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(readObs) != 2 {
		t.Fatalf("observations count = %d, want 2", len(readObs))
	}

	// --- Phase 3: Hypothesis → Finding ---

	hyp, err := db.CreateHypothesis(&Hypothesis{
		EngagementID:   eng.ID,
		ConversationID: conv.ID,
		Title:          "CVE-2021-41773 path traversal in Apache 2.4.49",
		Description:    "nikto detected a known path traversal vulnerability",
		CreatedBy:      "model",
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := db.LinkHypothesisEvidence(hyp.ID, ev.ID, "supports"); err != nil {
		t.Fatal(err)
	}
	if _, err := db.AddApplicabilityCheck(&ApplicabilityCheck{
		HypothesisID: hyp.ID, CheckKind: "version_check", Result: "applies",
		Reason: "Apache 2.4.49 is the exact affected version",
	}); err != nil {
		t.Fatal(err)
	}
	vuln, err := db.PromoteHypothesis(hyp.ID, "critical")
	if err != nil {
		t.Fatalf("promotion failed: %v", err)
	}
	if vuln.SourceStatus != SourceStatusLinked {
		t.Fatalf("source_status = %q, want linked", vuln.SourceStatus)
	}

	// --- Phase 4: Run checkpoints ---

	if err := db.WriteRunCheckpoint(msg.ID, conv.ID, eng.ID, "reconnaissance", CheckpointKindToolExecution, map[string]interface{}{
		"tool_execution_id": exec.ID, "evidence_id": ev.ID, "stage": "reconnaissance",
	}); err != nil {
		t.Fatal(err)
	}
	if err := db.WriteRunCheckpoint(msg.ID, conv.ID, eng.ID, "reconnaissance", CheckpointKindStageComplete, map[string]interface{}{}); err != nil {
		t.Fatal(err)
	}

	cps, err := db.ListRunCheckpoints(msg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if len(cps) != 2 {
		t.Fatalf("checkpoints count = %d, want 2", len(cps))
	}

	// --- Phase 5: Run events ---

	seq, err := db.AppendRunEvent(msg.ID, conv.ID, eng.ID, "tool_started", "reconnaissance", map[string]interface{}{"tool": "nikto_scan"})
	if err != nil {
		t.Fatal(err)
	}
	seq2, err := db.AppendRunEvent(msg.ID, conv.ID, eng.ID, "tool_completed", "reconnaissance", map[string]interface{}{"tool": "nikto_scan"})
	if err != nil {
		t.Fatal(err)
	}
	if seq2 <= seq {
		t.Fatalf("event sequences not incrementing: seq=%d, seq2=%d", seq, seq2)
	}

	events, err := db.ListRunEvents(msg.ID, 0, 100)
	if err != nil {
		t.Fatal(err)
	}
	if len(events) < 2 {
		t.Fatalf("events count = %d, want >= 2", len(events))
	}

	// --- Phase 6: Resume plan ---

	plan, err := db.ResumePlan(msg.ID)
	if err != nil {
		t.Fatal(err)
	}
	if plan.MessageID != msg.ID {
		t.Fatalf("resume plan message_id = %q, want %q", plan.MessageID, msg.ID)
	}
	if plan.LastCompletedStage != "reconnaissance" {
		t.Fatalf("last_completed_stage = %q, want reconnaissance", plan.LastCompletedStage)
	}
	found := false
	for _, e := range plan.CompletedExecutions {
		if e.ExecutionID == exec.ID {
			found = true
			break
		}
	}
	if !found {
		t.Fatal("completed_executions should contain our tool execution")
	}
	if !plan.AutoResumable {
		t.Fatal("plan should be auto_resumable when there are no unknown executions")
	}

	// --- Phase 7: Evidence gate verification ---

	has, err := db.HasToolEvidenceForExecution(exec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if !has {
		t.Fatal("HasToolEvidenceForExecution should be true")
	}

	engID, err := db.ToolExecutionEngagementID(exec.ID)
	if err != nil {
		t.Fatal(err)
	}
	if engID != eng.ID {
		t.Fatalf("ToolExecutionEngagementID = %q, want %q", engID, eng.ID)
	}
}

// TestEndToEndPipelineWithMethodology exercises methodology recording and retrieval
// alongside the evidence pipeline.
func TestEndToEndPipelineWithMethodology(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "e2e-meth.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	eng, _ := db.CreateEngagement(&Engagement{Name: "meth-test", Status: "active", OwnerUserID: "u1"})

	m, err := db.CreateMethodology(&LearnedMethodology{
		Title:              "Apache Path Traversal Check",
		Category:           "misconfiguration",
		Technique:          "path_traversal_apache_2449",
		Description:        "Check for CVE-2021-41773 path traversal in Apache 2.4.49/2.4.50",
		Steps:              []string{"Identify Apache version", "Send /../../../etc/passwd request", "Check for 200 response with file content"},
		Preconditions:      "Target runs Apache 2.4.49 or 2.4.50 with mod_cgi enabled",
		SuccessIndicators:  "Server returns file content from outside web root",
		SourceEngagementID: eng.ID,
	})
	if err != nil {
		t.Fatal(err)
	}

	results, err := db.SearchMethodologies("misconfiguration", "", "", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 || results[0].ID != m.ID {
		t.Fatalf("search should find the methodology")
	}

	results, err = db.SearchMethodologies("", "", "Apache", 10)
	if err != nil {
		t.Fatal(err)
	}
	if len(results) != 1 {
		t.Fatalf("free text search should find the methodology")
	}

	if err := db.RateMethodology(m.ID, true); err != nil {
		t.Fatal(err)
	}
	got, _ := db.GetMethodology(m.ID)
	if got.SuccessCount != 1 {
		t.Fatalf("success_count = %d, want 1", got.SuccessCount)
	}
	if got.TrustLevel != "tested" {
		t.Fatalf("trust_level = %q, want tested after 1 success (graduated promotion)", got.TrustLevel)
	}
}

func TestHypothesisEvidenceStanceFlipPrevention(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "stance.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	eng, _ := db.CreateEngagement(&Engagement{Name: "stance-test", Status: "active"})
	conv, _ := db.CreateConversation("stance-test", ConversationCreateMeta{})
	db.AttachConversationToEngagement(eng.ID, conv.ID)

	hyp, err := db.CreateHypothesis(&Hypothesis{
		EngagementID: eng.ID, ConversationID: conv.ID,
		Title: "Test hypothesis", Description: "test", CreatedBy: "model",
	})
	if err != nil {
		t.Fatal(err)
	}

	store := &EvidenceStore{Root: filepath.Join(dir, "evidence")}
	ev := NewEvidenceRecord(eng.ID)
	ev.Kind = EvidenceToolOutput
	ev.Origin = EvidenceOriginTool
	rel, sum, size, _ := store.Save(eng.ID, ev.ID, []byte("test evidence"))
	ev.StoragePath, ev.SHA256, ev.SizeBytes = rel, sum, size
	db.InsertEvidence(ev)

	// Link evidence as supporting
	if err := db.LinkHypothesisEvidence(hyp.ID, ev.ID, "supports"); err != nil {
		t.Fatalf("initial link failed: %v", err)
	}

	// Attempting to flip stance should fail
	err = db.LinkHypothesisEvidence(hyp.ID, ev.ID, "refutes")
	if err == nil {
		t.Fatal("expected error when flipping stance from supports to refutes")
	}

	// Explicit unlink should work
	if err := db.UnlinkHypothesisEvidence(hyp.ID, ev.ID, "re-evaluating evidence after new data"); err != nil {
		t.Fatalf("unlink failed: %v", err)
	}

	// Now re-link with new stance should succeed
	if err := db.LinkHypothesisEvidence(hyp.ID, ev.ID, "refutes"); err != nil {
		t.Fatalf("re-link after unlink failed: %v", err)
	}

	// Unlink without reason should fail
	err = db.UnlinkHypothesisEvidence(hyp.ID, ev.ID, "")
	if err == nil {
		t.Fatal("expected error when unlinking without reason")
	}
}

func TestHypothesisPromotionRequiresToolEvidence(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "promo.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	eng, _ := db.CreateEngagement(&Engagement{Name: "promo-test", Status: "active"})
	conv, _ := db.CreateConversation("promo-test", ConversationCreateMeta{})
	db.AttachConversationToEngagement(eng.ID, conv.ID)

	hyp, _ := db.CreateHypothesis(&Hypothesis{
		EngagementID: eng.ID, ConversationID: conv.ID,
		Title: "Test promotion", Description: "test", CreatedBy: "model",
	})

	// Manual evidence (no tool execution) should not allow promotion
	store := &EvidenceStore{Root: filepath.Join(dir, "evidence")}
	ev := NewEvidenceRecord(eng.ID)
	ev.Kind = EvidenceOther
	ev.Origin = "manual"
	rel, sum, size, _ := store.Save(eng.ID, ev.ID, []byte("manual observation"))
	ev.StoragePath, ev.SHA256, ev.SizeBytes = rel, sum, size
	db.InsertEvidence(ev)

	db.LinkHypothesisEvidence(hyp.ID, ev.ID, "supports")
	db.AddApplicabilityCheck(&ApplicabilityCheck{
		HypothesisID: hyp.ID, CheckKind: "version_check", Result: "applies", Reason: "version matches",
	})

	_, err = db.PromoteHypothesis(hyp.ID, "high")
	if err == nil {
		t.Fatal("expected promotion to fail without tool-origin evidence")
	}

	// Contradictory evidence should block promotion
	hyp2, _ := db.CreateHypothesis(&Hypothesis{
		EngagementID: eng.ID, ConversationID: conv.ID,
		Title: "Contradicted hypothesis", Description: "test", CreatedBy: "model",
	})

	now := time.Now()
	endTime := now.Add(5 * time.Second)
	exec := &mcp.ToolExecution{
		ID: "exec-test-001", ToolName: "test_tool", Status: "completed",
		StartTime: now, EndTime: &endTime, ConversationID: conv.ID,
	}
	db.SaveToolExecution(exec)

	ev2 := NewEvidenceRecord(eng.ID)
	ev2.Kind = EvidenceToolOutput
	ev2.Origin = EvidenceOriginTool
	ev2.ToolExecutionID = exec.ID
	rel, sum, size, _ = store.Save(eng.ID, ev2.ID, []byte("tool output"))
	ev2.StoragePath, ev2.SHA256, ev2.SizeBytes = rel, sum, size
	db.InsertEvidence(ev2)

	ev3 := NewEvidenceRecord(eng.ID)
	ev3.Kind = EvidenceToolOutput
	ev3.Origin = EvidenceOriginTool
	rel, sum, size, _ = store.Save(eng.ID, ev3.ID, []byte("contradicting evidence"))
	ev3.StoragePath, ev3.SHA256, ev3.SizeBytes = rel, sum, size
	db.InsertEvidence(ev3)

	db.LinkHypothesisEvidence(hyp2.ID, ev2.ID, "supports")
	db.LinkHypothesisEvidence(hyp2.ID, ev3.ID, "refutes")
	db.AddApplicabilityCheck(&ApplicabilityCheck{
		HypothesisID: hyp2.ID, CheckKind: "version_check", Result: "applies", Reason: "test",
	})

	_, err = db.PromoteHypothesis(hyp2.ID, "medium")
	if err == nil {
		t.Fatal("expected promotion to fail with equal refuting/supporting evidence")
	}
}
