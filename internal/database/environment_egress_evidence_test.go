package database

import (
	"path/filepath"
	"testing"

	"go.uber.org/zap"
)

func newEgressEvidenceDB(t *testing.T) *DB {
	t.Helper()
	db, err := NewDB(filepath.Join(t.TempDir(), "egress-evidence.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { db.Close() })
	return db
}

func TestPinExecutionEgressIsWriteOnce(t *testing.T) {
	db := newEgressEvidenceDB(t)
	pin := ExecutionEgressPin{
		ExecutionID: "exec-1", EnvironmentID: "env-1", ConversationID: "conv-1", ToolName: "nmap",
		ProfileName: "lab", ProfileVersion: 3, Runtime: "docker", SnapshotJSON: `{"profile_version":3}`,
	}
	if err := db.PinExecutionEgress(pin); err != nil {
		t.Fatal(err)
	}
	// A rerun after profile changes (or execution recovery) must keep the
	// original revision.
	again := pin
	again.ProfileVersion = 4
	again.ProfileName = "lab-v4"
	again.SnapshotJSON = `{"profile_version":4}`
	if err := db.PinExecutionEgress(again); err != nil {
		t.Fatal(err)
	}
	got, err := db.GetExecutionEgressPin("exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if got == nil || got.ProfileVersion != 3 || got.ProfileName != "lab" || got.Runtime != "docker" {
		t.Fatalf("pin was overwritten: %+v", got)
	}
	if got.ConversationID != "conv-1" || got.ToolName != "nmap" || got.SnapshotJSON != `{"profile_version":3}` {
		t.Fatalf("pin fields changed: %+v", got)
	}
	missing, err := db.GetExecutionEgressPin("exec-unknown")
	if err != nil || missing != nil {
		t.Fatalf("unknown pin: %+v %v", missing, err)
	}
}

func TestPinExecutionEgressRequiresIdentity(t *testing.T) {
	db := newEgressEvidenceDB(t)
	if err := db.PinExecutionEgress(ExecutionEgressPin{ExecutionID: "exec-1"}); err == nil {
		t.Fatal("expected missing environment error")
	}
	if err := db.PinExecutionEgress(ExecutionEgressPin{EnvironmentID: "env-1"}); err == nil {
		t.Fatal("expected missing execution error")
	}
}

func TestRecordEgressVerificationValidatesAndLists(t *testing.T) {
	db := newEgressEvidenceDB(t)
	if err := db.RecordEgressVerification(&EgressVerification{ExecutionID: "exec-1", EnvironmentID: "env-1", Status: "unknown"}); err == nil {
		t.Fatal("expected invalid status error")
	}
	if err := db.RecordEgressVerification(&EgressVerification{ExecutionID: "exec-1", EnvironmentID: "env-1", Status: EgressVerificationVerified, Method: "docker-curl", ObservedIP: "203.0.113.9", ProfileVersion: 2}); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordEgressVerification(&EgressVerification{ExecutionID: "exec-2", EnvironmentID: "env-1", Status: EgressVerificationFailed, Method: "host-curl-proxy", Detail: "exit status 7", ProfileVersion: 2}); err != nil {
		t.Fatal(err)
	}
	if err := db.RecordEgressVerification(&EgressVerification{ExecutionID: "exec-3", EnvironmentID: "env-2", Status: EgressVerificationVerified, ObservedIP: "198.51.100.1"}); err != nil {
		t.Fatal(err)
	}

	all, err := db.ListEgressVerifications("env-1", "", 10)
	if err != nil || len(all) != 2 {
		t.Fatalf("env list: %d %v", len(all), err)
	}
	one, err := db.ListEgressVerifications("env-1", "exec-1", 10)
	if err != nil || len(one) != 1 || one[0].ObservedIP != "203.0.113.9" || one[0].Status != EgressVerificationVerified {
		t.Fatalf("execution filter: %+v %v", one, err)
	}
	if one[0].ProfileVersion != 2 || one[0].Method != "docker-curl" {
		t.Fatalf("verification fields lost: %+v", one[0])
	}
	other, err := db.ListEgressVerifications("env-2", "", 10)
	if err != nil || len(other) != 1 || other[0].ExecutionID != "exec-3" {
		t.Fatalf("environment isolation: %+v %v", other, err)
	}
}

func TestEgressEvidenceTablesAreIdempotent(t *testing.T) {
	db := newEgressEvidenceDB(t)
	if err := db.initEnvironmentEgressEvidence(); err != nil {
		t.Fatalf("second init: %v", err)
	}
	if err := db.PinExecutionEgress(ExecutionEgressPin{ExecutionID: "exec-1", EnvironmentID: "env-1", ToolName: "curl"}); err != nil {
		t.Fatal(err)
	}
	if err := db.initEnvironmentEgressEvidence(); err != nil {
		t.Fatalf("third init: %v", err)
	}
	if got, err := db.GetExecutionEgressPin("exec-1"); err != nil || got == nil {
		t.Fatalf("evidence survived re-init: %+v %v", got, err)
	}
}
