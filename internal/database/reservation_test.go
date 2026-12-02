package database

import (
	"path/filepath"
	"testing"
	"time"

	"veritysec/internal/mcp"

	"go.uber.org/zap"
)

func TestReserveExecution(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "res.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, ok, err := db.ReserveExecution("run-1", "nmap", "abc123", "exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("first reservation should succeed")
	}

	existingID, ok, err := db.ReserveExecution("run-1", "nmap", "abc123", "exec-2")
	if err != nil {
		t.Fatal(err)
	}
	if ok {
		t.Fatal("duplicate reservation should fail")
	}
	if existingID != "exec-1" {
		t.Fatalf("existing execution_id = %q, want exec-1", existingID)
	}

	// Different args_hash should succeed
	_, ok, err = db.ReserveExecution("run-1", "nmap", "def456", "exec-3")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("different args_hash should succeed")
	}
}

func TestOverrideReservationPreservesHistory(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "override.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Create initial reservation
	_, ok, err := db.ReserveExecution("run-1", "nmap", "abc123", "exec-1")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("initial reservation should succeed")
	}

	// Override it
	if err := db.OverrideReservation("run-1", "nmap", "abc123", "target changed, need rescan"); err != nil {
		t.Fatal(err)
	}

	// Verify override history was recorded
	var origExecID, reason string
	err = db.QueryRow(`SELECT original_execution_id, override_reason FROM execution_reservation_overrides
		WHERE run_id = 'run-1' AND tool_name = 'nmap' AND args_hash = 'abc123'`).Scan(&origExecID, &reason)
	if err != nil {
		t.Fatalf("override history not found: %v", err)
	}
	if origExecID != "exec-1" {
		t.Fatalf("original_execution_id = %q, want exec-1", origExecID)
	}
	if reason != "target changed, need rescan" {
		t.Fatalf("override_reason = %q", reason)
	}

	// Verify a new reservation can now be created for the same key
	_, ok, err = db.ReserveExecution("run-1", "nmap", "abc123", "exec-2")
	if err != nil {
		t.Fatal(err)
	}
	if !ok {
		t.Fatal("re-reservation after override should succeed")
	}

	// Override requires a reason
	if err := db.OverrideReservation("run-1", "nmap", "abc123", ""); err == nil {
		t.Fatal("override with empty reason should fail")
	}
}

func TestReconcileStaleReservations(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "reconcile.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	// Create a reservation in 'running' status with a completed execution
	_, ok, err := db.ReserveExecution("run-1", "nmap", "hash1", "exec-completed")
	if err != nil || !ok {
		t.Fatal("reserve failed")
	}
	db.UpdateReservationStatus("run-1", "nmap", "hash1", "running")

	now := time.Now()
	endTime := now
	db.SaveToolExecution(&mcp.ToolExecution{
		ID:        "exec-completed",
		ToolName:  "nmap",
		Status:    "completed",
		StartTime: now,
		EndTime:   &endTime,
	})

	// Create a reservation in 'reserved' status with no execution record
	_, ok, err = db.ReserveExecution("run-1", "nikto", "hash2", "exec-missing")
	if err != nil || !ok {
		t.Fatal("reserve failed")
	}

	// Create a reservation in 'running' status with a failed execution
	_, ok, err = db.ReserveExecution("run-1", "sqlmap", "hash3", "exec-failed")
	if err != nil || !ok {
		t.Fatal("reserve failed")
	}
	db.UpdateReservationStatus("run-1", "sqlmap", "hash3", "running")
	db.SaveToolExecution(&mcp.ToolExecution{
		ID:        "exec-failed",
		ToolName:  "sqlmap",
		Status:    "failed",
		StartTime: now,
		EndTime:   &endTime,
		Error:     "timeout",
	})

	// Reconcile with no active IDs
	n, err := db.ReconcileStaleReservations(map[string]struct{}{})
	if err != nil {
		t.Fatal(err)
	}
	if n != 3 {
		t.Fatalf("reconciled %d, want 3", n)
	}

	// Verify statuses
	check := func(tool, hash, want string) {
		t.Helper()
		var got string
		if err := db.QueryRow(`SELECT status FROM execution_reservations
			WHERE run_id = 'run-1' AND tool_name = ? AND args_hash = ?`, tool, hash).Scan(&got); err != nil {
			t.Fatalf("query %s: %v", tool, err)
		}
		if got != want {
			t.Fatalf("reservation %s status = %q, want %q", tool, got, want)
		}
	}
	check("nmap", "hash1", "completed")
	check("nikto", "hash2", "reconciled")
	check("sqlmap", "hash3", "failed")
}

func TestReconcileStaleReservationsSkipsActive(t *testing.T) {
	dir := t.TempDir()
	db, err := NewDB(filepath.Join(dir, "active.db"), zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()

	_, ok, err := db.ReserveExecution("run-1", "nmap", "hash1", "exec-active")
	if err != nil || !ok {
		t.Fatal("reserve failed")
	}
	db.UpdateReservationStatus("run-1", "nmap", "hash1", "running")

	// Reconcile with this execution marked as active
	activeIDs := map[string]struct{}{"exec-active": {}}
	n, err := db.ReconcileStaleReservations(activeIDs)
	if err != nil {
		t.Fatal(err)
	}
	if n != 0 {
		t.Fatalf("reconciled %d, want 0 (should skip active)", n)
	}

	// Verify still running
	var status string
	db.QueryRow(`SELECT status FROM execution_reservations
		WHERE run_id = 'run-1' AND tool_name = 'nmap' AND args_hash = 'hash1'`).Scan(&status)
	if status != "running" {
		t.Fatalf("status = %q, want running", status)
	}
}
