package security

import (
	"path/filepath"
	"testing"

	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestAttachRBACStoreBootstrapsAdminPassword(t *testing.T) {
	db, err := database.NewDB(filepath.Join(t.TempDir(), "auth-bootstrap.db"), zap.NewNop())
	if err != nil {
		t.Fatalf("NewDB: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	manager := NewAuthManager(12)
	if err := manager.AttachRBACStore(db); err != nil {
		t.Fatalf("AttachRBACStore: %v", err)
	}
	generated := "generated-admin-password"
	if _, _, err := manager.SetupFirstUser("admin", generated); err != nil {
		t.Fatalf("SetupFirstUser: %v", err)
	}
	if generated == "" {
		t.Fatal("expected generated admin password on first bootstrap")
	}
	if !manager.CheckUserPassword("admin", generated) {
		t.Fatal("generated password should authenticate admin")
	}

	if err := manager.AttachRBACStore(db); err != nil {
		t.Fatalf("AttachRBACStore second call: %v", err)
	}
	if _, _, err := manager.SetupFirstUser("other", "second"); err == nil {
		t.Fatal("expected setup to be refused once a user exists")
	}
}
