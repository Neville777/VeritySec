package handler

import (
	"bytes"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"

	"veritysec/internal/config"
)

// A role update from the web editor (which does not send system_prompt) must not drop a restricted role's prompt,
// and the field must reach the role YAML file.
func TestUpdateRolePreservesSystemPrompt(t *testing.T) {
	dir := t.TempDir()
	cfg := &config.Config{RolesDir: "roles", Roles: map[string]config.RoleConfig{
		"cont": {Name: "cont", Description: "d", SystemPrompt: "custom base", DisableFrameworkTools: true, Tools: []string{"read_evidence"}, Enabled: true},
	}}
	h := NewRoleHandler(cfg, filepath.Join(dir, "config.yaml"), zap.NewNop())
	r := gin.New()
	r.PUT("/roles/:name", h.UpdateRole)
	body := `{"name":"cont","description":"edited","user_prompt":"","tools":["read_evidence"],"enabled":true}`
	req := httptest.NewRequest(http.MethodPut, "/roles/cont", bytes.NewBufferString(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("status %d: %s", w.Code, w.Body.String())
	}
	got := cfg.Roles["cont"]
	if got.Description != "edited" || got.SystemPrompt != "custom base" || !got.DisableFrameworkTools {
		t.Fatalf("role = %+v", got)
	}
	b, err := os.ReadFile(filepath.Join(dir, "roles", "cont.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "system_prompt: custom base") || !strings.Contains(string(b), "disable_framework_tools: true") {
		t.Fatalf("role file lacks new fields:\n%s", b)
	}
	// An explicit new prompt replaces the old one.
	req = httptest.NewRequest(http.MethodPut, "/roles/cont", bytes.NewBufferString(`{"name":"cont","description":"d","system_prompt":"new","enabled":true}`))
	req.Header.Set("Content-Type", "application/json")
	w = httptest.NewRecorder()
	r.ServeHTTP(w, req)
	if w.Code != http.StatusOK || cfg.Roles["cont"].SystemPrompt != "new" {
		t.Fatalf("explicit update failed: %d %+v", w.Code, cfg.Roles["cont"])
	}
}
