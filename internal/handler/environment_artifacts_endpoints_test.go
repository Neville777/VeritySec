package handler

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"veritysec/internal/artifactstream"
	"veritysec/internal/database"
	"veritysec/internal/mcp"
	"veritysec/internal/security"

	"github.com/gin-gonic/gin"
	"go.uber.org/zap"
)

func newArtifactEndpointFixture(t *testing.T) (*envAuthFixture, *database.Environment, *database.EnvironmentArtifact, *artifactstream.Store) {
	t.Helper()
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Artifact endpoints", "")
	if err != nil {
		t.Fatal(err)
	}
	store := artifactstream.New(f.db, artifactstream.Config{Root: t.TempDir()}, zap.NewNop())
	ctx := mcp.WithMCPEnvironmentID(context.Background(), env.ID)
	w := store.NewSink(ctx, "sqlmap").(*artifactstream.Writer)
	_, _ = w.Write([]byte("CREATE TABLE users (id int);\n"))
	w.Finalize(true, "")
	rows, err := f.db.ListEnvironmentArtifacts(env.ID, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("artifact rows=%d err=%v", len(rows), err)
	}
	return f, env, rows[0], store
}

func artifactEndpointRouter(f *envAuthFixture, store *artifactstream.Store) *gin.Engine {
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.operator.ID, Scope: database.RBACScopeAssigned, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/artifacts/:artifactId/chunks", ph.ListEnvironmentArtifactChunks)
	router.GET("/api/environments/:id/artifacts/:artifactId/processing", ph.ListEnvironmentArtifactProcessing)
	router.POST("/api/environments/:id/artifacts/:artifactId/verify", ph.VerifyEnvironmentArtifact)
	return router
}

func TestArtifactChunksProcessingAndVerifyRequireMembership(t *testing.T) {
	f, env, art, store := newArtifactEndpointFixture(t)
	router := artifactEndpointRouter(f, store)
	base := "/api/environments/" + env.ID + "/artifacts/" + art.ID
	for _, req := range []struct {
		method string
		path   string
	}{
		{http.MethodGet, base + "/chunks"},
		{http.MethodGet, base + "/processing"},
		{http.MethodPost, base + "/verify"},
	} {
		w := serveJSON(t, router, req.method, req.path, nil)
		wantStatus(t, w, http.StatusForbidden, "non-member "+req.path)
	}

	if _, err := f.db.SetEnvironmentMemberRole(env.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w := serveJSON(t, router, http.MethodGet, base+"/chunks", nil)
	wantStatus(t, w, http.StatusOK, "member chunks")
	if !strings.Contains(w.Body.String(), `"durable_bytes"`) || !strings.Contains(w.Body.String(), `"chunks"`) {
		t.Fatalf("chunks body = %s", w.Body.String())
	}
	w = serveJSON(t, router, http.MethodGet, base+"/processing", nil)
	wantStatus(t, w, http.StatusOK, "member processing")
	if !strings.Contains(w.Body.String(), `"processing"`) {
		t.Fatalf("processing body = %s", w.Body.String())
	}
	w = serveJSON(t, router, http.MethodPost, base+"/verify", nil)
	wantStatus(t, w, http.StatusOK, "member verify")
	var body struct {
		Verified bool `json:"verified"`
	}
	if err := json.Unmarshal(w.Body.Bytes(), &body); err != nil || !body.Verified {
		t.Fatalf("verify body = %s", w.Body.String())
	}

	other, err := f.db.CreateEnvironment(f.admin.ID, "Other artifact env", "")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := f.db.SetEnvironmentMemberRole(other.ID, f.operator.ID, "viewer"); err != nil {
		t.Fatal(err)
	}
	w = serveJSON(t, router, http.MethodGet, "/api/environments/"+other.ID+"/artifacts/"+art.ID+"/chunks", nil)
	wantStatus(t, w, http.StatusNotFound, "cross-environment artifact")
}

func TestVerifyReportsTamperedContent(t *testing.T) {
	f, env, art, store := newArtifactEndpointFixture(t)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.admin.ID, Scope: database.RBACScopeAll, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router.POST("/api/environments/:id/artifacts/:artifactId/verify", ph.VerifyEnvironmentArtifact)
	url := "/api/environments/" + env.ID + "/artifacts/" + art.ID + "/verify"

	w := serveJSON(t, router, http.MethodPost, url, nil)
	wantStatus(t, w, http.StatusOK, "verify clean")
	if !strings.Contains(w.Body.String(), `"verified":true`) {
		t.Fatalf("clean verify = %s", w.Body.String())
	}

	abs := store.Root() + "/" + art.StoragePath
	tamperChmod(abs)
	fh, err := os.OpenFile(abs, os.O_WRONLY|os.O_APPEND, 0o600)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = fh.WriteString("tampered")
	_ = fh.Close()
	w = serveJSON(t, router, http.MethodPost, url, nil)
	wantStatus(t, w, http.StatusOK, "verify tampered")
	if !strings.Contains(w.Body.String(), `"verified":false`) {
		t.Fatalf("tampered verify = %s", w.Body.String())
	}
}

// newEncryptedArtifactFixture captures one encrypted, chunk-retained artifact
// so HTTP download paths can be driven against integrity-damaged storage.
func newEncryptedArtifactFixture(t *testing.T) (*envAuthFixture, *database.Environment, *database.EnvironmentArtifact, *artifactstream.Store, []byte) {
	t.Helper()
	f := newEnvAuthFixture(t)
	env, err := f.db.CreateEnvironment(f.admin.ID, "Encrypted artifact endpoints", "")
	if err != nil {
		t.Fatal(err)
	}
	key := make([]byte, 32)
	for i := range key {
		key[i] = byte(i + 3)
	}
	store := artifactstream.New(f.db, artifactstream.Config{
		Root: t.TempDir(), SyncInterval: time.Hour, ChunkBytes: 64 << 10, RetainChunks: true,
		Encryption: artifactstream.Encryption{Keys: map[string][]byte{"k1": key}, ActiveKeyID: "k1"},
	}, zap.NewNop())
	ctx := mcp.WithMCPEnvironmentID(context.Background(), env.ID)
	payload := bytes.Repeat([]byte("http-integrity-"), (64<<10)*3/16+2000)
	w := store.NewSink(ctx, "pg_dump").(*artifactstream.Writer)
	if _, err := w.Write(payload); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, err := f.db.ListEnvironmentArtifacts(env.ID, "", 10)
	if err != nil || len(rows) != 1 {
		t.Fatalf("artifact rows=%d err=%v", len(rows), err)
	}
	if rows[0].Encryption == "" {
		t.Fatal("artifact row does not record its encryption scheme")
	}
	return f, env, rows[0], store, payload
}

func encryptedArtifactRouter(f *envAuthFixture, store *artifactstream.Store) *gin.Engine {
	ph := NewProjectHandler(f.db, zap.NewNop())
	ph.SetArtifactStore(store)
	router := gin.New()
	router.Use(func(c *gin.Context) {
		c.Set(security.ContextSessionKey, security.Session{UserID: f.admin.ID, Scope: database.RBACScopeAll, Permissions: map[string]bool{"project:read": true}})
		c.Next()
	})
	router.GET("/api/environments/:id/artifacts/:artifactId/content", ph.DownloadEnvironmentArtifact)
	router.GET("/api/environments/:id/artifacts/:artifactId/chunks/:sequence", ph.DownloadEnvironmentArtifactChunk)
	return router
}

// A range/download request over encrypted storage must return authenticated
// plaintext, and integrity damage anywhere in the artifact must yield an error
// response rather than unauthenticated bytes.
func TestEncryptedArtifactDownloadsAuthenticateEveryByte(t *testing.T) {
	f, env, art, store, payload := newEncryptedArtifactFixture(t)
	router := encryptedArtifactRouter(f, store)
	base := "/api/environments/" + env.ID + "/artifacts/" + art.ID

	w := serveJSON(t, router, http.MethodGet, base+"/content", nil)
	wantStatus(t, w, http.StatusOK, "clean content")
	if w.Body.String() != string(payload) {
		t.Fatalf("clean content len=%d want %d", w.Body.Len(), len(payload))
	}
	w = serveJSON(t, router, http.MethodGet, base+"/chunks/0", nil)
	wantStatus(t, w, http.StatusOK, "clean chunk 0")
	if w.Body.String() != string(payload[:64<<10]) {
		t.Fatalf("chunk 0 len=%d", w.Body.Len())
	}

	chunkPath := filepath.Join(store.Root(), art.EnvironmentID, "incoming", art.ID, "chunks", "00000001.part")
	raw, err := os.ReadFile(chunkPath)
	if err != nil {
		t.Fatal(err)
	}
	raw[len(raw)-1] ^= 0xff
	tamperChmod(chunkPath)
	if err := os.WriteFile(chunkPath, raw, 0o600); err != nil {
		t.Fatal(err)
	}

	// The finalized object is authoritative: it keeps serving authenticated
	// plaintext even though a retained chunk file was damaged afterwards.
	w = serveJSON(t, router, http.MethodGet, base+"/content", nil)
	wantStatus(t, w, http.StatusOK, "object unaffected by chunk damage")
	if w.Body.String() != string(payload) {
		t.Fatal("object content changed after chunk tampering")
	}
	w = serveJSON(t, router, http.MethodGet, base+"/chunks/1", nil)
	wantStatus(t, w, http.StatusInternalServerError, "tampered chunk")
	if strings.Contains(w.Body.String(), string(payload[:32])) {
		t.Fatal("unauthenticated plaintext leaked from a tampered chunk")
	}
	w = serveJSON(t, router, http.MethodGet, base+"/chunks/0", nil)
	wantStatus(t, w, http.StatusOK, "untouched chunk still serves")
}

// A valid sealed object copied over another artifact's object path must not be
// served: the file is bound to its own environment and content digest.
func TestDownloadRejectsObjectCopiedFromAnotherArtifact(t *testing.T) {
	f, env, a, store, _ := newEncryptedArtifactFixture(t)
	ctx := mcp.WithMCPEnvironmentID(context.Background(), env.ID)
	w := store.NewSink(ctx, "pg_dump").(*artifactstream.Writer)
	other := bytes.Repeat([]byte("other-artifact-"), 4000)
	if _, err := w.Write(other); err != nil {
		t.Fatal(err)
	}
	w.Finalize(true, "")
	rows, err := f.db.ListEnvironmentArtifacts(env.ID, "", 10)
	if err != nil || len(rows) != 2 {
		t.Fatalf("rows=%d err=%v", len(rows), err)
	}
	var b *database.EnvironmentArtifact
	for _, r := range rows {
		if r.ID != a.ID {
			b = r
		}
	}
	router := encryptedArtifactRouter(f, store)
	base := "/api/environments/" + env.ID + "/artifacts/" + b.ID + "/content"
	wantStatus(t, serveJSON(t, router, http.MethodGet, base, nil), http.StatusOK, "clean second artifact")

	src, err := os.ReadFile(filepath.Join(store.Root(), a.ObjectPath))
	if err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(store.Root(), b.ObjectPath)
	tamperChmod(dst)
	if err := os.WriteFile(dst, src, 0o600); err != nil {
		t.Fatal(err)
	}
	resp := serveJSON(t, router, http.MethodGet, base, nil)
	wantStatus(t, resp, http.StatusInternalServerError, "object copied from another artifact")
	if strings.Contains(resp.Body.String(), "http-integrity-") {
		t.Fatal("content of the copied artifact leaked")
	}
}
