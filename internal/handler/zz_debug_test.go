package handler

import (
	"fmt"
	"testing"

	"veritysec/internal/config"
	"veritysec/internal/database"

	"go.uber.org/zap"
)

func TestDebugEnvBlock(t *testing.T) {
	db, err := database.NewDB("/tmp/dbg.db", zap.NewNop())
	if err != nil {
		t.Fatal(err)
	}
	h := &AgentHandler{db: db, config: &config.Config{}}
	for _, cid := range []string{"dd9267f9-16de-40b0-b936-f34992c72986", "d3182c1a-b407-4195-b58a-a726e0dc57c6"} {
		ec := h.environmentContextBlock(cid)
		fmt.Printf("=== %s env block (%d bytes) ===\n%s\n", cid, len(ec), ec)
	}
}
