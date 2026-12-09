package multiagent

import (
	"context"
	"encoding/json"
	"testing"

	"veritysec/internal/config"

	localbk "github.com/cloudwego/eino-ext/adk/backend/local"
	"github.com/cloudwego/eino/adk"
	"github.com/cloudwego/eino/adk/middlewares/plantask"
	"github.com/cloudwego/eino/schema"
)

// TestStaticSchemaFootprint logs per-tool schema sizes for the middleware tools that are mounted
// after the tool-search split (filesystem and skill). Run with -v when tuning context footprint.
func TestStaticSchemaFootprint(t *testing.T) {
	ctx := context.Background()
	loc, err := localbk.NewBackend(ctx, &localbk.Config{})
	if err != nil {
		t.Fatalf("backend: %v", err)
	}
	fsMW, err := subAgentAgenticFilesystemMiddleware(ctx, loc, nil, "", "conv", "", t.TempDir(), 12000, nil, nil, nil, nil, nil, nil, 0, 0, 300, nil)
	if err != nil {
		t.Fatalf("filesystem middleware: %v", err)
	}
	logMiddlewareTools(t, ctx, "filesystem", fsMW)

	ma := &config.MultiAgentConfig{}
	ma.EinoSkills.SkillToolName = "skill"
	_, skillMW, _, _, err := prepareEinoAgenticSkills(ctx, "../../skills", ma, nil)
	if err != nil {
		t.Fatalf("skill middleware: %v", err)
	}
	if skillMW != nil {
		logMiddlewareTools(t, ctx, "skill", skillMW)
	}

	pt, err := plantask.NewTyped[*schema.AgenticMessage](ctx, &plantask.Config{
		Backend: newLocalPlantaskBackend(loc),
		BaseDir: t.TempDir(),
	})
	if err != nil {
		t.Fatalf("plantask middleware: %v", err)
	}
	logMiddlewareTools(t, ctx, "plantask", pt)
}

func logMiddlewareTools(t *testing.T, ctx context.Context, label string, mw adk.TypedChatModelAgentMiddleware[*schema.AgenticMessage]) {
	t.Helper()
	if mw == nil {
		return
	}
	_, runCtx, err := mw.BeforeAgent(ctx, &adk.ChatModelAgentContext{})
	if err != nil {
		t.Fatalf("%s BeforeAgent: %v", label, err)
	}
	for _, tl := range runCtx.Tools {
		if tl == nil {
			continue
		}
		info, err := tl.Info(ctx)
		if err != nil || info == nil {
			continue
		}
		params := 0
		if info.ParamsOneOf != nil {
			if js, err := info.ParamsOneOf.ToJSONSchema(); err == nil && js != nil {
				if b, err := json.Marshal(js); err == nil {
					params = len(b)
				}
			}
		}
		t.Logf("%s tool %s: %d chars (desc %d, params ~%d)", label, info.Name, singleToolInfoChars(info), len(info.Desc), params)
	}
}
