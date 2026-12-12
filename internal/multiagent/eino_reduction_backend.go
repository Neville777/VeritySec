package multiagent

import (
	"context"
	"os"
	"path/filepath"
	"strings"

	"github.com/cloudwego/eino/adk/filesystem"
	"go.uber.org/zap"
)

// reductionWriter is the single method eino's reduction middleware needs from its backend.
type reductionWriter interface {
	Write(ctx context.Context, req *filesystem.WriteRequest) error
}

// pointerSafeBackend stops the reduction middleware from destroying offloaded evidence.
//
// eino offloads a cleared tool result to {root}/clear/{tool_call_id}: a deterministic path with
// no check that the text being offloaded is already a <persisted-output> pointer. When a message
// that was already cleared is cleared again (for example, replayed from stored history, where the
// in-memory "cleared" flag is gone), the pointer text itself is written to the same path. The
// original tool output is overwritten by a pointer to its own file, and every later read_file
// returns "pointer to pointer" with nothing behind it. The agent never sees the real output and
// starts guessing.
//
// This guard refuses exactly those writes:
//   - pointer text that targets the very file being written (a self-reference), and
//   - pointer text over a file that already holds content.
//
// Real content is still written normally, including on a first clear.
type pointerSafeBackend struct {
	inner  reductionWriter
	logger *zap.Logger
}

func newPointerSafeBackend(inner reductionWriter, logger *zap.Logger) reductionWriter {
	if inner == nil {
		return nil
	}
	return &pointerSafeBackend{inner: inner, logger: logger}
}

func (b *pointerSafeBackend) Write(ctx context.Context, req *filesystem.WriteRequest) error {
	if req != nil && shouldSkipPointerWrite(req.FilePath, req.Content) {
		if b.logger != nil {
			b.logger.Warn("reduction: refused to overwrite offloaded content with a persisted-output pointer",
				zap.String("path", req.FilePath))
		}
		return nil
	}
	return b.inner.Write(ctx, req)
}

// shouldSkipPointerWrite reports whether writing content to path would replace real output with a
// pointer notice (or write a pointer that references its own file).
func shouldSkipPointerWrite(path, content string) bool {
	target, isPointer := persistedOutputPath(strings.TrimSpace(content))
	if !isPointer || strings.TrimSpace(path) == "" {
		return false
	}
	if sameFilePath(path, target) {
		return true
	}
	if info, err := os.Stat(path); err == nil && info.Mode().IsRegular() && info.Size() > 0 {
		return true
	}
	return false
}

// sameFilePath compares two paths that may be relative to the working directory or rooted at the
// container's /app (the same file seen from the host and from inside the container).
func sameFilePath(a, b string) bool {
	norm := func(p string) string {
		p = strings.TrimSpace(p)
		if abs, err := filepath.Abs(p); err == nil {
			p = abs
		}
		return filepath.Clean(strings.TrimPrefix(p, "/app"))
	}
	return norm(a) == norm(b)
}
