package project

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

func sanitizeWorkspacePathSegment(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return "default"
	}
	s = strings.ReplaceAll(s, string(filepath.Separator), "-")
	s = strings.ReplaceAll(s, "/", "-")
	s = strings.ReplaceAll(s, "\\", "-")
	s = strings.ReplaceAll(s, "..", "__")
	if len(s) > 180 {
		s = s[:180]
	}
	return s
}

// WorkspaceRootDir returns the relative workspace root for downloads and local analysis.
// Project-bound sessions share projects/<id>/; otherwise conversations/<id>/.
func WorkspaceRootDir(configuredBase, projectID, conversationID string) string {
	base := strings.TrimSpace(configuredBase)
	if base == "" {
		base = filepath.Join("tmp", "workspace")
	}
	if pid := strings.TrimSpace(projectID); pid != "" {
		return filepath.Join(base, "projects", sanitizeWorkspacePathSegment(pid))
	}
	conv := strings.TrimSpace(conversationID)
	if conv == "" {
		conv = "default"
	}
	return filepath.Join(base, "conversations", sanitizeWorkspacePathSegment(conv))
}

// EnsureWorkspace creates the workspace directory and returns its absolute path.
func EnsureWorkspace(root string) (string, error) {
	abs, err := filepath.Abs(strings.TrimSpace(root))
	if err != nil {
		return "", fmt.Errorf("workspace abs: %w", err)
	}
	if err := os.MkdirAll(abs, 0o755); err != nil {
		return "", fmt.Errorf("workspace mkdir: %w", err)
	}
	return abs, nil
}

// BuildWorkspaceBlock instructs the agent to use the session workspace instead of /tmp.
func BuildWorkspaceBlock(absPath string) string {
	absPath = strings.TrimSpace(absPath)
	if absPath == "" {
		return ""
	}
	return fmt.Sprintf(`## Session Working Directory (downloads and local analysis)

**You must use the following directory** to save files downloaded with curl/wget, temporary HTML/JS, and as the search scope for read_file/glob/grep:
`+"`%s`"+`

- This directory is shared across sessions of the same project when bound to a project, so check for existing results first after a restart or reopening the conversation. Save successful scripts and their dependencies under `+"`artifacts/`"+` and register the relative path, invocation method, and verification evidence with `+"`upsert_project_fact(category=note, fact_key=artifact/<name>)`"+`.
- **Do not** use the system `+"`/tmp`"+` or any other global temp directory (files from multiple projects/sessions can collide and leak into each other).
- Download example: `+"`curl -o '%s/page.html' 'https://target/'`"+`; when running exec, you can set `+"`workdir`"+` to this directory.
- Before reading a downloaded artifact or temporary analysis file, search **scoped to this directory** with glob/grep/read_file; do not search `+"`/tmp`"+` blindly.
- Tool output and conversation snapshots may be persisted outside the workspace. When a `+"`<persisted-output>`"+` notice or snapshot path prints an absolute path, pass that exact path to read_file/glob/grep; do not prepend the workspace directory to an absolute path.
- When the user asks about the "current directory", "project root directory", or the app's own files, interpret this in terms of the service process's current working directory; do not mistake an empty session working directory for the project root.`, absPath, absPath)
}

// BuildParticipantWorkspaceBlock is the working-directory instruction for an AI participant that owns a private
// workspace. privateAbs is read-write and visible only to this participant; sharedAbs is read-only for everyone and
// holds only files a participant published with publish_file.
func BuildParticipantWorkspaceBlock(privateAbs, sharedAbs string) string {
	privateAbs = strings.TrimSpace(privateAbs)
	sharedAbs = strings.TrimSpace(sharedAbs)
	if privateAbs == "" {
		return ""
	}
	return fmt.Sprintf(`## Session Working Directory (downloads and local analysis)

**Your private workspace** -- you must use this directory to save files downloaded with curl/wget, temporary HTML/JS, and as the search scope for read_file/glob/grep:
`+"`%s`"+`

- This directory belongs to you alone. Other AI participants in this conversation each have their own private directory; you cannot read or write theirs and they cannot read or write yours, even when the file names are identical. Do not look for their files and do not assume they can see yours.
- **Shared directory (read-only):** `+"`%s`"+`. It contains only files that a participant explicitly published with the `+"`publish_file`"+` tool; `+"`PROVENANCE.json`"+` there records who published each file, its SHA-256 and size. You can read shared files but never write to this directory. To hand a file to another participant, call `+"`publish_file`"+` (it copies; your original stays private). You can re-publish your own file under the same name, but you cannot overwrite another participant's published file.
- When bound to a project, the project's facts remain shared; only files are private. Save successful scripts and their dependencies under `+"`artifacts/`"+` in your private workspace and register the relative path, invocation method, and verification evidence with `+"`upsert_project_fact(category=note, fact_key=artifact/<name>)`"+`.
- **Do not** use the system `+"`/tmp`"+` or any other global temp directory (files from multiple projects/sessions can collide and leak into each other).
- Download example: `+"`curl -o '%s/page.html' 'https://target/'`"+`; when running exec, you can set `+"`workdir`"+` to this directory.
- Before reading a downloaded artifact or temporary analysis file, search **scoped to your private workspace** with glob/grep/read_file; do not search `+"`/tmp`"+` blindly.
- Tool output and conversation snapshots may be persisted outside the workspace. When a `+"`<persisted-output>`"+` notice or snapshot path prints an absolute path, pass that exact path to read_file/glob/grep; do not prepend the workspace directory to an absolute path.
- When the user asks about the "current directory", "project root directory", or the app's own files, interpret this in terms of the service process's current working directory; do not mistake an empty session working directory for the project root.`, privateAbs, sharedAbs, privateAbs)
}
