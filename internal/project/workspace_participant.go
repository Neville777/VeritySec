package project

import (
	"path/filepath"
	"strings"
)

// SanitizeParticipantSegment maps a participant id to a single safe path segment
// (letters, digits, '.', '_', '-'; no leading dot). Empty input returns "".
func SanitizeParticipantSegment(pid string) string {
	pid = strings.TrimSpace(pid)
	if pid == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range pid {
		switch {
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', r == '_', r == '-', r == '.':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	s := strings.TrimLeft(b.String(), ".")
	if len(s) > 64 {
		s = s[:64]
	}
	if s == "" {
		return "_"
	}
	return s
}

// ParticipantWorkspaceRoots returns the read-write and read-only workspace roots for a run.
// With an empty participantID the read-write root is the plain session workspace
// (WorkspaceRootDir) and there is no read-only root. Otherwise the read-write root is
// <workspace>/participants/<pid> and the read-only root is <workspace>/shared.
func ParticipantWorkspaceRoots(configuredBase, projectID, conversationID, participantID string) (rw, sharedRO string) {
	ws := WorkspaceRootDir(configuredBase, projectID, conversationID)
	seg := SanitizeParticipantSegment(participantID)
	if seg == "" {
		return ws, ""
	}
	return filepath.Join(ws, "participants", seg), filepath.Join(ws, "shared")
}
