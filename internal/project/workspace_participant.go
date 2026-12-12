package project

import (
	"path/filepath"

	"veritysec/internal/tooloutput"
)

// SanitizeParticipantSegment maps a participant id to a single safe path segment; see
// tooloutput.SanitizeParticipantSegment (one implementation so workspace and spill layouts agree).
func SanitizeParticipantSegment(pid string) string { return tooloutput.SanitizeParticipantSegment(pid) }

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
