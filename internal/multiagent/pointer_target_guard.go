package multiagent

import (
	"path/filepath"
	"strings"
)

// pointerTargetAllowed reports whether a <persisted-output> pointer target may be read by the
// pointer resolver. The resolver reads with plain os calls (outside the confined filesystem
// backend), so it enforces the same rule itself: the real path (symlinks resolved) must sit inside
// pointerRoot, and denylisted secret names are never followed.
func pointerTargetAllowed(path, pointerRoot string) bool {
	path = strings.TrimSpace(path)
	pointerRoot = strings.TrimSpace(pointerRoot)
	if path == "" || pointerRoot == "" || strings.ContainsRune(path, 0) {
		return false
	}
	if deniedBaseName(filepath.Base(path)) {
		return false
	}
	realTarget, err := realPath(absPath(path))
	if err != nil {
		return false
	}
	realRoot, err := realPath(absPath(pointerRoot))
	if err != nil {
		return false
	}
	if deniedBaseName(filepath.Base(realTarget)) {
		return false
	}
	return within(realTarget, realRoot)
}
