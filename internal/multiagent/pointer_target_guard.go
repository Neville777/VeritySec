package multiagent

import (
	"path/filepath"
	"strings"
)

// pointerTargetAllowed reports whether a <persisted-output> pointer target may be read by the
// pointer resolver. The resolver reads with plain os calls (outside the confined filesystem
// backend), so it enforces the same rule itself: the real path (symlinks resolved) must sit inside
// one of pointerRoots, and denylisted secret names are never followed.
func pointerTargetAllowed(path string, pointerRoots ...string) bool {
	path = strings.TrimSpace(path)
	if path == "" || len(pointerRoots) == 0 || strings.ContainsRune(path, 0) {
		return false
	}
	if deniedBaseName(filepath.Base(path)) {
		return false
	}
	realTarget, err := realPath(absPath(path))
	if err != nil {
		return false
	}
	if deniedBaseName(filepath.Base(realTarget)) {
		return false
	}
	for _, pointerRoot := range pointerRoots {
		pointerRoot = strings.TrimSpace(pointerRoot)
		if pointerRoot == "" {
			continue
		}
		realRoot, err := realPath(absPath(pointerRoot))
		if err == nil && within(realTarget, realRoot) {
			return true
		}
	}
	return false
}
