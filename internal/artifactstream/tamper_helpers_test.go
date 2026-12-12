package artifactstream

import "os"

// Finalized objects are 0400. Tests that simulate an attacker with the owner's
// privileges (who can chmod) go through these helpers so the intent is explicit.
func tamperWriteFile(path string, data []byte, perm os.FileMode) error {
	if _, err := os.Stat(path); err == nil {
		_ = os.Chmod(path, 0o600)
	}
	return os.WriteFile(path, data, perm)
}

func tamperOpenFile(path string, flag int, perm os.FileMode) (*os.File, error) {
	if _, err := os.Stat(path); err == nil {
		_ = os.Chmod(path, 0o600)
	}
	return os.OpenFile(path, flag, perm)
}
