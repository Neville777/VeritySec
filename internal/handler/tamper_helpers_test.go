package handler

import "os"

func tamperChmod(path string) { _ = os.Chmod(path, 0o600) }
