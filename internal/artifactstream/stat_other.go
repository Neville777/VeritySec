//go:build !linux

package artifactstream

import "os"

func statExtra(st os.FileInfo) (ctimeNanos int64, ino uint64) { return 0, 0 }
