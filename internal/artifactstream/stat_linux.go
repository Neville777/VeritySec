//go:build linux

package artifactstream

import (
	"os"
	"syscall"
)

func statExtra(st os.FileInfo) (ctimeNanos int64, ino uint64) {
	if sys, ok := st.Sys().(*syscall.Stat_t); ok {
		return int64(sys.Ctim.Sec)*1e9 + int64(sys.Ctim.Nsec), sys.Ino
	}
	return 0, 0
}
