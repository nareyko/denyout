//go:build linux

package hostguard

import (
	"os"
	"path/filepath"
	"syscall"
)

const helperTrustedDir = "/usr/lib/denyout"

// pathChainRootOwned reports whether path and every parent directory are owned
// by root and not writable by group/other (so an unprivileged user cannot
// swap the binary that a root service executes).
func pathChainRootOwned(path string) bool {
	p := filepath.Clean(path)
	for {
		fi, err := os.Lstat(p)
		if err != nil {
			return false
		}
		st, ok := fi.Sys().(*syscall.Stat_t)
		if !ok || st.Uid != 0 {
			return false
		}
		if fi.Mode()&0o022 != 0 && fi.Mode()&os.ModeSticky == 0 {
			return false
		}
		if fi.Mode()&os.ModeSymlink != 0 {
			return false
		}
		parent := filepath.Dir(p)
		if parent == p {
			return true
		}
		p = parent
	}
}
