//go:build windows

package hostguard

import (
	"fmt"
	"os"
)

// Windows has no uid ownership; the Linux helper (the only caller) is not used here.
func fileOwnedByOrRoot(os.FileInfo, int) bool { return true }

// openNoFollow opens path read-only and refuses symlinks.
func openNoFollow(path string) (*os.File, error) {
	before, err := os.Lstat(path)
	if err != nil {
		return nil, err
	}
	if !before.Mode().IsRegular() {
		return nil, fmt.Errorf("%s is not a regular file", path)
	}
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	after, err := f.Stat()
	if err != nil || !os.SameFile(before, after) {
		f.Close()
		return nil, fmt.Errorf("%s changed while being opened", path)
	}
	return f, nil
}
