// Package brand holds the embedded DenyOut app icon and writes it to
// per-user locations for desktop entries and notifications.
package brand

import (
	"bytes"
	_ "embed"
	"os"
	"path/filepath"
)

// IconPNG is the 512x512 app icon (copy of assets/brand/logo.png).
//
//go:embed icon.png
var IconPNG []byte

// WriteIcon writes IconPNG to path. The parent directory is created when
// missing. The file goes through a unique temp file in the same directory and
// a rename, so a symlink already sitting at path is replaced, never followed.
// An existing regular file with the same bytes is left untouched.
func WriteIcon(path string) error {
	if fi, err := os.Lstat(path); err == nil && fi.Mode().IsRegular() {
		if cur, err := os.ReadFile(path); err == nil && bytes.Equal(cur, IconPNG) {
			return nil
		}
	}
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, ".tmp-"+filepath.Base(path)+"-*")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name) // no-op after a successful rename
	if err := tmp.Chmod(0o644); err != nil {
		tmp.Close()
		return err
	}
	if _, err := tmp.Write(IconPNG); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}
