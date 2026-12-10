//go:build linux

package hostguard

import (
	"io"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"fmt"
	"github.com/nareyko/denyout/internal/privexec"
)

// helperBinary is the root-owned copy of the CLI that the helper and the proxy run.
func helperBinary() string { return filepath.Join(helperTrustedDir, "denyout-cli") }

// installHelperBinary copies exe to helperBinary, so that the service, the proxy and
// later password prompts never run a file the desktop user can replace.
func installHelperBinary(exe string) (string, error) {
	if real, err := filepath.EvalSymlinks(exe); err == nil {
		exe = real
	}
	dst := helperBinary()
	if err := os.MkdirAll(helperTrustedDir, 0o755); err != nil {
		return "", err
	}
	if err := os.Chmod(helperTrustedDir, 0o755); err != nil {
		return "", err
	}
	src, err := os.Open(exe)
	if err != nil {
		return "", err
	}
	defer src.Close()
	tmp, err := os.CreateTemp(helperTrustedDir, ".denyout-cli-*")
	if err != nil {
		return "", err
	}
	defer os.Remove(tmp.Name())
	if _, err := io.Copy(tmp, src); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Chmod(0o755); err != nil {
		tmp.Close()
		return "", err
	}
	if err := tmp.Close(); err != nil {
		return "", err
	}
	if err := os.Rename(tmp.Name(), dst); err != nil {
		return "", fmt.Errorf("install helper binary: %w", err)
	}
	return dst, nil
}

// dropOldCapabilities removes the file capability that earlier versions put on the CLI.
// Nothing needs it any more. setcap refuses symlinks.
func dropOldCapabilities(exe string, ownerUID int) {
	paths := []string{exe, helperBinary(), "/usr/local/bin/denyout-cli"}
	if u, err := user.LookupId(strconv.Itoa(ownerUID)); err == nil && u.HomeDir != "" {
		paths = append(paths, filepath.Join(u.HomeDir, ".local", "bin", "denyout-cli"))
	}
	for _, p := range paths {
		if fi, err := os.Lstat(p); err == nil && fi.Mode().IsRegular() {
			privexec.Best("setcap", "-r", p)
		}
	}
}
