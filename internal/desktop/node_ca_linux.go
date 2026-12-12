//go:build linux

package desktop

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/nareyko/denyout/internal/hostguard"
)

// nodeCAConfName sorts before /etc/environment (99environment.conf), so that wins.
const nodeCAConfName = "95denyout-node-ca.conf"

// systemEnvFiles are the environment.d files outside the user's own directory.
// Tests replace them.
var systemEnvFiles = []string{
	"/etc/environment",
	"/etc/environment.d/*.conf",
	"/run/environment.d/*.conf",
	"/usr/local/lib/environment.d/*.conf",
	"/usr/lib/environment.d/*.conf",
}

// userSystemctl runs systemctl --user. Tests replace it.
var userSystemctl = func(args ...string) (string, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, "systemctl", append([]string{"--user"}, args...)...).Output()
	return string(out), err
}

// publishNodeCA makes NODE_EXTRA_CA_CERTS point at caPath for programs started from
// now on, unless the user already set it to something. It returns what to tell the
// user, empty when this login session already has the value.
func publishNodeCA(caPath string) string {
	cfg, err := linuxConfigHome()
	if err != nil {
		return nodeCAFailNote
	}
	dir := filepath.Join(cfg, "environment.d")
	manager, managerErr := managerNodeCA()

	// The user's own setting: an assignment in a file, or another value in this login
	// session or in systemd.
	theirs, inFile := envFilesNodeCA(dir)
	for _, v := range []string{os.Getenv(nodeCAEnv), manager} {
		if !inFile && v != "" && v != caPath {
			theirs, inFile = v, true
		}
	}
	if inFile {
		withdrawNodeCA(caPath)
		if theirs == caPath || fileContainsCert(theirs, caPath) {
			return ""
		}
		return nodeCAEnv + " is already set on this computer, so DenyOut left it alone; Node tools need " + caPath + " added to that file."
	}

	path := filepath.Join(dir, nodeCAConfName)
	// ${VAR:-default} keeps a value that an earlier file or the session already has.
	content := []byte("# Written by DenyOut; removed when DenyOut is uninstalled.\n" +
		nodeCAEnv + "=${" + nodeCAEnv + ":-" + caPath + "}\n")
	if old, err := os.ReadFile(path); err != nil || !bytes.Equal(old, content) {
		err = os.MkdirAll(dir, 0o755)
		if err == nil {
			err = os.WriteFile(path, content, 0o644)
		}
		if err != nil {
			AppendDesktopLog("WARN %s: %v", nodeCAEnv, err)
			return nodeCAFailNote
		}
		AppendDesktopLog("INFO %s published in %s", nodeCAEnv, path)
	}
	// environment.d is read at login; this covers user units started before that.
	if managerErr == nil && manager != caPath {
		if _, err := userSystemctl("set-environment", nodeCAEnv+"="+caPath); err != nil {
			AppendDesktopLog("WARN systemctl --user set-environment: %v", err)
		}
	}
	if os.Getenv(nodeCAEnv) == caPath {
		return ""
	}
	return nodeCARelogNote
}

// withdrawNodeCA undoes publishNodeCA. Without the file that publishNodeCA wrote it
// touches nothing, so a value the user set stays.
func withdrawNodeCA(caPath string) {
	cfg, err := linuxConfigHome()
	if err != nil {
		return
	}
	dir := filepath.Join(cfg, "environment.d")
	if err := os.Remove(filepath.Join(dir, nodeCAConfName)); err != nil {
		if !os.IsNotExist(err) {
			AppendDesktopLog("WARN %s: %v", nodeCAEnv, err)
		}
		return
	}
	if v, found := envFilesNodeCA(dir); found && v == caPath {
		return // the user has the same value in a file of their own
	}
	if v, err := managerNodeCA(); err == nil && v == caPath {
		if _, err := userSystemctl("unset-environment", nodeCAEnv); err != nil {
			AppendDesktopLog("WARN systemctl --user unset-environment: %v", err)
		}
	}
}

// managerNodeCA is the value the user's systemd instance passes to new units.
func managerNodeCA() (string, error) {
	out, err := userSystemctl("show-environment")
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(out, "\n") {
		if v, ok := strings.CutPrefix(line, nodeCAEnv+"="); ok {
			return v, nil
		}
	}
	return "", nil
}

// envFilesNodeCA returns the value assigned by an environment file that is not
// DenyOut's (90denyout.conf belongs to session mode).
func envFilesNodeCA(userDir string) (string, bool) {
	var value string
	var found bool
	for _, pattern := range append([]string{filepath.Join(userDir, "*.conf")}, systemEnvFiles...) {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			if base := filepath.Base(f); base == nodeCAConfName || base == "90denyout.conf" {
				continue
			}
			b, err := os.ReadFile(f)
			if err != nil {
				continue
			}
			ours := false
			for _, line := range strings.Split(string(b), "\n") {
				if ours {
					ours = false
					continue
				}
				if strings.TrimSpace(line) == hostguard.NodeEnvMarker {
					ours = true
					continue
				}
				line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
				if v, ok := strings.CutPrefix(line, nodeCAEnv+"="); ok {
					value, found = strings.Trim(strings.TrimSpace(v), `"'`), true
				}
			}
		}
	}
	return value, found
}

// fileContainsCert reports whether the PEM bundle already has the certificate.
func fileContainsCert(bundle, cert string) bool {
	b, err1 := os.ReadFile(bundle)
	c, err2 := os.ReadFile(cert)
	c = bytes.TrimSpace(c)
	return err1 == nil && err2 == nil && len(c) > 0 && bytes.Contains(b, c)
}
