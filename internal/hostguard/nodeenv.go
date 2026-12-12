package hostguard

import (
	"os"
	"path/filepath"
	"strings"
)

// NodeEnvMarker precedes the line DenyOut adds to /etc/environment, so that line is
// never taken for the user's own setting and is the only one removed.
const NodeEnvMarker = "# Added by DenyOut for Node tools; removed on uninstall."

const nodeEnvKey = "NODE_EXTRA_CA_CERTS="

// assignsNodeCA reports whether a line of an environment file sets the variable.
func assignsNodeCA(line string) bool {
	line = strings.TrimPrefix(strings.TrimSpace(line), "export ")
	return strings.HasPrefix(line, nodeEnvKey)
}

// withoutNodeEnv removes DenyOut's marker and the assignment right after it.
func withoutNodeEnv(content string) string {
	lines := strings.Split(content, "\n")
	out := make([]string, 0, len(lines))
	for i := 0; i < len(lines); i++ {
		if strings.TrimSpace(lines[i]) != NodeEnvMarker {
			out = append(out, lines[i])
			continue
		}
		if i+1 < len(lines) && assignsNodeCA(lines[i+1]) {
			i++
		}
	}
	return strings.Join(out, "\n")
}

// setSystemNodeCA points NODE_EXTRA_CA_CERTS at caPath in envFile (read by PAM for
// cron and SSH sessions). It adds nothing when envFile or one of others already sets
// the variable.
func setSystemNodeCA(envFile, caPath string, others []string) error {
	old, err := os.ReadFile(envFile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	base := withoutNodeEnv(string(old))
	next := base
	if !userSetsNodeCA(base, others) {
		if next != "" && !strings.HasSuffix(next, "\n") {
			next += "\n"
		}
		next += NodeEnvMarker + "\n" + nodeEnvKey + caPath + "\n"
	}
	return writeIfChanged(envFile, string(old), next)
}

func userSetsNodeCA(envContent string, others []string) bool {
	texts := []string{envContent}
	for _, pattern := range others {
		files, _ := filepath.Glob(pattern)
		for _, f := range files {
			// DenyOut's own user files.
			if b := filepath.Base(f); b == "95denyout-node-ca.conf" || b == "90denyout.conf" {
				continue
			}
			if c, err := os.ReadFile(f); err == nil {
				texts = append(texts, string(c))
			}
		}
	}
	for _, t := range texts {
		for _, line := range strings.Split(t, "\n") {
			if assignsNodeCA(line) {
				return true
			}
		}
	}
	return false
}

// removeSystemNodeCA takes DenyOut's lines out of envFile.
func removeSystemNodeCA(envFile string) error {
	old, err := os.ReadFile(envFile)
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	return writeIfChanged(envFile, string(old), withoutNodeEnv(string(old)))
}

// writeIfChanged replaces a file in one step, keeping its mode.
func writeIfChanged(path, old, next string) error {
	if old == next {
		return nil
	}
	mode := os.FileMode(0o644)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm()
	}
	tmp := path + ".denyout"
	if err := os.WriteFile(tmp, []byte(next), mode); err != nil {
		return err
	}
	if err := os.Chmod(tmp, mode); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}
