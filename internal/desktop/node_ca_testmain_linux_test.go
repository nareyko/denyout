package desktop

import "errors"

// isolateNodeCA keeps tests away from the developer's systemd and /etc.
func isolateNodeCA() {
	systemEnvFiles = nil
	userSystemctl = func(...string) (string, error) { return "", errors.New("no systemd in tests") }
}
