//go:build !linux

package privexec

import "errors"

// NSSToolsPackage reports nothing outside Linux.
func NSSToolsPackage() (string, bool) { return "", false }

// InstallNSSTools is Linux-only.
func InstallNSSTools() error { return errors.New("not supported on this system") }
