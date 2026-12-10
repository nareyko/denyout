//go:build linux

package privexec

import (
	"bytes"
	"context"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// The package that provides certutil, per package manager. Everything run as root here
// is fixed at build time: the manager's absolute path, the package name and every
// argument. Callers pass nothing.
type nssTools struct {
	manager string
	pkg     string
	install []string // arguments before the package name
	refresh []string // updates the package lists before a second attempt; may be nil
}

var nssToolsManagers = []nssTools{
	{"/usr/bin/apt-get", "libnss3-tools",
		[]string{"-o", "DPkg::Lock::Timeout=30", "install", "-y", "--no-install-recommends"},
		[]string{"-o", "DPkg::Lock::Timeout=30", "update"}},
	{"/usr/bin/dnf", "nss-tools", []string{"install", "-y"}, nil},
	{"/usr/bin/pacman", "nss", []string{"-S", "--noconfirm", "--needed"}, nil},
	{"/usr/bin/zypper", "mozilla-nss-tools", []string{"--non-interactive", "install"}, nil},
}

// installTimeout bounds the whole installation, so that a stuck package manager does
// not keep Protect from turning on.
var installTimeout = 3 * time.Minute

func findNSSTools() (nssTools, bool) {
	for _, m := range nssToolsManagers {
		if fi, err := os.Stat(m.manager); err == nil && fi.Mode().IsRegular() && fi.Mode()&0o111 != 0 {
			return m, true
		}
	}
	return nssTools{}, false
}

// NSSToolsPackage names the package that provides certutil on this system.
func NSSToolsPackage() (string, bool) {
	m, ok := findNSSTools()
	return m.pkg, ok
}

// InstallNSSTools installs that package. It needs root.
func InstallNSSTools() error {
	m, ok := findNSSTools()
	if !ok {
		return fmt.Errorf("no supported package manager (apt-get, dnf, pacman, zypper)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), installTimeout)
	defer cancel()
	run := func(args []string) error {
		cmd := exec.CommandContext(ctx, m.manager, args...)
		cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "HOME=/root", "LC_ALL=C", "LANG=C", "DEBIAN_FRONTEND=noninteractive"}
		var out bytes.Buffer
		cmd.Stdout, cmd.Stderr = &out, &out
		// Ask first, so that the package database is left consistent.
		cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
		cmd.WaitDelay = 10 * time.Second
		if err := cmd.Run(); err != nil {
			tail := strings.TrimSpace(out.String())
			if len(tail) > 600 {
				tail = tail[len(tail)-600:]
			}
			return fmt.Errorf("%s %s: %w (%s)", m.manager, strings.Join(args, " "), err, tail)
		}
		return nil
	}
	install := append(append([]string{}, m.install...), m.pkg)
	err := run(install)
	if err != nil && m.refresh != nil && run(m.refresh) == nil {
		err = run(install)
	}
	return err
}
