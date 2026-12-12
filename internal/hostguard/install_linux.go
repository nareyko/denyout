//go:build linux

package hostguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"time"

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
	src, err := openSelfOr(exe)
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

// openSelfOr opens exe. When exe is the program running now, it opens that program's
// own image instead, so the copy is the binary that was authorised and started, even if
// the file at exe (in the user's home) is replaced after it started.
func openSelfOr(exe string) (*os.File, error) {
	if self, err := os.Executable(); err == nil {
		if real, err := filepath.EvalSymlinks(self); err == nil {
			self = real
		}
		a, errA := os.Stat(self)
		b, errB := os.Stat(exe)
		if errA == nil && errB == nil && os.SameFile(a, b) {
			return os.Open("/proc/self/exe")
		}
	}
	return os.Open(exe)
}

// isInstalledCopy reports whether path is the root-owned copy the helper runs.
func isInstalledCopy(path string) bool {
	if real, err := filepath.EvalSymlinks(path); err == nil {
		path = real
	}
	a, errA := os.Stat(path)
	b, errB := os.Stat(helperBinary())
	return errA == nil && errB == nil && os.SameFile(a, b)
}

// binaryRevision asks the program at path for its helper revision. Programs from
// before revisions existed print their version instead, which counts as 0.
func binaryRevision(path string) (int, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "version", "--helper-revision")
	cmd.Env = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL=C"}
	out, err := cmd.Output()
	if err != nil {
		return 0, fmt.Errorf("%s: %w", path, err)
	}
	n, _ := ParseRevisionTag(strings.TrimSpace(string(out)))
	return n, nil
}

// installedRevision is the revision of the root-owned copy, or -1 when there is no
// trustworthy copy to ask.
func installedRevision() int {
	if !pathChainRootOwned(helperBinary()) {
		return -1
	}
	n, err := binaryRevision(helperBinary())
	if err != nil {
		return -1
	}
	return n
}

// handoverTable holds the rules that keep the owner's web traffic blocked while the
// helper is replaced. The old helper deletes its redirect when it stops, and the new
// one restores it when it starts; in between, without this table, traffic would go out
// unfiltered. Helpers stopping (any version) leave it in place; Protect Off, teardown
// and uninstall remove it.
//
// It clears itself: the blocked accounts are set elements that expire after
// handoverTTL unless the installer re-arms them, so an installer that is killed, or a
// new helper that never comes up, cannot leave the computer offline for good. To clear
// it at once: sudo nft delete table inet denyout_handover
const handoverTable = "denyout_handover"

// handoverTTL bounds the block after the installer stops re-arming it;
// handoverRearm is how often a running installer re-arms it.
const (
	handoverTTL   = 30 * time.Second
	handoverRearm = 5 * time.Second
)

func renderHandoverGuard(uids []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", handoverTable, handoverTable)
	fmt.Fprintf(&b, "table inet %s {\n  set owners {\n    type uid; flags timeout;\n    elements = { ", handoverTable)
	for i, uid := range uids {
		if i > 0 {
			b.WriteString(", ")
		}
		fmt.Fprintf(&b, "%d timeout %ds", uid, int(handoverTTL/time.Second))
	}
	b.WriteString(" }\n  }\n  chain output {\n    type filter hook output priority 0; policy accept;\n")
	// Redirected traffic already goes to 127.0.0.1 / ::1 at this point.
	b.WriteString("    meta skuid @owners tcp dport { 80, 443 } ip daddr != 127.0.0.0/8 reject with tcp reset\n")
	b.WriteString("    meta skuid @owners tcp dport { 80, 443 } ip6 daddr != ::1 reject with tcp reset\n")
	b.WriteString("    meta skuid @owners udp dport 443 drop\n  }\n}\n")
	return b.String()
}

// protectRulesActive reports whether the helper's redirect is in place now.
func protectRulesActive() bool {
	_, err := privexec.Output("nft", "list", "table", "inet", "denyout")
	return err == nil
}

// installHandoverGuard blocks the owners' web traffic for handoverTTL. Loading it
// again re-arms it (one atomic nft transaction, so no gap).
func installHandoverGuard(uids []int) error {
	dir, err := os.MkdirTemp("", "denyout-nft-*")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	path := filepath.Join(dir, "handover.nft")
	if err := os.WriteFile(path, []byte(renderHandoverGuard(uids)), 0o600); err != nil {
		return err
	}
	if out, err := privexec.Output("nft", "-f", path); err != nil {
		return fmt.Errorf("nft handover guard: %w: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// holdHandoverGuard installs the guard and re-arms it until stop is called. stop
// does not remove it: the guard then expires within handoverTTL unless removed.
func holdHandoverGuard(uids []int) (stop func(), err error) {
	if err := installHandoverGuard(uids); err != nil {
		return nil, err
	}
	quit, done := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(done)
		t := time.NewTicker(handoverRearm)
		defer t.Stop()
		for {
			select {
			case <-quit:
				return
			case <-t.C:
				_ = installHandoverGuard(uids)
			}
		}
	}()
	return func() { close(quit); <-done }, nil
}

func removeHandoverGuard() { privexec.Best("nft", "delete", "table", "inet", handoverTable) }

// installLockPath serialises root installers: one hand-over at a time.
const installLockPath = "/run/denyout-hostguard.install.lock"

// lockInstall takes the installer lock, waiting up to timeout for another installer.
// The kernel drops it if this process dies.
func lockInstall(timeout time.Duration) (unlock func(), err error) {
	f, err := os.OpenFile(installLockPath, os.O_CREATE|os.O_RDWR, 0o600)
	if err != nil {
		return nil, err
	}
	deadline := time.Now().Add(timeout)
	for {
		err = syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		if err == nil {
			return func() { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN); _ = f.Close() }, nil
		}
		if !errors.Is(err, syscall.EWOULDBLOCK) || time.Now().After(deadline) {
			_ = f.Close()
			return nil, fmt.Errorf("another helper installation is running: %w", err)
		}
		time.Sleep(200 * time.Millisecond)
	}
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
