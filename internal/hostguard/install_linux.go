//go:build linux

package hostguard

import (
	"context"
	"fmt"
	"io"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"strconv"
	"strings"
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
// unfiltered. The helper's own tables are not touched, so helpers of any version leave
// it in place.
const handoverTable = "denyout_handover"

func renderHandoverGuard(uids []int) string {
	var b strings.Builder
	fmt.Fprintf(&b, "add table inet %s\ndelete table inet %s\n", handoverTable, handoverTable)
	fmt.Fprintf(&b, "table inet %s {\n  chain output {\n    type filter hook output priority 0; policy accept;\n", handoverTable)
	for _, uid := range uids {
		// Redirected traffic already goes to 127.0.0.1 / ::1 at this point.
		fmt.Fprintf(&b, "    meta skuid %d tcp dport { 80, 443 } ip daddr != 127.0.0.0/8 reject with tcp reset\n", uid)
		fmt.Fprintf(&b, "    meta skuid %d tcp dport { 80, 443 } ip6 daddr != ::1 reject with tcp reset\n", uid)
		fmt.Fprintf(&b, "    meta skuid %d udp dport 443 drop\n", uid)
	}
	b.WriteString("  }\n}\n")
	return b.String()
}

// protectRulesActive reports whether the helper's redirect is in place now.
func protectRulesActive() bool {
	_, err := privexec.Output("nft", "list", "table", "inet", "denyout")
	return err == nil
}

// installHandoverGuard blocks the owners' web traffic until removeHandoverGuard.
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

func removeHandoverGuard() { privexec.Best("nft", "delete", "table", "inet", handoverTable) }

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
