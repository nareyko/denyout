//go:build linux

package hostguard

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func handleCapsReplyForTest() (string, error) { return handleCaps(Request{}, Spec{}) }

func TestHandoverGuardRules(t *testing.T) {
	r := renderHandoverGuard([]int{1000, 1001})
	for _, want := range []string{
		"add table inet denyout_handover\ndelete table inet denyout_handover\n",
		"type uid; flags timeout;",
		"elements = { 1000 timeout 30s, 1001 timeout 30s }",
		"type filter hook output priority 0; policy accept;",
		"meta skuid @owners tcp dport { 80, 443 } ip daddr != 127.0.0.0/8 reject with tcp reset",
		"meta skuid @owners tcp dport { 80, 443 } ip6 daddr != ::1 reject with tcp reset",
		"meta skuid @owners udp dport 443 drop",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	// Never the helper's own tables: helpers delete those when they stop.
	if strings.Contains(r, "table inet denyout\n") || strings.Contains(r, "table ip denyout") {
		t.Fatal(r)
	}
}

// A refused or dismissed prompt is "cancelled"; a command that ran and failed is not.
func TestRunElevateTellsRefusalFromFailure(t *testing.T) {
	dir := t.TempDir()
	fake := func(name, script string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script+"\n"), 0o755); err != nil {
			t.Fatal(err)
		}
		return p
	}
	cases := []struct {
		name, prog, script string
		refused            bool
	}{
		{"pkexec dismissed", "pkexec", "exit 126", true},
		{"pkexec not authorised", "pkexec", "echo 'Error executing command as another user: Not authorized' >&2; exit 127", true},
		{"pkexec no such program", "pkexec", "echo 'Cannot run program /x: No such file or directory' >&2; exit 127", false},
		{"install failed under pkexec", "pkexec", "echo 'denyout-cli hostctl helper-install: boom' >&2; exit 1", false},
		{"sudo needs a password", "sudo", "echo 'sudo: a password is required' >&2; exit 1", true},
		{"not in sudoers", "sudo", "echo 'owner is not in the sudoers file.' >&2; exit 1", true},
		{"install failed under sudo", "sudo", "echo 'denyout-cli hostctl helper-install: boom' >&2; exit 1", false},
	}
	for _, c := range cases {
		sub := filepath.Join(dir, strings.ReplaceAll(c.name, " ", "_"))
		if err := os.Mkdir(sub, 0o755); err != nil {
			t.Fatal(err)
		}
		dir = sub
		err := runElevate(exec.Command(fake(c.prog, c.script)), "linux")
		if !errors.Is(err, ErrNeedsAdmin) {
			t.Errorf("%s: existing callers rely on ErrNeedsAdmin: %v", c.name, err)
		}
		if errors.Is(err, ErrElevationRefused) != c.refused {
			t.Errorf("%s: refused=%v: %v", c.name, errors.Is(err, ErrElevationRefused), err)
		}
	}
}
