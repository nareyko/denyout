//go:build linux

package hostguard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestPolkitPolicyMatchesContrib(t *testing.T) {
	b, err := os.ReadFile("../../contrib/polkit/com.denyout.hostctl.policy")
	if err != nil {
		t.Fatal(err)
	}
	if string(b) != polkitPolicy {
		t.Fatal("polkitPolicy and contrib/polkit/com.denyout.hostctl.policy differ")
	}
}

func TestInstallPolkitActionUsesBuiltInPolicyOnly(t *testing.T) {
	old := polkitActionPath
	polkitActionPath = filepath.Join(t.TempDir(), "actions", "com.denyout.hostctl.policy")
	t.Cleanup(func() { polkitActionPath = old })

	// Files with the same name in the working directory and beside the binary are not used.
	other := []byte("<policyconfig>other</policyconfig>\n")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	beside := filepath.Join(filepath.Dir(exe), "com.denyout.hostctl.policy")
	t.Chdir(t.TempDir())
	if err := os.MkdirAll("contrib/polkit", 0o755); err != nil {
		t.Fatal(err)
	}
	for _, p := range []string{"contrib/polkit/com.denyout.hostctl.policy", beside} {
		if err := os.WriteFile(p, other, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	t.Cleanup(func() { _ = os.Remove(beside) })

	check := func(when string) {
		t.Helper()
		if err := installPolkitAction(); err != nil {
			t.Fatalf("%s: %v", when, err)
		}
		got, err := os.ReadFile(polkitActionPath)
		if err != nil || string(got) != polkitPolicy {
			t.Fatalf("%s: installed policy is not the built-in one: %v\n%s", when, err, got)
		}
	}
	check("fresh install")
	if err := os.WriteFile(polkitActionPath, other, 0o644); err != nil {
		t.Fatal(err)
	}
	check("existing different file")
}
