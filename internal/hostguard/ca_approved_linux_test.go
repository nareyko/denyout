//go:build linux

package hostguard

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"testing"

	"github.com/nareyko/denyout/internal/proxy"
)

func useTempApprovedDir(t *testing.T) {
	t.Helper()
	old := approvedCADir
	approvedCADir = t.TempDir()
	t.Cleanup(func() { approvedCADir = old })
}

func newDesktopCA(t *testing.T) (dir, certPath, sum string) {
	t.Helper()
	dir = t.TempDir()
	ca, err := proxy.LoadOrCreatePersistentCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	_, sum, err = readCACert(ca.CertFile(), os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	return dir, ca.CertFile(), sum
}

func TestApprovedCAIsACopyMatchedByFingerprint(t *testing.T) {
	useTempApprovedDir(t)
	if _, err := approvedCAPath(""); !errors.Is(err, errCANotApproved) {
		t.Fatalf("nothing approved yet: %v", err)
	}
	dir, cert, sum := newDesktopCA(t)
	_, _, otherSum := newDesktopCA(t)
	pinned, err := approveCA(cert, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	want, _ := os.ReadFile(pinned)
	for _, p := range []string{pinned, approvedCAKey()} {
		fi, err := os.Stat(p)
		if err != nil || fi.Mode().Perm() != 0o600 {
			t.Fatalf("%s: %v", p, err)
		}
	}
	for _, s := range []string{sum, ""} {
		if got, err := approvedCAPath(s); err != nil || got != pinned {
			t.Fatalf("sum %q: %q %v", s, got, err)
		}
	}
	if _, err := approvedCAPath(otherSum); !errors.Is(err, errCANotApproved) {
		t.Fatalf("another CA accepted: %v", err)
	}
	// Later changes to the user's files do not reach the approved copy.
	if err := os.RemoveAll(dir); err != nil {
		t.Fatal(err)
	}
	if got, _ := os.ReadFile(pinned); !bytes.Equal(got, want) {
		t.Fatal("approved copy changed")
	}
	if _, err := mitmConfigFromApprovedCA(); err != nil {
		t.Fatalf("mitm from the approved copy: %v", err)
	}
	forgetApprovedCA()
	if _, err := approvedCAPath(sum); err == nil {
		t.Fatal("approval survived forget")
	}
}

func TestApproveCASkipsUnusableKey(t *testing.T) {
	useTempApprovedDir(t)
	dir, cert, _ := newDesktopCA(t)
	if _, err := approveCA(cert, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	otherDir, _, _ := newDesktopCA(t)
	key := filepath.Join(dir, "ca.key")
	for name, replace := range map[string]func() error{
		"link": func() error { return os.Symlink(filepath.Join(otherDir, "ca.key"), key) },
		"mismatched": func() error {
			b, _ := os.ReadFile(filepath.Join(otherDir, "ca.key"))
			return os.WriteFile(key, b, 0o600)
		},
		"missing": func() error { return nil },
	} {
		_ = os.Remove(key)
		if err := replace(); err != nil {
			t.Fatal(err)
		}
		if _, err := approveCA(cert, os.Getuid()); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, err := os.Lstat(approvedCAKey()); !os.IsNotExist(err) {
			t.Fatalf("%s key was stored", name)
		}
		if _, err := mitmConfigFromApprovedCA(); err == nil {
			t.Fatalf("%s: mitm config without a key", name)
		}
	}
	_ = os.Remove(key)
	if _, err := approveCA(cert, os.Getuid()); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(key); !os.IsNotExist(err) {
		t.Fatal("a file was created in the user's directory")
	}
}

func TestHelperReplyRequiresCurrentHelper(t *testing.T) {
	if err := checkHelperReply("apply", replyApply); err != nil {
		t.Fatal(err)
	}
	if err := checkHelperReply("apply", replyQuic1); !errors.Is(err, ErrHelperUnavailable) {
		t.Fatalf("outdated helper: %v", err)
	}
	if err := checkHelperReply("remove", replyQuic1); err != nil {
		t.Fatal(err)
	}
	if err := checkHelperReply("apply", "ERR nope"); err == nil {
		t.Fatal("error reply accepted")
	}
}

// Re-applying rules inside the helper (TUN start/stop) must not touch the trust store.
func TestSuppressT0ReappliesRulesOnly(t *testing.T) {
	fr, ft := withFakes(t)
	lastApplyMu.Lock()
	oldSpec, oldOK, oldSup := lastApplySpec, lastApplyOK, tunSuppressed
	lastApplySpec, lastApplyOK = Spec{ProxyPort: 18443, UID: 1000}, true
	lastApplyMu.Unlock()
	t.Cleanup(func() {
		lastApplyMu.Lock()
		lastApplySpec, lastApplyOK, tunSuppressed = oldSpec, oldOK, oldSup
		lastApplyMu.Unlock()
	})
	suppressT0ForTUN(true)
	suppressT0ForTUN(false)
	if len(ft.Calls) != 0 || len(fr.Calls) != 2 {
		t.Fatalf("trust=%v redirect=%v", ft.Calls, fr.Calls)
	}
}
