//go:build linux

package privexec

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// The table is the whole of what root may run: absolute paths and the right packages.
func TestNSSToolsTable(t *testing.T) {
	want := map[string]string{
		"/usr/bin/apt-get": "libnss3-tools",
		"/usr/bin/dnf":     "nss-tools",
		"/usr/bin/pacman":  "nss",
		"/usr/bin/zypper":  "mozilla-nss-tools",
	}
	if len(nssToolsManagers) != len(want) {
		t.Fatalf("%d managers", len(nssToolsManagers))
	}
	for _, m := range nssToolsManagers {
		if want[m.manager] != m.pkg {
			t.Errorf("%s installs %q", m.manager, m.pkg)
		}
	}
}

// fakeManager replaces the table with one script that logs its arguments.
func fakeManager(t *testing.T, body string, refresh []string) (calls func() []string) {
	t.Helper()
	dir := t.TempDir()
	log := filepath.Join(dir, "log")
	bin := filepath.Join(dir, "mgr")
	script := "#!/bin/sh\necho \"$*\" >>" + log + "\n" + body + "\n"
	if err := os.WriteFile(bin, []byte(script), 0o755); err != nil {
		t.Fatal(err)
	}
	old, oldTimeout := nssToolsManagers, installTimeout
	t.Cleanup(func() { nssToolsManagers, installTimeout = old, oldTimeout })
	nssToolsManagers = []nssTools{{filepath.Join(dir, "absent"), "no", nil, nil}, {bin, "the-package", []string{"install", "-y"}, refresh}}
	return func() []string {
		b, _ := os.ReadFile(log)
		return strings.Split(strings.TrimSpace(string(b)), "\n")
	}
}

func TestInstallNSSTools(t *testing.T) {
	calls := fakeManager(t, "exit 0", []string{"update"})
	if pkg, ok := NSSToolsPackage(); !ok || pkg != "the-package" {
		t.Fatal(pkg, ok)
	}
	if err := InstallNSSTools(); err != nil {
		t.Fatal(err)
	}
	if got := calls(); len(got) != 1 || got[0] != "install -y the-package" {
		t.Fatalf("%q", got)
	}
}

func TestInstallNSSToolsRefreshesOnceThenFails(t *testing.T) {
	calls := fakeManager(t, `[ "$1" = update ] && exit 0; echo "Unable to locate package"; exit 100`, []string{"update"})
	err := InstallNSSTools()
	if err == nil || !strings.Contains(err.Error(), "Unable to locate package") {
		t.Fatal(err)
	}
	if got := strings.Join(calls(), "|"); got != "install -y the-package|update|install -y the-package" {
		t.Fatal(got)
	}
}

func TestInstallNSSToolsHungManager(t *testing.T) {
	fakeManager(t, "exec sleep 60", nil)
	installTimeout = 200 * time.Millisecond
	start := time.Now()
	if err := InstallNSSTools(); err == nil {
		t.Fatal("no error")
	}
	if time.Since(start) > 20*time.Second {
		t.Fatal("did not give up")
	}
}
