//go:build linux

package hostguard

import (
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/proxy"
)

func needCertutil(t *testing.T) string {
	t.Helper()
	p, err := exec.LookPath("certutil")
	if err != nil {
		t.Skip("certutil not installed (libnss3-tools)")
	}
	return p
}

func newTestCA(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	if _, err := proxy.LoadOrCreatePersistentCA(dir); err != nil {
		t.Fatal(err)
	}
	return filepath.Join(dir, "ca.crt")
}

func newNSSDB(t *testing.T, dir string, args ...string) nssDB {
	t.Helper()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if len(args) == 0 {
		args = []string{"--empty-password"}
	}
	cmd := exec.Command(needCertutil(t), append([]string{"-N", "-d", "sql:" + dir}, args...)...)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("certutil -N: %v %s", err, out)
	}
	return nssDB{dir: dir}
}

func addCert(t *testing.T, db nssDB, name, cert string) {
	t.Helper()
	if _, err := runCertutil(needCertutil(t), db, "-A", "-t", "C,,", "-n", name, "-i", cert); err != nil {
		t.Fatal(err)
	}
}

// wantCA fails unless db holds exactly one DenyOut certificate and it is cert.
func wantCA(t *testing.T, db nssDB, cert string) {
	t.Helper()
	certutil := needCertutil(t)
	own, err := ownNSSEntries(certutil, db)
	if err != nil || len(own) != 1 {
		t.Fatalf("%s: DenyOut entries %v, err %v", db.dir, own, err)
	}
	got, err := runCertutil(certutil, db, "-L", "-n", own[0].nickname, "-a")
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile(cert)
	if err != nil {
		t.Fatal(err)
	}
	if strings.ReplaceAll(string(got), "\r", "") != string(want) {
		t.Fatalf("%s holds a different certificate", db.dir)
	}
}

func wantNoCA(t *testing.T, db nssDB) {
	t.Helper()
	own, err := ownNSSEntries(needCertutil(t), db)
	if err != nil || len(own) != 0 {
		t.Fatalf("%s: DenyOut entries left %v, err %v", db.dir, own, err)
	}
}

// browserLayouts are the places real packages keep their database.
var browserLayouts = []string{
	".pki/nssdb",
	".local/share/pki/nssdb",
	".mozilla/firefox/aaaa.default-release",
	".config/mozilla/firefox/bbbb.default",
	"snap/firefox/common/.mozilla/firefox/cccc.default",
	"snap/firefox/common/.mozilla/firefox/dddd.second profile",
	"snap/chromium/3000/.local/share/pki/nssdb",
	"snap/chromium/2999/.pki/nssdb",
	".var/app/org.mozilla.firefox/.mozilla/firefox/eeee.default-release",
	".var/app/org.chromium.Chromium/data/pki/nssdb",
	".var/app/com.google.Chrome/.pki/nssdb",
}

func browserHome(t *testing.T) (home string, dbs []nssDB) {
	t.Helper()
	// Glob characters in the home path must not matter.
	home = filepath.Join(t.TempDir(), "ho[me]")
	t.Setenv("HOME", home)
	t.Setenv("SUDO_UID", "")
	t.Setenv("PKEXEC_UID", "")
	for _, rel := range browserLayouts {
		dbs = append(dbs, newNSSDB(t, filepath.Join(home, rel)))
	}
	if err := os.Symlink("3000", filepath.Join(home, "snap/chromium/current")); err != nil {
		t.Fatal(err)
	}
	// A directory beside the profiles that is not one.
	if err := os.MkdirAll(filepath.Join(home, ".mozilla/firefox/Crash Reports"), 0o700); err != nil {
		t.Fatal(err)
	}
	return home, dbs
}

func TestBrowserTrustEveryStore(t *testing.T) {
	home, dbs := browserHome(t)
	if n := len(findNSSDBs(home)); n != len(dbs) {
		t.Fatalf("found %d databases, want %d", n, len(dbs))
	}
	ca := newTestCA(t)
	updated, err := TrustCAForUserBrowsers(ca)
	if err != nil {
		t.Fatal(err)
	}
	slices.Sort(updated)
	if !slices.Equal(updated, []string{browserChromium, browserFirefox}) {
		t.Fatalf("updated=%v", updated)
	}
	for _, db := range dbs {
		wantCA(t, db, ca)
	}
	if _, err := os.Stat(filepath.Join(home, ".mozilla/firefox/Crash Reports/cert9.db")); err == nil {
		t.Fatal("created a database in a directory that had none")
	}

	// Nothing to do the second time, and nothing is written.
	stamp := time.Now().Add(-time.Hour)
	for _, db := range dbs {
		if err := os.Chtimes(filepath.Join(db.dir, "cert9.db"), stamp, stamp); err != nil {
			t.Fatal(err)
		}
	}
	if updated, err = TrustCAForUserBrowsers(ca); err != nil || len(updated) != 0 {
		t.Fatalf("second run: updated=%v err=%v", updated, err)
	}
	for _, db := range dbs {
		fi, err := os.Stat(filepath.Join(db.dir, "cert9.db"))
		if err != nil || fi.ModTime().Sub(stamp).Abs() > time.Second {
			t.Fatalf("%s was rewritten", db.dir)
		}
	}

	// A profile created while protection is on.
	later := newNSSDB(t, filepath.Join(home, "snap/firefox/common/.mozilla/firefox/ffff.new"))
	if updated, err = TrustCAForUserBrowsers(ca); err != nil || !slices.Equal(updated, []string{browserFirefox}) {
		t.Fatalf("new profile: updated=%v err=%v", updated, err)
	}
	wantCA(t, later, ca)

	if err := UntrustCAForUserBrowsers(); err != nil {
		t.Fatal(err)
	}
	for _, db := range append(dbs, later) {
		wantNoCA(t, db)
	}
}

func TestBrowserTrustReplacesAndRemovesOldCAs(t *testing.T) {
	_, dbs := browserHome(t)
	db := dbs[4] // snap Firefox
	old1, old2, current := newTestCA(t), newTestCA(t), newTestCA(t)
	addCert(t, db, DesktopCANickname, old1)
	addCert(t, db, DesktopCANickname, old2)
	addCert(t, dbs[0], DesktopCANickname+" - DenyOut", old1) // name Firefox gives a manual import
	// Someone else's certificate with a similar name stays. It needs its own subject,
	// because NSS gives one name to certificates that share one.
	sess, err := proxy.NewSessionCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	addCert(t, dbs[1], "DenyOutX corporate root", sess.CertFile())

	if _, err := TrustCAForUserBrowsers(current); err != nil {
		t.Fatal(err)
	}
	wantCA(t, db, current)
	wantCA(t, dbs[0], current)

	addCert(t, db, DesktopCANickname, old1)
	if err := UntrustCAForUserBrowsers(); err != nil {
		t.Fatal(err)
	}
	for _, d := range dbs {
		wantNoCA(t, d)
	}
	out, err := runCertutil(needCertutil(t), dbs[1], "-L")
	if err != nil || !strings.Contains(string(out), "DenyOutX corporate root") {
		t.Fatalf("unrelated certificate was removed: %s %v", out, err)
	}
}

// A profile with a primary password fails without hanging and does not stop the rest.
func TestBrowserTrustPasswordProtectedProfile(t *testing.T) {
	home, dbs := browserHome(t)
	pw := filepath.Join(t.TempDir(), "pw")
	if err := os.WriteFile(pw, []byte("Secret-passw0rd\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	locked := newNSSDB(t, filepath.Join(home, ".mozilla/firefox/gggg.locked"), "-f", pw)
	ca := newTestCA(t)
	start := time.Now()
	_, err := TrustCAForUserBrowsers(ca)
	if time.Since(start) > certutilTimeout {
		t.Fatalf("waited for a password: %v", err)
	}
	t.Logf("locked profile: %v", err)
	if err != nil && !strings.Contains(err.Error(), locked.dir) {
		t.Fatal(err)
	}
	if err == nil {
		wantCA(t, locked, ca)
	}
	for _, db := range dbs {
		wantCA(t, db, ca)
	}
}

func TestBrowserTrustWithoutCertutil(t *testing.T) {
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SUDO_UID", "")
	t.Setenv("PKEXEC_UID", "")
	ca := newTestCA(t)
	t.Setenv("PATH", t.TempDir())
	if _, err := TrustCAForUserBrowsers(ca); !errors.Is(err, ErrNoCertutil) {
		t.Fatalf("trust: %v", err)
	}
	if err := UntrustCAForUserBrowsers(); err != nil {
		t.Fatalf("untrust with no databases: %v", err)
	}
	dir := filepath.Join(home, ".pki/nssdb")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "cert9.db"), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := UntrustCAForUserBrowsers(); !errors.Is(err, ErrNoCertutil) {
		t.Fatalf("untrust with a database: %v", err)
	}
}

// Root never writes into another user's home.
func TestBrowserTrustRefusedAsRoot(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("needs root")
	}
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("SUDO_UID", "")
	t.Setenv("PKEXEC_UID", "")
	if err := os.Chown(home, 12345, 12345); err != nil {
		t.Skip(err)
	}
	if uid := invokingUser(); uid != 12345 {
		t.Fatalf("invoking user %d", uid)
	}
	if _, err := TrustCAForUserBrowsers(newTestCA(t)); err == nil {
		t.Fatal("root wrote into a user's home")
	}
	if _, err := os.Stat(filepath.Join(home, ".pki")); err == nil {
		t.Fatal("created .pki as root")
	}
	t.Setenv("SUDO_UID", "23456")
	if uid := invokingUser(); uid != 23456 {
		t.Fatalf("sudo caller %d", uid)
	}
}
