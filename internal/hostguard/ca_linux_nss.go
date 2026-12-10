//go:build linux

package hostguard

import (
	"bytes"
	"context"
	"encoding/pem"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// Browsers do not use the system trust store: Chrome, Chromium, Electron and Firefox
// each read an NSS database in the user's home, and snap and Flatpak packages keep
// their own. Everything here works inside directories the desktop user can write, so
// it runs with that user's rights only, never as root (see delegateBrowserUntrust).

// nssStore is one place browsers keep trusted certificates. A "*" in the pattern
// matches any one directory (a Firefox profile, a snap revision).
type nssStore struct {
	browser string
	pattern string // relative to the home directory
}

const (
	browserFirefox  = "Firefox"
	browserChromium = "Chrome/Chromium"
)

var nssStores = []nssStore{
	{browserChromium, ".pki/nssdb"},
	{browserChromium, ".local/share/pki/nssdb"},
	{browserChromium, "snap/chromium/*/.pki/nssdb"},
	{browserChromium, "snap/chromium/*/.local/share/pki/nssdb"},
	{browserChromium, ".var/app/*/.pki/nssdb"},
	{browserChromium, ".var/app/*/data/pki/nssdb"},
	{browserFirefox, ".mozilla/firefox/*"},
	{browserFirefox, ".config/mozilla/firefox/*"},
	{browserFirefox, "snap/firefox/common/.mozilla/firefox/*"},
	{browserFirefox, "snap/firefox/common/.config/mozilla/firefox/*"},
	{browserFirefox, ".var/app/org.mozilla.firefox/.mozilla/firefox/*"},
	{browserFirefox, ".var/app/org.mozilla.firefox/config/mozilla/firefox/*"},
}

type nssDB struct {
	browser string
	dir     string
}

// findNSSDBs returns the databases that exist under home, each once (snap's "current"
// is a link to one of the revision directories).
func findNSSDBs(home string) []nssDB {
	var out []nssDB
	seen := map[string]bool{}
	for _, s := range nssStores {
		for _, dir := range expandDirs(home, strings.Split(s.pattern, "/")) {
			if _, err := os.Stat(filepath.Join(dir, "cert9.db")); err != nil {
				continue
			}
			real, err := filepath.EvalSymlinks(dir)
			if err != nil || seen[real] {
				continue
			}
			seen[real] = true
			out = append(out, nssDB{s.browser, real})
		}
	}
	return out
}

// expandDirs resolves "*" segments by listing directories, so that characters in the
// home path are never read as a glob pattern.
func expandDirs(base string, parts []string) []string {
	if len(parts) == 0 {
		return []string{base}
	}
	if parts[0] != "*" {
		return expandDirs(filepath.Join(base, parts[0]), parts[1:])
	}
	entries, err := os.ReadDir(base)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		out = append(out, expandDirs(filepath.Join(base, e.Name()), parts[1:])...)
	}
	return out
}

// certutilTimeout bounds one certutil call (a browser may hold the database locked).
const certutilTimeout = 15 * time.Second

func runCertutil(certutil string, db nssDB, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), certutilTimeout)
	defer cancel()
	// An empty password file and no controlling terminal: a profile protected by a
	// primary password fails instead of waiting for someone to type it.
	cmd := exec.CommandContext(ctx, certutil, append([]string{"-d", "sql:" + db.dir, "-f", os.DevNull}, args...)...)
	cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	var stdout, stderr bytes.Buffer
	cmd.Stdout, cmd.Stderr = &stdout, &stderr
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("certutil %s: %w (%s)", args[0], err, strings.TrimSpace(stderr.String()))
	}
	return stdout.Bytes(), nil
}

type nssEntry struct{ nickname, trust string }

// ownNSSEntries lists the DenyOut certificates in db, current and earlier ones. NSS
// shows several certificates with one name as several lines, or adds a suffix.
func ownNSSEntries(certutil string, db nssDB) ([]nssEntry, error) {
	out, err := runCertutil(certutil, db, "-L")
	if err != nil {
		return nil, err
	}
	var own []nssEntry
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimRight(line, " \t\r")
		i := strings.LastIndexAny(line, " \t")
		if i < 0 || strings.Count(line[i+1:], ",") != 2 {
			continue
		}
		name := strings.TrimSpace(line[:i])
		if name == DesktopCANickname || strings.HasPrefix(name, DesktopCANickname+" ") {
			own = append(own, nssEntry{name, line[i+1:]})
		}
	}
	return own, nil
}

// maxOwnEntries bounds the removal loop: one certificate is deleted per pass.
const maxOwnEntries = 64

func removeOwnNSSEntries(certutil string, db nssDB) error {
	for range maxOwnEntries {
		own, err := ownNSSEntries(certutil, db)
		if err != nil || len(own) == 0 {
			return err
		}
		if _, err := runCertutil(certutil, db, "-D", "-n", own[0].nickname); err != nil {
			return err
		}
	}
	return fmt.Errorf("too many %s certificates", DesktopCANickname)
}

// trustInNSS makes certPath the only DenyOut certificate in db. It writes nothing when
// that is already so, because it is called repeatedly while browsers are running.
func trustInNSS(certutil string, db nssDB, certPath string, der []byte) (changed bool, err error) {
	own, err := ownNSSEntries(certutil, db)
	if err != nil {
		return false, err
	}
	if len(own) == 1 && strings.HasPrefix(own[0].trust, "C") {
		out, err := runCertutil(certutil, db, "-L", "-n", own[0].nickname, "-a")
		if blk, _ := pem.Decode(out); err == nil && blk != nil && bytes.Equal(blk.Bytes, der) {
			return false, nil
		}
	}
	if err := removeOwnNSSEntries(certutil, db); err != nil {
		return false, err
	}
	if _, err := runCertutil(certutil, db, "-A", "-t", "C,,", "-n", DesktopCANickname, "-i", certPath); err != nil {
		return false, err
	}
	return true, nil
}

// TrustCAForUserBrowsers adds the DenyOut CA to every browser certificate database of
// the current user, replacing earlier DenyOut certificates. It is cheap when nothing
// needs to change, so the desktop calls it again to catch new browsers and profiles.
// updated names the browsers whose database was changed.
func TrustCAForUserBrowsers(certPath string) (updated []string, err error) {
	if certPath == "" {
		return nil, fmt.Errorf("empty CA path")
	}
	data, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}
	blk, _ := pem.Decode(data)
	if blk == nil {
		return nil, fmt.Errorf("%s is not a PEM certificate", certPath)
	}
	if invokingUser() != 0 {
		return nil, fmt.Errorf("browser trust must be set up by the desktop user, not root")
	}
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		return nil, ErrNoCertutil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return nil, err
	}
	var errs []error
	// Chrome and Electron apps share ~/.pki/nssdb; create it so that one installed
	// later finds the certificate there.
	if err := ensureNSSDB(certutil, filepath.Join(home, ".pki", "nssdb")); err != nil {
		errs = append(errs, err)
	}
	for _, db := range findNSSDBs(home) {
		changed, err := trustInNSS(certutil, db, certPath, blk.Bytes)
		if err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", db.dir, err))
		}
		if changed && !slices.Contains(updated, db.browser) {
			updated = append(updated, db.browser)
		}
	}
	return updated, errors.Join(errs...)
}

func ensureNSSDB(certutil, dir string) error {
	if _, err := os.Stat(filepath.Join(dir, "cert9.db")); err == nil {
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), certutilTimeout)
	defer cancel()
	if out, err := exec.CommandContext(ctx, certutil, "-N", "-d", "sql:"+dir, "--empty-password").CombinedOutput(); err != nil {
		return fmt.Errorf("create %s: %w (%s)", dir, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// UntrustCAForUserBrowsers removes every DenyOut certificate from the current user's
// browser databases. Run through sudo, it does so as the user who called sudo.
func UntrustCAForUserBrowsers() error {
	if uid := invokingUser(); uid != 0 {
		return delegateBrowserUntrust(uid)
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return err
	}
	dbs := findNSSDBs(home)
	if len(dbs) == 0 {
		return nil
	}
	certutil, err := exec.LookPath("certutil")
	if err != nil {
		return ErrNoCertutil
	}
	var errs []error
	for _, db := range dbs {
		if err := removeOwnNSSEntries(certutil, db); err != nil {
			errs = append(errs, fmt.Errorf("%s: %w", db.dir, err))
		}
	}
	return errors.Join(errs...)
}

// invokingUser returns the desktop user a root process is acting for: the caller of
// sudo or pkexec, else the owner of HOME. It is 0 when not running as root, or when
// root is working in its own home.
func invokingUser() int {
	if os.Geteuid() != 0 {
		return 0
	}
	for _, key := range []string{"SUDO_UID", "PKEXEC_UID"} {
		if uid, err := strconv.Atoi(os.Getenv(key)); err == nil && uid > 0 {
			return uid
		}
	}
	if home, err := os.UserHomeDir(); err == nil {
		if fi, err := os.Stat(home); err == nil {
			if st, ok := fi.Sys().(*syscall.Stat_t); ok {
				return int(st.Uid)
			}
		}
	}
	return 0
}

// delegateBrowserUntrust runs the removal again as uid.
func delegateBrowserUntrust(uid int) error {
	u, err := user.LookupId(strconv.Itoa(uid))
	if err != nil {
		return err
	}
	gid, err := strconv.Atoi(u.Gid)
	if err != nil {
		return err
	}
	self, err := SelfExe()
	if err != nil {
		return err
	}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Minute)
	defer cancel()
	cmd := exec.CommandContext(ctx, self, "hostctl", "browser-untrust")
	cmd.Dir = "/"
	cmd.Env = []string{"HOME=" + u.HomeDir, "USER=" + u.Username, "PATH=/usr/sbin:/usr/bin:/sbin:/bin"}
	// No supplementary groups: root's must not carry over.
	cmd.SysProcAttr = &syscall.SysProcAttr{Credential: &syscall.Credential{Uid: uint32(uid), Gid: uint32(gid)}}
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("browser trust removal as %s: %w (%s)", u.Username, err, strings.TrimSpace(string(out)))
	}
	return nil
}

// RunningBrowsers returns those of the named browsers that the current user has open.
// An open browser may keep rejecting sites until it is restarted.
func RunningBrowsers(names []string) []string {
	procs := map[string]string{
		"firefox": browserFirefox, "firefox-bin": browserFirefox,
		"chrome": browserChromium, "chromium": browserChromium, "chromium-browse": browserChromium,
	}
	entries, err := os.ReadDir("/proc")
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if _, err := strconv.Atoi(e.Name()); err != nil {
			continue
		}
		fi, err := e.Info()
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != os.Getuid() {
			continue
		}
		comm, err := os.ReadFile(filepath.Join("/proc", e.Name(), "comm"))
		if err != nil {
			continue
		}
		b := procs[strings.TrimSpace(string(comm))]
		if b != "" && slices.Contains(names, b) && !slices.Contains(out, b) {
			out = append(out, b)
		}
	}
	return out
}
