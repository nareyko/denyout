//go:build linux

package hostguard

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"os/user"
	"path/filepath"
	"strconv"

	"github.com/nareyko/denyout/internal/privexec"
	"github.com/nareyko/denyout/internal/proxy"
)

// managedDir holds everything the desktop user must not be able to change.
var managedDir = helperStateDir

// managedLogDir is where the proxy writes its audit log.
var managedLogDir = filepath.Dir(ManagedAuditLog)

func policyPath() string    { return filepath.Join(managedDir, "policy.json") }
func managedCADir() string  { return filepath.Join(managedDir, "ca") }
func managedCACert() string { return filepath.Join(managedDir, "ca.crt") }
func managedCAKey() string  { return filepath.Join(managedCADir(), "ca.key") }
func proxyHomeDir() string  { return filepath.Join(managedDir, "proxy") }
func managedAuditPath() string {
	return filepath.Join(managedLogDir, filepath.Base(ManagedAuditLog))
}

// loadPolicy returns the stored policy, or the default one when there is none. An
// unreadable file yields the strict agent profile rather than a looser default.
func loadPolicy() Policy {
	b, err := os.ReadFile(policyPath())
	if errors.Is(err, fs.ErrNotExist) {
		return DefaultPolicy()
	}
	var p Policy
	if err != nil || json.Unmarshal(b, &p) != nil || (p.Profile != profileBrowse && p.Profile != profileAgent) {
		fmt.Fprintf(os.Stderr, "denyout helper: %s is unreadable; using the strict profile\n", policyPath())
		return Policy{Profile: profileAgent, FailClosed: false}
	}
	return p
}

func savePolicy(p Policy) error {
	b, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(managedDir, 0o755); err != nil {
		return err
	}
	return writeFileAtomic(policyPath(), b)
}

// writeFileAtomic writes a 0600 file through a temporary file and rename.
func writeFileAtomic(path string, data []byte) error {
	tmp, err := os.CreateTemp(filepath.Dir(path), ".tmp-*") // created 0600
	if err != nil {
		return err
	}
	defer os.Remove(tmp.Name())
	if _, err := tmp.Write(data); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmp.Name(), path)
}

// ensureManagedCA creates the interception CA on first use and returns the path of its
// public certificate. The key never leaves root-owned storage (the proxy receives it on
// stdin). A CA made by an earlier version lived where the desktop user could read its
// key, so it is not taken over.
func ensureManagedCA() (string, error) {
	if err := os.MkdirAll(managedCADir(), 0o700); err != nil {
		return "", err
	}
	if err := os.Chmod(managedCADir(), 0o700); err != nil {
		return "", err
	}
	if _, err := proxy.LoadOrCreatePersistentCA(managedCADir()); err != nil {
		return "", fmt.Errorf("interception CA: %w", err)
	}
	cert, err := os.ReadFile(filepath.Join(managedCADir(), "ca.crt"))
	if err != nil {
		return "", err
	}
	if err := writeFileAtomic(managedCACert(), cert); err != nil {
		return "", err
	}
	if err := os.Chmod(managedCACert(), 0o644); err != nil {
		return "", err
	}
	return managedCACert(), nil
}

// proxyAccount is the uid and gid of the proxy's system account.
type proxyAccount struct{ UID, GID int }

func lookupProxyAccount() (proxyAccount, error) {
	u, err := user.Lookup(ProxyUser)
	if err != nil {
		return proxyAccount{}, fmt.Errorf("system user %s: %w", ProxyUser, err)
	}
	uid, err1 := strconv.Atoi(u.Uid)
	gid, err2 := strconv.Atoi(u.Gid)
	if err1 != nil || err2 != nil || uid <= 0 || gid <= 0 {
		return proxyAccount{}, fmt.Errorf("system user %s has unusable ids %s:%s", ProxyUser, u.Uid, u.Gid)
	}
	return proxyAccount{UID: uid, GID: gid}, nil
}

// ensureProxyAccount creates the system account. An existing account of that name is
// used only if nobody can log in as the owner through it.
func ensureProxyAccount(ownerUID int) (proxyAccount, error) {
	if _, err := user.Lookup(ProxyUser); err != nil {
		if err := privexec.Run("useradd", "--system", "--user-group", "--no-create-home",
			"--home-dir", proxyHomeDir(), "--shell", "/usr/sbin/nologin", ProxyUser); err != nil {
			return proxyAccount{}, fmt.Errorf("create system user %s: %w", ProxyUser, err)
		}
	}
	acc, err := lookupProxyAccount()
	if err != nil {
		return proxyAccount{}, err
	}
	if acc.UID == ownerUID {
		return proxyAccount{}, fmt.Errorf("%s must not be the user Protect covers", ProxyUser)
	}
	return acc, nil
}

// prepareManagedDirs creates the directories the proxy writes to: its own state, and a
// log directory whose files the owner's group can read.
func prepareManagedDirs(acc proxyAccount, ownerUID int) error {
	ownerGID := 0
	if u, err := user.LookupId(strconv.Itoa(ownerUID)); err == nil {
		ownerGID, _ = strconv.Atoi(u.Gid)
	}
	for _, d := range []struct {
		path     string
		uid, gid int
		mode     os.FileMode
	}{
		{managedDir, 0, 0, 0o755},
		{proxyHomeDir(), acc.UID, acc.GID, 0o750},
		{managedLogDir, acc.UID, ownerGID, 0o750 | os.ModeSetgid},
	} {
		if err := os.MkdirAll(d.path, 0o755); err != nil {
			return err
		}
		fi, err := os.Lstat(d.path)
		if err != nil || !fi.IsDir() {
			return fmt.Errorf("%s is not a directory", d.path)
		}
		if err := os.Chown(d.path, d.uid, d.gid); err != nil {
			return err
		}
		if err := os.Chmod(d.path, d.mode); err != nil {
			return err
		}
	}
	return nil
}
