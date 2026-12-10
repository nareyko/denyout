//go:build linux

package hostguard

import (
	"crypto/tls"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// The approved CA is the one certificate (and, for the TUN MITM data plane, its key) the
// root helper will use. It is recorded only by an administrator-authorised apply and kept
// in a root-owned directory; helper requests can name it by fingerprint but never supply
// a file.
var approvedCADir = helperStateDir

const (
	approvedCACertName = "trusted_ca.crt"
	approvedCAKeyName  = "trusted_ca.key"
)

// handOverTimeout bounds the wait for a freshly (re)started helper.
const handOverTimeout = 5 * time.Second

var errCANotApproved = errors.New("this CA has not been approved by an administrator; turn Protect on again and confirm the password prompt")

func approvedCACert() string { return filepath.Join(approvedCADir, approvedCACertName) }
func approvedCAKey() string  { return filepath.Join(approvedCADir, approvedCAKeyName) }

// approveCA records the certificate at certPath as the approved CA and returns the path of
// the root-owned copy. The key beside it (ca.key) is copied too when it matches; without
// it only the TUN MITM data plane is unavailable. Must run as root.
func approveCA(certPath string, ownerUID int) (string, error) {
	cert, _, err := readCACert(certPath, ownerUID)
	if err != nil {
		return "", err
	}
	if err := os.MkdirAll(approvedCADir, 0o755); err != nil {
		return "", err
	}
	// Drop the previous key first so certificate and key can never be mismatched.
	if err := os.Remove(approvedCAKey()); err != nil && !os.IsNotExist(err) {
		return "", err
	}
	if err := writeFileAtomic(approvedCACert(), cert); err != nil {
		return "", err
	}
	key, err := readOwnedFile(filepath.Join(filepath.Dir(certPath), "ca.key"), ownerUID)
	if err == nil {
		if _, perr := tls.X509KeyPair(cert, key); perr == nil {
			if err := writeFileAtomic(approvedCAKey(), key); err != nil {
				return "", err
			}
		}
	}
	return approvedCACert(), nil
}

// approvedCAPath returns the approved certificate. A non-empty wantSum (the fingerprint
// of the CA the client is about to use) must match it.
func approvedCAPath(wantSum string) (string, error) {
	data, err := os.ReadFile(approvedCACert())
	if err != nil {
		return "", errCANotApproved
	}
	_, sum, err := parseCACert(data)
	if err != nil || (wantSum != "" && wantSum != sum) {
		return "", errCANotApproved
	}
	return approvedCACert(), nil
}

func forgetApprovedCA() {
	_ = os.Remove(approvedCAKey())
	_ = os.Remove(approvedCACert())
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

// ApplyAuthorized is the administrator-authorised apply (`hostctl apply` running
// elevated): it records spec.CACert as the approved CA and applies using that copy.
func ApplyAuthorized(spec Spec) error {
	if spec.DryRun {
		return Apply(spec)
	}
	if spec.UID == 0 {
		uid, err := CurrentUID()
		if err != nil {
			return err
		}
		spec.UID = uid
	}
	ca, err := approveCA(spec.CACert, spec.UID)
	if err != nil {
		return fmt.Errorf("approve CA: %w", err)
	}
	spec.CACert = ca
	return Apply(spec)
}

// approveCAIfRoot lets a caller that is already root use the helper without a separate
// elevated step. Unprivileged callers cannot record an approval.
func approveCAIfRoot(certPath string, uid int) error {
	if os.Geteuid() != 0 {
		return nil
	}
	_, err := approveCA(certPath, uid)
	return err
}

// HandOverToHelper runs after an elevated apply has (re)installed the helper. Restarting
// the helper removes its rules, so the apply is sent to the new one, which then also
// watches the proxy. If it does not answer in time the rules are applied directly.
func HandOverToHelper(spec Spec) error {
	spec.CACert = approvedCACert()
	deadline := time.Now().Add(handOverTimeout)
	for {
		err := HelperApply(spec.ProxyPort, spec.CACert, spec.UID, spec.AllowQUIC)
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			break
		}
		time.Sleep(100 * time.Millisecond)
	}
	return Apply(spec)
}
