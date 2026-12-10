//go:build linux

package hostguard

import (
	"errors"
	"fmt"
	"os"
	"strconv"
	"strings"
)

// Managed reports whether this platform's helper runs the proxy and owns the policy.
// Elsewhere the desktop runs the proxy itself, under the user's own account.
func Managed() bool { return true }

// HelperStatus returns the policy in force and whether Protect is on.
func HelperStatus() (ManagedStatus, error) { return helperStatus() }

// Enable turns Protect on and returns the proxy port. It asks for administrator rights
// only when the helper is missing or outdated, or when changes weaken the policy.
func Enable(uid int, changes []string) (int, error) {
	return enable(uid, changes, false)
}

// EnableInstallingCertutil is Enable that also installs certutil when it is missing,
// under the same administrator authorisation. When nothing else needs one, this asks
// for it. Protect turns on even if the installation fails or is refused.
func EnableInstallingCertutil(uid int, changes []string) (int, error) {
	return enable(uid, changes, CertutilPackageNeeded() != "")
}

func enable(uid int, changes []string, withCertutil bool) (int, error) {
	if ElevateDisabledByEnv() {
		return 0, fmt.Errorf("%w: %w", ErrNeedsAdmin, ErrElevateDisabled)
	}
	if os.Geteuid() == 0 {
		if withCertutil {
			warnCertutil(InstallCertutil())
		}
		return enableAsRoot(uid, changes)
	}
	_, err := helperStatus()
	switch {
	case err == nil:
		if len(changes) > 0 {
			if err := ChangePolicy(changes); err != nil {
				return 0, err
			}
		}
		if withCertutil {
			// Before turning on, so the package manager is not filtered.
			warnCertutil(elevateInstallCertutil())
		}
		return helperEnable()
	case !errors.Is(err, ErrHelperUnavailable):
		return 0, err
	}
	exe, err := SelfExe()
	if err != nil {
		return 0, err
	}
	args := []string{"hostctl", "apply", "--uid", strconv.Itoa(uid), "--no-elevate"}
	for _, c := range changes {
		args = append(args, "--set", c)
	}
	if withCertutil {
		args = append(args, "--install-certutil")
	}
	if err := elevate(exe, args); err != nil {
		return 0, err
	}
	return helperEnable()
}

// elevateInstallCertutil asks for administrator rights to install certutil.
func elevateInstallCertutil() error {
	exe, err := elevationExe()
	if err != nil {
		return err
	}
	return elevate(exe, []string{"hostctl", "install-certutil", "--no-elevate"})
}

func warnCertutil(err error) {
	if err != nil {
		fmt.Fprintf(os.Stderr, "denyout: certutil was not installed: %v\n", err)
	}
}

// ApplyAuthorized is `hostctl apply` run with administrator rights: it installs or
// updates the helper, applies the policy changes and turns Protect on. spec.ProxyPort
// and spec.CACert are not used: the helper chooses both.
func ApplyAuthorized(spec Spec, changes []string) error {
	if err := InstallHelper(spec.UID); err != nil {
		return err
	}
	if len(changes) > 0 {
		if _, err := helperChangePolicy(changes); err != nil {
			return err
		}
	}
	_, err := helperEnable()
	return err
}

// HelperChangePolicy sends a policy change to the helper without asking for rights.
func HelperChangePolicy(changes []string) error {
	_, err := helperChangePolicy(changes)
	return err
}

// enableAsRoot is Enable for a caller that already has administrator rights; it installs
// the helper when needed.
func enableAsRoot(uid int, changes []string) (int, error) {
	if _, err := helperStatus(); err != nil || (uid > 0 && installedOwner() != uid) {
		if err := InstallHelper(uid); err != nil {
			return 0, err
		}
	}
	if len(changes) > 0 {
		if _, err := helperChangePolicy(changes); err != nil {
			return 0, err
		}
	}
	return helperEnable()
}

func installedOwner() int {
	b, err := os.ReadFile(helperOwnerFile)
	if err != nil {
		return 0
	}
	n, _ := strconv.Atoi(strings.TrimSpace(string(b)))
	return n
}

// ChangePolicy changes the helper's policy, asking for administrator rights if the
// change weakens protection. ErrNotAuthorized means nothing was changed.
func ChangePolicy(changes []string) error {
	if ElevateDisabledByEnv() {
		return fmt.Errorf("%w: %w", ErrNeedsAdmin, ErrElevateDisabled)
	}
	_, err := helperChangePolicy(changes)
	if !errors.Is(err, ErrAuthorizationRequired) {
		return err
	}
	exe, err := elevationExe()
	if err != nil {
		return err
	}
	if err := elevate(exe, append([]string{"hostctl", "policy", "--no-elevate"}, changes...)); err != nil {
		return fmt.Errorf("%w: %w", ErrNotAuthorized, err)
	}
	return nil
}

// elevationExe is the program to run with administrator rights: the root-owned copy once
// a current helper is installed, so the password prompt does not run a file the user's
// programs can replace.
func elevationExe() (string, error) {
	if _, err := helperStatus(); err == nil {
		if pathChainRootOwned(helperBinary()) {
			return helperBinary(), nil
		}
	}
	return SelfExe()
}

// RemoveAuthorized turns Protect off for a caller with administrator rights.
func RemoveAuthorized(spec Spec) error {
	if helperAvailable() {
		return HelperRemove(spec.ProxyPort, spec.UID)
	}
	forgetHelperState()
	return Remove(spec)
}

// TeardownAuthorized removes the rules and the system CA for a caller with
// administrator rights. The caller then uninstalls the helper.
func TeardownAuthorized(spec Spec) error {
	if helperAvailable() {
		// Turn Protect off through the helper so that it does not restore it.
		if err := HelperRemove(spec.ProxyPort, spec.UID); err != nil {
			return err
		}
	}
	forgetHelperState()
	return Teardown(spec)
}
