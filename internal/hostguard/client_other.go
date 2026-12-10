//go:build !linux

package hostguard

// Managed reports whether this platform's helper runs the proxy and owns the policy.
// There is no helper here: the desktop runs the proxy under the user's own account.
func Managed() bool { return false }

// HelperStatus is Linux-only.
func HelperStatus() (ManagedStatus, error) { return ManagedStatus{}, ErrHelperUnavailable }

// Enable is Linux-only.
func Enable(int, []string) (int, error) { return 0, ErrUnsupported }

// EnableInstallingCertutil is Linux-only.
func EnableInstallingCertutil(int, []string) (int, error) { return 0, ErrUnsupported }

// ChangePolicy is Linux-only.
func ChangePolicy([]string) error { return ErrUnsupported }

// ApplyAuthorized is `hostctl apply` run with administrator rights.
func ApplyAuthorized(spec Spec, _ []string) error { return Apply(spec) }

// HelperChangePolicy is Linux-only.
func HelperChangePolicy([]string) error { return ErrUnsupported }

func elevationExe() (string, error) { return SelfExe() }

// RemoveAuthorized is Remove for a caller with administrator rights.
func RemoveAuthorized(spec Spec) error { return Remove(spec) }

// TeardownAuthorized is Teardown for a caller with administrator rights.
func TeardownAuthorized(spec Spec) error { return Teardown(spec) }
