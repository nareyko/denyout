//go:build !linux

package hostguard

import "github.com/nareyko/denyout/internal/tun"

func helperAvailable() bool { return false }

func helperCall(verb string, proxyPort int, caCert string, uid int, allowQUIC bool) error {
	_ = verb
	_ = proxyPort
	_ = caCert
	_ = uid
	_ = allowQUIC
	return ErrHelperUnavailable
}

func helperQUICStats(uid int) (QUICDropStats, error) {
	_ = uid
	return QUICDropStats{}, ErrHelperUnavailable
}

func helperTunCall(verb string, uid int, real, mitm bool) (string, error) {
	_ = uid
	_ = real
	_ = mitm
	// Non-Linux: still expose the closed-loop protocol string (no device).
	return tun.HelperReply(verb)
}

func helperCaps() (CapsReply, error) {
	return CapsReply{}, ErrHelperUnavailable
}

func helperVPNEgressCall(verb, iface string) (string, error) {
	_ = verb
	_ = iface
	return "", ErrHelperUnavailable
}

// InstallHelper is a no-op outside Linux (macOS/Windows helpers are a later platform track).
func InstallHelper(ownerUID int) error {
	_ = ownerUID
	return nil
}

// UninstallHelper is a no-op outside Linux.
func UninstallHelper() error { return nil }

// ServeHelper is unsupported outside Linux.
func ServeHelper() error {
	return ErrUnsupported
}

func helperFailCall(line string) (FailPolicyStatus, error) {
	_ = line
	return FailPolicyStatus{}, ErrHelperUnavailable
}

func helperAuditTail(n int) (AuditTail, error) {
	_ = n
	return AuditTail{}, ErrHelperUnavailable
}

func isInstalledCopy(string) bool { return false }

func binaryRevision(string) (int, error) { return 0, ErrUnsupported }
