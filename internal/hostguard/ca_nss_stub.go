//go:build !linux

package hostguard

// TrustCAForUserBrowsers is a no-op outside Linux (Keychain / Windows store elsewhere).
func TrustCAForUserBrowsers(certPath string) ([]string, error) {
	_ = certPath
	return nil, nil
}

// UntrustCAForUserBrowsers is a no-op outside Linux.
func UntrustCAForUserBrowsers() error {
	return nil
}

// RunningBrowsers reports nothing outside Linux.
func RunningBrowsers([]string) []string { return nil }
