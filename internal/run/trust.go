package run

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"

	"github.com/nareyko/denyout/internal/hostguard"
)

// caEnvKeys are the variables tools read to find trusted roots. Most of them
// replace the default store, so they must point at a full bundle.
var caEnvKeys = []string{
	"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "CURL_CA_BUNDLE",
	"NODE_EXTRA_CA_CERTS", "GIT_SSL_CAINFO",
}

// systemCAFiles are the usual PEM bundles (Debian, Fedora/RHEL, SUSE, macOS/Alpine).
var systemCAFiles = []string{
	"/etc/ssl/certs/ca-certificates.crt",
	"/etc/pki/tls/certs/ca-bundle.crt",
	"/etc/ssl/ca-bundle.pem",
	"/etc/ssl/cert.pem",
}

// trustBundle writes "the user's own CA files, else the system roots, + session CA" next
// to the session CA and returns its path. TLS-passthrough hosts present their
// real certificate, which a session-CA-only file rejects. Without any readable
// root bundle (Windows) the session CA file is returned unchanged.
func trustBundle(env []string, sessionCA string) string {
	session, err := os.ReadFile(sessionCA)
	if err != nil {
		return sessionCA
	}
	var files []string
	for _, e := range env {
		k, v, _ := strings.Cut(e, "=")
		for _, want := range caEnvKeys {
			// The desktop publishes Protect's own certificate as an extra one
			// (NODE_EXTRA_CA_CERTS). It is not a root bundle of the user's.
			if k == want && v != "" && v != hostguard.ManagedCACert {
				files = append(files, v) // e.g. a corporate root
			}
		}
	}
	// Without a bundle of the user's own, fall back to the system roots. With one, trust
	// exactly that (plus the session CA): do not widen a restricted corporate setup.
	if len(files) == 0 {
		for _, f := range systemCAFiles {
			if st, err := os.Stat(f); err == nil && st.Size() > 0 {
				files = append(files, f)
				break
			}
		}
	}
	var out bytes.Buffer
	seen := map[string]bool{}
	for _, f := range files {
		if seen[f] {
			continue
		}
		seen[f] = true
		if b, err := os.ReadFile(f); err == nil {
			out.Write(b)
			out.WriteByte('\n')
		}
	}
	if out.Len() == 0 {
		return sessionCA
	}
	out.Write(session)
	path := filepath.Join(filepath.Dir(sessionCA), "bundle.crt")
	if err := os.WriteFile(path, out.Bytes(), 0o600); err != nil {
		return sessionCA
	}
	return path
}
