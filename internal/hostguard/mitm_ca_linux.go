//go:build linux

package hostguard

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"os"

	"github.com/nareyko/denyout/internal/proxy"
	"github.com/nareyko/denyout/internal/tun"
)

// mitmConfigFromApprovedCA builds tun.MITMConfig from the root-owned copy of the approved
// CA. It only reads; nothing is ever created here.
func mitmConfigFromApprovedCA() (tun.MITMConfig, error) {
	var zero tun.MITMConfig
	certPEM, err := os.ReadFile(approvedCACert())
	if err != nil {
		return zero, fmt.Errorf("approved CA: %w", err)
	}
	keyPEM, err := os.ReadFile(approvedCAKey())
	if err != nil {
		return zero, fmt.Errorf("approved CA key: %w", err)
	}
	ca, err := proxy.CAFromPEM(certPEM, keyPEM)
	if err != nil {
		return zero, err
	}
	// Verify real origins against the system trust store (plus the DenyOut CA).
	pool, perr := x509.SystemCertPool()
	if perr != nil || pool == nil {
		pool = x509.NewCertPool()
	}
	pool.AppendCertsFromPEM(certPEM)
	return tun.MITMConfig{
		GetCertificate: func(chi *tls.ClientHelloInfo) (*tls.Certificate, error) {
			host := chi.ServerName
			if host == "" {
				host = "invalid.denyout"
			}
			leaf, err := ca.Leaf(host)
			if err != nil {
				return nil, err
			}
			return &leaf, nil
		},
		RootCAs: pool,
		// Only for lab dogfood with self-signed origins; never on by default.
		InsecureSkipVerify: os.Getenv("DENYOUT_TLS_INSECURE_UPSTREAM") == "1",
	}, nil
}
