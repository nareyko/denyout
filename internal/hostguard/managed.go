package hostguard

// ProxyUser is the system account the filtering proxy runs as on Linux.
const ProxyUser = "denyout-proxy"

// ManagedAuditLog is where the proxy run by the helper records its decisions. The Protect
// owner's group can read it.
const ManagedAuditLog = "/var/log/denyout/audit.jsonl"

// ManagedCACert is the public certificate of the CA that the helper created.
const ManagedCACert = "/var/lib/denyout/ca.crt"

// ManagedProxyConfig is what the helper sends to the proxy process on stdin. The proxy
// gets everything this way and needs no write access to any of it.
type ManagedProxyConfig struct {
	Policy    Policy `json:"policy"`
	CACertPEM string `json:"ca_cert"`
	CAKeyPEM  string `json:"ca_key"`
	AuditPath string `json:"audit_path"`
}

// File descriptors the helper passes to the proxy process.
const (
	ProxyListenFD  = 3 // IPv4 listener
	ProxyListen6FD = 4 // IPv6 listener (or /dev/null when IPv6 is off)
	ProxyReadyFD   = 5 // the proxy writes one line here when it is serving
)
