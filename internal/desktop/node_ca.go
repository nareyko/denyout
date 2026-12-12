package desktop

// Node and tools built on it (Claude Code among them) trust only the roots they ship
// with, not the system store, so under Protect they fail with
// UNABLE_TO_VERIFY_LEAF_SIGNATURE. NODE_EXTRA_CA_CERTS adds a certificate to those
// roots. On Linux the desktop publishes it for the user, next to
// the browser trust (browser_trust.go), at the first Protect On. It stays until
// uninstall: a program started while it was absent keeps failing until restarted.
// Nothing that replaces a trust store
// (SSL_CERT_FILE and the like) is set here.

const (
	nodeCAEnv = "NODE_EXTRA_CA_CERTS"

	nodeCARelogNote = "Log out and back in so Node tools such as Claude Code trust DenyOut; programs already running do not see the change."
	nodeCAFailNote  = "DenyOut could not set NODE_EXTRA_CA_CERTS, so Node tools such as Claude Code may show certificate errors."
)

// setNodeCANote stores what Home and Problems say about Node tools.
func (a *App) setNodeCANote(note string) {
	a.mu.Lock()
	a.nodeCANote = note
	a.mu.Unlock()
}
