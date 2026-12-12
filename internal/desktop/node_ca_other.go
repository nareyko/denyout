//go:build !linux

package desktop

// Only Linux publishes the variable this way; see node_ca_linux.go.
func publishNodeCA(string) string { return "" }

func withdrawNodeCA(string) {}
