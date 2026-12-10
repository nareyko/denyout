//go:build !linux

package proxy

import "net"

// admitTransparent: only Linux marks upstream connections to skip the redirect rules,
// so there is nothing to restrict elsewhere.
func admitTransparent(net.Conn) bool { return true }
