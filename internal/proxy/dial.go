package proxy

import (
	"net"
	"time"
)

// dialTCP opens an upstream connection. On Linux the firewall rules tell the proxy's own
// connections apart by the user it runs as, so they need no marking.
func (s *Server) dialTCP(addr string, timeout time.Duration) (net.Conn, error) {
	return net.DialTimeout("tcp", addr, timeout)
}
