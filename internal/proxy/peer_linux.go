//go:build linux

package proxy

import (
	"bufio"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"unsafe"
)

// admitTransparent reports whether the transparent listener may serve conn. It serves
// only web traffic that the host redirect rules sent here, and connections made by root
// (the helper's TUN data plane hands TCP over on loopback). It is not a general proxy:
// its upstream connections skip the redirect rules.
func admitTransparent(conn net.Conn) bool {
	if dst, ok := natOriginalDst(conn); ok && wasRedirected(dst, conn.LocalAddr()) {
		return true
	}
	return peerIsRoot(conn)
}

// wasRedirected reports whether the connection's original destination was a remote web
// port rather than the listener itself.
func wasRedirected(orig *net.TCPAddr, local net.Addr) bool {
	if orig.Port != 80 && orig.Port != 443 {
		return false
	}
	l, ok := local.(*net.TCPAddr)
	return ok && !(orig.IP.Equal(l.IP) && orig.Port == l.Port)
}

// natOriginalDst asks conntrack for the destination before NAT (IPv4 and IPv6).
func natOriginalDst(conn net.Conn) (*net.TCPAddr, bool) {
	tc, ok := conn.(*net.TCPConn)
	if !ok {
		return nil, false
	}
	local, ok := tc.LocalAddr().(*net.TCPAddr)
	if !ok {
		return nil, false
	}
	rc, err := tc.SyscallConn()
	if err != nil {
		return nil, false
	}
	const soOriginalDst = 80 // SO_ORIGINAL_DST and IP6T_SO_ORIGINAL_DST
	var out *net.TCPAddr
	cerr := rc.Control(func(fd uintptr) {
		// sockaddr_in6 is the larger of the two layouts; sockaddr_in fits in it.
		var sa syscall.RawSockaddrInet6
		level := syscall.SOL_IP
		if local.IP.To4() == nil {
			level = syscall.SOL_IPV6
		}
		size := uint32(unsafe.Sizeof(sa))
		if level == syscall.SOL_IP {
			size = uint32(unsafe.Sizeof(syscall.RawSockaddrInet4{}))
		}
		_, _, errno := syscall.Syscall6(syscall.SYS_GETSOCKOPT, fd, uintptr(level), soOriginalDst,
			uintptr(unsafe.Pointer(&sa)), uintptr(unsafe.Pointer(&size)), 0)
		if errno != 0 {
			return
		}
		port := (*[2]byte)(unsafe.Pointer(&sa.Port)) // network byte order
		a := &net.TCPAddr{Port: int(port[0])<<8 | int(port[1])}
		if level == syscall.SOL_IP {
			sa4 := (*syscall.RawSockaddrInet4)(unsafe.Pointer(&sa))
			a.IP = net.IPv4(sa4.Addr[0], sa4.Addr[1], sa4.Addr[2], sa4.Addr[3])
		} else {
			a.IP = append(net.IP(nil), sa.Addr[:]...)
		}
		out = a
	})
	return out, cerr == nil && out != nil
}

// peerIsRoot reports whether the other end of an IPv4 loopback connection is a socket
// owned by uid 0.
func peerIsRoot(conn net.Conn) bool {
	peer, ok1 := conn.RemoteAddr().(*net.TCPAddr)
	local, ok2 := conn.LocalAddr().(*net.TCPAddr)
	if !ok1 || !ok2 || !peer.IP.IsLoopback() || peer.IP.To4() == nil || local.IP.To4() == nil {
		return false
	}
	f, err := os.Open("/proc/net/tcp")
	if err != nil {
		return false
	}
	defer f.Close()
	uid, ok := socketUID(f, procAddr(peer), procAddr(local))
	return ok && uid == 0
}

// procAddr formats an IPv4 address the way /proc/net/tcp prints it.
func procAddr(a *net.TCPAddr) string {
	return fmt.Sprintf("%08X:%04X", binary.NativeEndian.Uint32(a.IP.To4()), a.Port)
}

// socketUID finds the established socket local->remote in a /proc/net/tcp table.
func socketUID(table io.Reader, local, remote string) (int, bool) {
	sc := bufio.NewScanner(table)
	for sc.Scan() {
		f := strings.Fields(sc.Text())
		const established = "01"
		if len(f) < 8 || f[1] != local || f[2] != remote || f[3] != established {
			continue
		}
		uid, err := strconv.Atoi(f[7])
		return uid, err == nil
	}
	return 0, false
}
