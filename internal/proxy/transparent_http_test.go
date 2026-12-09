package proxy

import (
	"bufio"
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/audit"
	"github.com/nareyko/denyout/internal/policy"
)

// startTransparentHTTP runs the proxy in transparent mode in front of a plain HTTP
// upstream on a private address. It returns the proxy address and the upstream host:port.
func testPrivateIPv4(t *testing.T) string {
	t.Helper()
	addrs, _ := net.InterfaceAddrs()
	for _, a := range addrs {
		if ipn, ok := a.(*net.IPNet); ok {
			if ip := ipn.IP.To4(); ip != nil && ip.IsPrivate() && !ip.IsLoopback() {
				return ip.String()
			}
		}
	}
	t.Skip("no RFC1918 interface address on this machine")
	return ""
}

// startTransparentHTTP runs the transparent listener loop in front of a plain HTTP
// upstream on a private address. (Config.Transparent stays off: it makes the dialer set
// SO_MARK, which needs CAP_NET_ADMIN.) It returns the listener address and the upstream host:port.
func startTransparentHTTP(t *testing.T, handler http.HandlerFunc) (proxyAddr, upstream string, hits *atomic.Int64) {
	t.Helper()
	ip := testPrivateIPv4(t)
	cfg, err := policy.LoadBytes([]byte(fmt.Sprintf(`
apiVersion: denyout/v1
kind: Config
mode: enforce
allow_private: true
allow_ip_literals: true
allow:
  - host: %s
`, ip)))
	if err != nil {
		t.Fatal(err)
	}
	hits = &atomic.Int64{}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	up := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		handler(w, r)
	}))
	up.Listener = ln
	up.Start()
	t.Cleanup(up.Close)

	sink, err := audit.Open(t.TempDir()+"/audit.jsonl", false, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := Start(ctx, Config{
		Engine:    policy.NewEngine(cfg),
		Audit:     sink,
		SessionID: "transparent-http",
		TLSMode:   TLSIntercept,
		Version:   "test",
	})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	tl, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = tl.Close() })
	go srv.serveTransparentOn(tl)
	return tl.Addr().String(), ln.Addr().String(), hits
}

func TestTransparentHTTPExpectContinue(t *testing.T) {
	var got atomic.Value
	proxyAddr, up, _ := startTransparentHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Expect") != "" {
			t.Errorf("Expect forwarded upstream")
		}
		b, _ := io.ReadAll(r.Body)
		got.Store(string(b))
		_, _ = io.WriteString(w, "ok")
	})
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "POST /up HTTP/1.1\r\nHost: %s\r\nContent-Length: 5\r\nExpect: 100-continue\r\n\r\n", up)
	br := bufio.NewReader(c)
	line, err := br.ReadString('\n')
	if err != nil || !strings.Contains(line, "100") {
		t.Fatalf("no interim 100 before the body was sent: %q err=%v", line, err)
	}
	_, _ = br.ReadString('\n')
	_, _ = io.WriteString(c, "hello")
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 || got.Load() != "hello" {
		b, _ := io.ReadAll(resp.Body)
		t.Fatalf("status=%d body=%v resp=%s", resp.StatusCode, got.Load(), b)
	}
}

func TestTransparentHTTPStripsRedirectToDeniedHost(t *testing.T) {
	proxyAddr, up, _ := startTransparentHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "http://evil.invalid/steal", http.StatusFound)
	})
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	fmt.Fprintf(c, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", up)
	resp, err := http.ReadResponse(bufio.NewReader(c), nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if loc := resp.Header.Get("Location"); loc != "" {
		t.Fatalf("redirect to a denied host was passed to the client: %q", loc)
	}
}

func TestTransparentHTTPStalledBodyIsCut(t *testing.T) {
	defer SetIdleForTest(300*time.Millisecond, 300*time.Millisecond, 5*time.Second)()
	proxyAddr, up, _ := startTransparentHTTP(t, func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.Copy(io.Discard, r.Body)
	})
	c, err := net.Dial("tcp", proxyAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	fmt.Fprintf(c, "POST / HTTP/1.1\r\nHost: %s\r\nContent-Length: 1000\r\n\r\npartial", up)
	// The client now sends nothing. The proxy must give up instead of holding the goroutine.
	_ = c.SetReadDeadline(time.Now().Add(4 * time.Second))
	_, err = io.Copy(io.Discard, c)
	if ne, ok := err.(net.Error); ok && ne.Timeout() {
		t.Fatal("proxy kept a stalled client connection open")
	}
}
