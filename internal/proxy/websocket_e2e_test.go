package proxy_test

import (
	"bufio"
	"crypto/tls"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/audit"
	"github.com/nareyko/denyout/internal/policy"
	"github.com/nareyko/denyout/internal/proxy"
)

const browsePolicy = `
apiVersion: denyout/v1
kind: Config
mode: blocklist
allow_private: true
allow_ip_literals: true
scanners:
  min_value_len: 6
  canaries:
    - "DENYOUT_CANARY_"
# upstream IP %s
`

const switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"

// echoUpgrade answers 101, sends "hello;" in the same write and then echoes. ended
// receives a value when the proxy closes its side.
func echoUpgrade(ended chan<- struct{}) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		c, rw, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		defer c.Close()
		_, _ = io.WriteString(c, switching+"hello;")
		_, _ = io.Copy(c, rw.Reader)
		ended <- struct{}{}
	}
}

func wsRequest(target, path, extra string) string {
	return "GET " + path + " HTTP/1.1\r\nHost: " + target +
		"\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\n" + extra + "\r\n"
}

// openTunnel CONNECTs through the client's proxy and completes TLS with the session CA.
func openTunnel(t *testing.T, client *http.Client, base string) (*tls.Conn, string) {
	t.Helper()
	tr := client.Transport.(*http.Transport)
	proxyURL, _ := tr.Proxy(nil)
	target := strings.TrimPrefix(base, "https://")
	raw, err := net.DialTimeout("tcp", proxyURL.Host, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = raw.Close() })
	_ = raw.SetDeadline(time.Now().Add(8 * time.Second))
	host, _, _ := net.SplitHostPort(target)
	conn := tls.Client(&earlyConn{Conn: raw, target: target}, &tls.Config{
		RootCAs: tr.TLSClientConfig.RootCAs, ServerName: host, MinVersion: tls.VersionTLS12,
	})
	if err := conn.Handshake(); err != nil {
		t.Fatal(err)
	}
	return conn, target
}

func expectBytes(t *testing.T, r io.Reader, want string) {
	t.Helper()
	got := make([]byte, len(want))
	if _, err := io.ReadFull(r, got); err != nil || string(got) != want {
		t.Fatalf("got %q err=%v, want %q", got, err, want)
	}
}

// upgrade sends a handshake with a first frame in the same write and checks the relay
// in both directions, including the bytes each side had already buffered.
func upgrade(t *testing.T, conn net.Conn, target, path string) *bufio.Reader {
	t.Helper()
	if _, err := io.WriteString(conn, wsRequest(target, path, "")+"early;"); err != nil {
		t.Fatal(err)
	}
	br := bufio.NewReader(conn)
	resp, err := http.ReadResponse(br, nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusSwitchingProtocols || resp.Header.Get("Upgrade") != "websocket" {
		t.Fatalf("status=%d header=%v", resp.StatusCode, resp.Header)
	}
	expectBytes(t, br, "hello;early;")
	if _, err := io.WriteString(conn, "frame"); err != nil {
		t.Fatal(err)
	}
	expectBytes(t, br, "frame")
	return br
}

func waitEnded(t *testing.T, ended <-chan struct{}) {
	t.Helper()
	select {
	case <-ended:
	case <-time.After(5 * time.Second):
		t.Fatal("upstream side of the relay was left open")
	}
}

func TestWebSocketBrowseRelaysAndClientCloseEndsIt(t *testing.T) {
	ended := make(chan struct{}, 1)
	client, base, _, auditPath := startInterceptH(t, browsePolicy, echoUpgrade(ended))
	conn, target := openTunnel(t, client, base)
	upgrade(t, conn, target, "/ws")
	_ = conn.Close()
	waitEnded(t, ended)
	if raw := readAudit(t, auditPath); !strings.Contains(raw, "websocket_uninspected") {
		t.Fatalf("relay not audited: %s", raw)
	}
}

func TestWebSocketUpstreamCloseReachesClient(t *testing.T) {
	client, base, _, _ := startInterceptH(t, browsePolicy, func(w http.ResponseWriter, r *http.Request) {
		c, _, err := w.(http.Hijacker).Hijack()
		if err != nil {
			return
		}
		_, _ = io.WriteString(c, switching+"bye")
		_ = c.Close()
	})
	conn, target := openTunnel(t, client, base)
	_, _ = io.WriteString(conn, wsRequest(target, "/ws", ""))
	br := bufio.NewReader(conn)
	if resp, err := http.ReadResponse(br, nil); err != nil || resp.StatusCode != 101 {
		t.Fatalf("resp=%v err=%v", resp, err)
	}
	if got, err := io.ReadAll(br); err != nil || string(got) != "bye" {
		t.Fatalf("got %q err=%v", got, err)
	}
}

func TestWebSocketServerCloseEndsRelay(t *testing.T) {
	ended := make(chan struct{}, 1)
	client, base, _, _, srv := startInterceptSrv(t, browsePolicy, echoUpgrade(ended))
	conn, target := openTunnel(t, client, base)
	br := upgrade(t, conn, target, "/ws")
	_ = srv.Close()
	waitEnded(t, ended)
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("client side still open after Close")
	}
}

func TestWebSocketIdleRelayIsClosed(t *testing.T) {
	defer proxy.SetRelayTimesForTest(500*time.Millisecond, 500*time.Millisecond)()
	// The per-operation limits must not apply to a relay.
	defer proxy.SetIdleForTest(200*time.Millisecond, 200*time.Millisecond, 200*time.Millisecond)()
	ended := make(chan struct{}, 1)
	client, base, _, _ := startInterceptH(t, browsePolicy, echoUpgrade(ended))
	conn, target := openTunnel(t, client, base)
	br := upgrade(t, conn, target, "/ws")
	time.Sleep(300 * time.Millisecond)
	_, _ = io.WriteString(conn, "later")
	expectBytes(t, br, "later")
	if _, err := br.ReadByte(); err == nil {
		t.Fatal("unexpected data")
	}
	waitEnded(t, ended)
}

func TestWebSocketNon101IsANormalResponse(t *testing.T) {
	client, base, hits, _ := startInterceptH(t, browsePolicy, func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusUpgradeRequired)
		_, _ = io.WriteString(w, "no")
	})
	conn, target := openTunnel(t, client, base)
	br := bufio.NewReader(conn)
	for i := 0; i < 2; i++ { // the connection stays usable
		_, _ = io.WriteString(conn, wsRequest(target, "/ws", ""))
		resp, err := http.ReadResponse(br, nil)
		if err != nil {
			t.Fatal(err)
		}
		body, _ := io.ReadAll(resp.Body)
		if resp.StatusCode != http.StatusUpgradeRequired || string(body) != "no" {
			t.Fatalf("status=%d body=%q", resp.StatusCode, body)
		}
	}
	if hits.Load() != 2 {
		t.Fatalf("hits=%d", hits.Load())
	}
}

func TestWebSocketHandshakeIsStillScanned(t *testing.T) {
	client, base, hits, _ := startInterceptH(t, browsePolicy, nil)
	for _, c := range []struct{ path, header string }{
		{"/ws?api_key=DENYOUT_CANARY_WS", ""},
		{"/ws", "Sec-WebSocket-Protocol: DENYOUT_CANARY_WS\r\n"},
	} {
		conn, target := openTunnel(t, client, base)
		_, _ = io.WriteString(conn, wsRequest(target, c.path, c.header))
		resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
		if err != nil {
			t.Fatal(err)
		}
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("%+v: status=%d, want 403", c, resp.StatusCode)
		}
	}
	if hits.Load() != 0 {
		t.Fatalf("canary handshake reached upstream (%d)", hits.Load())
	}
}

func TestWebSocketRefusedOutsideBrowse(t *testing.T) {
	audit := strings.Replace(browsePolicy, "mode: blocklist", "mode: audit", 1)
	for name, pol := range map[string]string{"enforce": interceptPolicy, "audit": audit} {
		t.Run(name, func(t *testing.T) {
			client, base, hits, auditPath := startInterceptH(t, pol, nil)
			for _, token := range []string{"websocket", "WebSocket", "h2c, websocket"} {
				conn, target := openTunnel(t, client, base)
				_, _ = io.WriteString(conn, strings.Replace(wsRequest(target, "/ws", ""), "Upgrade: websocket", "Upgrade: "+token, 1))
				resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
				if err != nil {
					t.Fatal(err)
				}
				if resp.StatusCode != http.StatusNotImplemented {
					t.Fatalf("%q: status=%d, want 501", token, resp.StatusCode)
				}
			}
			if hits.Load() != 0 {
				t.Fatalf("upgrade reached the upstream (%d)", hits.Load())
			}
			if raw := readAudit(t, auditPath); !strings.Contains(raw, "mitm_upgrade_unsupported") {
				t.Fatalf("refusal not audited: %s", raw)
			}
		})
	}
}

func TestWebSocketWithBodyIsRefused(t *testing.T) {
	client, base, hits, _ := startInterceptH(t, browsePolicy, nil)
	conn, target := openTunnel(t, client, base)
	_, _ = io.WriteString(conn, wsRequest(target, "/ws", "Content-Length: 4\r\n")+"data")
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotImplemented || hits.Load() != 0 {
		t.Fatalf("status=%d hits=%d", resp.StatusCode, hits.Load())
	}
}

// startPlain runs the proxy-protocol listener in front of a cleartext upstream on a
// private address and returns both addresses.
func startPlain(t *testing.T, policyFmt string, handler http.HandlerFunc) (proxyAddr, upstream string) {
	t.Helper()
	ip := privateIPv4(t)
	cfg, err := policy.LoadBytes([]byte(strings.Replace(policyFmt, "%s", ip, 1)))
	if err != nil {
		t.Fatal(err)
	}
	ln, err := net.Listen("tcp", net.JoinHostPort(ip, "0"))
	if err != nil {
		t.Skipf("cannot listen on %s: %v", ip, err)
	}
	up := httptest.NewUnstartedServer(handler)
	up.Listener = ln
	up.Start()
	t.Cleanup(up.Close)
	sink, err := audit.Open(t.TempDir()+"/audit.jsonl", false, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	srv, err := proxy.Start(t.Context(), proxy.Config{Engine: policy.NewEngine(cfg), Audit: sink, SessionID: "plain"})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	u, _ := url.Parse(up.URL)
	return srv.Addr(), u.Host
}

func dialPlain(t *testing.T, addr string) net.Conn {
	t.Helper()
	conn, err := net.DialTimeout("tcp", addr, 5*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = conn.Close() })
	_ = conn.SetDeadline(time.Now().Add(8 * time.Second))
	return conn
}

func TestWebSocketPlainProxyBrowseRelays(t *testing.T) {
	ended := make(chan struct{}, 1)
	proxyAddr, up := startPlain(t, browsePolicy, echoUpgrade(ended))
	conn := dialPlain(t, proxyAddr)
	upgrade(t, conn, up, "http://"+up+"/ws")
	_ = conn.Close()
	waitEnded(t, ended)
}

func TestWebSocketPlainProxyRefusedInEnforce(t *testing.T) {
	proxyAddr, up := startPlain(t, interceptPolicy, func(w http.ResponseWriter, r *http.Request) {
		t.Error("upgrade reached the upstream")
	})
	conn := dialPlain(t, proxyAddr)
	_, _ = io.WriteString(conn, wsRequest(up, "http://"+up+"/ws", ""))
	resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusNotImplemented {
		t.Fatalf("status=%d, want 501", resp.StatusCode)
	}
}

func TestWebSocketUnsafeUpstreamIPStillDenied(t *testing.T) {
	proxyAddr, _ := startPlain(t, browsePolicy, func(w http.ResponseWriter, r *http.Request) {})
	for _, host := range []string{"127.0.0.1:80", "169.254.169.254:80"} {
		for name, req := range map[string]string{
			"plain":   wsRequest(host, "http://"+host+"/ws", ""),
			"connect": "CONNECT " + host + " HTTP/1.1\r\nHost: " + host + "\r\n\r\n",
		} {
			conn := dialPlain(t, proxyAddr)
			_, _ = io.WriteString(conn, req)
			resp, err := http.ReadResponse(bufio.NewReader(conn), nil)
			if err != nil {
				t.Fatal(err)
			}
			if resp.StatusCode != http.StatusForbidden {
				t.Fatalf("%s %s: status=%d, want 403", name, host, resp.StatusCode)
			}
		}
	}
}
