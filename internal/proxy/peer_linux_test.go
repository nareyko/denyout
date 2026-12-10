//go:build linux

package proxy

import (
	"context"
	"io"
	"net"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/audit"
	"github.com/nareyko/denyout/internal/policy"
)

func TestWasRedirected(t *testing.T) {
	local := &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 18443}
	for _, c := range []struct {
		ip   string
		port int
		want bool
	}{
		{"93.184.216.34", 443, true},
		{"93.184.216.34", 80, true},
		{"127.0.0.1", 18443, false}, // direct connection to the listener
		{"93.184.216.34", 8080, false},
	} {
		got := wasRedirected(&net.TCPAddr{IP: net.ParseIP(c.ip), Port: c.port}, local)
		if got != c.want {
			t.Errorf("%s:%d got %v want %v", c.ip, c.port, got, c.want)
		}
	}
}

func TestSocketUID(t *testing.T) {
	const table = `  sl  local_address rem_address   st tx_queue rx_queue tr tm->when retrnsmt   uid  timeout inode
   0: 0100007F:480B 00000000:0000 0A 00000000:00000000 00:00000000 00000000  1000        0 1 1
   1: 0100007F:C350 0100007F:480B 01 00000000:00000000 00:00000000 00000000     0        0 2 1
   2: 0100007F:C351 0100007F:480B 01 00000000:00000000 00:00000000 00000000  1000        0 3 1
`
	for _, c := range []struct {
		local string
		uid   int
		ok    bool
	}{{"0100007F:C350", 0, true}, {"0100007F:C351", 1000, true}, {"0100007F:C352", 0, false}} {
		uid, ok := socketUID(strings.NewReader(table), c.local, "0100007F:480B")
		if uid != c.uid || ok != c.ok {
			t.Errorf("%s: got %d %v", c.local, uid, ok)
		}
	}
}

// A transparent proxy closes a direct connection from an unprivileged local program
// without answering.
func TestTransparentRefusesDirectConnection(t *testing.T) {
	if os.Geteuid() == 0 {
		t.Skip("root connections are served")
	}
	cfg, err := policy.LoadBytes([]byte("apiVersion: denyout/v1\nkind: Config\nmode: enforce\n"))
	if err != nil {
		t.Fatal(err)
	}
	sink, err := audit.Open(t.TempDir()+"/audit.jsonl", false, "test")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = sink.Close() })
	ctx, cancel := context.WithCancel(context.Background())
	t.Cleanup(cancel)
	srv, err := Start(ctx, Config{Engine: policy.NewEngine(cfg), Audit: sink, SessionID: "t", Version: "test", Transparent: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = srv.Close() })
	c, err := net.Dial("tcp", srv.Addr())
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))
	_, _ = io.WriteString(c, "GET / HTTP/1.1\r\nHost: blocked.example\r\n\r\n")
	b, _ := io.ReadAll(c)
	if len(b) != 0 {
		t.Fatalf("direct connection was served: %q", b)
	}
}
