package main

import (
	"context"
	"net"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/proxy"
)

func TestManagedPolicy(t *testing.T) {
	now := time.Now()
	p := hostguard.Policy{
		Profile:    "agent",
		Allow:      []string{"a.example"},
		TimedAllow: map[string]time.Time{"live.example": now.Add(time.Hour), "gone.example": now.Add(-time.Hour)},
	}
	cfg, profile, err := managedPolicy(p, now)
	if err != nil || profile != "agent" {
		t.Fatalf("%q %v", profile, err)
	}
	have := map[string]bool{}
	for _, r := range cfg.Allow {
		have[r.Host] = true
	}
	if !have["a.example"] || !have["live.example"] || have["gone.example"] {
		t.Fatalf("allow rules: %+v", cfg.Allow)
	}
	if cfg.AllowPrivate {
		t.Fatal("private addresses must stay blocked by default")
	}
}

// The managed proxy uses the listener and CA it was handed, and writes its log
// group-readable.
func TestStartManagedProxy(t *testing.T) {
	dir := t.TempDir()
	if _, err := proxy.LoadOrCreatePersistentCA(dir); err != nil {
		t.Fatal(err)
	}
	cert, _ := os.ReadFile(filepath.Join(dir, "ca.crt"))
	key, _ := os.ReadFile(filepath.Join(dir, "ca.key"))
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	log := filepath.Join(dir, "audit.jsonl")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	srv, sink, err := startManagedProxy(ctx, hostguard.ManagedProxyConfig{
		Policy: hostguard.DefaultPolicy(), CACertPEM: string(cert), CAKeyPEM: string(key), AuditPath: log,
	}, ln, nil, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	defer sink.Close()
	defer srv.Close()
	if srv.Addr() != ln.Addr().String() {
		t.Fatalf("listening on %s, want %s", srv.Addr(), ln.Addr())
	}
	fi, err := os.Stat(log)
	if err != nil || fi.Mode().Perm() != 0o640 {
		t.Fatalf("audit log mode: %v %v", fi, err)
	}
}
