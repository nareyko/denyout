package proxy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nareyko/denyout/internal/proxy"
)

func TestCAFromPEM(t *testing.T) {
	dir := t.TempDir()
	created, err := proxy.LoadOrCreatePersistentCA(dir)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(created.CertFile())
	if err != nil {
		t.Fatal(err)
	}
	key, err := os.ReadFile(filepath.Join(dir, "ca.key"))
	if err != nil {
		t.Fatal(err)
	}
	loaded, err := proxy.CAFromPEM(cert, key)
	if err != nil || loaded.Fingerprint() != created.Fingerprint() {
		t.Fatalf("load: %v", err)
	}
	if _, err := loaded.Leaf("example.test"); err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.CAFromPEM(cert, nil); err == nil {
		t.Fatal("accepted a certificate without its key")
	}
}
