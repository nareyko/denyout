package proxy_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nareyko/denyout/internal/proxy"
)

// The root helper loads the owner's CA; it must never create files in an owner-chosen directory.
func TestLoadPersistentCANeverCreatesAndRefusesSymlinks(t *testing.T) {
	dir := t.TempDir()
	if _, err := proxy.LoadPersistentCA(dir); err == nil {
		t.Fatal("loaded a CA from an empty dir")
	}
	if entries, _ := os.ReadDir(dir); len(entries) != 0 {
		t.Fatalf("LoadPersistentCA created files: %v", entries)
	}

	if _, err := proxy.LoadOrCreatePersistentCA(dir); err != nil {
		t.Fatal(err)
	}
	if _, err := proxy.LoadPersistentCA(dir); err != nil {
		t.Fatalf("existing CA not loaded: %v", err)
	}

	// Planted symlink in place of ca.crt: refused, and the victim file is untouched.
	victim := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := t.TempDir()
	if err := os.Symlink(victim, filepath.Join(link, "ca.crt")); err != nil {
		t.Skip("symlinks unavailable")
	}
	if _, err := proxy.LoadPersistentCA(link); err == nil {
		t.Fatal("followed a symlinked ca.crt")
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatalf("victim file was overwritten: %q", b)
	}
}
