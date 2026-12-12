package brand

import (
	"bytes"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestIconPNGIsPNG(t *testing.T) {
	if !bytes.HasPrefix(IconPNG, []byte("\x89PNG\r\n\x1a\n")) {
		t.Fatal("embedded icon is not a PNG")
	}
}

func TestWriteIconCreatesAndReplacesSymlink(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "a", "b", "denyout.png")
	if err := WriteIcon(path); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(path)
	if err != nil || !bytes.Equal(got, IconPNG) {
		t.Fatalf("icon not written: %v", err)
	}
	if err := WriteIcon(path); err != nil { // idempotent
		t.Fatal(err)
	}
	if runtime.GOOS == "windows" {
		return
	}
	victim := filepath.Join(dir, "victim")
	if err := os.WriteFile(victim, []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link.png")
	if err := os.Symlink(victim, link); err != nil {
		t.Fatal(err)
	}
	if err := WriteIcon(link); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(victim); string(b) != "keep" {
		t.Fatal("symlink target was overwritten")
	}
	if fi, err := os.Lstat(link); err != nil || !fi.Mode().IsRegular() {
		t.Fatalf("symlink not replaced by a regular file: %v", err)
	}
}
