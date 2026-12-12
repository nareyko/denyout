//go:build linux

package desktop

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/brand"
)

func TestAutostartLinuxIconWrittenAndRemoved(t *testing.T) {
	tmp := t.TempDir()
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(tmp, "cfg"))
	t.Setenv("XDG_DATA_HOME", filepath.Join(tmp, "data"))
	icon := filepath.Join(tmp, "data", "icons", "denyout.png")

	if err := registerAutostartLinux(filepath.Join(tmp, "denyout")); err != nil {
		t.Fatal(err)
	}
	got, err := os.ReadFile(icon)
	if err != nil || !bytes.Equal(got, brand.IconPNG) {
		t.Fatalf("icon not written: %v", err)
	}
	entry, err := os.ReadFile(filepath.Join(tmp, "cfg", "autostart", "denyout.desktop"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(entry), "\nIcon="+icon+"\n") {
		t.Fatalf("desktop entry lacks Icon=:\n%s", entry)
	}

	if err := unregisterAutostartLinux(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(icon); !os.IsNotExist(err) {
		t.Fatalf("icon left behind: %v", err)
	}
	if autostartRegisteredLinux() {
		t.Fatal("still registered")
	}
}
