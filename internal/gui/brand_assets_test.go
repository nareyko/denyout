package gui

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"testing"
)

// The gui page ships its own copies of the brand font and logos. They must stay
// byte-identical to the desktop copies so the two pages never drift apart.
func TestBrandAssetsMatchDesktop(t *testing.T) {
	files := []string{
		"fonts/dm-sans-latin-wght-normal.woff2",
		"fonts/OFL-DM-Sans.txt",
		"logo.svg",
		"logo-white.svg",
	}
	for _, name := range files {
		gui, err := os.ReadFile(filepath.Join("static", filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read gui copy %s: %v", name, err)
		}
		desktop, err := os.ReadFile(filepath.Join("..", "desktop", "static", filepath.FromSlash(name)))
		if err != nil {
			t.Fatalf("read desktop copy %s: %v", name, err)
		}
		if !bytes.Equal(gui, desktop) {
			t.Errorf("%s differs from internal/desktop/static/%s; copy it again", name, name)
		}
		embedded, err := fs.ReadFile(staticFS, "static/"+name)
		if err != nil {
			t.Fatalf("%s is not embedded: %v", name, err)
		}
		if !bytes.Equal(embedded, gui) {
			t.Errorf("embedded %s differs from the file on disk", name)
		}
	}
}
