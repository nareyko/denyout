package notify

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/brand"
)

func TestIconPathInUserCacheDir(t *testing.T) {
	p := iconPath()
	if p == "" {
		t.Skip("no user cache dir here")
	}
	cache, err := os.UserCacheDir()
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Dir(p) != filepath.Join(cache, "denyout") {
		t.Fatalf("icon %q outside %q", p, cache)
	}
	if strings.HasPrefix(p, os.TempDir()+string(filepath.Separator)) && !strings.HasPrefix(cache, os.TempDir()) {
		t.Fatalf("icon %q in shared temp dir", p)
	}
	got, err := os.ReadFile(p)
	if err != nil || !bytes.Equal(got, brand.IconPNG) {
		t.Fatalf("icon content: %v", err)
	}
	if a := iconArgs(); len(a) != 1 || a[0] != "--icon="+p {
		t.Fatalf("iconArgs=%v", a)
	}
}
