package notify

import (
	"os"
	"path/filepath"
	"sync"

	"github.com/nareyko/denyout/internal/brand"
)

var (
	iconOnce sync.Once
	iconFile string
)

// iconPath returns the brand PNG for toasts, written once per process into
// the per-user cache dir (never a shared temp dir). "" when unavailable: the
// toast then shows without an icon, as before.
//
// Passing a path (not bytes) matters: beeep turns []byte icons into
// world-listed temp files under os.TempDir().
func iconPath() string {
	iconOnce.Do(func() {
		cache, err := os.UserCacheDir()
		if err != nil {
			return
		}
		dir := filepath.Join(cache, "denyout")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return
		}
		p := filepath.Join(dir, "notify-icon.png")
		if brand.WriteIcon(p) == nil {
			iconFile = p
		}
	})
	return iconFile
}

// iconArgs is the notify-send --icon flag, or nil without an icon.
func iconArgs() []string {
	if p := iconPath(); p != "" {
		return []string{"--icon=" + p}
	}
	return nil
}
