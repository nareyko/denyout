package diag

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/nareyko/denyout/internal/proxy"
)

// With the key held by the helper, a copy of its certificate alone is healthy; any
// other certificate without a key is not.
func TestSelfCheckAcceptsHelperHeldKey(t *testing.T) {
	helperDir, userDir := t.TempDir(), t.TempDir()
	if _, err := proxy.LoadOrCreatePersistentCA(helperDir); err != nil {
		t.Fatal(err)
	}
	cert, err := os.ReadFile(filepath.Join(helperDir, "ca.crt"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(userDir, "ca.crt"), cert, 0o644); err != nil {
		t.Fatal(err)
	}
	old := helperCACert
	t.Cleanup(func() { helperCACert = old })

	helperCACert = filepath.Join(helperDir, "ca.crt")
	for _, c := range SelfCheck(userDir, true) {
		if c.Status != OK {
			t.Fatalf("%+v", c)
		}
	}
	helperCACert = filepath.Join(helperDir, "absent")
	if got := SelfCheck(userDir, true); got[0].Status != Fail {
		t.Fatalf("%+v", got)
	}
}
