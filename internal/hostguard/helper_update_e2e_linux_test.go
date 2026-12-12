//go:build linux && e2e

package hostguard_test

import (
	"fmt"
	"os"
	"strconv"
	"testing"

	"github.com/nareyko/denyout/internal/hostguard"
)

// TestE2EUpdateHelper is the desktop's Update button without the window: it runs
// hostguard.UpdateHelper as the desktop user would. Used by
// scripts/docker/protect-helper-update.sh; prints the outcome for the script to check.
func TestE2EUpdateHelper(t *testing.T) {
	if os.Getenv("DENYOUT_E2E_HELPER_UPDATE") != "1" {
		t.Skip("set DENYOUT_E2E_HELPER_UPDATE=1")
	}
	uid, _ := strconv.Atoi(os.Getenv("DENYOUT_E2E_UID"))
	updated, err := hostguard.UpdateHelper(uid)
	fmt.Printf("update-result updated=%v err=%v\n", updated, err)
}
