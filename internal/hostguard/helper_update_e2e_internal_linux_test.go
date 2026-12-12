//go:build linux && e2e

package hostguard

import (
	"fmt"
	"os"
	"strconv"
	"testing"
	"time"
)

// TestE2EHoldHandoverGuard is an installer stuck in the hand-over: it holds the guard
// (re-arming it) until the script kills it. Used by scripts/docker/protect-helper-update.sh
// to check that a killed installer cannot leave the computer offline.
func TestE2EHoldHandoverGuard(t *testing.T) {
	if os.Getenv("DENYOUT_E2E_HANDOVER") != "1" {
		t.Skip("set DENYOUT_E2E_HANDOVER=1")
	}
	uid, _ := strconv.Atoi(os.Getenv("DENYOUT_E2E_UID"))
	if _, err := holdHandoverGuard([]int{uid}); err != nil {
		t.Fatal(err)
	}
	fmt.Println("guard-held")
	time.Sleep(10 * time.Minute)
}
