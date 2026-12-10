//go:build linux

package hostguard

import (
	"errors"
	"testing"
)

func TestHelperCopyGetsNoCapability(t *testing.T) {
	for exe, want := range map[string]bool{
		"/usr/lib/denyout/denyout-cli":           true,
		"/usr/lib/denyout/denyout-cli (deleted)": true,
		"/usr/local/bin/denyout-cli":             false,
		"/home/u/.local/bin/denyout-cli":         false,
	} {
		if got := isHelperCopy(exe); got != want {
			t.Errorf("%s: got %v want %v", exe, got, want)
		}
	}
}

func TestApplyReplyRequiresCurrentHelper(t *testing.T) {
	if err := checkHelperReply("apply", "OK quic1 capin1"); !errors.Is(err, ErrHelperUnavailable) {
		t.Fatalf("an older helper must be reinstalled, got %v", err)
	}
	if err := checkHelperReply("apply", replyApply); err != nil {
		t.Fatal(err)
	}
	if err := checkHelperReply("remove", "OK quic1"); err != nil {
		t.Fatalf("turning Protect off must work with an older helper: %v", err)
	}
}
