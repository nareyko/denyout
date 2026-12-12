//go:build linux

package hostguard

import (
	"strings"
	"testing"
)

func handleCapsReplyForTest() (string, error) { return handleCaps(Request{}, Spec{}) }

func TestHandoverGuardRules(t *testing.T) {
	r := renderHandoverGuard([]int{1000, 1001})
	for _, want := range []string{
		"add table inet denyout_handover\ndelete table inet denyout_handover\n",
		"type filter hook output priority 0; policy accept;",
		"meta skuid 1000 tcp dport { 80, 443 } ip daddr != 127.0.0.0/8 reject with tcp reset",
		"meta skuid 1001 tcp dport { 80, 443 } ip6 daddr != ::1 reject with tcp reset",
		"meta skuid 1000 udp dport 443 drop",
	} {
		if !strings.Contains(r, want) {
			t.Errorf("missing %q in\n%s", want, r)
		}
	}
	// Never the helper's own tables: helpers delete those when they stop.
	if strings.Contains(r, "table inet denyout\n") || strings.Contains(r, "table ip denyout") {
		t.Fatal(r)
	}
}
