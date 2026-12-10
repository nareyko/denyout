//go:build linux

package hostguard

import "testing"

func TestIsHelperCmdline(t *testing.T) {
	for line, want := range map[string]bool{
		"/usr/lib/denyout/denyout-cli\x00hostctl\x00helper-serve\x00":   true,
		"/home/u/.local/bin/denyout\x00hostctl\x00helper-serve\x00":     true,
		"/usr/bin/denyout-cli\x00hostctl\x00managed-proxy\x00":          false,
		"/bin/sh\x00-c\x00denyout-cli hostctl helper-serve\x00":         false,
		"/usr/bin/vim\x00hostctl\x00helper-serve\x00":                   false,
		"/usr/lib/denyout/denyout-cli\x00hostctl\x00helper-serve\x00-x": false,
		"": false,
	} {
		if got := isHelperCmdline([]byte(line)); got != want {
			t.Errorf("%q: %v want %v", line, got, want)
		}
	}
}
