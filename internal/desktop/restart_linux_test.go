//go:build linux

package desktop

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"testing"
	"time"
)

func TestProgramsStartedBefore(t *testing.T) {
	proc := t.TempDir()
	write := func(path, s string) {
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(s), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(proc, "stat"), "cpu 0\nbtime 1000\n")
	// pid, name, seconds after boot
	for _, p := range []struct {
		pid   int
		name  string
		after int
	}{{1, "claude", 10}, {2, "code", 500}, {3, "bash", 10}, {4, "claude", 20}} {
		write(filepath.Join(proc, fmt.Sprint(p.pid), "stat"),
			fmt.Sprintf("%d (%s) S 1 1 1 0 -1 0 0 0 0 0 0 0 0 0 20 0 1 0 %d 0", p.pid, p.name, p.after*clockTicks))
	}
	got := programsStartedBefore(proc, time.Unix(1100, 0), os.Getuid())
	if !slices.Equal(got, []string{"Claude"}) {
		t.Fatal(got)
	}
}
