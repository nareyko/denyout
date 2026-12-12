//go:build linux

package desktop

import (
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/nareyko/denyout/internal/hostguard"
)

// restartable maps a process name (as in /proc/PID/comm) to what to call it. Browsers
// are left out: browser_trust.go handles them.
var restartable = map[string]string{
	"claude": "Claude", "claude-desktop": "Claude", "cursor": "Cursor", "cursor-agent": "cursor-agent",
	"codex": "Codex", "code": "VS Code", "windsurf": "Windsurf", "zed-editor": "Zed",
	"node": "Node programs", "java": "Java programs", "slack": "Slack", "Discord": "Discord",
	"teams": "Teams", "zoom": "Zoom",
}

// clockTicks is USER_HZ, 100 on the Linux systems DenyOut supports.
const clockTicks = 100

func programsOlderThanCA() []string {
	fi, err := os.Stat(hostguard.LinuxSystemCACert)
	if err != nil {
		return nil
	}
	return programsStartedBefore("/proc", fi.ModTime(), os.Getuid())
}

// programsStartedBefore lists the restartable programs of uid that started before t.
func programsStartedBefore(proc string, t time.Time, uid int) []string {
	boot := bootTime(proc)
	if boot.IsZero() {
		return nil
	}
	dirs, _ := filepath.Glob(filepath.Join(proc, "[0-9]*"))
	var out []string
	for _, dir := range dirs {
		fi, err := os.Stat(dir)
		if err != nil {
			continue
		}
		if st, ok := fi.Sys().(*syscall.Stat_t); !ok || int(st.Uid) != uid {
			continue
		}
		b, err := os.ReadFile(filepath.Join(dir, "stat"))
		if err != nil {
			continue
		}
		s := string(b)
		open, end := strings.IndexByte(s, '('), strings.LastIndexByte(s, ')')
		if open < 0 || end < open {
			continue
		}
		name, ok := restartable[s[open+1:end]]
		if !ok || slices.Contains(out, name) {
			continue
		}
		// Field 22 (starttime) is the 20th after the name.
		rest := strings.Fields(s[end+1:])
		if len(rest) < 20 {
			continue
		}
		ticks, err := strconv.ParseInt(rest[19], 10, 64)
		if err == nil && boot.Add(time.Duration(ticks)*(time.Second/clockTicks)).Before(t) {
			out = append(out, name)
		}
	}
	slices.Sort(out)
	return out
}

func bootTime(proc string) time.Time {
	b, err := os.ReadFile(filepath.Join(proc, "stat"))
	if err != nil {
		return time.Time{}
	}
	for _, line := range strings.Split(string(b), "\n") {
		if v, ok := strings.CutPrefix(line, "btime "); ok {
			if sec, err := strconv.ParseInt(strings.TrimSpace(v), 10, 64); err == nil {
				return time.Unix(sec, 0)
			}
		}
	}
	return time.Time{}
}
