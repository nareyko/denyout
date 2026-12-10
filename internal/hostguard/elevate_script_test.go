package hostguard

import (
	"slices"
	"strings"
	"testing"
)

// Paths come from the user's environment: they must reach the interpreter as data.
func TestElevationScriptsKeepPathsOutOfTheSource(t *testing.T) {
	exe := `C:\Users\x$(calc)\denyout-cli.exe`
	args := []string{"hostctl", "apply", "--ca", `C:\Users\x$(calc)\ca.crt`}

	w := windowsElevateCmd(exe, args)
	if !slices.Equal(w.Args[1:], []string{"-NoProfile", "-Command", powershellElevate}) {
		t.Fatalf("%q", w.Args)
	}
	if !slices.Contains(w.Env, "DENYOUT_ELEVATE_EXE="+exe) ||
		!slices.Contains(w.Env, "DENYOUT_ELEVATE_ARGS="+strings.Join(args, " ")) {
		t.Fatal("command not passed in the environment")
	}

	d := darwinElevateCmd(`/Users/a"b/denyout-cli`, args)
	if len(d.Args) != 5 || d.Args[2] != osascriptElevate || !strings.HasPrefix(d.Args[4], `'/Users/a"b/denyout-cli' 'hostctl'`) {
		t.Fatalf("%q", d.Args)
	}
}
