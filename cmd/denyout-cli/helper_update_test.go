package main

import (
	"strings"
	"testing"
)

func TestVersionHelperRevision(t *testing.T) {
	code, out, _ := capture(t, func() int { return runMain([]string{"version", "--helper-revision"}) })
	if code != 0 || out != "rev3\n" {
		t.Fatalf("%d %q", code, out)
	}
}

func TestCapsNotesOutdatedHelper(t *testing.T) {
	fakeHostOps(t)
	hostOps.cliPath = func() string { return "/home/u/.local/bin/denyout-cli" }
	hostOps.caps = func() (string, error) { return "OK caps caps1 sep1 version=denyout-cli", nil }
	code, out, errS := runHostctl(t, "caps")
	if code != 0 || out != "OK caps caps1 sep1 version=denyout-cli\n" {
		t.Fatalf("%d %q", code, out)
	}
	want := "The protection service is out of date (revision 0, this version needs 3).\n" +
		"Update it, keeping your settings:\n" +
		"  sudo \"/home/u/.local/bin/denyout-cli\" hostctl helper-install --uid 1234 --no-elevate\n"
	if errS != want {
		t.Fatalf("%q", errS)
	}
	// Run from the installed copy: never point the administrator back at it.
	hostOps.cliPath = func() string { return "" }
	_, _, errS = runHostctl(t, "caps")
	if !strings.Contains(errS, `sudo "$(command -v denyout-cli)" hostctl helper-install`) {
		t.Fatalf("%q", errS)
	}
	hostOps.caps = func() (string, error) { return "OK caps caps1 sep1 rev3", nil }
	if _, _, errS = runHostctl(t, "caps"); errS != "" {
		t.Fatalf("current helper: %q", errS)
	}
}
