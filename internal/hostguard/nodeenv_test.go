package hostguard

import (
	"os"
	"path/filepath"
	"testing"
)

func TestSystemNodeCA(t *testing.T) {
	dir := t.TempDir()
	env := filepath.Join(dir, "environment")
	read := func() string { b, _ := os.ReadFile(env); return string(b) }
	const orig = "PATH=/usr/bin\n"
	if err := os.WriteFile(env, []byte(orig), 0o644); err != nil {
		t.Fatal(err)
	}
	want := orig + NodeEnvMarker + "\nNODE_EXTRA_CA_CERTS=/ca.crt\n"
	for range 2 { // repeating adds nothing
		if err := setSystemNodeCA(env, "/ca.crt", nil); err != nil {
			t.Fatal(err)
		}
		if read() != want {
			t.Fatalf("got %q", read())
		}
	}
	if err := removeSystemNodeCA(env); err != nil || read() != orig {
		t.Fatalf("%v %q", err, read())
	}

	// The user's own setting wins, wherever it is.
	own := filepath.Join(dir, "10-own.conf")
	if err := os.WriteFile(own, []byte("export NODE_EXTRA_CA_CERTS=/corp.pem\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setSystemNodeCA(env, "/ca.crt", []string{filepath.Join(dir, "*.conf")}); err != nil || read() != orig {
		t.Fatalf("%v %q", err, read())
	}
	mine := "NODE_EXTRA_CA_CERTS=/mine.pem\n"
	if err := os.WriteFile(env, []byte(mine), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := setSystemNodeCA(env, "/ca.crt", nil); err != nil || read() != mine {
		t.Fatalf("%v %q", err, read())
	}
	if err := removeSystemNodeCA(env); err != nil || read() != mine {
		t.Fatalf("the user's line was removed: %q", read())
	}
}

func TestNoInspectPolicy(t *testing.T) {
	base := DefaultPolicy()
	next, err := base.With([]string{"noinspect=Zoom.example"})
	if err != nil || len(next.NoInspect) != 1 || next.NoInspect[0] != "zoom.example" {
		t.Fatalf("%v %v", next.NoInspect, err)
	}
	now := next.TimedAllow["x"]
	if !Weakens(base, next, now) {
		t.Fatal("not inspecting a site needs an administrator")
	}
	if Weakens(next, base, now) {
		t.Fatal("inspecting again does not")
	}
	for _, bad := range []string{"noinspect=*.example.com", "noinspect=203.0.113.9", "noinspect=com", "noinspect="} {
		if _, err := base.With([]string{bad}); err == nil {
			t.Errorf("%s accepted", bad)
		}
	}
	if got := PolicyChanges(base, next, now); len(got) != 1 || got[0] != "noinspect=zoom.example" {
		t.Fatal(got)
	}
	if got := PolicyChanges(next, base, now); len(got) != 1 || got[0] != "inspect=zoom.example" {
		t.Fatal(got)
	}
}
