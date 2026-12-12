package hostguard

import (
	"errors"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

func TestParseRevisionTag(t *testing.T) {
	for tag, want := range map[string]int{"rev0": 0, "rev1": 1, "rev42": 42, "rev999999": 999999} {
		if n, ok := ParseRevisionTag(tag); !ok || n != want {
			t.Errorf("%q: %d %v", tag, n, ok)
		}
	}
	for _, tag := range []string{"rev", "revx", "rev-1", "rev+1", "rev01", "rev1a", "rev 1", "rev1234567", "Rev1", "xrev1", "rev１"} {
		if n, ok := ParseRevisionTag(tag); ok {
			t.Errorf("%q parsed as %d", tag, n)
		}
	}
	if RevisionTag(HelperRevision) != "rev3" {
		t.Fatal(RevisionTag(HelperRevision))
	}
}

func TestCapsReplyRevision(t *testing.T) {
	cases := []struct {
		line     string
		rev      int
		outdated bool
	}{
		// v0.4.21 to v0.5.0: no revision; version= is the file name.
		{"OK caps caps1 quic1 tun1 vpn1 fail1 audit1 capin1 pcap1 sep1 version=denyout-cli", 0, true},
		{"OK caps caps1 quic1 sep1 rev1 version=denyout-cli", 1, true}, // v0.5.1
		{"OK caps caps1 quic1 sep1 rev2 version=denyout-cli", 2, true},
		{"OK caps caps1 quic1 sep1 rev3 version=denyout-cli", 3, false},
		{"OK caps caps1 rev2 sep1", 2, true},
		{"OK caps caps1 rev1 rev3 rev2", 3, false},
		{"OK caps caps1 revx rev01 rev-5 sep1", 0, true},
		{"ERR unknown verb", 0, false}, // not a helper reply: no notice
	}
	for _, c := range cases {
		r := ParseCapsReply(c.line)
		if r.Revision != c.rev || r.Outdated() != c.outdated {
			t.Errorf("%q: rev %d outdated %v", c.line, r.Revision, r.Outdated())
		}
		for _, x := range r.Caps {
			if _, ok := ParseRevisionTag(x); ok {
				t.Errorf("%q: revision %q kept as a capability", c.line, x)
			}
		}
	}
}

// legacyParseCaps is ParseCapsReply as shipped in v0.4.21 to v0.5.0.
func legacyParseCaps(resp string) CapsReply {
	out := CapsReply{Raw: resp}
	if !strings.HasPrefix(resp, "OK") {
		return out
	}
	out.OK = true
	for _, f := range strings.Fields(resp) {
		switch {
		case f == "OK" || f == "caps":
			continue
		case strings.HasPrefix(f, "version="):
			out.Version = strings.TrimPrefix(f, "version=")
		default:
			out.Caps = append(out.Caps, f)
		}
	}
	return out
}

// Older apps must keep working with this helper: the revision is one more tag to them.
func TestRevisionTagIgnoredByOlderApps(t *testing.T) {
	line, _ := handleCapsReplyForTest()
	if !slices.Contains(strings.Fields(line), "rev3") {
		t.Fatalf("caps reply lacks the revision: %q", line)
	}
	old := legacyParseCaps(line)
	if !old.OK || len(old.MissingRequired(RequiredProtectCaps)) != 0 {
		t.Fatalf("old app would refuse this helper: %+v", old)
	}
}

type fakeUpdate struct {
	revs      []int // revision the helper reports, call by call (last one repeats)
	capsErr   error
	calls     int
	src       string
	installed bool
	srcRev    int
	elevErr   error
	elevated  [][]string
	root      bool
	installs  int
}

func (f *fakeUpdate) updater() helperUpdater {
	return helperUpdater{
		caps: func() (CapsReply, error) {
			if f.capsErr != nil {
				return CapsReply{}, f.capsErr
			}
			r := f.revs[min(f.calls, len(f.revs)-1)]
			f.calls++
			return ParseCapsReply("OK caps caps1 sep1 " + RevisionTag(r)), nil
		},
		source:         func() (string, error) { return f.src, nil },
		isInstalled:    func(string) bool { return f.installed },
		sourceRevision: func(string) (int, error) { return f.srcRev, nil },
		isRoot:         func() bool { return f.root },
		install:        func(int) error { f.installs++; return nil },
		elevate: func(exe string, args []string) error {
			f.elevated = append(f.elevated, append([]string{exe}, args...))
			return f.elevErr
		},
		settle: 50 * time.Millisecond,
		sleep:  func(time.Duration) {},
	}
}

func TestUpdateHelperInstallsOnce(t *testing.T) {
	f := &fakeUpdate{revs: []int{MinHelperRevision - 1, MinHelperRevision}, src: "/home/u/.local/bin/denyout-cli", srcRev: MinHelperRevision}
	ok, err := f.updater().run(1000)
	if err != nil || !ok {
		t.Fatal(ok, err)
	}
	want := []string{"/home/u/.local/bin/denyout-cli", "hostctl", "helper-install", "--uid", "1000", "--no-elevate"}
	if len(f.elevated) != 1 || !slices.Equal(f.elevated[0], want) {
		t.Fatalf("elevated %v", f.elevated)
	}
}

func TestUpdateHelperAsRootNoPrompt(t *testing.T) {
	f := &fakeUpdate{revs: []int{MinHelperRevision - 1, MinHelperRevision}, src: "/usr/local/bin/denyout-cli", srcRev: MinHelperRevision, root: true}
	if ok, err := f.updater().run(1000); err != nil || !ok || f.installs != 1 || len(f.elevated) != 0 {
		t.Fatal(ok, err, f.installs, f.elevated)
	}
}

func TestUpdateHelperNeverDowngrades(t *testing.T) {
	for _, rev := range []int{MinHelperRevision, MinHelperRevision + 1, 9} {
		f := &fakeUpdate{revs: []int{rev}, src: "/x/denyout-cli", srcRev: MinHelperRevision}
		ok, err := f.updater().run(1000)
		if ok || err != nil || len(f.elevated) != 0 {
			t.Fatalf("rev %d: %v %v %v", rev, ok, err, f.elevated)
		}
	}
}

// The app must never ask for a password to install the old copy again, or a
// denyout-cli that is not newer than the running helper (stale one on PATH).
func TestUpdateHelperRefusesOldSource(t *testing.T) {
	for name, f := range map[string]*fakeUpdate{
		"installed copy": {revs: []int{MinHelperRevision - 1}, src: "/usr/lib/denyout/denyout-cli", srcRev: MinHelperRevision, installed: true},
		"old cli":        {revs: []int{MinHelperRevision - 1}, src: "/usr/local/bin/denyout-cli", srcRev: 0},
	} {
		_, err := f.updater().run(1000)
		if !errors.Is(err, ErrHelperSourceOutdated) || len(f.elevated) != 0 {
			t.Fatalf("%s: %v %v", name, err, f.elevated)
		}
	}
}

func TestUpdateHelperCancelKeepsOldHelper(t *testing.T) {
	f := &fakeUpdate{revs: []int{MinHelperRevision - 1}, src: "/x/denyout-cli", srcRev: MinHelperRevision,
		elevErr: fmt.Errorf("%w (linux): %w: sudo: a password is required", ErrNeedsAdmin, ErrElevationRefused)}
	ok, err := f.updater().run(1000)
	if ok || !errors.Is(err, ErrNotAuthorized) || len(f.elevated) != 1 || f.installs != 0 {
		t.Fatal(ok, err, f.elevated, f.installs)
	}
	if !checkRevision(f.updater().caps).Outdated {
		t.Fatal("notice must stay after cancel")
	}
}

// The command ran as root and failed: that is not "cancelled".
func TestUpdateHelperFailedInstallIsNotCancel(t *testing.T) {
	f := &fakeUpdate{revs: []int{MinHelperRevision - 1}, src: "/x/denyout-cli", srcRev: MinHelperRevision,
		elevErr: fmt.Errorf("%w (linux): denyout-cli hostctl helper-install: the helper did not start", ErrNeedsAdmin)}
	ok, err := f.updater().run(1000)
	if ok || !errors.Is(err, ErrHelperUpdateFailed) || errors.Is(err, ErrNotAuthorized) || len(f.elevated) != 1 {
		t.Fatal(ok, err, f.elevated)
	}
}

// If the helper still reports the old revision, report it; never ask again.
func TestUpdateHelperVerifiesRevision(t *testing.T) {
	f := &fakeUpdate{revs: []int{MinHelperRevision - 1}, src: "/x/denyout-cli", srcRev: MinHelperRevision}
	ok, err := f.updater().run(1000)
	if !ok || !errors.Is(err, ErrHelperUpdateNotApplied) || len(f.elevated) != 1 {
		t.Fatal(ok, err, f.elevated)
	}
}

func TestUpdateHelperNeedsRunningHelper(t *testing.T) {
	f := &fakeUpdate{capsErr: ErrHelperUnavailable, src: "/x/denyout-cli", srcRev: MinHelperRevision}
	if _, err := f.updater().run(1000); err == nil || len(f.elevated) != 0 {
		t.Fatal(err, f.elevated)
	}
	if checkRevision(f.updater().caps).Outdated {
		t.Fatal("no helper: no update notice")
	}
}
