package desktop

import (
	"errors"
	"fmt"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/hostguard"
)

func useHelperRevision(t *testing.T, rev *hostguard.HelperUpdateCheck, update func(int) (bool, error)) {
	t.Helper()
	useFakeHelper(t, &fakeHelper{})
	helper.revision = func() hostguard.HelperUpdateCheck { return *rev }
	helper.update = update
	forgetHelperRevision()
	t.Cleanup(forgetHelperRevision)
}

func TestProblemsShowOutdatedHelper(t *testing.T) {
	rev := hostguard.HelperUpdateCheck{Running: true, Revision: 0, Outdated: true}
	asked := 0
	useHelperRevision(t, &rev, func(int) (bool, error) { asked++; return true, nil })
	a := newManagedApp(t)
	if !a.GetProblems().HelperOutdated || !a.GetUISnapshot().HelperOutdated {
		t.Fatal("outdated helper must show in Problems and the nav")
	}
	if asked != 0 {
		t.Fatal("showing the notice must never ask for a password")
	}
	rev = hostguard.HelperUpdateCheck{Running: true, Revision: hostguard.MinHelperRevision}
	forgetHelperRevision()
	if a.GetProblems().HelperOutdated || a.GetUISnapshot().HelperOutdated {
		t.Fatal("current helper: no notice")
	}
	rev = hostguard.HelperUpdateCheck{}
	forgetHelperRevision()
	if a.GetProblems().HelperOutdated {
		t.Fatal("no helper: no notice")
	}
}

// Fakes without the revision seam (older tests) must not show the notice or panic.
func TestOutdatedHelperNilSeams(t *testing.T) {
	useFakeHelper(t, &fakeHelper{})
	if helperOutdated() {
		t.Fatal("nil seam")
	}
	if err := newManagedApp(t).UIUpdateHelper(); !errors.Is(err, hostguard.ErrUnsupported) {
		t.Fatal(err)
	}
}

func TestUIUpdateHelperCancel(t *testing.T) {
	rev := hostguard.HelperUpdateCheck{Running: true, Outdated: true}
	useHelperRevision(t, &rev, func(int) (bool, error) {
		return false, fmt.Errorf("%w: %w", hostguard.ErrNotAuthorized, hostguard.ErrNeedsAdmin)
	})
	a := newManagedApp(t)
	err := a.UIUpdateHelper()
	if err == nil || !strings.HasPrefix(err.Error(), "Update cancelled.") {
		t.Fatal(err)
	}
	if !a.GetProblems().HelperOutdated {
		t.Fatal("notice must stay after cancel")
	}
}

func TestUIUpdateHelperErrors(t *testing.T) {
	for in, want := range map[error]string{
		nil: "",
		fmt.Errorf("%w: x", hostguard.ErrHelperSourceOutdated):   "This copy of DenyOut cannot update the service.",
		fmt.Errorf("%w: x", hostguard.ErrHelperUpdateNotApplied): "The service did not update.",
	} {
		got := helperUpdateError(in)
		if (want == "") != (got == nil) || (got != nil && !strings.HasPrefix(got.Error(), want)) {
			t.Errorf("%v -> %v", in, got)
		}
		if got != nil && strings.Contains(got.Error(), "—") {
			t.Errorf("em dash in %q", got)
		}
	}
}

// Snapshot polls reuse the answer; an update makes the next poll ask again.
func TestHelperRevisionCached(t *testing.T) {
	rev := hostguard.HelperUpdateCheck{Running: true, Outdated: true}
	useHelperRevision(t, &rev, func(int) (bool, error) {
		rev = hostguard.HelperUpdateCheck{Running: true, Revision: hostguard.MinHelperRevision}
		return true, nil
	})
	asks := 0
	inner := helper.revision
	helper.revision = func() hostguard.HelperUpdateCheck { asks++; return inner() }
	a := newManagedApp(t)
	for range 5 {
		_ = a.GetUISnapshot()
		_ = a.GetProblems()
	}
	if asks != 1 {
		t.Fatalf("asked the service %d times", asks)
	}
	if err := a.UIUpdateHelper(); err != nil {
		t.Fatal(err)
	}
	if a.GetProblems().HelperOutdated || asks != 2 {
		t.Fatalf("after update: outdated=%v asks=%d", a.GetProblems().HelperOutdated, asks)
	}
}

func TestUIUpdateHelperFailedTellsTheTruth(t *testing.T) {
	rev := hostguard.HelperUpdateCheck{Running: true, Outdated: true}
	useHelperRevision(t, &rev, func(int) (bool, error) {
		return false, fmt.Errorf("%w: %w", hostguard.ErrHelperUpdateFailed, hostguard.ErrNeedsAdmin)
	})
	err := newManagedApp(t).UIUpdateHelper()
	if err == nil || !strings.HasPrefix(err.Error(), "The update failed. Web traffic may be blocked") {
		t.Fatal(err)
	}
}
