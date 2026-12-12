package desktop

import (
	"errors"
	"slices"
	"testing"

	"github.com/nareyko/denyout/internal/hostguard"
)

// liveManaged is an app attached to a helper that is protecting the computer.
func liveManaged(t *testing.T, f *fakeHelper) *App {
	t.Helper()
	if f.st.Policy.Profile == "" {
		f.st.Policy = hostguard.DefaultPolicy()
	}
	f.st.Enabled, f.st.Port = true, 18443
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	if a.currentMode() != ModeComputer {
		t.Fatal("not attached")
	}
	return a
}

// While a change is with the helper (the password prompt is up), Protect stays on and
// neither memory nor disk says the host is allowed yet.
func checkDuringPrompt(t *testing.T, a *App, f *fakeHelper, hosts ...string) {
	f.onChange = func([]string) {
		if a.currentMode() != ModeComputer {
			t.Error("Protect was switched off while asking")
		}
		a.mu.Lock()
		mem := slices.Clone(a.state.AlwaysAllowHosts)
		a.mu.Unlock()
		disk := LoadState().AlwaysAllowHosts
		for _, h := range hosts {
			if slices.Contains(mem, h) || slices.Contains(disk, h) {
				t.Errorf("%s recorded as allowed before the helper accepted it (mem %v, disk %v)", h, mem, disk)
			}
		}
	}
}

func TestBulkAllowIsOneChangeAndOnePrompt(t *testing.T) {
	f := &fakeHelper{approve: true}
	a := liveManaged(t, f)
	hosts := []string{"a.example", "B.example", "c.example", "a.example", " ", "203.0.113.9"}
	checkDuringPrompt(t, a, f, "a.example", "b.example", "c.example")
	msg, err := a.UIBulkAlwaysAllow(hosts)
	if err == nil {
		t.Fatalf("IP literal must be reported: %q", msg)
	}
	if f.prompts != 1 || len(f.changes) != 1 {
		t.Fatalf("prompts=%d changes=%v, want one", f.prompts, f.changes)
	}
	if want := []string{"allow=a.example", "allow=b.example", "allow=c.example"}; !slices.Equal(f.changes[0], want) {
		t.Fatalf("change %v, want %v", f.changes[0], want)
	}
	if f.enables != 0 {
		t.Fatalf("allow restarted Protect (%d enables)", f.enables)
	}
	for _, h := range []string{"a.example", "b.example", "c.example"} {
		if !slices.Contains(a.state.AlwaysAllowHosts, h) || !slices.Contains(LoadState().AlwaysAllowHosts, h) {
			t.Fatalf("%s missing: %v", h, a.state.AlwaysAllowHosts)
		}
	}
	if a.currentMode() != ModeComputer || !a.state.ProtectionOn {
		t.Fatal("protection must stay on")
	}
}

func TestBulkAllowCancelledAllowsNothing(t *testing.T) {
	f := &fakeHelper{}
	a := liveManaged(t, f)
	a.rememberKeep("a.example", "secret_in_url")
	checkDuringPrompt(t, a, f, "a.example", "b.example")
	if _, err := a.UIBulkAlwaysAllow([]string{"a.example", "b.example"}); !errors.Is(err, hostguard.ErrNotAuthorized) {
		t.Fatalf("err=%v", err)
	}
	if f.prompts != 1 || f.enables != 0 {
		t.Fatalf("prompts=%d enables=%d", f.prompts, f.enables)
	}
	if len(a.state.AlwaysAllowHosts) != 0 || len(LoadState().AlwaysAllowHosts) != 0 || len(f.st.Policy.Allow) != 0 {
		t.Fatalf("cancelled hosts kept: state %v helper %v", a.state.AlwaysAllowHosts, f.st.Policy.Allow)
	}
	if !a.state.RememberedKeep("a.example", "secret_in_url") {
		t.Fatal("a cancelled allow must not forget the user's Keep")
	}
	if a.currentMode() != ModeComputer || !a.state.ProtectionOn {
		t.Fatal("protection must stay on")
	}
}

func TestSingleAllowChangesPolicyInPlace(t *testing.T) {
	f := &fakeHelper{approve: true}
	a := liveManaged(t, f)
	checkDuringPrompt(t, a, f, "new.example")
	if err := a.UIAlwaysAllowHost("new.example", ""); err != nil {
		t.Fatal(err)
	}
	if f.prompts != 1 || len(f.changes) != 1 || f.enables != 0 {
		t.Fatalf("prompts=%d changes=%v enables=%d", f.prompts, f.changes, f.enables)
	}
	if !slices.Contains(a.state.AlwaysAllowHosts, "new.example") {
		t.Fatalf("%v", a.state.AlwaysAllowHosts)
	}
	// Allowing it again is no change, so no prompt.
	f.onChange = nil
	if err := a.UIAlwaysAllowHost("new.example", ""); err != nil {
		t.Fatal(err)
	}
	if f.prompts != 1 || len(f.changes) != 1 {
		t.Fatalf("re-allow asked again: prompts=%d changes=%v", f.prompts, f.changes)
	}
}

// Every newly allowed host still needs authorisation, even next to one already allowed.
func TestBulkAllowWithOneNewHostStillAsks(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Policy: hostguard.Policy{Profile: "browse", Allow: []string{"old.example"}}}}
	a := liveManaged(t, f)
	if _, err := a.UIBulkAlwaysAllow([]string{"old.example", "new.example"}); !errors.Is(err, hostguard.ErrNotAuthorized) {
		t.Fatalf("err=%v", err)
	}
	if f.prompts != 1 || !slices.Equal(f.changes[0], []string{"allow=new.example"}) {
		t.Fatalf("prompts=%d changes=%v", f.prompts, f.changes)
	}
	if !slices.Equal(a.state.AlwaysAllowHosts, []string{"old.example"}) {
		t.Fatalf("%v", a.state.AlwaysAllowHosts)
	}
}

func TestAllowOnceChangesPolicyInPlace(t *testing.T) {
	f := &fakeHelper{approve: true}
	a := liveManaged(t, f)
	f.onChange = func([]string) {
		a.mu.Lock()
		n := len(a.state.TimedAllows)
		a.mu.Unlock()
		if n != 0 || len(LoadState().TimedAllows) != 0 {
			t.Error("timed allow recorded before the helper accepted it")
		}
	}
	if err := a.allowHostOnce("once.example"); err != nil {
		t.Fatal(err)
	}
	if f.prompts != 1 || len(f.changes) != 1 || f.enables != 0 {
		t.Fatalf("prompts=%d changes=%v enables=%d", f.prompts, f.changes, f.enables)
	}
	if len(a.state.TimedAllows) != 1 || a.state.TimedAllows[0].Host != "once.example" {
		t.Fatalf("%+v", a.state.TimedAllows)
	}
	if a.currentMode() != ModeComputer {
		t.Fatal("protection must stay on")
	}
}

// A helper error that is not a refusal also leaves the settings and Protect as they were.
func TestAllowHelperErrorKeepsProtectOn(t *testing.T) {
	f := &fakeHelper{}
	a := liveManaged(t, f)
	boom := errors.New("helper busy")
	helper.change = func([]string) error { f.prompts++; return boom }
	if err := a.persistAlwaysHostFrom("x.example", "test"); !errors.Is(err, boom) {
		t.Fatalf("err=%v", err)
	}
	if f.prompts != 1 || f.enables != 0 {
		t.Fatalf("prompts=%d enables=%d", f.prompts, f.enables)
	}
	if len(a.state.AlwaysAllowHosts) != 0 || len(LoadState().AlwaysAllowHosts) != 0 {
		t.Fatalf("%v", a.state.AlwaysAllowHosts)
	}
	if a.currentMode() != ModeComputer || !a.state.ProtectionOn || !a.state.ComputerAvailable {
		t.Fatal("a failed allow must not turn Protect off")
	}
}
