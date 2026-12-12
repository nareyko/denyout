package desktop

import (
	"path/filepath"
	"testing"
	"time"
)

func isolateAllowState(t *testing.T) {
	t.Helper()
	dir := t.TempDir()
	t.Setenv("HOME", dir)
	t.Setenv("XDG_CONFIG_HOME", filepath.Join(dir, "config"))
	t.Setenv("XDG_STATE_HOME", filepath.Join(dir, "state"))
}

func TestAllowStateComputerLists(t *testing.T) {
	now := time.Now()
	a := &App{state: DefaultState()}
	a.state.AlwaysAllowHosts = []string{"exact.example", "*.wild.example"}
	a.state.TimedAllows = []TimedRule{
		{Host: "soon.example", ExpiresAt: now.Add(time.Hour).UTC().Format(time.RFC3339)},
		{Host: "gone.example", ExpiresAt: now.Add(-time.Hour).UTC().Format(time.RFC3339)},
	}
	for _, c := range []struct{ host, scope, entry string }{
		{"exact.example", AllowScopeAlways, "exact.example"},
		{"EXACT.example.", AllowScopeAlways, "exact.example"},
		{"sub.exact.example", "", ""}, // an exact entry does not cover subdomains
		{"a.wild.example", AllowScopeAlways, "*.wild.example"},
		{"wild.example", "", ""}, // nor *.x its apex
		{"soon.example", AllowScopeTimed, "soon.example"},
		{"gone.example", "", ""},
		{"203.0.113.9", "", ""},
	} {
		got := a.allowStateFor(c.host, "proxyd")
		if got.Scope != c.scope || got.Entry != c.entry {
			t.Errorf("%s: got %+v, want scope %q entry %q", c.host, got, c.scope, c.entry)
		}
		if (got.Scope == AllowScopeTimed) != (got.Until != "") {
			t.Errorf("%s: until %q with scope %q", c.host, got.Until, got.Scope)
		}
	}
}

func TestAllowStateAgentHasItsOwnList(t *testing.T) {
	isolateAllowState(t)
	if err := SaveProfile(AgentProfile{ID: "bot", Name: "Bot", Command: []string{"true"}, ExtraAllow: []string{"mine.example"}}); err != nil {
		t.Fatal(err)
	}
	a := &App{state: DefaultState()}
	a.state.AlwaysAllowHosts = []string{"everyone.example"}

	// The computer-wide list does not allow a host for an agent.
	got := a.allowStateFor("everyone.example", "wrap:bot")
	if got.Scope != "" || got.Computer != AllowScopeAlways {
		t.Fatalf("computer-wide host for an agent: %+v", got)
	}
	// Nor an agent's list for the computer.
	if got := a.allowStateFor("mine.example", "proxyd"); got.Scope != "" || got.Computer != "" {
		t.Fatalf("agent host for the computer: %+v", got)
	}
	got = a.allowStateFor("mine.example", "wrap:bot")
	if got.Scope != AllowScopeAgentList || got.ProfileID != "bot" || got.AgentRunning || got.releases("secret_in_body") {
		t.Fatalf("listed agent host: %+v", got)
	}

	for range 2 { // repeating the removal is harmless
		if err := a.UIRemoveScopedAllow("bot", "mine.example"); err != nil {
			t.Fatal(err)
		}
	}
	if got := a.allowStateFor("mine.example", "wrap:bot"); got.Scope != "" {
		t.Fatalf("after remove: %+v", got)
	}
}

func TestDenialActionOnceNeedsARunningAgent(t *testing.T) {
	isolateAllowState(t)
	a := &App{state: DefaultState()}
	msg, err := a.UIDenialAction("once.example", "host_not_allowed", "wrap:bot", DenialActionAllowOnce)
	if err == nil || msg != "" {
		t.Fatalf("nothing was allowed, got %q, %v", msg, err)
	}
	if len(a.state.TimedAllows) != 0 {
		t.Fatalf("an agent allow must not become computer-wide: %+v", a.state.TimedAllows)
	}
}

func TestRepeatedAllowAndRemoveAreHarmless(t *testing.T) {
	isolateAllowState(t)
	a := &App{state: DefaultState()}

	if err := a.addTimedAllow("h.example", time.Hour); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"h.example", "H.example"} {
		if err := a.UIAlwaysAllowHost(h, ""); err != nil {
			t.Fatal(err)
		}
	}
	if len(a.state.AlwaysAllowHosts) != 1 || len(a.state.TimedAllows) != 0 {
		t.Fatalf("one permanent entry and no timed one: %v %v", a.state.AlwaysAllowHosts, a.state.TimedAllows)
	}
	// A timed allow on top of a permanent one would only announce a false expiry.
	if err := a.addTimedAllow("h.example", time.Hour); err != nil {
		t.Fatal(err)
	}
	if len(a.state.TimedAllows) != 0 {
		t.Fatalf("timed allow added to a permanent host: %v", a.state.TimedAllows)
	}
	for range 2 {
		if err := a.UIRemoveAlwaysAllow("h.example"); err != nil {
			t.Fatal(err)
		}
		if err := a.UIRemoveTimedAllow("h.example"); err != nil {
			t.Fatal(err)
		}
	}
	if got := a.allowStateFor("h.example", ""); got.Scope != "" {
		t.Fatalf("after remove: %+v", got)
	}
}
