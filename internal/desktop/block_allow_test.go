package desktop

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/policy"
)

// "Allow this site" on an agent's secret block must hold after the agent restarts.
func TestAgentAllowSurvivesRestart(t *testing.T) {
	isolateAllowState(t)
	p := AgentProfile{ID: "bot", Name: "Bot", Command: []string{"true"}, Preset: "agent", ExtraAllow: []string{"packed.example"}}
	if err := SaveProfile(p); err != nil {
		t.Fatal(err)
	}
	a := &App{state: DefaultState()}
	for _, h := range []string{"Trusted.example", "packed.example"} {
		if err := a.recordProfileAlways("bot", h); err != nil {
			t.Fatal(err)
		}
	}
	trusted := func(host string) bool {
		p, err := LoadProfile("bot")
		if err != nil {
			t.Fatal(err)
		}
		cfg, err := p.PolicyConfig()
		if err != nil {
			t.Fatal(err)
		}
		return policy.UserAllowAll(cfg, host)
	}
	for _, h := range []string{"trusted.example", "packed.example"} {
		if !trusted(h) {
			t.Errorf("%s: trust lost after restart", h)
		}
		if got := a.allowStateFor(h, "wrap:bot"); !got.releases("secret_in_body") {
			t.Errorf("%s: %+v", h, got)
		}
	}
	// The editor cannot add trust, and taking a host off the list drops it.
	p, err := LoadProfile("bot")
	if err != nil {
		t.Fatal(err)
	}
	p.ExtraAllow = []string{"packed.example", "typed.example"}
	p.TrustedAllow = []string{"typed.example"}
	if err := a.UISaveProfile(p); err != nil {
		t.Fatal(err)
	}
	if trusted("typed.example") || trusted("trusted.example") || !trusted("packed.example") {
		t.Fatal("trust after editing the list")
	}
	if err := a.unpinProfileHost("bot", "packed.example"); err != nil {
		t.Fatal(err)
	}
	if trusted("packed.example") {
		t.Fatal("trust left after Remove")
	}
}

// A running agent that already lists the host still gets the user's allow.
func TestUserAllowUpgradesAListRule(t *testing.T) {
	e := policy.NewEngine(&policy.Config{Allow: []policy.Rule{{Host: "h.example", Reason: "profile"}}})
	e.AllowHost("h.example", "user_always")
	if _, ok := e.UserAllowEntry("h.example"); !ok {
		t.Fatal("user allow ignored")
	}
}

func TestNoAllowForBlocksItCannotRelease(t *testing.T) {
	isolateAllowState(t)
	a := &App{state: DefaultState()}
	for _, reason := range []string{"canary_detected", "host_denied", "unsafe_ip"} {
		a.applyHardBlockDecision("h.example", reason, DecisionAllow)
		a.applyHardBlockDecision("h.example", reason, DecisionAllowTimed+"15m")
	}
	if len(a.state.AlwaysAllowHosts)+len(a.state.TimedAllows) != 0 {
		t.Fatalf("allowed: %v %v", a.state.AlwaysAllowHosts, a.state.TimedAllows)
	}
	body := decisionBody(DecisionPrompt{Host: "h.example", NoAllow: true})
	if !strings.Contains(body, "would not release") {
		t.Fatal(body)
	}
	// The UI tells "no" from "unknown", so false has to be sent.
	b, err := json.Marshal(DenialView{})
	if err != nil || !strings.Contains(string(b), `"allow_helps":false`) {
		t.Fatal(string(b), err)
	}
}

func TestTrayRemoveAllowTakesTheAllowBack(t *testing.T) {
	isolateAllowState(t)
	a := &App{state: DefaultState()}
	a.state.AlwaysAllowHosts = []string{"h.example"}
	a.handleActivityAction("remove", "h.example", "host_not_allowed", nil)
	a.handleActivityAction("remove", "other.example", "host_not_allowed", nil)
	if len(a.state.AlwaysAllowHosts) != 0 {
		t.Fatalf("still allowed: %v", a.state.AlwaysAllowHosts)
	}
}
