package desktop

import (
	"fmt"
	"strings"
	"time"

	"github.com/nareyko/denyout/internal/policy"
)

// Where an allow that covers a blocked request comes from. The History and Home
// controls show this instead of offering the same allow again.
const (
	AllowScopeAlways    = "always"     // computer-wide allow list
	AllowScopeTimed     = "timed"      // computer-wide, until a time
	AllowScopeRun       = "run"        // computer-wide, until protection stops
	AllowScopeAgent     = "agent"      // this agent: on its list and trusted by the running proxy
	AllowScopeAgentList = "agent_list" // this agent's list only: secret checks still apply
	AllowScopeAgentRun  = "agent_run"  // this agent, until it stops
)

// AllowState is what already allows a host for the program whose request was blocked.
type AllowState struct {
	Scope     string `json:"scope,omitempty"` // empty: nothing allows it for this program
	Entry     string `json:"entry,omitempty"` // matching list entry (may be "*.domain"); what Remove removes
	Until     string `json:"until,omitempty"` // RFC3339, for timed
	ProfileID string `json:"profile_id,omitempty"`
	// Computer is "always" or "timed" when the computer-wide list covers the host.
	// For an agent that is not the same as being allowed: agents have their own list.
	Computer     string `json:"computer,omitempty"`
	AgentRunning bool   `json:"agent_running,omitempty"`
}

// releases reports whether the allow lets through a block for reason. A user allow
// skips secret checks and threat lists on that host (policy.UserAllowAll); it never
// skips canaries, the deny list or address guards. An agent's list alone only adds
// the host to the allowlist.
func (s AllowState) releases(reason string) bool {
	switch {
	case s.Scope == "":
		return false
	case reason == "host_not_allowed":
		return true
	case s.Scope == AllowScopeAgentList:
		return false
	}
	return strings.HasPrefix(reason, "secret_in_") || strings.HasPrefix(reason, "threat_")
}

// wrapProfileID returns the agent id of a "wrap:<id>" process, or "".
func wrapProfileID(process string) string {
	id, ok := strings.CutPrefix(strings.TrimSpace(process), "wrap:")
	if !ok {
		return ""
	}
	return id
}

func wrapProcessName(profileID string) string {
	if profileID == "" {
		return ""
	}
	return "wrap:" + profileID
}

func matchEntry(list []string, host string) string {
	for _, e := range list {
		if policy.HostMatch(e, host) {
			return e
		}
	}
	return ""
}

func (a *App) allowStateFor(host, process string) AllowState {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.allowStateLocked(host, process, nil)
}

// allowStateLocked computes AllowState with the matching the proxy uses
// (policy.HostMatch). profiles caches agent profiles across a list; may be nil.
func (a *App) allowStateLocked(host, process string, profiles map[string]*AgentProfile) AllowState {
	var s AllowState
	host = strings.TrimSpace(host)
	if host == "" || isIPLiteral(host) {
		return s
	}
	var entry, until string
	if e := matchEntry(a.state.AlwaysAllowHosts, host); e != "" {
		s.Computer, entry = AllowScopeAlways, e
	} else {
		var latest time.Time
		for _, t := range activeTimedRulesLocked(a.state.TimedAllows) {
			exp, err := time.Parse(time.RFC3339, t.ExpiresAt)
			if err == nil && exp.After(latest) && policy.HostMatch(t.Host, host) {
				latest, entry, until = exp, t.Host, t.ExpiresAt
				s.Computer = AllowScopeTimed
			}
		}
	}

	id := wrapProfileID(process)
	if id == "" {
		s.Scope, s.Entry, s.Until = s.Computer, entry, until
		if s.Scope == "" && a.session != nil {
			if e, ok := a.session.UserAllowEntry(host); ok {
				s.Scope, s.Entry = AllowScopeRun, e
			}
		}
		return s
	}

	// An agent has its own proxy and list: the computer-wide list does not reach it
	// unless that was pushed into the running agent.
	s.ProfileID = id
	live, trusted := "", false
	if wp := a.wraps[id]; wp != nil {
		s.AgentRunning = true
		if wp.sess != nil {
			live, trusted = wp.sess.UserAllowEntry(host)
		}
	}
	p, cached := profiles[id]
	if !cached {
		if loaded, err := LoadProfile(id); err == nil {
			p = &loaded
		}
		if profiles != nil {
			profiles[id] = p
		}
	}
	listed := ""
	if p != nil {
		listed = matchEntry(p.ExtraAllow, host)
		if listed == "" {
			listed = matchEntry(p.PendingOnce, host)
		}
	}
	switch {
	case listed != "" && (trusted || p.Trusts(listed)):
		s.Scope, s.Entry = AllowScopeAgent, listed
	case listed != "":
		s.Scope, s.Entry = AllowScopeAgentList, listed
	case trusted:
		s.Scope, s.Entry = AllowScopeAgentRun, live
	}
	return s
}

// UIRemoveScopedAllow removes an allow that is not on the computer-wide lists: an
// agent's (profileID set: its list and the running agent) or the one kept in memory
// until protection stops (profileID empty). Repeating it changes nothing.
func (a *App) UIRemoveScopedAllow(profileID, host string) error {
	profileID = strings.TrimSpace(profileID)
	host = strings.TrimSpace(host)
	if host == "" {
		return fmt.Errorf("empty host")
	}
	a.mu.Lock()
	sess := a.session
	if profileID != "" {
		sess = nil
		if wp := a.wraps[profileID]; wp != nil {
			sess = wp.sess
		}
	}
	a.mu.Unlock()
	if sess != nil {
		sess.RevokeHost(host)
	}
	if profileID != "" {
		if err := a.unpinProfileHost(profileID, host); err != nil {
			return err
		}
	}
	LogBlock("scoped_allow_remove", map[string]any{"host": host, "profile_id": profileID, "source": "ui"})
	return nil
}
