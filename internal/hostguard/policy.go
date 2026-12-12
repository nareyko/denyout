package hostguard

import (
	"errors"
	"fmt"
	"maps"
	"net"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nareyko/denyout/internal/threatlists"
)

// On Linux the filtering policy belongs to the root helper. The desktop user may change
// it only in ways that make protection stricter; anything else needs administrator
// authorisation (see Weakens).

// Policy profiles as stored by the helper.
const (
	profileBrowse = "browse"
	profileAgent  = "agent"
)

// maxPolicyHosts bounds the allow list.
const maxPolicyHosts = 2000

// maxNoInspectHosts bounds the list of sites that are not inspected.
const maxNoInspectHosts = 100

// ErrAuthorizationRequired means the helper refused a change that needs an administrator.
var ErrAuthorizationRequired = errors.New("administrator authorisation required")

// ErrNotAuthorized means the user did not give that authorisation: nothing changed and
// protection stays as it was.
var ErrNotAuthorized = errors.New("not authorised; protection settings were not changed")

// Policy is what the filtering proxy enforces.
type Policy struct {
	Profile      string               `json:"profile"`
	Ask          bool                 `json:"ask,omitempty"`
	Allow        []string             `json:"allow,omitempty"`
	TimedAllow   map[string]time.Time `json:"timed_allow,omitempty"`
	AllowQUIC    bool                 `json:"allow_quic,omitempty"`
	AllowPrivate bool                 `json:"allow_private,omitempty"`
	FailClosed   bool                 `json:"fail_closed,omitempty"`
	Feeds        map[string]bool      `json:"feeds,omitempty"` // threat list id -> enabled; absent = default
	PollHours    int                  `json:"poll_hours,omitempty"`
	TUN          bool                 `json:"tun,omitempty"`
	QUICMITM     bool                 `json:"quic_mitm,omitempty"`
	// NoInspect lists sites whose TLS is passed through untouched: nothing sent there
	// is scanned. Only the user adds to it, with an administrator's authorisation.
	NoInspect []string `json:"no_inspect,omitempty"`
}

// ManagedStatus is the helper's report: the policy in force and whether Protect is on.
type ManagedStatus struct {
	Policy  Policy `json:"policy"`
	Enabled bool   `json:"enabled"`
	Port    int    `json:"port,omitempty"`
}

// DefaultPolicy is the policy of a new installation.
func DefaultPolicy() Policy { return Policy{Profile: profileBrowse} }

// FeedEnabled reports whether a threat list is on under p.
func (p Policy) FeedEnabled(id string) bool {
	if v, ok := p.Feeds[id]; ok {
		return v
	}
	sub, ok := threatlists.CatalogByID(id)
	return ok && sub.Enabled
}

// LiveAllow lists the hosts allowed at now: permanent ones and unexpired timed ones.
func (p Policy) LiveAllow(now time.Time) []string {
	out := slices.Clone(p.Allow)
	for h, until := range p.TimedAllow {
		if now.Before(until) && !slices.Contains(out, h) {
			out = append(out, h)
		}
	}
	slices.Sort(out)
	return out
}

func (p Policy) clone() Policy {
	p.Allow = slices.Clone(p.Allow)
	p.TimedAllow = maps.Clone(p.TimedAllow)
	p.Feeds = maps.Clone(p.Feeds)
	p.NoInspect = slices.Clone(p.NoInspect)
	return p
}

// expire drops timed allows that ended and reports whether there were any.
func (p *Policy) expire(now time.Time) bool {
	n := len(p.TimedAllow)
	maps.DeleteFunc(p.TimedAllow, func(_ string, until time.Time) bool { return !now.Before(until) })
	return len(p.TimedAllow) != n
}

var policyHostRE = regexp.MustCompile(`^(\*\.)?[a-z0-9_]([a-z0-9_.-]{0,251}[a-z0-9_])?$`)

// NormalizePolicyHost lowercases a host name and reports whether it can be allow-listed.
func NormalizePolicyHost(h string) (string, bool) {
	h = strings.TrimSuffix(strings.ToLower(strings.TrimSpace(h)), ".")
	return h, policyHostRE.MatchString(h)
}

// A change is one token, readable in the authorisation prompt:
//
//	profile=browse|agent  ask=on|off  allow=HOST  unallow=HOST  allow-until=HOST@RFC3339
//	quic=allow|block  fail=open|closed  feed:ID=on|off  poll=HOURS  tun=on|off
//	quic-mitm=on|off  private=allow|block  noinspect=HOST  inspect=HOST
func (p *Policy) applyChange(token string) error {
	key, val, ok := strings.Cut(token, "=")
	if !ok {
		return fmt.Errorf("policy change %q is not key=value", token)
	}
	bad := fmt.Errorf("bad policy change %q", token)
	flag := func(dst *bool, on, off string) error {
		switch val {
		case on:
			*dst = true
		case off:
			*dst = false
		default:
			return bad
		}
		return nil
	}
	if id, ok := strings.CutPrefix(key, "feed:"); ok {
		if _, known := threatlists.CatalogByID(id); !known {
			return bad
		}
		var on bool
		if err := flag(&on, "on", "off"); err != nil {
			return err
		}
		if p.Feeds == nil {
			p.Feeds = map[string]bool{}
		}
		p.Feeds[id] = on
		return nil
	}
	switch key {
	case "profile":
		if val != profileBrowse && val != profileAgent {
			return bad
		}
		p.Profile = val
	case "ask":
		return flag(&p.Ask, "on", "off")
	case "quic":
		return flag(&p.AllowQUIC, "allow", "block")
	case "private":
		return flag(&p.AllowPrivate, "allow", "block")
	case "fail":
		return flag(&p.FailClosed, "closed", "open")
	case "tun":
		return flag(&p.TUN, "on", "off")
	case "quic-mitm":
		return flag(&p.QUICMITM, "on", "off")
	case "poll":
		n, err := strconv.Atoi(val)
		if err != nil || n < 1 {
			return bad
		}
		p.PollHours = threatlists.ClampPollHours(n)
	case "allow":
		h, ok := NormalizePolicyHost(val)
		if !ok {
			return bad
		}
		delete(p.TimedAllow, h)
		if !slices.Contains(p.Allow, h) {
			if len(p.Allow) >= maxPolicyHosts {
				return fmt.Errorf("allow list is full")
			}
			p.Allow = append(p.Allow, h)
		}
	case "unallow":
		h, ok := NormalizePolicyHost(val)
		if !ok {
			return bad
		}
		delete(p.TimedAllow, h)
		p.Allow = slices.DeleteFunc(p.Allow, func(x string) bool { return x == h })
	case "noinspect":
		// One exact site: no wildcard, no address.
		h, ok := NormalizePolicyHost(val)
		if !ok || strings.HasPrefix(h, "*.") || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
			return bad
		}
		if !slices.Contains(p.NoInspect, h) {
			if len(p.NoInspect) >= maxNoInspectHosts {
				return fmt.Errorf("the list of sites that are not inspected is full")
			}
			p.NoInspect = append(p.NoInspect, h)
		}
	case "inspect":
		h, ok := NormalizePolicyHost(val)
		if !ok {
			return bad
		}
		p.NoInspect = slices.DeleteFunc(p.NoInspect, func(x string) bool { return x == h })
	case "allow-until":
		host, ts, _ := strings.Cut(val, "@")
		h, ok := NormalizePolicyHost(host)
		until, err := time.Parse(time.RFC3339, strings.ToUpper(ts))
		if !ok || err != nil {
			return bad
		}
		if p.TimedAllow == nil {
			p.TimedAllow = map[string]time.Time{}
		}
		if len(p.TimedAllow) >= maxPolicyHosts {
			return fmt.Errorf("allow list is full")
		}
		p.TimedAllow[h] = until.UTC()
	default:
		return bad
	}
	return nil
}

// With returns p with the changes applied, all or nothing.
func (p Policy) With(changes []string) (Policy, error) {
	n := p.clone()
	for _, c := range changes {
		if err := n.applyChange(c); err != nil {
			return p, err
		}
	}
	return n, nil
}

// Weakens reports whether going from old to next lets through anything old blocked, or
// reduces what happens when the proxy stops. Such a change needs an administrator.
func Weakens(old, next Policy, now time.Time) bool {
	if old.Profile == profileAgent && next.Profile != profileAgent {
		return true
	}
	if (!old.AllowQUIC && next.AllowQUIC) || (!old.AllowPrivate && next.AllowPrivate) ||
		(old.FailClosed && !next.FailClosed) || (!old.TUN && next.TUN) || (!old.QUICMITM && next.QUICMITM) {
		return true
	}
	for _, h := range next.NoInspect {
		if !slices.Contains(old.NoInspect, h) {
			return true
		}
	}
	for _, h := range next.Allow {
		if !slices.Contains(old.Allow, h) {
			return true
		}
	}
	for h, until := range next.TimedAllow {
		if now.Before(until) && !slices.Contains(old.Allow, h) && until.After(old.TimedAllow[h]) {
			return true
		}
	}
	for _, sub := range append(threatlists.CoreCatalog(), threatlists.AdvancedCatalog()...) {
		if old.FeedEnabled(sub.ID) && !next.FeedEnabled(sub.ID) {
			return true
		}
	}
	return false
}

// PolicyChanges returns the tokens that turn from into to.
func PolicyChanges(from, to Policy, now time.Time) []string {
	var out []string
	add := func(differs bool, tok string) {
		if differs {
			out = append(out, tok)
		}
	}
	pick := func(b bool, on, off string) string {
		if b {
			return on
		}
		return off
	}
	add(from.Profile != to.Profile, "profile="+to.Profile)
	add(from.Ask != to.Ask, "ask="+pick(to.Ask, "on", "off"))
	add(from.AllowQUIC != to.AllowQUIC, "quic="+pick(to.AllowQUIC, "allow", "block"))
	add(from.AllowPrivate != to.AllowPrivate, "private="+pick(to.AllowPrivate, "allow", "block"))
	add(from.FailClosed != to.FailClosed, "fail="+pick(to.FailClosed, "closed", "open"))
	add(from.TUN != to.TUN, "tun="+pick(to.TUN, "on", "off"))
	add(from.QUICMITM != to.QUICMITM, "quic-mitm="+pick(to.QUICMITM, "on", "off"))
	add(to.PollHours > 0 && from.PollHours != to.PollHours, "poll="+strconv.Itoa(to.PollHours))
	for _, sub := range append(threatlists.CoreCatalog(), threatlists.AdvancedCatalog()...) {
		on := to.FeedEnabled(sub.ID)
		add(from.FeedEnabled(sub.ID) != on, "feed:"+sub.ID+"="+pick(on, "on", "off"))
	}
	liveTimed := func(p Policy, h string) (time.Time, bool) {
		u, ok := p.TimedAllow[h]
		return u.Truncate(time.Second), ok && now.Before(u)
	}
	// Removals first: "unallow" also clears a timed entry that is re-added below.
	for _, h := range from.Allow {
		add(!slices.Contains(to.Allow, h), "unallow="+h)
	}
	for _, h := range slices.Sorted(maps.Keys(from.TimedAllow)) {
		_, was := liveTimed(from, h)
		_, still := liveTimed(to, h)
		add(was && !still && !slices.Contains(to.Allow, h) && !slices.Contains(from.Allow, h), "unallow="+h)
	}
	for _, h := range to.Allow {
		add(!slices.Contains(from.Allow, h), "allow="+h)
	}
	for _, h := range from.NoInspect {
		add(!slices.Contains(to.NoInspect, h), "inspect="+h)
	}
	for _, h := range to.NoInspect {
		add(!slices.Contains(from.NoInspect, h), "noinspect="+h)
	}
	for _, h := range slices.Sorted(maps.Keys(to.TimedAllow)) {
		u, live := liveTimed(to, h)
		old, was := liveTimed(from, h)
		add(live && !slices.Contains(to.Allow, h) && (!was || !old.Equal(u)),
			"allow-until="+h+"@"+u.UTC().Format(time.RFC3339))
	}
	return out
}
