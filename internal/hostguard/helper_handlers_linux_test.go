//go:build linux

package hostguard

import (
	"errors"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/protectstate"
	"github.com/nareyko/denyout/internal/tun"
)

// testPolicy is what the stubbed loadPolicy/savePolicy read and write.
var testPolicy Policy

// stubFx replaces every privileged effect with a recorder and restores fx.
func stubFx(t *testing.T) *[]string {
	t.Helper()
	old := fx
	t.Cleanup(func() { fx = old })
	testPolicy = DefaultPolicy()
	lastApplyMu.Lock()
	oldSpec, oldOK := lastApplySpec, lastApplyOK
	lastApplySpec, lastApplyOK = Spec{}, false
	lastApplyMu.Unlock()
	t.Cleanup(func() { lastApplyMu.Lock(); lastApplySpec, lastApplyOK = oldSpec, oldOK; lastApplyMu.Unlock() })
	var calls []string
	rec := func(s string) { calls = append(calls, s) }
	fx = helperEffects{
		stopTun:    func() error { rec("stopTun"); return nil },
		removeVPN:  func() error { rec("removeVPN"); return nil },
		applyVPN:   func(i string) error { rec("applyVPN:" + i); return nil },
		loadPolicy: func() Policy { return testPolicy.clone() },
		savePolicy: func(p Policy) error { rec("savePolicy"); testPolicy = p; return nil },
		prepareCA:  func() (string, error) { rec("prepareCA"); return "/managed.crt", nil },
		startProxy: func(Policy) (int, int, error) { rec("startProxy"); return 18443, 987, nil },
		stopProxy:  func() { rec("stopProxy") },
		enabled: func() bool {
			lastApplyMu.Lock()
			defer lastApplyMu.Unlock()
			return lastApplyOK
		},
		apply:         func(Spec) error { rec("apply"); return nil },
		remove:        func(Spec) error { rec("remove"); return nil },
		teardown:      func(Spec) error { rec("teardown"); return nil },
		clearApplied:  func() { rec("clearApplied") },
		markProtected: func() { rec("markProtected") },
		persist:       func(Spec) { rec("persist") },
		setFailPolicy: func(p protectstate.FailPolicy) { rec("failPolicy:" + string(p)) },
		quicStats:     func() (QUICDropStats, error) { rec("quicStats"); return QUICDropStats{}, nil },
		startTun:      func(tun.StartOpts) error { rec("startTun"); return nil },
		tunSnapshot:   func() (tun.DropStats, bool) { return tun.DropStats{}, false },
		suppressT0:    func(b bool) { rec("suppress:" + map[bool]string{true: "on", false: "off"}[b]) },
		mitmConfig:    func() (tun.MITMConfig, error) { rec("mitmConfig"); return tun.MITMConfig{}, errors.New("no ca") },
	}
	return &calls
}

func setApplied(s Spec, on bool) {
	lastApplyMu.Lock()
	lastApplySpec, lastApplyOK = s, on
	lastApplyMu.Unlock()
}

func TestHelperHandlersMatchVerbTable(t *testing.T) {
	for v := range verbs {
		if helperHandlers[v] == nil {
			t.Errorf("verb %q in closed table has no handler", v)
		}
	}
	for v := range helperHandlers {
		if _, ok := verbs[v]; !ok {
			t.Errorf("handler %q is not in the closed verb table", v)
		}
	}
}

func TestExecuteApplySequence(t *testing.T) {
	calls := stubFx(t)
	got, err := executeHelperRequest(Request{Verb: "apply", UID: 1000, FailPolicy: "closed"})
	if err != nil || got != "OK quic1 capin1 pcap1 sep1 port=18443" {
		t.Fatalf("got %q, %v", got, err)
	}
	want := "savePolicy,prepareCA,startProxy,stopTun,apply,markProtected,failPolicy:closed,persist"
	if strings.Join(*calls, ",") != want {
		t.Fatalf("calls %v want %s", *calls, want)
	}
	lastApplyMu.Lock()
	defer lastApplyMu.Unlock()
	if lastApplySpec.ProxyPort != 18443 || lastApplySpec.ProxyUID != 987 || lastApplySpec.UID != 1000 || lastApplySpec.CACert != "/managed.crt" || !lastApplyOK {
		t.Fatalf("spec = %+v ok=%v", lastApplySpec, lastApplyOK)
	}
}

// A failed apply must leave whatever was reported before.
func TestFailedApplyDoesNotReportProtected(t *testing.T) {
	for name, breakIt := range map[string]func(){
		"proxy": func() { fx.startProxy = func(Policy) (int, int, error) { return 0, 0, errors.New("no proxy") } },
		"rules": func() { fx.apply = func(Spec) error { return errors.New("nft") } },
	} {
		t.Run(name, func(t *testing.T) {
			calls := stubFx(t)
			breakIt()
			if _, err := executeHelperRequest(Request{Verb: "apply", UID: 1000}); err == nil {
				t.Fatal("apply succeeded")
			}
			if slices.Contains(*calls, "markProtected") {
				t.Fatalf("calls %v", *calls)
			}
		})
	}
}

// The port, the CA and the QUIC setting come from the helper, whatever the request says.
func TestApplyIgnoresRequestedPort(t *testing.T) {
	stubFx(t)
	var got Spec
	fx.apply = func(s Spec) error { got = s; return nil }
	if _, err := executeHelperRequest(Request{Verb: "apply", Port: 9, UID: 1000}); err != nil {
		t.Fatal(err)
	}
	if got.ProxyPort != 18443 || got.AllowQUIC {
		t.Fatalf("spec = %+v", got)
	}
}

func TestExecuteApplyFailureStopsTheProxy(t *testing.T) {
	calls := stubFx(t)
	fx.apply = func(Spec) error { return errors.New("boom") }
	if _, err := executeHelperRequest(Request{Verb: "apply"}); err == nil || err.Error() != "boom" {
		t.Fatalf("err=%v", err)
	}
	if strings.Join(*calls, ",") != "prepareCA,startProxy,stopTun,stopProxy" {
		t.Fatalf("calls %v", *calls)
	}
	if fx.enabled() {
		t.Fatal("failed apply must not mark applied")
	}
}

func TestExecuteApplyWithoutProxyChangesNoRules(t *testing.T) {
	calls := stubFx(t)
	fx.startProxy = func(Policy) (int, int, error) { return 0, 0, errors.New("no proxy") }
	if _, err := executeHelperRequest(Request{Verb: "apply", UID: 1000}); err == nil {
		t.Fatal("want error")
	}
	if strings.Join(*calls, ",") != "prepareCA" {
		t.Fatalf("refused apply must not touch rules: %v", *calls)
	}
}

// Everything that lets more traffic through needs administrator rights.
func TestWeakeningRequestsNeedAdmin(t *testing.T) {
	strict := DefaultPolicy()
	strict.Profile = profileAgent
	strict.FailClosed = true
	until := time.Now().Add(time.Hour).UTC().Format(time.RFC3339)
	reqs := []Request{
		{Verb: "remove"},
		{Verb: "teardown"},
		{Verb: "uninstall-helper"},
		{Verb: "tun-start", Real: true},
		{Verb: "vpn-egress-apply", Iface: "wg0"},
		{Verb: "vpn-egress-remove"},
		{Verb: "fail-policy", FailPolicy: protectstate.FailOpen},
	}
	for _, c := range []string{
		"profile=browse", "allow=evil.example", "allow-until=evil.example@" + until, "quic=allow",
		"fail=open", "feed:urlhaus-hosts=off", "private=allow", "tun=on", "quic-mitm=on",
	} {
		reqs = append(reqs, Request{Verb: "policy-set", Changes: []string{c}})
	}
	// A tightening change does not carry a weakening one along.
	reqs = append(reqs, Request{Verb: "policy-set", Changes: []string{"ask=on", "allow=evil.example"}})
	for _, r := range reqs {
		calls := stubFx(t)
		testPolicy = strict.clone()
		setApplied(Spec{ProxyPort: 18443, UID: 1000}, true)
		r.UID = 1000
		if _, err := executeHelperRequest(r); !errors.Is(err, ErrAuthorizationRequired) {
			t.Errorf("%s %v: err=%v, want authorisation required", r.Verb, r.Changes, err)
		}
		if len(*calls) != 0 {
			t.Errorf("%s %v: refused request had effects: %v", r.Verb, r.Changes, *calls)
		}
	}
}

func TestOwnerMayTightenAndTurnOn(t *testing.T) {
	loose := DefaultPolicy()
	loose.Allow = []string{"a.example"}
	for _, r := range []Request{
		{Verb: "apply"},
		{Verb: "fail-policy", FailPolicy: protectstate.FailClosed},
		{Verb: "tun-stop"},
		{Verb: "policy-set", Changes: []string{"profile=agent"}},
		{Verb: "policy-set", Changes: []string{"unallow=a.example"}},
		{Verb: "policy-set", Changes: []string{"fail=closed"}},
		{Verb: "policy-get"},
		{Verb: "caps"},
	} {
		stubFx(t)
		testPolicy = loose.clone()
		r.UID = 1000
		if _, err := executeHelperRequest(r); err != nil {
			t.Errorf("%s %v: %v", r.Verb, r.Changes, err)
		}
	}
	// With Protect off there is nothing to turn off.
	stubFx(t)
	if _, err := executeHelperRequest(Request{Verb: "remove"}); err != nil {
		t.Errorf("remove while off: %v", err)
	}
}

func TestPolicySetRestartsTheProxyWhileOn(t *testing.T) {
	calls := stubFx(t)
	setApplied(Spec{ProxyPort: 18443, UID: 1000}, true)
	got, err := executeHelperRequest(Request{Verb: "policy-set", Root: true, UID: 1000, Changes: []string{"allow=a.example"}})
	if err != nil || !strings.HasPrefix(got, "OK sep1 {") {
		t.Fatalf("%q %v", got, err)
	}
	if !slices.Contains(testPolicy.Allow, "a.example") || !slices.Contains(*calls, "startProxy") || !slices.Contains(*calls, "apply") {
		t.Fatalf("policy %+v calls %v", testPolicy, *calls)
	}
	// While off, the change is only stored.
	calls = stubFx(t)
	if _, err := executeHelperRequest(Request{Verb: "policy-set", Root: true, Changes: []string{"allow=a.example"}}); err != nil {
		t.Fatal(err)
	}
	if slices.Contains(*calls, "startProxy") {
		t.Fatalf("calls %v", *calls)
	}
}

// Bulk allow is one policy-set. It needs an administrator as soon as one host is new,
// and once authorised it switches the proxy over without stopping it or the rules.
func TestBulkPolicySetNeedsAdminAndDoesNotStopTheProxy(t *testing.T) {
	bulk := []string{"allow=old.example", "allow=a.example", "allow=b.example"}
	calls := stubFx(t)
	testPolicy.Allow = []string{"old.example"}
	setApplied(Spec{ProxyPort: 18443, UID: 1000}, true)
	if _, err := executeHelperRequest(Request{Verb: "policy-set", UID: 1000, Changes: bulk}); !errors.Is(err, ErrAuthorizationRequired) {
		t.Fatalf("owner bulk allow: err=%v, want authorisation required", err)
	}
	if len(*calls) != 0 || !slices.Equal(testPolicy.Allow, []string{"old.example"}) {
		t.Fatalf("refused bulk allow had effects: %v %v", *calls, testPolicy.Allow)
	}
	if _, err := executeHelperRequest(Request{Verb: "policy-set", Root: true, UID: 1000, Changes: bulk}); err != nil {
		t.Fatal(err)
	}
	for _, h := range []string{"old.example", "a.example", "b.example"} {
		if !slices.Contains(testPolicy.Allow, h) {
			t.Fatalf("%s missing: %v", h, testPolicy.Allow)
		}
	}
	n := 0
	for _, c := range *calls {
		switch c {
		case "startProxy":
			n++
		case "stopProxy", "remove", "clearApplied":
			t.Fatalf("policy change interrupted filtering: %v", *calls)
		}
	}
	if n != 1 {
		t.Fatalf("want one proxy switch, calls %v", *calls)
	}
}

func TestExpiredTimedAllowIsRemoved(t *testing.T) {
	calls := stubFx(t)
	now := time.Now()
	testPolicy.TimedAllow = map[string]time.Time{"a.example": now.Add(time.Minute)}
	setApplied(Spec{ProxyPort: 18443, UID: 1000}, true)
	expirePolicy(1000, now)
	if len(*calls) != 0 {
		t.Fatalf("nothing is due: %v", *calls)
	}
	expirePolicy(1000, now.Add(2*time.Minute))
	if len(testPolicy.TimedAllow) != 0 || !slices.Contains(*calls, "startProxy") {
		t.Fatalf("policy %+v calls %v", testPolicy, *calls)
	}
}

func TestExecuteEndProtectVerbs(t *testing.T) {
	for _, c := range []struct{ verb, last string }{
		{"remove", "remove"}, {"teardown", "teardown"}, {"uninstall-helper", "remove"},
	} {
		calls := stubFx(t)
		got, err := executeHelperRequest(Request{Verb: c.verb, Root: true})
		if err != nil || got != "OK quic1" {
			t.Fatalf("%s: %q %v", c.verb, got, err)
		}
		if want := "clearApplied,stopTun,removeVPN," + c.last + ",stopProxy"; strings.Join(*calls, ",") != want {
			t.Fatalf("%s: calls %v want %s", c.verb, *calls, want)
		}
		fx.remove = func(Spec) error { return errors.New("x") }
		fx.teardown = func(Spec) error { return errors.New("x") }
		if _, err := executeHelperRequest(Request{Verb: c.verb, Root: true}); err == nil {
			t.Fatalf("%s: effect error must propagate", c.verb)
		}
	}
}

func TestExecuteFailPolicyPersistsOnlyWhenApplied(t *testing.T) {
	calls := stubFx(t)
	got, err := executeHelperRequest(Request{Verb: "fail-policy", FailPolicy: "open", Root: true})
	if err != nil || !strings.HasPrefix(got, "OK "+CapFailPolicy) {
		t.Fatalf("%q %v", got, err)
	}
	if strings.Join(*calls, ",") != "savePolicy,failPolicy:open" {
		t.Fatalf("calls %v", *calls)
	}
	setApplied(Spec{ProxyPort: 18443}, true)
	*calls = nil
	_, _ = executeHelperRequest(Request{Verb: "fail-policy", FailPolicy: "closed"})
	if strings.Join(*calls, ",") != "savePolicy,failPolicy:closed,persist" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestExecuteQUICStatsAndVPN(t *testing.T) {
	stubFx(t)
	got, err := executeHelperRequest(Request{Verb: "quic-stats"})
	if err != nil || !strings.HasPrefix(got, "OK quic1 ") || !strings.Contains(got, "source=nft") {
		t.Fatalf("%q %v", got, err)
	}
	fx.quicStats = func() (QUICDropStats, error) { return QUICDropStats{}, errors.New("nft") }
	if _, err := executeHelperRequest(Request{Verb: "quic-stats"}); err == nil {
		t.Fatal("want error")
	}
	got, _ = executeHelperRequest(Request{Verb: "vpn-egress-apply", Iface: "wg0", Root: true})
	if got != "OK "+CapVPN+" applied iface=wg0" {
		t.Fatalf("%q", got)
	}
	fx.applyVPN = func(string) error { return errors.New("x") }
	if _, err := executeHelperRequest(Request{Verb: "vpn-egress-apply", Iface: "wg0", Root: true}); err == nil {
		t.Fatal("want error")
	}
}

func TestTunStartReal(t *testing.T) {
	calls := stubFx(t)
	var got tun.StartOpts
	fx.startTun = func(o tun.StartOpts) error { got = o; *calls = append(*calls, "startTun"); return nil }
	lastApplyMu.Lock()
	old := lastApplySpec
	lastApplySpec = Spec{ProxyPort: 7777, CACert: "/ca"}
	lastApplyMu.Unlock()
	t.Cleanup(func() { lastApplyMu.Lock(); lastApplySpec = old; lastApplyMu.Unlock() })

	reply, err := helperTunVerb("tun-start", 1000, true, true)
	if err != nil {
		t.Fatal(err)
	}
	if reply != "OK "+tun.CapTag+" enabled=true verb=tun-start reason=ok tcp=1 mitm=true" {
		t.Fatalf("reply %q", reply)
	}
	if got.UID != 1000 || got.ProxyPort != 7777 || !got.EnableTCP || !got.QUICMITM {
		t.Fatalf("opts %+v", got)
	}
	if want := "mitmConfig,startTun,suppress:on"; strings.Join(*calls, ",") != want {
		t.Fatalf("calls %v want %s", *calls, want)
	}
	// start failure: no suppression
	*calls = nil
	fx.startTun = func(tun.StartOpts) error { return errors.New("tun: boom") }
	if _, err := helperTunVerb("tun-start", 1000, true, false); err == nil {
		t.Fatal("want error")
	}
	for _, c := range *calls {
		if strings.HasPrefix(c, "suppress") {
			t.Fatal("must not suppress T0 when start failed")
		}
	}
}

func TestTunStartStubDoesNotTouchRuntime(t *testing.T) {
	calls := stubFx(t)
	reply, err := helperTunVerb("tun-start", 1000, false, false)
	if err != nil || !strings.Contains(reply, "enabled=false") {
		t.Fatalf("%q %v", reply, err)
	}
	if len(*calls) != 0 {
		t.Fatalf("stub start must have no effects: %v", *calls)
	}
}

func TestTunStopAlwaysStopsAndUnsuppresses(t *testing.T) {
	calls := stubFx(t)
	if _, err := helperTunVerb("tun-stop", 1000, false, false); err != nil {
		t.Fatal(err)
	}
	if strings.Join(*calls, ",") != "stopTun,suppress:off" {
		t.Fatalf("calls %v", *calls)
	}
}

func TestTunStatsReason(t *testing.T) {
	cases := []struct {
		real, active, want, present bool
		out                         string
	}{
		{false, false, false, false, "flag_off"},
		{false, false, false, true, "flag_off"},
		{true, false, false, true, "ok"},
		{true, false, false, false, "inactive"},
		{false, true, false, false, "flag_off"},
		{false, true, false, true, "ok"},
		{false, false, true, false, "inactive"},
		{false, false, true, true, "ok"},
	}
	for _, c := range cases {
		if got := tunStatsReason(c.real, c.active, c.want, c.present); got != c.out {
			t.Errorf("%+v got %s", c, got)
		}
	}
}
