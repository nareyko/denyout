//go:build linux

package hostguard

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/nareyko/denyout/internal/protectstate"
	"github.com/nareyko/denyout/internal/tun"
)

// helperEffects are the privileged side effects of helper verbs. Production
// values are the real implementations; tests replace them so verb dispatch
// and reply shaping can be checked without touching the host.
type helperEffects struct {
	stopTun       func() error
	removeVPN     func() error
	applyVPN      func(iface string) error
	loadPolicy    func() Policy
	savePolicy    func(Policy) error
	prepareCA     func() (certPath string, err error)
	startProxy    func(p Policy) (port, proxyUID int, err error)
	stopProxy     func()
	enabled       func() bool
	apply         func(Spec) error
	remove        func(Spec) error
	teardown      func(Spec) error
	clearApplied  func()
	markProtected func()
	persist       func(Spec)
	setFailPolicy func(protectstate.FailPolicy)
	quicStats     func() (QUICDropStats, error)
	startTun      func(tun.StartOpts) error
	tunSnapshot   func() (st tun.DropStats, active bool)
	suppressT0    func(bool)
	mitmConfig    func() (tun.MITMConfig, error)
}

var fx = helperEffects{
	stopTun:       func() error { return tun.GlobalRuntime().StopReal() },
	removeVPN:     tun.RemoveVPNEgress,
	applyVPN:      tun.ApplyVPNEgress,
	loadPolicy:    loadPolicy,
	savePolicy:    savePolicy,
	prepareCA:     ensureManagedCA,
	startProxy:    startManagedProxy,
	stopProxy:     managedProxy.Stop,
	enabled:       protectEnabled,
	apply:         Apply,
	remove:        Remove,
	teardown:      Teardown,
	clearApplied:  clearApplied,
	markProtected: func() { writeHelperState("protected") },
	persist:       persistHelperState,
	setFailPolicy: SetFailPolicy,
	quicStats:     ReadQUICDropStats,
	startTun:      func(o tun.StartOpts) error { return tun.GlobalRuntime().StartRealOpts(o) },
	tunSnapshot: func() (tun.DropStats, bool) {
		rt := tun.GlobalRuntime()
		return rt.StatsSnapshot(), rt.IsActive()
	},
	suppressT0: suppressT0ForTUN,
	mitmConfig: mitmConfigFromManagedCA,
}

// protectEnabled reports whether Protect is meant to be on, including after a restart
// that could not restore it yet.
func protectEnabled() bool {
	lastApplyMu.Lock()
	on := lastApplyOK
	lastApplyMu.Unlock()
	if on {
		return true
	}
	_, err := os.Stat(helperSpecFile)
	return err == nil
}

// startManagedProxy runs the proxy for p under its own account.
func startManagedProxy(p Policy) (int, int, error) {
	acc, err := lookupProxyAccount()
	if err != nil {
		return 0, 0, err
	}
	cert, err := os.ReadFile(managedCACert())
	if err != nil {
		return 0, 0, err
	}
	key, err := os.ReadFile(managedCAKey())
	if err != nil {
		return 0, 0, err
	}
	port, err := managedProxy.Start(acc, ManagedProxyConfig{
		Policy: p, CACertPEM: string(cert), CAKeyPEM: string(key), AuditPath: managedAuditPath(),
	})
	return port, acc.UID, err
}

// helperHandler executes one verb. The returned string is the full reply.
type helperHandler func(req Request, spec Spec) (string, error)

// replyQuic1 is the cap tag reply; it lets clients detect a pre-QUIC helper
// (plain "OK") and re-elevate once.
const replyQuic1 = "OK quic1"

// replyApply also carries the tags a current client requires from apply; a client that
// does not see them asks for the helper to be reinstalled.
const replyApply = replyQuic1 + " " + CapCAPin + " " + CapProxyCap + " " + CapSeparate

// helperHandlers maps exactly the verbs of the closed table in helper_proto.go
// (see TestHelperHandlersMatchVerbTable). A verb without a handler is refused.
var helperHandlers = map[string]helperHandler{
	"caps":              handleCaps,
	"version":           handleCaps,
	"apply":             handleApply,
	"fail-policy":       handleFailPolicy,
	"fail-status":       func(Request, Spec) (string, error) { return failStatusReply(), nil },
	"audit-tail":        handleAuditTail,
	"policy-get":        func(Request, Spec) (string, error) { return policyReply(), nil },
	"policy-set":        handlePolicySet,
	"remove":            handleRemove,
	"teardown":          handleTeardown,
	"uninstall-helper":  handleUninstall,
	"quic-stats":        handleQUICStats,
	"tun-start":         handleTun,
	"tun-stop":          handleTun,
	"tun-stats":         handleTun,
	"vpn-egress-apply":  handleVPNApply,
	"vpn-egress-remove": handleVPNRemove,
}

// requiresAdmin reports whether req would weaken protection, so that only an
// administrator (peer uid 0) may make it. Everything else the owner may do alone.
func requiresAdmin(req Request) bool {
	switch req.Verb {
	case "remove":
		return fx.enabled()
	case "teardown", "uninstall-helper", "tun-start", "vpn-egress-apply", "vpn-egress-remove":
		return true
	case "fail-policy":
		return req.FailPolicy == protectstate.FailOpen && fx.loadPolicy().FailClosed
	case "policy-set":
		old := fx.loadPolicy()
		next, err := old.With(req.Changes)
		return err != nil || Weakens(old, next, time.Now())
	}
	return false
}

// executeHelperRequest runs one validated request. The caller holds helperOpMu.
func executeHelperRequest(req Request) (string, error) {
	h, ok := helperHandlers[req.Verb]
	if !ok {
		return "", fmt.Errorf("unknown verb")
	}
	if !req.Root && requiresAdmin(req) {
		return "", ErrAuthorizationRequired
	}
	return h(req, Spec{UID: req.UID})
}

func handleCaps(Request, Spec) (string, error) {
	exe := ""
	if p, e := SelfExe(); e == nil {
		exe = filepath.Base(p)
	}
	return FormatCapsReply(exe, CapQUIC, CapTUN, CapVPN, CapFailPolicy, CapAudit, CapCAPin, CapProxyCap, CapSeparate, RevisionTag(HelperRevision)), nil
}

func handleAuditTail(req Request, _ Spec) (string, error) {
	return FormatAuditTailReply(currentAuditLog().Tail(req.Count))
}

func failPolicyOf(p Policy) protectstate.FailPolicy {
	if p.FailClosed {
		return protectstate.FailClosed
	}
	return protectstate.FailOpen
}

// enableProtect starts the proxy for p and points the owner's web traffic at it. It is
// also how a changed policy takes effect while Protect is on.
func enableProtect(p Policy, owner int) (int, error) {
	ca, err := fx.prepareCA()
	if err != nil {
		return 0, err
	}
	wasOn := fx.enabled()
	port, proxyUID, err := fx.startProxy(p)
	if err != nil {
		return 0, err // refused before the rules change
	}
	spec := Spec{ProxyPort: port, ProxyUID: proxyUID, UID: owner, CACert: ca, AllowQUIC: p.AllowQUIC}
	_ = fx.stopTun()
	if err := fx.apply(spec); err != nil {
		if !wasOn {
			fx.stopProxy()
		}
		return 0, err
	}
	lastApplyMu.Lock()
	lastApplySpec = spec
	lastApplyOK = true
	tunSuppressed = false
	lastApplyGen++
	lastApplyMu.Unlock()
	// The proxy is up and the rules are in: replace whatever an earlier proxy, or an
	// earlier release of the helper, last reported. The watchdog starts over.
	fx.markProtected()
	fx.setFailPolicy(failPolicyOf(p))
	fx.persist(spec)
	if p.TUN {
		if _, err := helperTunStart("tun-start", owner, true, p.QUICMITM); err != nil {
			fmt.Fprintf(os.Stderr, "denyout helper: tun: %v\n", err)
		}
	}
	return port, nil
}

func handleApply(req Request, spec Spec) (string, error) {
	p := fx.loadPolicy()
	if req.FailPolicy == protectstate.FailClosed && !p.FailClosed {
		p.FailClosed = true
		if err := fx.savePolicy(p); err != nil {
			return "", err
		}
	}
	port, err := enableProtect(p, spec.UID)
	if err != nil {
		return "", err
	}
	return replyApply + " port=" + strconv.Itoa(port), nil
}

// policyReply is "OK sep1 " followed by the ManagedStatus as one line of JSON.
func policyReply() string {
	st := ManagedStatus{Policy: fx.loadPolicy(), Enabled: fx.enabled()}
	lastApplyMu.Lock()
	if lastApplyOK {
		st.Port = lastApplySpec.ProxyPort
	}
	lastApplyMu.Unlock()
	b, _ := json.Marshal(st)
	return "OK " + CapSeparate + " " + string(b)
}

// changePolicy stores next and makes it take effect.
func changePolicy(next Policy, owner int) error {
	if err := fx.savePolicy(next); err != nil {
		return err
	}
	lastApplyMu.Lock()
	on := lastApplyOK
	lastApplyMu.Unlock()
	if !on {
		fx.setFailPolicy(failPolicyOf(next))
		return nil
	}
	_, err := enableProtect(next, owner)
	return err
}

func handlePolicySet(req Request, spec Spec) (string, error) {
	next, err := fx.loadPolicy().With(req.Changes)
	if err != nil {
		return "", err
	}
	next.expire(time.Now())
	if err := changePolicy(next, spec.UID); err != nil {
		return "", err
	}
	return policyReply(), nil
}

// expirePolicy ends timed allows that are over, with or without the desktop running.
func expirePolicy(owner int, now time.Time) {
	p := fx.loadPolicy()
	if !p.expire(now) {
		return
	}
	if err := changePolicy(p, owner); err != nil {
		fmt.Fprintf(os.Stderr, "denyout helper: end of a temporary allow: %v\n", err)
	}
}

func handleFailPolicy(req Request, _ Spec) (string, error) {
	p := fx.loadPolicy()
	p.FailClosed = req.FailPolicy == protectstate.FailClosed
	if err := fx.savePolicy(p); err != nil {
		return "", err
	}
	fx.setFailPolicy(req.FailPolicy)
	lastApplyMu.Lock()
	spec, on := lastApplySpec, lastApplyOK
	lastApplyMu.Unlock()
	if on {
		fx.persist(spec) // survives a helper restart while Protect is on
	}
	return failStatusReply(), nil
}

// dropAppliedState is the common prefix of the verbs that end Protect: the
// watchdog must not re-apply rules later and the TUN/VPN data plane goes too.
func dropAppliedState() {
	fx.clearApplied()
	_ = fx.stopTun()
	_ = fx.removeVPN()
}

func handleRemove(_ Request, spec Spec) (string, error) {
	dropAppliedState() // Protect Off
	err := fx.remove(spec)
	fx.stopProxy() // after the rules: never a redirect to nothing
	if err != nil {
		return "", err
	}
	return replyQuic1, nil
}

func handleTeardown(_ Request, spec Spec) (string, error) {
	dropAppliedState()
	err := fx.teardown(spec)
	fx.stopProxy()
	if err != nil {
		return "", err
	}
	return replyQuic1, nil
}

// handleUninstall removes the rules; the server uninstalls the helper after replying.
func handleUninstall(_ Request, spec Spec) (string, error) {
	return handleRemove(Request{}, spec)
}

func handleQUICStats(Request, Spec) (string, error) {
	st, err := fx.quicStats()
	if err != nil {
		return "", err
	}
	st.Source = "nft"
	return "OK quic1 " + FormatQUICDropStatsLine(st), nil
}

func handleVPNApply(req Request, _ Spec) (string, error) {
	if err := fx.applyVPN(req.Iface); err != nil {
		return "", err
	}
	return "OK " + CapVPN + " applied iface=" + req.Iface, nil
}

func handleVPNRemove(Request, Spec) (string, error) {
	_ = fx.removeVPN()
	return "OK " + CapVPN + " removed", nil
}

func handleTun(req Request, _ Spec) (string, error) {
	return helperTunVerb(req.Verb, req.UID, req.Real, req.Mitm)
}

// tunStatsReason is the reason= field of a tun-stats reply.
func tunStatsReason(real, active, wantDevice, present bool) string {
	if !(real || active || wantDevice) {
		return "flag_off"
	}
	if present {
		return "ok"
	}
	if wantDevice || real {
		return "inactive"
	}
	return "flag_off"
}

// tunStartOpts builds the StartOpts for tun-start; ok=false when the caller
// must answer with the disabled stub instead.
func tunStartOpts(uid int, real, mitm bool) (tun.StartOpts, bool) {
	if !real && !tun.WantDevice() {
		return tun.StartOpts{}, false
	}
	wantMITM := mitm || tun.WantQUICMITM()
	return tun.StartOpts{
		UID:       uid,
		EnableTCP: true,
		QUICMITM:  wantMITM,
		OnSighting: func(dec tun.QUICDecision) {
			fmt.Fprintf(os.Stderr, "denyout tun quic sight action=%s sni=%q reason=%s\n", dec.Action, dec.SNI, dec.Reason)
		},
	}, true
}

func tunStartReply(verb string, mitm bool) string {
	return fmt.Sprintf("OK %s enabled=true verb=%s reason=ok tcp=1 mitm=%v", tun.CapTag, verb, mitm)
}

func tunStopReply(verb string) string {
	return fmt.Sprintf("OK %s enabled=false verb=%s reason=ok", tun.CapTag, verb)
}

func helperTunStats(real bool) string {
	st, active := fx.tunSnapshot()
	reason := tunStatsReason(real, active, tun.WantDevice(), st.Present)
	return "OK " + tun.CapTag + " " + tun.FormatDropStatsLine(st) + " reason=" + reason
}

func helperTunStart(verb string, uid int, real, mitm bool) (string, error) {
	opts, ok := tunStartOpts(uid, real, mitm)
	if !ok {
		return tun.HelperReply(verb)
	}
	lastApplyMu.Lock()
	opts.ProxyPort = lastApplySpec.ProxyPort
	lastApplyMu.Unlock()
	if opts.QUICMITM {
		if cfg, err := fx.mitmConfig(); err == nil {
			opts.MITM = cfg
		} else {
			fmt.Fprintf(os.Stderr, "denyout tun quic mitm ca: %v (sight/drop only)\n", err)
		}
	}
	if err := fx.startTun(opts); err != nil {
		return "", err
	}
	// Suppress T0 UDP drop + TCP redirect while TUN/gVisor owns those paths.
	fx.suppressT0(true)
	return tunStartReply(verb, opts.QUICMITM), nil
}

func helperTunStop(verb string, real bool) (string, error) {
	_ = fx.stopTun()
	fx.suppressT0(false)
	if !real && !tun.WantDevice() {
		return tun.HelperReply(verb)
	}
	return tunStopReply(verb), nil
}

// helperTunVerb runs inside helper-serve.
func helperTunVerb(verb string, uid int, real, mitm bool) (string, error) {
	switch verb {
	case "tun-stats":
		return helperTunStats(real), nil
	case "tun-start":
		return helperTunStart(verb, uid, real, mitm)
	case "tun-stop":
		return helperTunStop(verb, real)
	default:
		return "", fmt.Errorf("tun: unknown helper verb %q", verb)
	}
}
