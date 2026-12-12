package desktop

// On Linux the root helper runs the filtering proxy and owns its policy (package
// hostguard). The desktop is a client: it shows that policy, asks the helper to change
// it, and learns about blocked requests from the helper's audit log. Changes that let
// more through raise the system's administrator prompt; if it is refused, the desktop
// goes back to showing what the helper still enforces.

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/nareyko/denyout/internal/proxy"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"time"

	"github.com/nareyko/denyout/internal/audit"
	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/notify"
	"github.com/nareyko/denyout/internal/settings"
	"github.com/nareyko/denyout/internal/threatlists"
	"github.com/nareyko/denyout/internal/tun"
)

// helperAPI is the part of hostguard the desktop uses for managed protection.
type helperAPI struct {
	managed func() bool
	status  func() (hostguard.ManagedStatus, error)
	enable  func(uid int, changes []string) (int, error)
	// enableWithCertutil is enable that installs certutil under the same authorisation.
	enableWithCertutil func(uid int, changes []string) (int, error)
	change             func(changes []string) error
	trustCA            func(path string) (updated []string, err error) // browsers
	untrust            func() error                                    // browsers
	running            func(browsers []string) []string                // browsers that are open
	revision           func() hostguard.HelperUpdateCheck              // never asks for a password
	update             func(uid int) (bool, error)                     // asks for the password
	caCert             string                                          // the helper's public CA certificate
	log                string                                          // the proxy's audit log
}

func liveHelper() helperAPI {
	return helperAPI{
		managed: hostguard.Managed,
		status: func() (hostguard.ManagedStatus, error) {
			if hostguard.ElevateDisabledByEnv() { // tests must not talk to a real helper
				return hostguard.ManagedStatus{}, hostguard.ErrHelperUnavailable
			}
			return hostguard.HelperStatus()
		},
		enable:             hostguard.Enable,
		enableWithCertutil: hostguard.EnableInstallingCertutil,
		change:             hostguard.ChangePolicy,
		trustCA:            hostguard.TrustCAForUserBrowsers,
		untrust:            hostguard.UntrustCAForUserBrowsers,
		running:            hostguard.RunningBrowsers,
		revision: func() hostguard.HelperUpdateCheck {
			if hostguard.ElevateDisabledByEnv() {
				return hostguard.HelperUpdateCheck{}
			}
			return hostguard.CheckHelperRevision()
		},
		update: hostguard.UpdateHelper,
		caCert: hostguard.ManagedCACert,
		log:    hostguard.ManagedAuditLog,
	}
}

// helper is replaced in tests.
var helper = liveHelper()

// managedProxyName marks the placeholder stored in App.proxyd: there is no child
// process, the helper runs the proxy.
const managedProxyName = "denyout-managed-proxy"

// desiredPolicy is the policy the desktop settings describe. Settings the desktop does
// not have are taken from base.
func (a *App) desiredPolicy(base hostguard.Policy, st State) hostguard.Policy {
	p := hostguard.DefaultPolicy()
	p.AllowPrivate = base.AllowPrivate || settings.EnvBool(os.Getenv("DENYOUT_ALLOW_PRIVATE"))
	p.Profile = normalizePolicyProfile(st.PolicyProfile)
	p.Ask = st.AskMode && p.Profile != PolicyProfileBrowse
	p.AllowQUIC = st.AllowBrowserQUIC
	p.FailClosed = appstateNormalizeFailPolicy(st.FailPolicy) == "closed"
	p.TUN = st.TunDataplane || tun.WantDevice()
	p.QUICMITM = st.QuicMITM || tun.WantQUICMITM()
	for _, h := range st.AlwaysAllowHosts {
		if h, ok := hostguard.NormalizePolicyHost(h); ok && !slices.Contains(p.Allow, h) {
			p.Allow = append(p.Allow, h)
		}
	}
	now := time.Now()
	for _, r := range st.TimedAllows {
		h, ok := hostguard.NormalizePolicyHost(r.Host)
		until, err := time.Parse(time.RFC3339, r.ExpiresAt)
		if !ok || err != nil || !now.Before(until) || slices.Contains(p.Allow, h) {
			continue
		}
		if p.TimedAllow == nil {
			p.TimedAllow = map[string]time.Time{}
		}
		p.TimedAllow[h] = until.UTC()
	}
	p.Feeds, p.PollHours = base.Feeds, base.PollHours
	p.NoInspect = slices.Clone(base.NoInspect) // the helper owns this list
	if store := a.threatChecker(); store != nil {
		status := store.Status()
		p.Feeds = map[string]bool{}
		for _, sub := range append(threatlists.CoreCatalog(), threatlists.AdvancedCatalog()...) {
			if f, ok := status.Feeds[sub.ID]; ok {
				p.Feeds[sub.ID] = f.Enabled
			}
		}
		p.PollHours = status.PollHours
	}
	return p
}

// adoptPolicy makes the desktop settings show what the helper enforces.
func (a *App) adoptPolicy(p hostguard.Policy) {
	a.mu.Lock()
	a.state.PolicyProfile = normalizePolicyProfile(p.Profile)
	if a.state.PolicyProfile != PolicyProfileBrowse {
		a.state.AskMode = p.Ask
	}
	a.state.AllowBrowserQUIC = p.AllowQUIC
	switch {
	case p.FailClosed:
		a.state.FailPolicy = "closed"
	case a.state.FailPolicy != "":
		a.state.FailPolicy = "open"
	}
	a.state.TunDataplane = p.TUN
	a.state.QuicMITM = p.QUICMITM
	a.state.AlwaysAllowHosts = slices.Clone(p.Allow)
	now := time.Now()
	var timed []TimedRule
	for h, until := range p.TimedAllow {
		if now.Before(until) {
			timed = append(timed, TimedRule{Host: h, ExpiresAt: until.UTC().Format(time.RFC3339)})
		}
	}
	slices.SortFunc(timed, func(x, y TimedRule) int { return strings.Compare(x.Host, y.Host) })
	a.state.TimedAllows = timed
	a.state.NoInspectHosts = slices.Clone(p.NoInspect)
	st := a.state
	a.mu.Unlock()
	_ = SaveState(st)

	if store := a.threatChecker(); store != nil {
		feeds := store.Status().Feeds
		for _, sub := range append(threatlists.CoreCatalog(), threatlists.AdvancedCatalog()...) {
			if want := p.FeedEnabled(sub.ID); feeds[sub.ID].Enabled != want {
				_ = store.SetEnabled(sub.ID, want)
			}
		}
		if p.PollHours > 0 {
			_ = store.SetPollHours(p.PollHours)
		}
	}
}

// importChanges is what an installation without a current helper (new, or upgraded from
// an earlier release) sends along with the one administrator prompt that installs it.
// Allowed sites come from a file any program of this user could have edited, so the
// user is shown them first.
func (a *App) importChanges(want hostguard.Policy) []string {
	hosts := want.LiveAllow(time.Now())
	if len(hosts) > 0 {
		shown := hosts
		if len(shown) > 15 {
			shown = append(slices.Clone(shown[:15]), fmt.Sprintf("and %d more", len(hosts)-15))
		}
		body := "These sites are allowed in your DenyOut settings:\n\n" + strings.Join(shown, "\n") +
			"\n\nKeep allowing them? Choose \"Do not allow\" if you do not recognise them."
		if !nativeConfirm("Keep your allowed sites?", body, "Keep them", "Do not allow") {
			want.Allow, want.TimedAllow = nil, nil
			LogEvent("allow_list_not_imported", map[string]any{"count": len(hosts)})
		}
	}
	return hostguard.PolicyChanges(hostguard.DefaultPolicy(), want, time.Now())
}

// startComputerManaged turns Protect on, or brings the running protection in line with
// the settings. It returns hostguard.ErrNotAuthorized when a change was refused; then
// protection is on with the previous policy.
func (a *App) startComputerManaged() error {
	a.managedMu.Lock()
	defer a.managedMu.Unlock()
	a.mu.Lock()
	if a.session != nil || a.proxyd != nil {
		a.mu.Unlock()
		return nil
	}
	a.status = "Starting..."
	st := a.state
	enable := helper.enable
	if a.offerCertutil && certutilPackageNeeded() != "" {
		enable = helper.enableWithCertutil
		a.offerCertutil = false
	}
	a.mu.Unlock()
	uid, _ := hostguard.CurrentUID()

	var (
		refused error
		changes []string
	)
	current, err := helper.status()
	if err == nil {
		diff := hostguard.PolicyChanges(current.Policy, a.desiredPolicy(current.Policy, st), time.Now())
		if len(diff) > 0 {
			if err := helper.change(diff); err != nil {
				if !errors.Is(err, hostguard.ErrNotAuthorized) {
					return a.protectStartFailed(err)
				}
				refused = err
				a.adoptPolicy(current.Policy)
			}
		}
	} else if !hostguard.ElevateDisabledByEnv() {
		changes = a.importChanges(a.desiredPolicy(hostguard.DefaultPolicy(), st))
	}
	port, err := enable(uid, changes)
	if err != nil {
		return a.protectStartFailed(err)
	}
	a.useHelperCA()
	now, err := helper.status()
	if err == nil {
		a.managedSeen = &now
		a.adoptPolicy(now.Policy)
	}
	a.markManagedLive(port)
	a.notifyRestartPrograms()
	a.refreshFailHelper()
	ClearLastError()
	if refused != nil {
		LogEvent("policy_change_refused", nil)
		notify.Info("DenyOut", "Not authorised: your protection settings were not changed.")
	}
	return refused
}

// managedLive reports whether the root helper is protecting this computer for us, so a
// policy change can go to it directly.
func (a *App) managedLive() bool {
	if !helper.managed() {
		return false
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.proxyd != nil && a.session == nil
}

// changeManagedPolicy sends changes to the helper as one policy change while Protect
// stays on: at most one administrator prompt, and the helper switches its proxy over in
// place, so filtering does not stop. The settings then show what the helper enforces;
// nothing is recorded before the helper accepted the change. A refusal returns
// hostguard.ErrNotAuthorized with nothing changed.
func (a *App) changeManagedPolicy(changes []string) error {
	if len(changes) == 0 {
		return nil
	}
	a.managedMu.Lock()
	defer a.managedMu.Unlock()
	err := helper.change(changes)
	if st, serr := helper.status(); serr == nil {
		a.managedSeen = &st
		a.adoptPolicy(st.Policy)
	}
	if errors.Is(err, hostguard.ErrNotAuthorized) {
		LogEvent("policy_change_refused", nil)
		notify.Info("DenyOut", "Not authorised: your protection settings were not changed.")
	}
	return err
}

func (a *App) protectStartFailed(err error) error {
	a.setStatus("Needs admin")
	// Test/CI elevate skip is not a user password cancel, so do not stick Off (unavailable).
	if !hostguard.IsElevateDisabled(err) {
		a.mu.Lock()
		a.state.ComputerAvailable = false
		st := a.state
		a.mu.Unlock()
		_ = SaveState(st)
		RecordError("hostguard.Enable", err.Error())
	} else {
		AppendDesktopLog("INFO Protect skipped (test/CI): %v", err)
		LogEvent("elevate_skipped", map[string]any{"reason": "test_ci", "err": err.Error()})
	}
	return err
}

// markManagedLive records that the helper is protecting this computer on port.
func (a *App) markManagedLive(port int) {
	a.mu.Lock()
	a.proxyd = &exec.Cmd{Args: []string{managedProxyName, "--port", strconv.Itoa(port)}}
	a.proxyPort = port
	a.state.Scope = ScopeComputer
	a.state.ProtectionOn = true
	a.state.ComputerEnabled = true
	a.state.ComputerAvailable = true
	a.status = "Computer"
	st := a.state
	a.mu.Unlock()
	_ = SaveState(st)
}

// useHelperCA copies the helper's public certificate to where the rest of the desktop
// (browser trust, diagnostics) looks for it, and deletes the key an earlier release
// kept next to it.
func (a *App) useHelperCA() {
	cert, err := os.ReadFile(helper.caCert)
	if err != nil {
		AppendDesktopLog("WARN protection CA: %v", err)
		return
	}
	dir := CADir()
	path := filepath.Join(dir, "ca.crt")
	_ = os.Remove(filepath.Join(dir, "ca.key"))
	if old, err := os.ReadFile(path); err != nil || !bytes.Equal(old, cert) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			AppendDesktopLog("WARN protection CA: %v", err)
			return
		}
		if err := os.WriteFile(path, cert, 0o644); err != nil {
			AppendDesktopLog("WARN protection CA: %v", err)
			return
		}
	}
	a.trustMu.Lock()
	defer a.trustMu.Unlock()
	a.trustBrowsersLocked(path)
	a.setNodeCANote(publishNodeCA(helper.caCert))
}

// attachManagedProtection takes over what the helper is already doing, which may have
// started at boot, before the desktop.
func (a *App) attachManagedProtection() {
	if !helper.managed() {
		return
	}
	a.managedMu.Lock()
	defer a.managedMu.Unlock()
	st, err := helper.status()
	if err != nil {
		// Not installed yet, or from an earlier release: Protect On installs it. With
		// no certificate at all, it was removed while the desktop was not running.
		if _, err := os.Stat(helper.caCert); errors.Is(err, os.ErrNotExist) {
			withdrawNodeCA(helper.caCert)
		}
		return
	}
	a.managedSeen = &st
	a.adoptPolicy(st.Policy)
	if st.Enabled {
		a.useHelperCA()
		a.markManagedLive(st.Port)
		LogEvent("protect_attached", map[string]any{"port": st.Port})
	} else {
		a.untrustBrowsers() // turned off while the desktop was not running
	}
}

// pollHelper notices changes made without the desktop: from the command line, or a
// temporary allow that the helper ended.
func (a *App) pollHelper() {
	if !a.managedMu.TryLock() {
		return // a change of our own is in progress
	}
	defer a.managedMu.Unlock()
	st, err := helper.status()
	if err != nil {
		return
	}
	prev := a.managedSeen
	a.managedSeen = &st
	if prev == nil {
		return
	}
	if !reflect.DeepEqual(prev.Policy, st.Policy) {
		a.adoptPolicy(st.Policy)
	}
	a.mu.Lock()
	live := a.proxyd != nil
	a.mu.Unlock()
	switch {
	case st.Enabled && !prev.Enabled && !live:
		a.useHelperCA()
		a.markManagedLive(st.Port)
	case !st.Enabled && prev.Enabled && live:
		a.mu.Lock()
		a.proxyd, a.proxyPort = nil, 0
		a.state.ProtectionOn, a.state.ComputerEnabled, a.state.Scope = false, false, ScopeOff
		a.status = "Off"
		s := a.state
		a.mu.Unlock()
		_ = SaveState(s)
		a.untrustBrowsers()
		LogEvent("protect_off", map[string]any{"source": "outside"})
	case st.Enabled && live && st.Port != prev.Port:
		a.markManagedLive(st.Port)
	}
}

// startManagedWatch follows the helper: its state, and the proxy's audit log.
func (a *App) startManagedWatch(ctx context.Context) {
	if !helper.managed() || hostguard.ElevateDisabledByEnv() {
		return
	}
	tail := &logTail{path: helper.log}
	tail.skipToEnd()
	go func() {
		t := time.NewTicker(time.Second)
		defer t.Stop()
		for n := 0; ; n++ {
			select {
			case <-ctx.Done():
				return
			case <-t.C:
			}
			a.followProxyLog(tail)
			if n%5 == 4 {
				a.pollHelper()
			}
			if n%browserTrustEverySeconds == browserTrustEverySeconds-1 {
				a.syncBrowserTrust()
			}
		}
	}()
}

// logTail reads the lines appended to a file since the last call.
type logTail struct {
	path string
	info os.FileInfo
	off  int64
}

func (l *logTail) skipToEnd() {
	if fi, err := os.Stat(l.path); err == nil {
		l.info, l.off = fi, fi.Size()
	}
}

// maxTailRead bounds one read; a burst larger than this is caught up over later calls.
const maxTailRead = 1 << 20

func (l *logTail) next() [][]byte {
	f, err := os.Open(l.path)
	if err != nil {
		return nil
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil
	}
	if l.info == nil || !os.SameFile(l.info, fi) || fi.Size() < l.off {
		l.off = 0 // new or rotated file
	}
	l.info = fi
	if _, err := f.Seek(l.off, io.SeekStart); err != nil {
		return nil
	}
	r := bufio.NewReader(io.LimitReader(f, maxTailRead))
	var out [][]byte
	for {
		line, err := r.ReadBytes('\n')
		if err != nil {
			// A partial line is read again once it is complete, unless it could
			// never fit.
			if len(line) >= maxTailRead {
				l.off += int64(len(line))
			}
			return out
		}
		l.off += int64(len(line))
		out = append(out, line)
	}
}

// followProxyLog copies new proxy decisions into the user's audit log (History) and
// reacts to the blocked ones as it did when the proxy was its own child.
func (a *App) followProxyLog(tail *logTail) {
	lines := tail.next()
	if len(lines) == 0 {
		return
	}
	sink, err := audit.Open(AuditLogPath(), false, a.opts.Version)
	if err != nil {
		sink = nil
	} else {
		defer sink.Close()
	}
	for _, line := range lines {
		var ev audit.Event
		if json.Unmarshal(line, &ev) != nil {
			continue
		}
		if sink != nil {
			_ = sink.Log(ev)
		}
		if ev.Verdict == "error" && slices.Contains(ev.Reasons, proxy.ReasonCertRejected) {
			a.noteCertRejected(ev.Network.DestHost)
		}
		if ev.Verdict == "deny" && ev.Network.DestHost != "" {
			a.managedDeny(ev)
		}
	}
}

func (a *App) managedDeny(ev audit.Event) {
	host := ev.Network.DestHost
	url := audit.DisplayURL(ev.Network, ev.HTTP)
	a.mu.Lock()
	ask := a.state.AskMode && normalizePolicyProfile(a.state.PolicyProfile) != PolicyProfileBrowse
	a.mu.Unlock()
	if ask && !isIPLiteral(host) && slices.Contains(ev.Reasons, "host_not_allowed") {
		a.noteDeny(host, ev.Reasons, url, false)
		go a.askAndApply(host, "host_not_allowed")
		return
	}
	a.noteDeny(host, ev.Reasons, url, true)
}
