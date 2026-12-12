//go:build linux

package hostguard

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/nareyko/denyout/internal/privexec"
	"github.com/nareyko/denyout/internal/protectstate"
	"github.com/nareyko/denyout/internal/tun"
)

var (
	helperOpMu    sync.Mutex // serializes state-changing helper verbs
	tunSuppressed bool       // guarded by lastApplyMu: TUN currently owns IPv4 TCP
	lastApplyMu   sync.Mutex
	lastApplySpec Spec
	lastApplyOK   bool
	lastApplyGen  uint64 // guarded by lastApplyMu: counts successful applies
)

const (
	helperSockPath  = "/run/denyout-hostguard.sock"
	helperStateDir  = "/var/lib/denyout"
	helperOwnerFile = "/var/lib/denyout/owner_uid"
	helperUnitPath  = "/etc/systemd/system/denyout-hostguard.service"
	helperUnitName  = "denyout-hostguard.service"
)

func helperAvailable() bool {
	if st, err := os.Stat(helperSockPath); err != nil || st.Mode()&os.ModeSocket == 0 {
		return false
	}
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return false
	}
	_ = c.Close()
	return true
}

// helperRoundTrip sends one request line and returns the reply line.
func helperRoundTrip(line string, timeout time.Duration) (string, error) {
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrHelperUnavailable, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(timeout))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		return "", err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	return strings.TrimSpace(resp), nil
}

// helperSlow bounds requests that may start the proxy.
const helperSlow = 40 * time.Second

func helperCall(verb string, _ int, _ string, uid int, _ bool) error {
	line := fmt.Sprintf("%s 0 %d -", verb, uid)
	if verb == "apply" && ConfiguredFailPolicy() == protectstate.FailClosed {
		line += " fail=closed"
	}
	resp, err := helperRoundTrip(line, helperSlow)
	if err != nil {
		return err
	}
	return checkHelperReply(verb, resp)
}

// replyError turns an "ERR ..." reply into an error.
func replyError(verb, resp string) error {
	if strings.Contains(resp, ErrAuthorizationRequired.Error()) {
		return fmt.Errorf("helper %s: %w", verb, ErrAuthorizationRequired)
	}
	return fmt.Errorf("helper %s: %s", verb, resp)
}

// checkHelperReply interprets the reply to apply/remove/teardown/uninstall-helper.
func checkHelperReply(verb, resp string) error {
	if !strings.HasPrefix(resp, "OK") {
		return replyError(verb, resp)
	}
	// An outdated helper does not send the tag: report it unavailable so the caller
	// elevates, which reinstalls it.
	if verb == "apply" && !slices.Contains(strings.Fields(resp), CapSeparate) {
		return fmt.Errorf("%w: helper is outdated (lacks %s)", ErrHelperUnavailable, CapSeparate)
	}
	return nil
}

func helperEnable() (int, error) {
	line := "apply 0 0 -"
	if ConfiguredFailPolicy() == protectstate.FailClosed {
		line += " fail=closed"
	}
	resp, err := helperRoundTrip(line, helperSlow)
	if err != nil {
		return 0, err
	}
	if err := checkHelperReply("apply", resp); err != nil {
		return 0, err
	}
	for _, f := range strings.Fields(resp) {
		if v, ok := strings.CutPrefix(f, "port="); ok {
			return strconv.Atoi(v)
		}
	}
	return 0, fmt.Errorf("helper apply: no port in reply")
}

func helperStatusCall(line, verb string) (ManagedStatus, error) {
	resp, err := helperRoundTrip(line, helperSlow)
	if err != nil {
		return ManagedStatus{}, err
	}
	if strings.Contains(resp, "unknown verb") {
		return ManagedStatus{}, fmt.Errorf("%w: helper is outdated (lacks %s)", ErrHelperUnavailable, CapSeparate)
	}
	body, ok := strings.CutPrefix(resp, "OK "+CapSeparate+" ")
	if !ok {
		return ManagedStatus{}, replyError(verb, resp)
	}
	var st ManagedStatus
	if err := json.Unmarshal([]byte(body), &st); err != nil {
		return ManagedStatus{}, fmt.Errorf("helper %s: %w", verb, err)
	}
	return st, nil
}

func helperStatus() (ManagedStatus, error) {
	return helperStatusCall("policy-get 0 0 -", "policy-get")
}

func helperChangePolicy(changes []string) (ManagedStatus, error) {
	for _, c := range changes {
		if strings.ContainsAny(c, " \t\r\n") {
			return ManagedStatus{}, fmt.Errorf("bad policy change %q", c)
		}
	}
	return helperStatusCall("policy-set 0 0 "+strings.Join(changes, " "), "policy-set")
}

// helperFailCall sends a fail-policy / fail-status line and parses the reply.
func helperFailCall(line string) (FailPolicyStatus, error) {
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return FailPolicyStatus{}, fmt.Errorf("%w: %v", ErrHelperUnavailable, err)
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(10 * time.Second))
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		return FailPolicyStatus{}, err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return FailPolicyStatus{}, err
	}
	if strings.Contains(resp, "unknown verb") {
		return FailPolicyStatus{}, fmt.Errorf("%w: helper lacks %s", ErrHelperUnavailable, CapFailPolicy)
	}
	return ParseFailPolicyReply(resp)
}

func helperQUICStats(uid int) (QUICDropStats, error) {
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return QUICDropStats{}, fmt.Errorf("%w: %v", ErrHelperUnavailable, err)
	}
	defer c.Close()
	// quic-stats PORT UID — port unused; keep 3-field shape for the helper parser.
	line := fmt.Sprintf("quic-stats 0 %d -\n", uid)
	if _, err := c.Write([]byte(line)); err != nil {
		return QUICDropStats{}, err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return QUICDropStats{}, err
	}
	resp = strings.TrimSpace(resp)
	if !strings.HasPrefix(resp, "OK") {
		if strings.Contains(resp, "unknown verb") {
			return QUICDropStats{}, fmt.Errorf("%w: helper lacks quic-stats", ErrHelperUnavailable)
		}
		return QUICDropStats{}, fmt.Errorf("helper quic-stats: %s", resp)
	}
	return ParseQUICDropStatsLine(resp)
}

func helperTunCall(verb string, uid int, real, mitm bool) (string, error) {
	if !tun.IsHelperVerb(verb) {
		return "", fmt.Errorf("hostguard: not a tun verb %q", verb)
	}
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		// Root + --real: run dataplane locally (Docker/VM dogfood without helper-serve).
		if real && os.Geteuid() == 0 {
			return helperTunVerb(verb, uid, real, mitm)
		}
		// Closed-loop fallback: local stub reply (no elevate, no device).
		return tun.HelperReply(verb)
	}
	defer c.Close()
	line, err := tun.HelperLineOpts(verb, uid, real, mitm)
	if err != nil {
		return "", err
	}
	if _, err := c.Write([]byte(line)); err != nil {
		return "", err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	resp = strings.TrimSpace(resp)
	if !strings.HasPrefix(resp, "OK") {
		// Pre-tun helpers: fall back to local disabled contract (no device).
		if strings.Contains(resp, "unknown verb") {
			return tun.HelperReply(verb)
		}
		return "", fmt.Errorf("helper %s: %s", verb, resp)
	}
	return resp, nil
}

func clearApplied() {
	lastApplyMu.Lock()
	lastApplyOK = false
	tunSuppressed = false
	lastApplyMu.Unlock()
	_ = os.Remove(helperStateFile)
	forgetHelperState()
}

func suppressT0ForTUN(suppress bool) {
	lastApplyMu.Lock()
	defer lastApplyMu.Unlock()
	if !lastApplyOK || lastApplySpec.ProxyPort <= 0 {
		return
	}
	tunSuppressed = suppress
	s := lastApplySpec
	if suppress {
		s = suppressedSpec(s)
	}
	_ = redirector.Apply(s) // rules only: the CA does not change here
}

func helperCaps() (CapsReply, error) {
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return CapsReply{}, fmt.Errorf("%w: %v", ErrHelperUnavailable, err)
	}
	defer c.Close()
	// The desktop asks on every refresh: a stuck helper must not stall it.
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte("caps 0 0 -\n")); err != nil {
		return CapsReply{}, err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return CapsReply{}, err
	}
	resp = strings.TrimSpace(resp)
	if !strings.HasPrefix(resp, "OK") {
		if strings.Contains(resp, "unknown verb") {
			return CapsReply{Raw: resp}, ErrStaleHelperCaps([]string{CapCaps, CapQUIC, CapTUN})
		}
		return CapsReply{}, fmt.Errorf("helper caps: %s", resp)
	}
	return ParseCapsReply(resp), nil
}

func helperVPNEgressCall(verb, iface string) (string, error) {
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrHelperUnavailable, err)
	}
	defer c.Close()
	// vpn-egress-apply|remove PORT UID IFACE
	if iface == "" {
		iface = "-"
	}
	line := fmt.Sprintf("%s 0 0 %s\n", verb, strings.ReplaceAll(iface, " ", ""))
	if _, err := c.Write([]byte(line)); err != nil {
		return "", err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", err
	}
	resp = strings.TrimSpace(resp)
	if !strings.HasPrefix(resp, "OK") {
		return "", fmt.Errorf("helper %s: %s", verb, resp)
	}
	return resp, nil
}

// InstallHelper installs and starts the systemd helper (must run as root): the proxy's
// system account, the root-owned binary, the CA and the unit.
func InstallHelper(ownerUID int) error {
	if os.Geteuid() != 0 {
		return ErrNeedsAdmin
	}
	if ownerUID <= 0 {
		if u, err := CurrentUID(); err == nil {
			ownerUID = u
		}
	}
	if ownerUID <= 0 {
		return fmt.Errorf("hostguard helper needs a non-root owner uid (run via the desktop app or pass --uid)")
	}
	self, err := SelfExe()
	if err != nil {
		return err
	}
	// One installer at a time, from before the binary is copied until the hand-over ends.
	unlock, err := lockInstall(2 * handOverTimeout)
	if err != nil {
		return err
	}
	defer unlock()
	guardUIDs := handoverUIDs(ownerUID) // before the owner file is rewritten below
	acc, err := ensureProxyAccount(ownerUID)
	if err != nil {
		return err
	}
	// Never point a root service at a binary an unprivileged user can replace.
	// Never replace a newer helper with this older one either.
	exe := helperBinary()
	if rev := installedRevision(); rev > HelperRevision {
		fmt.Fprintf(os.Stderr, "denyout: keeping the installed helper (revision %d is newer than %d)\n", rev, HelperRevision)
	} else if exe, err = installHelperBinary(self); err != nil {
		return err
	}
	if err := prepareManagedDirs(acc, ownerUID); err != nil {
		return err
	}
	if _, err := ensureManagedCA(); err != nil {
		return err
	}
	// Cron and SSH sessions do not see the desktop session's variables.
	if err := setSystemNodeCA(systemEnvironment, managedCACert(), ownerEnvFiles(ownerUID)); err != nil {
		fmt.Fprintf(os.Stderr, "denyout: NODE_EXTRA_CA_CERTS in %s: %v\n", systemEnvironment, err)
	}
	dropOldCapabilities(self, ownerUID)
	// Files of the previous design.
	for _, n := range []string{"trusted_ca.crt", "trusted_ca.key"} {
		_ = os.Remove(filepath.Join(managedDir, n))
	}
	if err := os.WriteFile(helperOwnerFile, []byte(strconv.Itoa(ownerUID)+"\n"), 0o644); err != nil {
		return err
	}
	_ = installPolkitAction()

	unit := fmt.Sprintf(`[Unit]
Description=DenyOut hostguard helper (computer protection)
After=network.target

[Service]
Type=simple
ExecStart=%s hostctl helper-serve
Restart=on-failure
RestartSec=2
LimitNOFILE=65536

[Install]
WantedBy=multi-user.target
`, exe)
	if err := os.WriteFile(helperUnitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	privexec.Best("systemctl", "daemon-reload")
	privexec.Best("systemctl", "enable", helperUnitName)
	// Protect is on: keep web traffic blocked while the helper is replaced.
	stopGuard := func() {}
	guarded := false
	if protectRulesActive() {
		if stop, gerr := holdHandoverGuard(guardUIDs); gerr == nil {
			stopGuard, guarded = stop, true
		}
	}
	if err := privexec.Run("systemctl", "restart", helperUnitName); err != nil {
		// Fallback: run serve in background if systemd unavailable (dev containers).
		stopUnmanagedHelpers()
		cmd := exec.Command(exe, "hostctl", "helper-serve")
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = cmd.Start()
	}
	err = waitForHelper(handOverTimeout)
	stopGuard()
	// The new helper has restored Protect (or applied the fail policy) before it
	// answers. If it never answers, fail closed keeps traffic blocked until the guard
	// expires (handoverTTL).
	if guarded && (err == nil || !fx.loadPolicy().FailClosed) {
		removeHandoverGuard()
	}
	return err
}

// handoverUIDs are the accounts whose traffic the hand-over must keep blocked: the one
// protected now and the new owner.
func handoverUIDs(ownerUID int) []int {
	uids := []int{ownerUID}
	if cur := installedOwner(); cur > 0 && cur != ownerUID {
		uids = append(uids, cur)
	}
	return uids
}

// handOverTimeout bounds the wait for a freshly (re)started helper.
const handOverTimeout = 30 * time.Second

// waitForHelper waits until a current helper answers.
func waitForHelper(timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	for {
		_, err := helperStatus()
		if err == nil {
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("the helper did not start: %w (see journalctl -u %s)", err, helperUnitName)
		}
		time.Sleep(100 * time.Millisecond)
	}
}

// stopUnmanagedHelpers ends helpers that were started without systemd. Earlier releases
// could leave more than one running, so they are found by their command line.
func stopUnmanagedHelpers() {
	var pids []int
	dirs, _ := filepath.Glob("/proc/[0-9]*")
	for _, d := range dirs {
		pid, err := strconv.Atoi(filepath.Base(d))
		if err != nil || pid <= 1 || pid == os.Getpid() {
			continue
		}
		cmdline, err := os.ReadFile(d + "/cmdline")
		if err != nil || !isHelperCmdline(cmdline) {
			continue
		}
		if st, err := os.Stat(d); err != nil || st.Sys().(*syscall.Stat_t).Uid != 0 {
			continue
		}
		if syscall.Kill(pid, syscall.SIGTERM) == nil {
			pids = append(pids, pid)
		}
	}
	for _, pid := range pids {
		for i := 0; i < 50 && syscall.Kill(pid, 0) == nil; i++ {
			time.Sleep(100 * time.Millisecond)
		}
	}
}

// isHelperCmdline matches "<path>/denyout[-cli] hostctl helper-serve".
func isHelperCmdline(b []byte) bool {
	args := strings.Split(strings.TrimSuffix(string(b), "\x00"), "\x00")
	if len(args) != 3 || args[1] != "hostctl" || args[2] != "helper-serve" {
		return false
	}
	name := filepath.Base(args[0])
	return name == "denyout-cli" || name == "denyout"
}

// polkitActionPath is a variable so tests can redirect it.
var polkitActionPath = "/usr/share/polkit-1/actions/com.denyout.hostctl.policy"

// polkitPolicy is the only content installed as the DenyOut polkit action. It is kept
// identical to contrib/polkit/com.denyout.hostctl.policy (checked by a test).
const polkitPolicy = `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE policyconfig PUBLIC
 "-//freedesktop//DTD PolicyKit Policy Configuration 1.0//EN"
 "http://www.freedesktop.org/standards/PolicyKit/1/policyconfig.dtd">
<policyconfig>
  <action id="com.denyout.hostctl">
    <description>DenyOut computer protection</description>
    <message>Authentication is required to change DenyOut computer protection: $(command_line)</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin</allow_active>
    </defaults>
    <annotate key="org.freedesktop.policykit.exec.path">/usr/lib/denyout/denyout-cli</annotate>
  </action>
</policyconfig>
`

// installPolkitAction writes the built-in policy, replacing any different content left
// by an earlier install.
func installPolkitAction() error {
	if cur, err := os.ReadFile(polkitActionPath); err == nil && string(cur) == polkitPolicy {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(polkitActionPath), 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(polkitActionPath, []byte(polkitPolicy), 0o644); err != nil {
		return err
	}
	return os.Chmod(polkitActionPath, 0o644)
}

// UninstallHelper removes the helper and everything it created: unit, CA, policy, logs
// and the proxy's system account (must be root).
func UninstallHelper() error {
	if os.Geteuid() != 0 {
		return ErrNeedsAdmin
	}
	privexec.Best("systemctl", "disable", helperUnitName)
	// Stopping the service also stops the proxy and removes the rules.
	privexec.Best("systemctl", "stop", helperUnitName)
	stopUnmanagedHelpers()
	removeHelperFiles()
	return nil
}

// removeHelperFiles deletes everything the helper created.
func removeHelperFiles() {
	_ = removeRedirect(Spec{}) // also the hand-over guard
	_ = trustStore.Remove()
	if err := removeSystemNodeCA(systemEnvironment); err != nil {
		fmt.Fprintf(os.Stderr, "denyout: NODE_EXTRA_CA_CERTS in %s: %v\n", systemEnvironment, err)
	}
	for _, p := range []string{helperUnitPath, helperSockPath, helperStateFile, polkitActionPath} {
		_ = os.Remove(p)
	}
	for _, d := range []string{managedDir, managedLogDir, helperTrustedDir} {
		_ = os.RemoveAll(d)
	}
	if _, err := lookupProxyAccount(); err == nil {
		if err := privexec.Run("userdel", ProxyUser); err != nil {
			fmt.Fprintf(os.Stderr, "denyout: remove system user %s: %v\n", ProxyUser, err)
		}
	}
	privexec.Best("systemctl", "daemon-reload")
}

// uninstallSelf is UninstallHelper inside the helper process: everything is removed
// before the caller gets its reply. The caller then ends the process.
func uninstallSelf() {
	privexec.Best("systemctl", "disable", helperUnitName)
	managedProxy.Stop()
	removeHelperFiles()
}

// ServeHelper runs the root unix-socket server.
func ServeHelper() error {
	if os.Geteuid() != 0 {
		return ErrNeedsAdmin
	}
	owner := 0
	if b, err := os.ReadFile(helperOwnerFile); err == nil {
		owner, _ = strconv.Atoi(strings.TrimSpace(string(b)))
	}
	_ = os.Remove(helperSockPath)
	_ = os.MkdirAll(filepath.Dir(helperSockPath), 0o755)
	ln, err := net.Listen("unix", helperSockPath)
	if err != nil {
		return err
	}
	defer ln.Close()
	setAuditLog(NewAuditLog(helperAuditFile, auditDefaultBytes))
	// Stale TUN/VPN state from a previous crashed helper must not linger.
	_ = tun.GlobalRuntime().StopReal()
	_ = tun.RemoveVPNEgress()
	helperOpMu.Lock()
	reconcileHelperOnStart(owner)
	// Protect is restored (or the fail policy applies): end an installer's hand-over block.
	removeHandoverGuard()
	helperOpMu.Unlock()
	// On SIGTERM/SIGINT (systemctl stop) remove our rules so a stopped helper
	// never leaves a REDIRECT to a dead proxy (orphan blackhole).
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigc
		helperOpMu.Lock()
		_ = tun.GlobalRuntime().StopReal()
		_ = tun.RemoveVPNEgress()
		_ = removeRedirectRules() // not an installer's hand-over guard
		managedProxy.Stop()       // the state file stays: the next start restores Protect
		_ = os.Remove(helperSockPath)
		helperOpMu.Unlock()
		_ = ln.Close()
	}()
	wctx, wcancel := context.WithCancel(context.Background())
	defer wcancel()
	go runWatchdog(wctx)
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-wctx.Done():
				return
			case now := <-t.C:
				helperOpMu.Lock()
				expirePolicy(owner, now)
				helperOpMu.Unlock()
			}
		}
	}()
	// Owner-only socket (plus root); SO_PEERCRED is checked again per connection.
	if owner > 0 {
		_ = os.Chown(helperSockPath, owner, 0)
		_ = os.Chmod(helperSockPath, 0o600)
	} else {
		_ = os.Chmod(helperSockPath, 0o600) // root only until an owner is configured
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return nil // clean shutdown
			}
			return err
		}
		go func() {
			if handleHelperConn(c, owner) {
				_ = ln.Close()
				// Last: ends this process if systemd runs it.
				privexec.Best("systemctl", "stop", "--no-block", helperUnitName)
			}
		}()
	}
}

// maxRequestBytes bounds a request line (policy-set may carry a whole allow list).
const maxRequestBytes = 64 << 10

// handleHelperConn serves one request and reports whether the helper must now uninstall.
func handleHelperConn(c net.Conn, ownerUID int) (uninstall bool) {
	defer c.Close()
	cred := peerCred(c)
	peer := describePeer(cred, ownerUID, "/proc")
	if !helperPeerAuthorized(ownerUID, peerUIDOf(cred)) {
		_, _ = c.Write([]byte("ERR unauthorized\n"))
		recordHelperAudit(time.Now(), Request{}, peer, AuditDenied, "unauthorized", false)
		return false
	}
	_ = c.SetDeadline(time.Now().Add(helperSlow))
	line, err := bufio.NewReader(io.LimitReader(c, maxRequestBytes)).ReadString('\n')
	if err != nil {
		return false
	}
	req, perr := ParseRequest(line, ownerUID)
	if perr != nil {
		_, _ = c.Write([]byte(encodeReply(Request{JSON: strings.HasPrefix(strings.TrimSpace(line), "{")}, "", perr)))
		recordHelperAudit(time.Now(), Request{}, peer, AuditDenied, "bad_request", false)
		return false
	}
	req.Root = peerUIDOf(cred) == 0
	helperOpMu.Lock()
	if req.Verb == "policy-set" {
		old := fx.loadPolicy()
		next, err := old.With(req.Changes)
		req.Weakening = err == nil && Weakens(old, next, time.Now())
	}
	lowers := helperRequestLowers(req)
	reply, xerr := executeHelperRequest(req)
	result, reason := AuditOK, ""
	switch {
	case errors.Is(xerr, ErrAuthorizationRequired):
		result, reason = AuditDenied, "needs_admin"
	case xerr != nil:
		result, reason = AuditError, "handler_failed"
	}
	recordHelperAudit(time.Now(), req, peer, result, reason, lowers)
	// Teardown is part of uninstall: leave no service, account or files behind.
	uninstall = xerr == nil && (req.Verb == "teardown" || req.Verb == "uninstall-helper")
	if uninstall {
		uninstallSelf() // still holding the lock: nothing else may recreate files
	}
	helperOpMu.Unlock()
	_, _ = c.Write([]byte(encodeReply(req, reply, xerr)))
	return uninstall
}

// helperRequestLowers evaluates requestLowers against the state before the request runs.
func helperRequestLowers(req Request) bool {
	eff, _ := EffectiveFailPolicy()
	return requestLowers(req, eff)
}

func failStatusReply() string {
	p, src := EffectiveFailPolicy()
	return FormatFailPolicyReply(p, src, ConfiguredFailPolicy())
}

func peerUIDOf(c peerCreds) int {
	if !c.OK {
		return -1
	}
	return c.UID
}

// suppressedSpec is the ruleset used while the TUN data plane owns IPv4 TCP/QUIC:
// the IPv4 redirect/drop is omitted, but IPv6 stays guarded (TUN carries only IPv4).
func suppressedSpec(s Spec) Spec {
	wantBlockQUIC := !s.AllowQUIC
	s.AllowQUIC = true // omit IPv4 denyout-block-quic; TUN steers/drops instead
	s.TunTCP = true    // omit IPv4 TCP redirect; gVisor owns TCP
	s.TunV6Guard = true
	s.TunV6DropQUIC = wantBlockQUIC
	return s
}

// systemEnvironment is read by PAM. Tests replace it.
var systemEnvironment = "/etc/environment"

// ownerEnvFiles are the other places the owner or the system may set variables.
func ownerEnvFiles(uid int) []string {
	out := []string{"/etc/environment.d/*.conf", "/usr/local/lib/environment.d/*.conf", "/usr/lib/environment.d/*.conf"}
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		out = append(out, filepath.Join(u.HomeDir, ".config", "environment.d", "*.conf"))
	}
	return out
}
