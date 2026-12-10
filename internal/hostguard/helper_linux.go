//go:build linux

package hostguard

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"os/signal"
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

func helperCall(verb string, proxyPort int, caCert string, uid int, allowQUIC bool) error {
	aq := "0"
	if allowQUIC {
		aq = "1"
	}
	// apply PORT UID - allow_quic(0|1): the helper takes no file path.
	line := fmt.Sprintf("%s %d %d - %s", verb, proxyPort, uid, aq)
	if verb == "apply" {
		// Read with the caller's own permissions, only to name the CA by fingerprint;
		// the helper decides whether it is the approved one.
		data, err := os.ReadFile(caCert)
		if err != nil {
			return err
		}
		_, sum, err := parseCACert(data)
		if err != nil {
			return err
		}
		line += " ca_sha256=" + sum
		// Older helpers ignore unknown trailing tokens, so this stays backward compatible.
		if cfg := ConfiguredFailPolicy(); protectstate.ValidFailPolicy(string(cfg)) {
			line += " fail=" + string(cfg)
		}
	}
	c, err := net.Dial("unix", helperSockPath)
	if err != nil {
		return fmt.Errorf("%w: %v", ErrHelperUnavailable, err)
	}
	defer c.Close()
	if _, err := c.Write([]byte(line + "\n")); err != nil {
		return err
	}
	resp, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return err
	}
	return checkHelperReply(verb, strings.TrimSpace(resp))
}

// checkHelperReply interprets the reply to apply/remove/teardown/uninstall-helper.
func checkHelperReply(verb, resp string) error {
	if !strings.HasPrefix(resp, "OK") {
		return fmt.Errorf("helper %s: %s", verb, resp)
	}
	// An outdated helper does not send the tag: report it unavailable so the caller
	// elevates, which reinstalls it.
	if verb == "apply" {
		for _, tag := range []string{CapCAPin, CapProxyCap} {
			if !slices.Contains(strings.Fields(resp), tag) {
				return fmt.Errorf("%w: helper is outdated (lacks %s)", ErrHelperUnavailable, tag)
			}
		}
	}
	return nil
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

// InstallHelper installs and starts the systemd helper (must run as root).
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
	exe, err := SelfExe()
	if err != nil {
		return err
	}
	// Never point a root service at a binary an unprivileged user can replace.
	exe, err = trustedHelperExe(exe)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(helperStateDir, 0o755); err != nil {
		return err
	}
	if err := os.WriteFile(helperOwnerFile, []byte(strconv.Itoa(ownerUID)+"\n"), 0o644); err != nil {
		return err
	}
	_ = installPolkitAction()

	unit := fmt.Sprintf(`[Unit]
Description=DenyOut hostguard helper (passwordless restore)
After=network.target

[Service]
Type=simple
ExecStart=%s hostctl helper-serve
Restart=on-failure
RestartSec=2

[Install]
WantedBy=multi-user.target
`, exe)
	if err := os.WriteFile(helperUnitPath, []byte(unit), 0o644); err != nil {
		return err
	}
	privexec.Best("systemctl", "daemon-reload")
	privexec.Best("systemctl", "enable", helperUnitName)
	if err := privexec.Run("systemctl", "restart", helperUnitName); err != nil {
		// Fallback: run serve in background if systemd unavailable (dev containers).
		cmd := exec.Command(exe, "hostctl", "helper-serve")
		cmd.Stdout = nil
		cmd.Stderr = nil
		cmd.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
		_ = cmd.Start()
		return nil
	}
	return nil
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
    <description>DenyOut hostguard (transparent redirect + CA)</description>
    <message>Authentication is required to turn DenyOut computer protection on or off</message>
    <defaults>
      <allow_any>auth_admin</allow_any>
      <allow_inactive>auth_admin</allow_inactive>
      <allow_active>auth_admin_keep</allow_active>
    </defaults>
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

// UninstallHelper stops and removes the helper unit (must be root).
func UninstallHelper() error {
	if os.Geteuid() != 0 {
		return ErrNeedsAdmin
	}
	// First: stopping the unit may end this process when the helper uninstalls itself.
	forgetApprovedCA()
	privexec.Best("systemctl", "disable", "--now", helperUnitName)
	_ = os.Remove(helperUnitPath)
	_ = os.Remove(helperSockPath)
	_ = os.Remove(helperOwnerFile)
	privexec.Best("systemctl", "daemon-reload")
	return nil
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
	reconcileHelperOnStart(owner)
	// On SIGTERM/SIGINT (systemctl stop) remove our rules so a stopped helper
	// never leaves a REDIRECT to a dead proxy (orphan blackhole).
	sigc := make(chan os.Signal, 1)
	signal.Notify(sigc, syscall.SIGTERM, syscall.SIGINT)
	go func() {
		<-sigc
		helperOpMu.Lock()
		_ = tun.GlobalRuntime().StopReal()
		_ = tun.RemoveVPNEgress()
		_ = removeRedirect(Spec{})
		_ = os.Remove(helperSockPath)
		helperOpMu.Unlock()
		_ = ln.Close()
	}()
	wctx, wcancel := context.WithCancel(context.Background())
	defer wcancel()
	go runWatchdog(wctx)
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
		go handleHelperConn(c, owner)
	}
}

func handleHelperConn(c net.Conn, ownerUID int) {
	defer c.Close()
	cred := peerCred(c)
	peer := describePeer(cred, ownerUID, "/proc")
	if !helperPeerAuthorized(ownerUID, peerUIDOf(cred)) {
		_, _ = c.Write([]byte("ERR unauthorized\n"))
		recordHelperAudit(time.Now(), Request{}, peer, AuditDenied, "unauthorized", false)
		return
	}
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	line, err := bufio.NewReader(io.LimitReader(c, 4096)).ReadString('\n')
	if err != nil {
		return
	}
	req, perr := ParseRequest(line, ownerUID)
	if perr != nil {
		_, _ = c.Write([]byte(encodeReply(Request{JSON: strings.HasPrefix(strings.TrimSpace(line), "{")}, "", perr)))
		recordHelperAudit(time.Now(), Request{}, peer, AuditDenied, "bad_request", false)
		return
	}
	helperOpMu.Lock()
	lowers := helperRequestLowers(req)
	reply, xerr := executeHelperRequest(req)
	helperOpMu.Unlock()
	_, _ = c.Write([]byte(encodeReply(req, reply, xerr)))
	result, reason := AuditOK, ""
	if xerr != nil {
		result, reason = AuditError, "handler_failed"
	}
	recordHelperAudit(time.Now(), req, peer, result, reason, lowers)
	// After uninstall teardown, drop the systemd helper so uninstall does not
	// leave helper-serve running with a deleted binary path.
	if req.Verb == "teardown" && xerr == nil {
		_ = UninstallHelper()
	}
}

// helperRequestLowers evaluates requestLowers against the state before the request runs.
func helperRequestLowers(req Request) bool {
	lastApplyMu.Lock()
	prev, ok := lastApplySpec, lastApplyOK
	lastApplyMu.Unlock()
	eff, _ := EffectiveFailPolicy()
	return requestLowers(req, prev, ok, eff)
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
