package main

import (
	"encoding/json"
	"fmt"
	"os"
	"strconv"
	"strings"

	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/protectstate"
	"github.com/nareyko/denyout/internal/tun"
)

const hostctlUsage = `Usage: denyout-cli hostctl apply|remove|teardown|policy|render|proxyd|quic-stats|tun-stats|tun-start|tun-stop|audit-tail|tun-rollback-plan|tun-device-plan|tun-device-rollback-plan|vpn-egress-plan|vpn-egress-rollback-plan|vpn-egress-apply|vpn-egress-remove|fail-policy|helper-serve|helper-install|helper-uninstall|caps [flags]

  Privileged helper for Protect this computer (transparent redirect + CA trust).
  apply  turn protection on. Linux: the helper runs the proxy as the denyout-proxy user.
  remove turn protection off (needs administrator rights).
  policy [show]        print what the helper enforces (Linux).
  policy CHANGE...     change it (Linux). Changes that let more through need administrator
    rights: profile=browse|agent ask=on|off allow=HOST unallow=HOST
    allow-until=HOST@RFC3339 quic=allow|block fail=open|closed feed:ID=on|off poll=HOURS
    private=allow|block tun=on|off quic-mitm=on|off
  proxyd runs the transparent proxy under your own account (macOS, Windows).
  teardown removes redirect rules and the system CA (used by denyout-cli uninstall).
  quic-stats prints nft UDP/443 drop counters (Linux; helper or root).
  tun-stats|tun-start|tun-stop  T1 helper protocol (stub unless --real / DENYOUT_TUN_E2E / TunDataplane).
  tun-rollback-plan  print T1→T0 restore steps (docs only; not executed).
  tun-device-plan  print ip tuntap create commands for denyout0 (not executed; see docs/tun-implementation-plan.md).
  tun-device-rollback-plan  print delete denyout0 + T0 restore hint (not executed).
  vpn-egress-plan --iface IF  print DenyOut mark→VPN ip rule/route plan (not executed; see docs/design-vpn-egress.md).
  vpn-egress-rollback-plan  print remove commands for that plan (not executed).
  vpn-egress-apply --iface IF  apply mark→VPN routes (requires DENYOUT_VPN_EGRESS_E2E=1 + admin/helper).
  vpn-egress-remove  remove VPN egress routes (admin/helper).
  caps  print helper capability tags (quic1 tun1 vpn1 fail1) and its revision (rev1); notes an outdated helper.
  fail-policy open|closed|status  set or show what the helper does when the proxy stops
    (open = keep the internet working, closed = block web traffic until it recovers).
  audit-tail [N] [--json]  print the helper's last N handled mutating requests (who, which
    program, result); lowering requests from untrusted programs are marked SUSPICIOUS.
    Detection only: it does not stop anything.
  helper-serve runs the root unix-socket helper (systemd; Linux).
  helper-install installs/restarts denyout-hostguard.service from this binary (Linux; root).
  helper-uninstall stops/removes denyout-hostguard.service (Linux; used by uninstall).

Flags:
  --port N     local DenyOut proxy port
  --ca PATH    CA certificate PEM to trust
  --ca-dir D   persistent CA directory (proxyd)
  --uid N      desktop user uid (Unix)
  --iface IF   VPN egress interface (vpn-egress-plan/apply; e.g. wg0)
  --real       with tun-start|stop: request real denyout0 (helper; Linux)
  --fail-policy P  with apply: open|closed proxy-loss policy sent to the helper
  --set CHANGE     with apply: a policy change (Linux; repeatable)
  --allow-quic allow UDP/443 (HTTP/3); default is drop QUIC so browsers use TCP MITM
  --tun        with render: append T1 steer table preview (not applied)
  --ask        Ask mode policy (proxyd)
  --allow-base URL  wizard base for Ask allow page (proxyd)
  --no-elevate already running elevated (internal)`

// hostctlOps are the privileged / host-touching operations behind
// `denyout-cli hostctl`. Handlers only reach the host through this table so
// tests can drive every action with fakes and never touch the real helper.
type hostctlOps struct {
	currentUID       func() (int, error)
	quicStatsLine    func(uid int) string
	tunCall          func(verb string, uid int) (string, error)
	tunCallReal      func(verb string, uid int) (string, error)
	tunCallRealMITM  func(verb string, uid int) (string, error)
	caps             func() (string, error)
	cliPath          func() string // this denyout-cli, "" if it is the helper's own copy
	vpnApplyHelper   func(iface string) (string, error)
	vpnApplyLocal    func(iface string) error
	vpnRemoveHelper  func() (string, error)
	vpnRemoveLocal   func() error
	auditTail        func(n int) (hostguard.AuditTail, error)
	failPolicyStatus func() (hostguard.FailPolicyStatus, error)
	failPolicySet    func(p protectstate.FailPolicy) (hostguard.FailPolicyStatus, error)
	failPolicyLocal  func(p protectstate.FailPolicy)
	elevateInstall   func(uid int) error
	installHelper    func(uid int) error
	serveHelper      func() error
	elevateUninstall func() error
	uninstallHelper  func() error
	managed          func() bool // Linux: the helper runs the proxy and owns the policy
	enable           func(uid int, changes []string) (int, error)
	installCertutil  func() error
	policyStatus     func() (hostguard.ManagedStatus, error)
	policyChange     func(changes []string) error
	policySend       func(changes []string) error
	elevateApply     func(port int, ca string, uid int, allowQUIC bool) error
	apply            func(spec hostguard.Spec, changes []string) error
	elevateRemove    func(port, uid int) error
	remove           func(spec hostguard.Spec) error
	elevateTeardown  func(port, uid int) error
	teardown         func(spec hostguard.Spec) error
	render           func(spec hostguard.Spec) (string, error)
	renderWithTUN    func(spec hostguard.Spec) (string, error)
}

func realHostctlOps() hostctlOps {
	return hostctlOps{
		currentUID: hostguard.CurrentUID,
		quicStatsLine: func(uid int) string {
			return hostguard.FormatQUICDropStatsLine(hostguard.QUICDropStatsBestEffort(uid))
		},
		tunCall:         hostguard.HelperTunCall,
		tunCallReal:     hostguard.HelperTunCallReal,
		tunCallRealMITM: hostguard.HelperTunCallRealMITM,
		caps: func() (string, error) {
			c, err := hostguard.HelperCaps()
			if err != nil {
				return "", err
			}
			return c.Raw, nil
		},
		cliPath:          hostguard.UpdateSourcePath,
		vpnApplyHelper:   hostguard.HelperVPNEgressApply,
		vpnApplyLocal:    tun.ApplyVPNEgress,
		vpnRemoveHelper:  hostguard.HelperVPNEgressRemove,
		vpnRemoveLocal:   tun.RemoveVPNEgress,
		auditTail:        hostguard.HelperAuditTail,
		failPolicyStatus: hostguard.HelperFailPolicyStatus,
		failPolicySet:    hostguard.HelperSetFailPolicy,
		failPolicyLocal:  hostguard.SetFailPolicy,
		elevateInstall:   hostguard.ElevateInstallHelper,
		installHelper:    hostguard.InstallHelper,
		serveHelper:      hostguard.ServeHelper,
		elevateUninstall: hostguard.ElevateUninstallHelper,
		uninstallHelper:  hostguard.UninstallHelper,
		elevateApply:     hostguard.ElevateApply,
		managed:          hostguard.Managed,
		enable:           hostguard.Enable,
		installCertutil:  hostguard.InstallCertutil,
		policyStatus:     hostguard.HelperStatus,
		policyChange:     hostguard.ChangePolicy,
		policySend:       hostguard.HelperChangePolicy,
		apply:            hostguard.ApplyAuthorized,
		elevateRemove:    hostguard.ElevateRemove,
		remove:           hostguard.RemoveAuthorized,
		elevateTeardown:  hostguard.ElevateTeardown,
		teardown:         hostguard.TeardownAuthorized,
		render:           hostguard.Render,
		renderWithTUN:    hostguard.RenderWithTUNPreview,
	}
}

// hostOps is the live implementation; tests replace it.
var hostOps = realHostctlOps()

// hostctlHandler runs one hostctl action; rest is the args after the action.
type hostctlHandler func(action string, rest []string) int

// hostctlActions is the dispatch table for actions with their own flag
// handling. Anything else falls through to the spec actions (render, apply,
// remove, teardown) which share one flag set.
var hostctlActions = map[string]hostctlHandler{
	"proxyd":                   func(_ string, rest []string) int { return cmdHostctlProxyd(rest) },
	"managed-proxy":            func(_ string, rest []string) int { return cmdHostctlManagedProxy(rest) },
	"policy":                   hostctlPolicy,
	"quic-stats":               hostctlQUICStats,
	"tun-stats":                hostctlTun,
	"tun-start":                hostctlTun,
	"tun-stop":                 hostctlTun,
	"caps":                     hostctlCaps,
	"tun-rollback-plan":        hostctlPrint(tunRollbackPlan),
	"tun-device-plan":          hostctlPrint(tun.FormatDevicePlan),
	"tun-device-rollback-plan": hostctlPrint(tun.FormatDeviceRollback),
	"vpn-egress-plan":          hostctlVPNPlan,
	"vpn-egress-rollback-plan": hostctlPrint(tun.FormatVPNEgressRollback),
	"vpn-egress-apply":         hostctlVPNApply,
	"vpn-egress-remove":        hostctlVPNRemove,
	"fail-policy":              hostctlFailPolicy,
	"audit-tail":               hostctlAuditTail,
	"browser-untrust":          hostctlBrowserUntrust,
	"install-certutil":         hostctlInstallCertutil,
	"helper-install":           hostctlHelperInstall,
	"helper-serve":             hostctlHelperServe,
	"helper-uninstall":         hostctlHelperUninstall,
}

// hostctlSpecActions are the actions that take the full spec flag set.
var hostctlSpecActions = map[string]func(o hostctlSpecOpts) int{
	"render":   hostctlRender,
	"apply":    hostctlApply,
	"remove":   hostctlRemove,
	"teardown": hostctlTeardown,
}

func cmdHostctl(args []string) int {
	if len(args) == 0 || args[0] == "--help" || args[0] == "-h" {
		fmt.Println(hostctlUsage)
		return 0
	}
	if h, ok := hostctlActions[args[0]]; ok {
		return h(args[0], args[1:])
	}
	return hostctlSpecAction(args[0], args[1:])
}

// hostctlBrowserUntrust is what "sudo denyout-cli uninstall" runs as the desktop user
// to remove the CA from that user's browsers.
func hostctlBrowserUntrust(action string, _ []string) int {
	if err := hostguard.UntrustCAForUserBrowsers(); err != nil {
		return hostctlFail(action, err)
	}
	return 0
}

// hostctlInstallCertutil is what the desktop runs with administrator rights when
// protection can turn on without them but certutil is missing. It takes no input.
func hostctlInstallCertutil(action string, _ []string) int {
	if err := hostOps.installCertutil(); err != nil {
		return hostctlFail(action, err)
	}
	return 0
}

// hostctlFail prints "denyout-cli hostctl <action>: err" and returns exit 2.
func hostctlFail(action string, err error) int {
	return failExit("denyout-cli hostctl %s: %v", action, err).emit()
}

// hostctlErr is hostctlFail without an action (spec actions).
func hostctlErr(err error) int {
	return failExit("denyout-cli hostctl: %v", err).emit()
}

func hostctlPrint(f func() string) hostctlHandler {
	return func(string, []string) int {
		fmt.Print(f())
		return 0
	}
}

// uidFlag is the shared lenient --uid flag.
func uidFlag(dst *int) flagSpec {
	return flagSpec{names: []string{"--uid"}, eq: true, set: setInt(dst)}
}

func ifaceFlag(dst *string) flagSpec {
	return flagSpec{names: []string{"--iface"}, eq: true, set: setStr(dst)}
}

// lenientParse runs a flag set that silently ignores anything it does not know.
func lenientParse(cmd string, rest []string, values []flagSpec, bools map[string]func()) {
	fs := flagSet{cmd: cmd, values: values, bools: bools}
	fs.parse(rest)
}

func hostctlQUICStats(_ string, rest []string) int {
	uid, _ := hostOps.currentUID()
	lenientParse("hostctl", rest, []flagSpec{uidFlag(&uid)}, nil)
	fmt.Printf("%s\n", hostOps.quicStatsLine(uid))
	return 0
}

// tunVerbCall picks the helper call variant for tun-stats/start/stop.
func tunVerbCall(real, mitm bool) func(verb string, uid int) (string, error) {
	switch {
	case real && mitm:
		return hostOps.tunCallRealMITM
	case real:
		return hostOps.tunCallReal
	default:
		return hostOps.tunCall
	}
}

func hostctlTun(action string, rest []string) int {
	uid, _ := hostOps.currentUID()
	real, mitm := false, false
	lenientParse("hostctl", rest, []flagSpec{uidFlag(&uid)}, map[string]func(){
		"--real": func() { real = true },
		"--mitm": func() { mitm = true },
	})
	line, err := tunVerbCall(real, mitm)(action, uid)
	if err != nil {
		return hostctlFail(action, err)
	}
	fmt.Println(line)
	return 0
}

func hostctlCaps(_ string, _ []string) int {
	c, err := hostOps.caps()
	if err != nil {
		return hostctlFail("caps", err)
	}
	fmt.Println(c)
	if r := hostguard.ParseCapsReply(c); r.Outdated() {
		uid, _ := hostOps.currentUID()
		fmt.Fprint(os.Stderr, helperOutdatedNote(r.Revision, uid, hostOps.cliPath()))
	}
	return 0
}

// helperOutdatedNote tells an administrator how to update an outdated helper. The
// command installs this denyout-cli; it keeps the policy, the CA, the allowed sites and
// whether Protect is on.
func helperOutdatedNote(rev, uid int, cli string) string {
	if cli == "" {
		cli = `$(command -v denyout-cli)`
	}
	return fmt.Sprintf("The protection service is out of date (revision %d, this version needs %d).\n"+
		"Update it, keeping your settings:\n  sudo \"%s\" hostctl helper-install --uid %d --no-elevate\n",
		rev, hostguard.MinHelperRevision, cli, uid)
}

func hostctlVPNPlan(_ string, rest []string) int {
	iface := ""
	lenientParse("hostctl", rest, []flagSpec{ifaceFlag(&iface)}, nil)
	out, err := tun.FormatVPNEgressPlan(iface)
	if err != nil {
		return hostctlFail("vpn-egress-plan", err)
	}
	fmt.Print(out)
	return 0
}

func hostctlVPNApply(_ string, rest []string) int {
	if !tun.WantVPNEgressApply() {
		return failExit("denyout-cli hostctl vpn-egress-apply: set %s=1 (VM only)", tun.EnvVPNEgressE2E).emit()
	}
	iface := ""
	lenientParse("hostctl", rest, []flagSpec{ifaceFlag(&iface)}, nil)
	line, err := hostOps.vpnApplyHelper(iface)
	if err != nil {
		// Fallback: elevated/local apply when helper missing.
		if applyErr := hostOps.vpnApplyLocal(iface); applyErr != nil {
			return failExit("denyout-cli hostctl vpn-egress-apply: %v (helper: %v)", applyErr, err).emit()
		}
		fmt.Printf("OK vpn1 applied iface=%s source=local\n", iface)
		return 0
	}
	fmt.Println(line)
	return 0
}

func hostctlVPNRemove(string, []string) int {
	if line, err := hostOps.vpnRemoveHelper(); err == nil {
		fmt.Println(line)
		return 0
	}
	_ = hostOps.vpnRemoveLocal()
	fmt.Println("OK vpn1 removed source=local")
	return 0
}

// failPolicyCall chooses status vs set from the fail-policy operands; ok is
// false for anything that is not exactly "status" or "open"/"closed".
func failPolicyCall(rest []string) (st func() (hostguard.FailPolicyStatus, error), ok bool) {
	if len(rest) != 1 {
		return nil, false
	}
	switch rest[0] {
	case "status":
		return hostOps.failPolicyStatus, true
	case "open", "closed":
		p := protectstate.FailPolicy(rest[0])
		return func() (hostguard.FailPolicyStatus, error) { return hostOps.failPolicySet(p) }, true
	}
	return nil, false
}

func hostctlFailPolicy(_ string, rest []string) int {
	call, ok := failPolicyCall(rest)
	if !ok {
		return failExit("Usage: denyout-cli hostctl fail-policy open|closed|status").emit()
	}
	st, err := call()
	if err != nil {
		return hostctlFail("fail-policy", err)
	}
	fmt.Println(hostguard.FormatFailPolicyReply(st.Policy, st.Source, st.Configured))
	return 0
}

// parseAuditTailArgs reads "[N] [--json]"; anything else is an error.
func parseAuditTailArgs(rest []string) (n int, asJSON bool, ok bool) {
	n = 50
	for _, a := range rest {
		if a == "--json" {
			asJSON = true
			continue
		}
		v, err := strconv.Atoi(a)
		if err != nil || v < 1 || v > 200 {
			return 0, false, false
		}
		n = v
	}
	return n, asJSON, true
}

func hostctlAuditTail(_ string, rest []string) int {
	n, asJSON, ok := parseAuditTailArgs(rest)
	if !ok {
		return failExit("Usage: denyout-cli hostctl audit-tail [N 1..200] [--json]").emit()
	}
	t, err := hostOps.auditTail(n)
	if err != nil {
		return hostctlFail("audit-tail", err)
	}
	if asJSON {
		b, _ := json.Marshal(t)
		fmt.Println(string(b))
		return 0
	}
	for _, ev := range t.Events {
		fmt.Println(hostguard.FormatAuditEvent(ev, 0))
	}
	return 0
}

func hostctlHelperInstall(_ string, rest []string) int {
	uid, _ := hostOps.currentUID()
	noElevate := false
	lenientParse("hostctl", rest, []flagSpec{uidFlag(&uid)}, map[string]func(){"--no-elevate": func() { noElevate = true }})
	install := hostOps.elevateInstall
	if noElevate {
		install = hostOps.installHelper
	}
	if err := install(uid); err != nil {
		return hostctlFail("helper-install", err)
	}
	return 0
}

func hostctlHelperServe(string, []string) int {
	if err := hostOps.serveHelper(); err != nil {
		return hostctlFail("helper-serve", err)
	}
	return 0
}

func hostctlHelperUninstall(_ string, rest []string) int {
	noElevate := false
	lenientParse("hostctl", rest, nil, map[string]func(){"--no-elevate": func() { noElevate = true }})
	uninstall := hostOps.elevateUninstall
	if noElevate {
		uninstall = hostOps.uninstallHelper
	}
	if err := uninstall(); err != nil {
		return hostctlFail("helper-uninstall", err)
	}
	return 0
}

// hostctlSpecOpts are the flags shared by render/apply/remove/teardown.
type hostctlSpecOpts struct {
	port       int
	ca         string
	uid        int
	noElevate  bool
	allowQUIC  bool
	failPolicy string
	tunPreview bool
	sets       []string // --set policy changes (Linux)
	certutil   bool     // also install certutil (Linux)
}

func (o hostctlSpecOpts) spec() hostguard.Spec {
	return hostguard.Spec{ProxyPort: o.port, UID: o.uid, CACert: o.ca, AllowQUIC: o.allowQUIC}
}

// parseHostctlSpecArgs parses the spec flag set; unknown flags are an error.
func parseHostctlSpecArgs(rest []string) (hostctlSpecOpts, *cliExit) {
	var o hostctlSpecOpts
	fs := flagSet{
		cmd: "hostctl",
		values: []flagSpec{
			{names: []string{"--fail-policy"}, eq: true, set: setStr(&o.failPolicy)},
			{names: []string{"--port"}, eq: true, set: setInt(&o.port)},
			{names: []string{"--ca"}, eq: true, set: setStr(&o.ca)},
			uidFlag(&o.uid),
			{names: []string{"--set"}, eq: true, set: func(v string) string { o.sets = append(o.sets, v); return "" }},
		},
		bools: map[string]func(){
			"--no-elevate": func() { o.noElevate = true },
			"--allow-quic": func() { o.allowQUIC = true },
			"--tun":        func() { o.tunPreview = true },
			// Set by the desktop; the package installed is fixed.
			"--install-certutil": func() { o.certutil = true },
		},
		unknown: "unknown flag %q",
	}
	if ex := fs.parse(rest); ex != nil {
		return o, ex
	}
	return o, nil
}

func hostctlSpecAction(action string, rest []string) int {
	o, ex := parseHostctlSpecArgs(rest)
	if ex != nil {
		return ex.emit()
	}
	h, ok := hostctlSpecActions[action]
	if !ok {
		return failExit("denyout-cli hostctl: unknown action %q", action).emit()
	}
	return h(o)
}

func hostctlRender(o hostctlSpecOpts) int {
	render := hostOps.render
	if o.tunPreview {
		render = hostOps.renderWithTUN
	}
	out, err := render(o.spec())
	if err != nil {
		return hostctlErr(err)
	}
	fmt.Print(out)
	return 0
}

// applyChanges turns the apply flags into policy changes (Linux).
func (o hostctlSpecOpts) applyChanges() []string {
	var c []string
	if o.allowQUIC {
		c = append(c, "quic=allow")
	}
	if o.failPolicy != "" {
		c = append(c, "fail="+o.failPolicy)
	}
	return append(c, o.sets...)
}

func hostctlApply(o hostctlSpecOpts) int {
	if o.failPolicy != "" && !protectstate.ValidFailPolicy(o.failPolicy) {
		return failExit("denyout-cli hostctl: --fail-policy must be open or closed").emit()
	}
	if hostOps.managed() {
		return hostctlApplyManaged(o)
	}
	if o.failPolicy != "" {
		hostOps.failPolicyLocal(protectstate.FailPolicy(o.failPolicy))
	}
	if !o.noElevate {
		if err := hostOps.elevateApply(o.port, o.ca, o.uid, o.allowQUIC); err != nil {
			return hostctlErr(err)
		}
		return 0
	}
	if err := hostOps.apply(o.spec(), nil); err != nil {
		return hostctlErr(err)
	}
	return 0
}

func hostctlApplyManaged(o hostctlSpecOpts) int {
	if o.port != 0 || o.ca != "" {
		fmt.Fprintln(os.Stderr, "denyout-cli hostctl apply: --port and --ca are not needed any more (the DenyOut helper runs the proxy); ignored")
	}
	var err error
	if o.noElevate {
		if o.certutil {
			// Before turning on, so the package manager is not filtered. A failure
			// must not keep protection off; the desktop tells the user.
			if err := hostOps.installCertutil(); err != nil {
				fmt.Fprintf(os.Stderr, "denyout-cli hostctl apply: certutil was not installed: %v\n", err)
			}
		}
		err = hostOps.apply(o.spec(), o.applyChanges())
	} else {
		_, err = hostOps.enable(o.uid, o.applyChanges())
	}
	if err != nil {
		return hostctlErr(err)
	}
	fmt.Println("Protection is on.")
	return 0
}

// hostctlPolicy shows or changes the policy the helper enforces (Linux).
func hostctlPolicy(_ string, rest []string) int {
	noElevate := false
	var changes []string
	for _, a := range rest {
		switch {
		case a == "--no-elevate":
			noElevate = true
		case a == "show" && len(changes) == 0:
		case strings.HasPrefix(a, "-"):
			return failExit("denyout-cli hostctl policy: unknown flag %q", a).emit()
		default:
			changes = append(changes, a)
		}
	}
	if len(changes) == 0 {
		st, err := hostOps.policyStatus()
		if err != nil {
			return hostctlFail("policy", err)
		}
		b, _ := json.MarshalIndent(st, "", "  ")
		fmt.Println(string(b))
		return 0
	}
	change := hostOps.policyChange
	if noElevate {
		change = hostOps.policySend
	}
	if err := change(changes); err != nil {
		return hostctlFail("policy", err)
	}
	return 0
}

func hostctlRemove(o hostctlSpecOpts) int {
	var err error
	if o.noElevate {
		err = hostOps.remove(o.spec())
	} else {
		err = hostOps.elevateRemove(o.port, o.uid)
	}
	if err != nil {
		return hostctlErr(err)
	}
	return 0
}

func hostctlTeardown(o hostctlSpecOpts) int {
	if !o.noElevate {
		if err := hostOps.elevateTeardown(o.port, o.uid); err != nil {
			return hostctlErr(err)
		}
		return 0
	}
	if err := hostOps.teardown(o.spec()); err != nil {
		return hostctlErr(err)
	}
	_ = hostOps.uninstallHelper()
	return 0
}
