package desktop

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/nareyko/denyout/internal/hostguard"
)

// fakeHelper stands in for the root helper: it applies what the owner may change alone
// and, unless approve is set, refuses the rest.
type fakeHelper struct {
	st      hostguard.ManagedStatus
	approve bool
	changes [][]string

	certutilAsked int // enables that were to install certutil
	prompts       int // changes that needed an administrator: one password prompt each
	enables       int // Protect On (apply) requests
	onChange      func([]string)
}

func useFakeHelper(t *testing.T, f *fakeHelper) {
	t.Helper()
	old := helper
	t.Cleanup(func() { helper = old })
	dir := t.TempDir()
	ca := filepath.Join(dir, "ca.crt")
	if err := os.WriteFile(ca, []byte("helper certificate\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	helper = helperAPI{
		managed: func() bool { return true },
		status:  func() (hostguard.ManagedStatus, error) { return f.st, nil },
		enable: func(int, []string) (int, error) {
			f.enables++
			f.st.Enabled, f.st.Port = true, 18443
			return 18443, nil
		},
		change: func(c []string) error {
			f.changes = append(f.changes, c)
			if f.onChange != nil {
				f.onChange(c)
			}
			next, err := f.st.Policy.With(c)
			if err != nil {
				return err
			}
			if hostguard.Weakens(f.st.Policy, next, time.Now()) {
				f.prompts++
				if !f.approve {
					return hostguard.ErrNotAuthorized
				}
			}
			f.st.Policy = next
			return nil
		},
		enableWithCertutil: func(int, []string) (int, error) {
			f.certutilAsked++
			f.st.Enabled, f.st.Port = true, 18443
			return 18443, nil
		},
		trustCA: func(string) ([]string, error) { return nil, nil },
		untrust: func() error { return nil },
		running: func([]string) []string { return nil },
		caCert:  ca,
		log:     filepath.Join(dir, "audit.jsonl"),
	}
}

func newManagedApp(t *testing.T) *App {
	t.Helper()
	st := DefaultState()
	if err := SaveState(st); err != nil {
		t.Fatal(err)
	}
	a := NewApp(Options{})
	t.Cleanup(func() { _ = SaveState(DefaultState()) })
	return a
}

// A helper that cannot answer (none, or one from an earlier release) means turning
// Protect on will ask for a password, so the confirmation must not say otherwise.
func TestHelperOKNeedsACurrentHelper(t *testing.T) {
	useFakeHelper(t, &fakeHelper{})
	if !hostguardHelperOK() {
		t.Fatal("current helper")
	}
	helper.status = func() (hostguard.ManagedStatus, error) {
		return hostguard.ManagedStatus{}, hostguard.ErrHelperUnavailable
	}
	if hostguardHelperOK() {
		t.Fatal("outdated helper reported as ready")
	}
	if _, body := ProtectConfirmText(hostguardHelperOK()); !strings.Contains(body, "will ask for a password") {
		t.Fatal(body)
	}
}

func TestManagedAttachShowsWhatTheHelperEnforces(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 4567,
		Policy: hostguard.Policy{Profile: "agent", Allow: []string{"ok.example"}, FailClosed: true}}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	if a.currentMode() != ModeComputer || a.proxyPort != 4567 || proxydPort(a.proxyd.Args) != 4567 {
		t.Fatalf("mode=%v port=%d", a.currentMode(), a.proxyPort)
	}
	if a.state.PolicyProfile != PolicyProfileAgent || a.state.FailPolicy != "closed" || !slices.Equal(a.state.AlwaysAllowHosts, []string{"ok.example"}) {
		t.Fatalf("%+v", a.state)
	}
	if len(f.changes) != 0 {
		t.Fatalf("attaching must not change anything: %v", f.changes)
	}
}

// Refusing the administrator prompt leaves protection on and the settings as before.
func TestManagedRefusedAllowIsNotKept(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 18443, Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	err := a.persistAlwaysHostFrom("new.example", "test")
	if !errors.Is(err, hostguard.ErrNotAuthorized) {
		t.Fatalf("err=%v", err)
	}
	if len(a.state.AlwaysAllowHosts) != 0 || len(LoadState().AlwaysAllowHosts) != 0 {
		t.Fatalf("refused host kept: %v", a.state.AlwaysAllowHosts)
	}
	if a.currentMode() != ModeComputer || !a.state.ProtectionOn {
		t.Fatal("protection must stay on")
	}
	if err := a.allowHostOnce("new.example"); !errors.Is(err, hostguard.ErrNotAuthorized) || len(a.state.TimedAllows) != 0 {
		t.Fatalf("temporary allow: %v %v", err, a.state.TimedAllows)
	}

	f.approve = true
	if err := a.persistAlwaysHostFrom("new.example", "test"); err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(f.st.Policy.Allow, "new.example") || !slices.Contains(a.state.AlwaysAllowHosts, "new.example") {
		t.Fatalf("approved host missing: %+v", f.st.Policy)
	}
}

// Stricter changes go through without authorisation.
func TestManagedRemovingAnAllowNeedsNoApproval(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 18443,
		Policy: hostguard.Policy{Profile: "browse", Allow: []string{"old.example"}}}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	if err := a.removeAlwaysHost("old.example"); err != nil {
		t.Fatal(err)
	}
	if len(f.st.Policy.Allow) != 0 {
		t.Fatalf("%+v", f.st.Policy)
	}
}

func TestManagedFollowsOutsideChanges(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 18443, Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	f.st.Policy.Allow = []string{"cli.example"}
	a.pollHelper()
	if !slices.Contains(a.state.AlwaysAllowHosts, "cli.example") {
		t.Fatalf("%v", a.state.AlwaysAllowHosts)
	}
	f.st.Enabled = false
	a.pollHelper()
	if a.currentMode() != ModeOff || a.state.ProtectionOn {
		t.Fatal("turned off outside the app must show as off")
	}
}

func TestManagedUsesHelperCAAndDropsOldKey(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	if err := os.MkdirAll(CADir(), 0o700); err != nil {
		t.Fatal(err)
	}
	key := filepath.Join(CADir(), "ca.key")
	if err := os.WriteFile(key, []byte("old key"), 0o600); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = removeCAFiles(CADir()) })
	if err := a.startComputer(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(key); !os.IsNotExist(err) {
		t.Fatal("old CA key must be removed")
	}
	got, err := os.ReadFile(filepath.Join(CADir(), "ca.crt"))
	if err != nil || string(got) != "helper certificate\n" {
		t.Fatalf("%q %v", got, err)
	}
}

func TestLogTail(t *testing.T) {
	path := filepath.Join(t.TempDir(), "log")
	write := func(s string, flag int) {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|flag, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		_, _ = f.WriteString(s)
		_ = f.Close()
	}
	read := func(l *logTail) string {
		var b strings.Builder
		for _, line := range l.next() {
			b.Write(line)
		}
		return b.String()
	}
	write("old\n", 0)
	l := &logTail{path: path}
	l.skipToEnd()
	write("a\nhalf", os.O_APPEND)
	if got := read(l); got != "a\n" {
		t.Fatalf("%q", got)
	}
	write(" done\n", os.O_APPEND)
	if got := read(l); got != "half done\n" {
		t.Fatalf("%q", got)
	}
	if err := os.Rename(path, path+".1"); err != nil { // rotation
		t.Fatal(err)
	}
	write("new\n", 0)
	if got := read(l); got != "new\n" {
		t.Fatalf("%q", got)
	}
}
