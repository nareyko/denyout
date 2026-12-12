package desktop

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/hostguard"
)

// nodeCAHome is a temporary HOME with a fake systemd user instance, whose
// environment is the returned map.
func nodeCAHome(t *testing.T) (conf string, manager map[string]string) {
	t.Helper()
	home := t.TempDir()
	t.Setenv("HOME", home)
	t.Setenv("XDG_CONFIG_HOME", "")
	t.Setenv("XDG_STATE_HOME", filepath.Join(home, "state"))
	t.Setenv(nodeCAEnv, "")
	manager = map[string]string{}
	old, oldFiles := userSystemctl, systemEnvFiles
	t.Cleanup(func() { userSystemctl, systemEnvFiles = old, oldFiles })
	userSystemctl = func(args ...string) (string, error) {
		switch args[0] {
		case "show-environment":
			var b strings.Builder
			for k, v := range manager {
				b.WriteString(k + "=" + v + "\n")
			}
			return b.String(), nil
		case "set-environment":
			k, v, _ := strings.Cut(args[1], "=")
			manager[k] = v
		case "unset-environment":
			delete(manager, args[1])
		}
		return "", nil
	}
	return filepath.Join(home, ".config", "environment.d", nodeCAConfName), manager
}

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

const testCA = "/var/lib/denyout/ca.crt"

func TestNodeCAPublishAndWithdraw(t *testing.T) {
	conf, manager := nodeCAHome(t)
	for range 2 {
		if note := publishNodeCA(testCA); note != nodeCARelogNote {
			t.Fatalf("note=%q", note)
		}
	}
	b, err := os.ReadFile(conf)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "\nNODE_EXTRA_CA_CERTS=${NODE_EXTRA_CA_CERTS:-"+testCA+"}\n") || strings.Contains(string(b), "SSL_CERT_FILE") {
		t.Fatalf("%s", b)
	}
	if manager[nodeCAEnv] != testCA {
		t.Fatalf("manager=%v", manager)
	}
	// After the next login the session has the value: nothing left to say.
	t.Setenv(nodeCAEnv, testCA)
	if note := publishNodeCA(testCA); note != "" {
		t.Fatalf("note=%q", note)
	}
	withdrawNodeCA(testCA)
	if _, err := os.Stat(conf); !os.IsNotExist(err) {
		t.Fatalf("file left: %v", err)
	}
	if _, ok := manager[nodeCAEnv]; ok {
		t.Fatalf("manager=%v", manager)
	}
}

func TestNodeCALeavesTheUsersValue(t *testing.T) {
	for name, set := range map[string]func(t *testing.T, conf string, manager map[string]string){
		"session": func(t *testing.T, _ string, _ map[string]string) { t.Setenv(nodeCAEnv, "/corp.pem") },
		"systemd": func(_ *testing.T, _ string, m map[string]string) { m[nodeCAEnv] = "/corp.pem" },
		"user file": func(t *testing.T, conf string, _ map[string]string) {
			writeFile(t, filepath.Join(filepath.Dir(conf), "10-corp.conf"), "NODE_EXTRA_CA_CERTS=/corp.pem\n")
		},
		"system file": func(t *testing.T, _ string, _ map[string]string) {
			f := filepath.Join(t.TempDir(), "environment")
			writeFile(t, f, "export NODE_EXTRA_CA_CERTS=\"/corp.pem\"\n")
			systemEnvFiles = []string{f}
		},
	} {
		t.Run(name, func(t *testing.T) {
			conf, manager := nodeCAHome(t)
			set(t, conf, manager)
			before := manager[nodeCAEnv]
			if note := publishNodeCA(testCA); !strings.Contains(note, "left it alone") {
				t.Fatalf("note=%q", note)
			}
			withdrawNodeCA(testCA)
			if _, err := os.Stat(conf); !os.IsNotExist(err) {
				t.Fatalf("file written: %v", err)
			}
			if manager[nodeCAEnv] != before {
				t.Fatalf("manager=%v", manager)
			}
		})
	}
}

// A value the user sets after DenyOut published its own takes over, and a user who set
// DenyOut's path as the docs said keeps it after Protect off.
func TestNodeCAUserValueSetLater(t *testing.T) {
	conf, manager := nodeCAHome(t)
	publishNodeCA(testCA)
	own := filepath.Join(filepath.Dir(conf), "99-mine.conf")
	writeFile(t, own, "NODE_EXTRA_CA_CERTS=/corp.pem\n")
	publishNodeCA(testCA)
	if _, err := os.Stat(conf); !os.IsNotExist(err) || manager[nodeCAEnv] != "" {
		t.Fatalf("not withdrawn: %v %v", err, manager)
	}

	writeFile(t, own, "NODE_EXTRA_CA_CERTS="+testCA+"\n")
	manager[nodeCAEnv] = testCA
	if note := publishNodeCA(testCA); note != "" {
		t.Fatalf("note=%q", note)
	}
	withdrawNodeCA(testCA)
	if manager[nodeCAEnv] != testCA {
		t.Fatalf("user value removed: %v", manager)
	}
}

func TestNodeCAStaysWhenProtectGoesOff(t *testing.T) {
	conf, manager := nodeCAHome(t)
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 18443, Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	if manager[nodeCAEnv] != helper.caCert || a.GetProblems().NodeCANote != nodeCARelogNote || a.GetUISnapshot().NodeCANote != nodeCARelogNote {
		t.Fatalf("on: %v %q", manager, a.GetProblems().NodeCANote)
	}
	// What every Protect off path in the app runs once the helper has removed the
	// rules (the removal itself needs administrator rights, which tests never have).
	a.untrustBrowsers()
	if _, err := os.Stat(conf); err != nil || manager[nodeCAEnv] != helper.caCert || a.GetProblems().NodeCANote != "" {
		t.Fatalf("off: %v %v", err, manager)
	}
}

// Turned off elsewhere the variable stays; a removed certificate takes it away.
func TestNodeCAWithdrawnOnlyWithTheCertificate(t *testing.T) {
	conf, _ := nodeCAHome(t)
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 18443, Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	a := newManagedApp(t)
	a.attachManagedProtection()
	f.st.Enabled = false
	a.pollHelper()
	newManagedApp(t).attachManagedProtection()
	if _, err := os.Stat(conf); err != nil {
		t.Fatalf("off: %v", err)
	}
	if err := os.Remove(helper.caCert); err != nil {
		t.Fatal(err)
	}
	helper.status = func() (hostguard.ManagedStatus, error) {
		return hostguard.ManagedStatus{}, hostguard.ErrHelperUnavailable
	}
	newManagedApp(t).attachManagedProtection()
	if _, err := os.Stat(conf); !os.IsNotExist(err) {
		t.Fatalf("helper removed: %v", err)
	}
}

// DenyOut's own line in /etc/environment is not the user's setting.
func TestNodeCAOwnSystemLineIsNotTheUsers(t *testing.T) {
	conf, _ := nodeCAHome(t)
	env := filepath.Join(t.TempDir(), "environment")
	writeFile(t, env, hostguard.NodeEnvMarker+"\nNODE_EXTRA_CA_CERTS="+testCA+"\n")
	old := systemEnvFiles
	systemEnvFiles = []string{env}
	t.Cleanup(func() { systemEnvFiles = old })
	publishNodeCA(testCA)
	if _, err := os.Stat(conf); err != nil {
		t.Fatal(err)
	}
}

func TestUninstallWithdrawsNodeCA(t *testing.T) {
	conf, manager := nodeCAHome(t)
	t.Setenv("XDG_DATA_HOME", "")
	t.Setenv("XDG_CACHE_HOME", "")
	t.Setenv("DENYOUT_INSTALL_DIR", t.TempDir())
	publishNodeCA(hostguard.ManagedCACert)
	if err := Uninstall(UninstallOptions{KeepConfig: true, Yes: true, SkipElevate: true}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(conf); !os.IsNotExist(err) || manager[nodeCAEnv] != "" {
		t.Fatalf("%v %v", err, manager)
	}
}
