package run

import (
	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/proxy"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustBundleUsesSystemRootsWithoutUserBundle(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	system := write("system.pem", "SYSTEM-ROOT")
	corp := write("corp.pem", "CORP-ROOT")
	session := write("ca.crt", "SESSION-CA")
	old := systemCAFiles
	systemCAFiles = []string{system}
	defer func() { systemCAFiles = old }()

	_ = corp
	got, err := os.ReadFile(trustBundle(nil, session))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SYSTEM-ROOT", "SESSION-CA"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("bundle lacks %s: %q", want, got)
		}
	}

	systemCAFiles = nil
	if p := trustBundle(nil, session); p != session {
		t.Errorf("without roots want the session CA file, got %s", p)
	}
}

// Protect's certificate in NODE_EXTRA_CA_CERTS must not count as the user's own root
// bundle: that would drop the system roots.
func TestTrustBundleKeepsSystemRootsWithProtectCA(t *testing.T) {
	dir := t.TempDir()
	system := filepath.Join(dir, "system.pem")
	session := filepath.Join(dir, "ca.crt")
	for p, body := range map[string]string{system: "SYSTEM-ROOT", session: "SESSION-CA"} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	old := systemCAFiles
	systemCAFiles = []string{system}
	defer func() { systemCAFiles = old }()

	got, err := os.ReadFile(trustBundle([]string{"NODE_EXTRA_CA_CERTS=" + hostguard.ManagedCACert}, session))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(got), "SYSTEM-ROOT") {
		t.Fatalf("system roots dropped: %q", got)
	}
}

func TestChildEnvProxiesNodeAndKeepsUserCAWithoutIntercept(t *testing.T) {
	env := strings.Join(childEnv([]string{"SSL_CERT_FILE=/corp.pem", "NODE_USE_ENV_PROXY=0"}, "http://127.0.0.1:1", "s", nil), "\n")
	if !strings.Contains(env, "NODE_USE_ENV_PROXY=1") || strings.Contains(env, "NODE_USE_ENV_PROXY=0") {
		t.Errorf("NODE_USE_ENV_PROXY not forced: %s", env)
	}
	if !strings.Contains(env, "SSL_CERT_FILE=/corp.pem") {
		t.Errorf("user CA dropped without interception: %s", env)
	}
}

func TestTrustBundleUsesOnlyTheUsersBundleWhenSet(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) string {
		p := filepath.Join(dir, name)
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		return p
	}
	system := write("system.pem", "SYSTEM-ROOT")
	corp := write("corp.pem", "CORP-ROOT")
	session := write("ca.crt", "SESSION-CA")
	old := systemCAFiles
	systemCAFiles = []string{system}
	defer func() { systemCAFiles = old }()
	got, _ := os.ReadFile(trustBundle([]string{"SSL_CERT_FILE=" + corp}, session))
	if strings.Contains(string(got), "SYSTEM-ROOT") || !strings.Contains(string(got), "CORP-ROOT") {
		t.Errorf("a user-pinned bundle must not be widened with system roots: %q", got)
	}
}

func TestShredRemovesTheTrustBundle(t *testing.T) {
	ca, err := proxy.NewSessionCA(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	dir := filepath.Dir(ca.CertFile())
	if err := os.WriteFile(filepath.Join(dir, "bundle.crt"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	ca.Shred()
	if _, err := os.Stat(dir); !os.IsNotExist(err) {
		t.Errorf("CA dir left behind: %v", err)
	}
}
