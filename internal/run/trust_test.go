package run

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestTrustBundleKeepsSystemAndUserRoots(t *testing.T) {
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

	got, err := os.ReadFile(trustBundle([]string{"SSL_CERT_FILE=" + corp}, session))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"SYSTEM-ROOT", "CORP-ROOT", "SESSION-CA"} {
		if !strings.Contains(string(got), want) {
			t.Errorf("bundle lacks %s: %q", want, got)
		}
	}

	systemCAFiles = nil
	if p := trustBundle(nil, session); p != session {
		t.Errorf("without roots want the session CA file, got %s", p)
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
