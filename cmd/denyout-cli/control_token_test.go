package main

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/desktop"
)

func TestControlTokenFromStdinIsSent(t *testing.T) {
	env := map[string]string{desktop.EnvControlStdin: "1"}
	getenv := func(k string) string { return env[k] }
	if got := readControlToken(getenv, strings.NewReader("abc123\n")); got != "abc123" {
		t.Fatalf("token %q", got)
	}
	if got := readControlToken(func(string) string { return "" }, strings.NewReader("abc123\n")); got != "" {
		t.Fatalf("stdin read without being asked: %q", got)
	}

	var auth []string
	srv := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		auth = append(auth, r.Header.Get("Authorization"))
	}))
	defer srv.Close()
	old := controlToken
	controlToken = "abc123"
	defer func() { controlToken = old }()
	_ = askViaControl(srv.URL, "h")
	postControlAlways(srv.URL, "h")
	postControlDenyEvent(srv.URL, "h", nil, "", false)
	if len(auth) != 3 {
		t.Fatalf("requests %d", len(auth))
	}
	for _, a := range auth {
		if a != "Bearer abc123" {
			t.Fatalf("authorization %q", a)
		}
	}
}
