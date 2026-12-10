package desktop

import (
	"context"
	"net/http"
	"strings"
	"testing"
)

func TestControlServerRequiresTokenAndLocalRequest(t *testing.T) {
	a := &App{state: DefaultState()}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	url, err := a.startControlServer(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(a.controlToken) != 64 {
		t.Fatalf("token %q", a.controlToken)
	}
	good := "Bearer " + a.controlToken
	do := func(method, path, auth, ctype, host, origin string) int {
		req, err := http.NewRequest(method, url+path, strings.NewReader(`{"host":"added.example"}`))
		if err != nil {
			t.Fatal(err)
		}
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		if ctype != "" {
			req.Header.Set("Content-Type", ctype)
		}
		if host != "" {
			req.Host = host
		}
		if origin != "" {
			req.Header.Set("Origin", origin)
		}
		res, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		res.Body.Close()
		return res.StatusCode
	}
	const js = "application/json"
	for _, c := range []struct {
		name                                    string
		method, path, auth, ctype, host, origin string
		want                                    int
	}{
		{"no token", "POST", "/always", "", js, "", "", 401},
		{"wrong token", "POST", "/always", "Bearer 00", js, "", "", 401},
		{"ask without token", "GET", "/ask?host=added.example", "", "", "", "", 401},
		{"deny-event without token", "POST", "/deny-event", "", js, "", "", 401},
		{"foreign Host", "POST", "/always", good, js, "attacker.example", "", 403},
		{"browser origin", "POST", "/always", good, js, "", "https://attacker.example", 403},
		{"form content type", "POST", "/always", good, "text/plain", "", "", 415},
		{"ready", "GET", "/ready", "", "", "", "", 200},
	} {
		if got := do(c.method, c.path, c.auth, c.ctype, c.host, c.origin); got != c.want {
			t.Errorf("%s: status %d want %d", c.name, got, c.want)
		}
	}
	if len(a.state.AlwaysAllowHosts) != 0 {
		t.Fatalf("refused requests changed state: %v", a.state.AlwaysAllowHosts)
	}
	if got := do("POST", "/always", good, js, "", ""); got != 200 {
		t.Fatalf("authorised request: %d", got)
	}
	if len(a.state.AlwaysAllowHosts) != 1 {
		t.Fatalf("hosts %v", a.state.AlwaysAllowHosts)
	}
}
