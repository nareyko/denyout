package desktop

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

func TestUISyncNowLocalOnlyWhenSignedOut(t *testing.T) {
	a := &App{opts: Options{Version: "test"}, state: DefaultState()}
	res, err := a.UISyncNow()
	if err != nil || !res.OK || !strings.Contains(res.Message, "Local only") {
		t.Fatalf("%v %+v", err, res)
	}
	if res.Pushed || res.Pulled {
		t.Fatal(res)
	}
}

func TestUISyncNowPushAndPull(t *testing.T) {
	var stored []byte
	mux := http.NewServeMux()
	mux.HandleFunc("/v1/me/config", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok" {
			http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
			return
		}
		switch r.Method {
		case http.MethodGet:
			if len(stored) == 0 {
				_ = json.NewEncoder(w).Encode(map[string]any{
					"schema_version": 1,
					"updated_at":     time.Time{}.UTC().Format(time.RFC3339),
					"settings":       map[string]any{},
				})
				return
			}
			_, _ = w.Write(stored)
		case http.MethodPut:
			b, _ := io.ReadAll(r.Body)
			stored = append([]byte(nil), b...)
			_ = json.NewEncoder(w).Encode(map[string]any{"ok": true})
		default:
			http.Error(w, "method", http.StatusMethodNotAllowed)
		}
	})
	ts := httptest.NewServer(mux)
	defer ts.Close()

	a := &App{opts: Options{Version: "test"}, state: DefaultState(), accountHTTP: ts.Client()}
	a.state.AccountAPIBase = ts.URL
	a.state.AccountEmail = "u@example.com"
	a.state.AccountToken = "tok"
	a.state.SyncEnabled = true
	a.state.SyncEnabledSet = true
	a.state.NotifyLevel = "detailed"
	a.state.ConfigUpdatedAt = time.Now().UTC().Format(time.RFC3339)

	res, err := a.UISyncNow()
	if err != nil || !res.Pushed {
		t.Fatalf("first push: %v %+v", err, res)
	}
	if len(stored) == 0 || !strings.Contains(string(stored), "detailed") {
		t.Fatalf("stored %s", stored)
	}

	// Newer remote should pull; a new allowed site needs local confirmation.
	a.hooks.toolkit = func() bool { return true }
	a.hooks.confirm = func(string, string, string, string) bool { return true }
	newer := `{"schema_version":1,"updated_at":"2099-01-01T00:00:00Z","settings":{"notify_level":"quiet","always_allow_hosts":["cloud.example"]}}`
	stored = []byte(newer)
	a.state.ConfigUpdatedAt = "2020-01-01T00:00:00Z"
	res, err = a.UISyncNow()
	if err != nil || !res.Pulled {
		t.Fatalf("pull: %v %+v", err, res)
	}
	if a.state.NotifyLevel != "quiet" || len(a.state.AlwaysAllowHosts) != 1 {
		t.Fatalf("%+v", a.state)
	}
}

func TestUISyncNowDisabled(t *testing.T) {
	a := &App{opts: Options{Version: "test"}, state: DefaultState()}
	a.state.AccountEmail = "u@example.com"
	a.state.AccountToken = "tok"
	a.state.SyncEnabled = false
	a.state.SyncEnabledSet = true
	res, err := a.UISyncNow()
	if err != nil || res.Pushed || !strings.Contains(res.Message, "turned off") {
		t.Fatalf("%v %+v", err, res)
	}
}

func TestSyncPullAsksBeforeLoweringProtection(t *testing.T) {
	const doc = `{"schema_version":1,"updated_at":"2099-01-01T00:00:00Z","settings":{"notify_level":"quiet","always_allow_hosts":["cloud.example"],"fail_policy":"closed"}}`
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		_, _ = io.WriteString(w, doc)
	}))
	defer ts.Close()

	for _, c := range []struct {
		name              string
		toolkit, accept   bool
		hosts, asked      int
		remembersRemoteAt bool
	}{
		{"declined", true, false, 0, 1, true},
		{"accepted", true, true, 1, 1, true},
		{"no dialog tool", false, true, 0, 0, false},
	} {
		t.Run(c.name, func(t *testing.T) {
			a := &App{opts: Options{Version: "test"}, state: DefaultState(), accountHTTP: ts.Client()}
			a.state.AccountAPIBase = ts.URL
			a.state.AccountEmail = "u@example.com"
			a.state.AccountToken = "tok"
			a.state.SyncEnabled = true
			a.state.SyncEnabledSet = true
			a.state.ConfigUpdatedAt = "2020-01-01T00:00:00Z"
			asked := 0
			a.hooks.toolkit = func() bool { return c.toolkit }
			a.hooks.confirm = func(_, text, _, _ string) bool {
				asked++
				if !strings.Contains(text, "cloud.example") {
					t.Errorf("dialog does not name the site: %s", text)
				}
				return c.accept
			}
			res, err := a.UISyncNow()
			if err != nil || !res.Pulled {
				t.Fatalf("%v %+v", err, res)
			}
			if len(a.state.AlwaysAllowHosts) != c.hosts || asked != c.asked {
				t.Fatalf("hosts=%v asked=%d", a.state.AlwaysAllowHosts, asked)
			}
			// Changes that do not lower protection apply either way.
			if a.state.NotifyLevel != "quiet" || a.state.FailPolicy != "closed" {
				t.Fatalf("%+v", a.state)
			}
			if got := strings.HasPrefix(a.state.ConfigUpdatedAt, "2099"); got != c.remembersRemoteAt {
				t.Fatalf("ConfigUpdatedAt=%s", a.state.ConfigUpdatedAt)
			}
		})
	}
}
