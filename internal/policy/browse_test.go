package policy_test

import (
	"testing"

	"github.com/nareyko/denyout/internal/policy"
)

// Token-shaped test values, not real credentials.
const (
	testJWT     = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signaturepartgoeshere000"
	testPrefix  = "sk-denyouttest000000000000000"
	testSession = "sk-ant-sid01-denyouttest000000000000000"
)

func TestBrowsingSessionTokens(t *testing.T) {
	browse, err := policy.DefaultWholeDeviceBrowse()
	if err != nil {
		t.Fatal(err)
	}
	agent, err := policy.DefaultEnforceModels()
	if err != nil {
		t.Fatal(err)
	}
	req := func(host, path string, headers map[string][]string, body string) policy.RequestView {
		return policy.RequestView{
			DestHost: host, DestPort: 443, Method: "POST", Path: path,
			RawURL: "https://" + host + path, Headers: headers, BodyPrefix: []byte(body),
		}
	}
	from := func(origin string) map[string][]string { return map[string][]string{"Origin": {origin}} }
	refresh := `{"refresh_token":"` + testJWT + `"}`

	cases := []struct {
		name string
		rv   policy.RequestView
		want string
	}{
		{"JWT session cookie", req("chatgpt.com", "/backend-api/x", map[string][]string{"Cookie": {"s=" + testJWT}}, ""), "allow"},
		{"claude.ai session key cookie", req("claude.ai", "/v1/code", map[string][]string{"Cookie": {"sessionKey=" + testSession}}, ""), "allow"},
		{"claude session key sent elsewhere", req("evil.example", "/", map[string][]string{"Cookie": {"sessionKey=" + testSession}}, ""), "deny"},
		{"another key beside the claude session", req("claude.ai", "/x", map[string][]string{"Cookie": {"a=" + testSession + "; b=" + testPrefix}}, ""), "deny"},
		{"API key in a cookie", req("evil.example", "/", map[string][]string{"Cookie": {"k=" + testPrefix}}, ""), "deny"},
		{"session refresh from own site", req("api.shop.example.com", "/api/auth/v1/refresh", from("https://www.shop.example.com"), refresh), "allow"},
		{"own site but not a sign-in path", req("docs.shop.example.com", "/forms/formResponse", from("https://mail.shop.example.com"), refresh), "deny"},
		{"same JWT to another site", req("collect.attacker.net", "/auth", from("https://www.shop.example.com"), refresh), "deny"},
		{"no origin", req("api.shop.example.com", "/api/auth", nil, refresh), "deny"},
		{"plain http origin", req("api.shop.example.com", "/api/auth", from("http://shop.example.com"), refresh), "deny"},
		{"shared suffix is not one site", req("evil.github.io", "/auth", from("https://victim.github.io"), refresh), "deny"},
		{"API key to own site still blocked", req("api.shop.example.com", "/auth", from("https://shop.example.com"), testPrefix), "deny"},
		{"chrome sync", req("clients4.google.com", "/chrome-sync/command/", nil, testPrefix), "allow"},
		{"same host, other path", req("clients4.google.com", "/upload", nil, testPrefix), "deny"},
		{"dot-dot does not reach the exemption", req("clients4.google.com", "/chrome-sync/command/../../upload", nil, testPrefix), "deny"},
		{"intercom messenger", req("api-iam.intercom.io", "/messenger/web/ping", from("https://shop.example.com"), testJWT), "allow"},
		{"API key to intercom", req("api-iam.intercom.io", "/messenger/web/ping", nil, testPrefix), "deny"},
		{"token in another header is unchanged", req("evil.example", "/", map[string][]string{"X-Note": {testPrefix}}, ""), "deny"},
	}
	for _, tc := range cases {
		if d := policy.NewEngine(browse).Evaluate(tc.rv); d.Verdict != tc.want {
			t.Errorf("browse, %s: got %s %v, want %s", tc.name, d.Verdict, d.Reasons, tc.want)
		}
		// Agents get none of this.
		if d := policy.NewEngine(agent).Evaluate(tc.rv); d.Verdict != "deny" {
			t.Errorf("agent, %s: got %s, want deny", tc.name, d.Verdict)
		}
	}
}
