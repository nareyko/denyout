package policy

import (
	"net/url"
	"regexp"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/nareyko/denyout/internal/secrets"
)

// Everyday browsing carries session tokens: that is how sites know who is signed in.
// In blocklist mode the token-shape scanners ignore the few cases below, each as narrow
// as what was blocked in real use. Canaries, user patterns, API keys, private keys,
// passwords in URLs and every other mode are unaffected.

// knownTokenEndpoints send tokens in their own protocol.
var knownTokenEndpoints = []struct {
	host, pathPrefix string
	reason           string // empty: URL and body
	detectors        []string
}{
	{"clients4.google.com", "/chrome-sync/command", "secret_in_body", []string{"jwt_ish", "known_token_prefixes"}},
	{"api-iam.intercom.io", "/messenger/", "secret_in_body", []string{"jwt_ish"}},
	{"dash.cloudflare.com", "/cdn-cgi/challenge-platform/", "", []string{"jwt_ish", "known_token_prefixes"}},
}

// claude.ai keeps its own sign-in session in a cookie shaped like an API key.
var reClaudeSession = regexp.MustCompile(`sk-ant-sid[0-9]{2}-[A-Za-z0-9_-]+`)

var signInSegments = map[string]bool{
	"auth": true, "oauth": true, "oauth2": true, "token": true, "refresh": true,
	"login": true, "signin": true, "session": true, "sessions": true,
}

// dropBrowsingNoise removes the hits that are ordinary signed-in browsing.
func dropBrowsingNoise(rv RequestView, hits []secrets.Hit) []secrets.Hit {
	signIn := signInToOwnSite(rv)
	claudeSession := claudeSessionCookieOnly(rv)
	kept := hits[:0]
	for _, h := range hits {
		if h.Reason != ReasonCanaryDetected && (knownTokenHit(rv, h) ||
			// Session cookies are very often JWTs.
			h.Detector == "header:cookie:jwt_ish" ||
			h.Detector == "header:cookie:known_token_prefixes" && claudeSession ||
			h.Detector == "jwt_ish" && h.Reason == "secret_in_body" && signIn) {
			continue
		}
		kept = append(kept, h)
	}
	return kept
}

func knownTokenHit(rv RequestView, h secrets.Hit) bool {
	host := normalizeHost(rv.DestHost)
	for _, e := range knownTokenEndpoints {
		if host != e.host || !strings.HasPrefix(rv.Path, e.pathPrefix) || strings.Contains(rv.Path, "..") {
			continue
		}
		if e.reason != "" && h.Reason != e.reason {
			continue
		}
		for _, d := range e.detectors {
			if h.Detector == d {
				return true
			}
		}
	}
	return false
}

// claudeSessionCookieOnly reports whether, on a claude.ai request, the session key is the
// only key-shaped thing in the cookies.
func claudeSessionCookieOnly(rv RequestView) bool {
	if siteOf(rv.DestHost) != "claude.ai" {
		return false
	}
	for name, values := range rv.Headers {
		if !strings.EqualFold(name, "Cookie") {
			continue
		}
		for _, v := range values {
			for _, h := range secrets.ScanBytes([]byte(reClaudeSession.ReplaceAllString(v, "")), nil) {
				if h.Detector == "known_token_prefixes" {
					return false
				}
			}
		}
	}
	return true
}

// signInToOwnSite reports a sign-in or session refresh call made by a page of the same
// site. Whoever sends the request chooses both values, so this tells honest sign-in
// traffic apart from a stray token; it does not stop a sender that means to get out.
func signInToOwnSite(rv RequestView) bool {
	origin := ""
	for name, values := range rv.Headers {
		if strings.EqualFold(name, "Origin") && len(values) == 1 {
			origin = values[0]
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || strings.Contains(rv.Path, "..") {
		return false
	}
	to := siteOf(rv.DestHost)
	if to == "" || siteOf(u.Hostname()) != to {
		return false
	}
	for _, segment := range strings.Split(strings.ToLower(rv.Path), "/") {
		if signInSegments[segment] {
			return true
		}
	}
	return false
}

// siteOf is the registrable domain of host, or "" when it has none.
func siteOf(host string) string {
	site, err := publicsuffix.EffectiveTLDPlusOne(normalizeHost(host))
	if err != nil {
		return ""
	}
	return site
}
