package policy

import (
	"net/url"
	"strings"

	"golang.org/x/net/publicsuffix"

	"github.com/nareyko/denyout/internal/secrets"
)

// Everyday browsing carries session tokens all the time: that is how sites know who is
// signed in. In blocklist mode (Protect computer) the token-shape scanners therefore
// ignore the cases below. Canaries, user patterns and every other mode are unaffected.

// knownTokenEndpoints send tokens in their own protocol and were blocked in real use.
var knownTokenEndpoints = []struct{ host, pathPrefix string }{
	{"clients4.google.com", "/chrome-sync/"},
	{"api-iam.intercom.io", "/messenger/"},
	{"dash.cloudflare.com", "/cdn-cgi/challenge-platform/"},
}

// dropBrowsingNoise removes the hits that are ordinary signed-in browsing.
func dropBrowsingNoise(rv RequestView, hits []secrets.Hit) []secrets.Hit {
	known := knownTokenEndpoint(rv)
	sameSite := sentByOwnSite(rv)
	kept := hits[:0]
	for _, h := range hits {
		// A browser only ever sends a cookie back to the site that set it.
		if strings.HasPrefix(h.Detector, "header:cookie:") && h.Reason != ReasonCanaryDetected {
			continue
		}
		tokenShape := h.Detector == "jwt_ish" || h.Detector == "known_token_prefixes"
		if known && tokenShape {
			continue
		}
		// Sign-in and session refresh: a page posting a JWT to its own site.
		if sameSite && h.Detector == "jwt_ish" && h.Reason == "secret_in_body" {
			continue
		}
		kept = append(kept, h)
	}
	return kept
}

func knownTokenEndpoint(rv RequestView) bool {
	host := normalizeHost(rv.DestHost)
	for _, e := range knownTokenEndpoints {
		if host == e.host && strings.HasPrefix(rv.Path, e.pathPrefix) && !strings.Contains(rv.Path, "..") {
			return true
		}
	}
	return false
}

// sentByOwnSite reports whether the page named in Origin belongs to the same registrable
// domain as the destination. A web page cannot forge Origin; another program can, which
// is why this is used in browsing mode only.
func sentByOwnSite(rv RequestView) bool {
	origin := ""
	for name, values := range rv.Headers {
		if strings.EqualFold(name, "Origin") && len(values) == 1 {
			origin = values[0]
		}
	}
	u, err := url.Parse(origin)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" {
		return false
	}
	from, err1 := publicsuffix.EffectiveTLDPlusOne(normalizeHost(u.Hostname()))
	to, err2 := publicsuffix.EffectiveTLDPlusOne(normalizeHost(rv.DestHost))
	return err1 == nil && err2 == nil && from == to
}
