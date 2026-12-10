package secrets

import (
	"net/url"
	"regexp"
	"strings"
)

// decodeLenient decodes every valid %XX sequence and keeps anything else as it is, so
// one malformed sequence does not leave the rest of the string undecoded.
func decodeLenient(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	unhex := func(c byte) (byte, bool) {
		switch {
		case c >= '0' && c <= '9':
			return c - '0', true
		case c >= 'a' && c <= 'f':
			return c - 'a' + 10, true
		case c >= 'A' && c <= 'F':
			return c - 'A' + 10, true
		}
		return 0, false
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := unhex(s[i+1])
			lo, ok2 := unhex(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

// decodeForm is decodeLenient for query components, where "+" means a space.
func decodeForm(s string) string { return decodeLenient(strings.ReplaceAll(s, "+", " ")) }

// withDecoded returns s followed by its decoded forms, so patterns match either way.
func withDecoded(s string) string {
	out := s
	plain := decodeLenient(s)
	if plain != s {
		out += " " + plain
	}
	if form := decodeForm(s); form != s && form != plain {
		out += " " + form
	}
	return out
}

type queryPair struct{ name, value string }

// queryPairs splits a raw query without dropping malformed pairs (url.Values does).
func queryPairs(raw string) []queryPair {
	var out []queryPair
	for _, p := range strings.Split(raw, "&") {
		if p == "" {
			continue
		}
		k, v, _ := strings.Cut(p, "=")
		out = append(out, queryPair{decodeForm(k), decodeForm(v)})
	}
	return out
}

var (
	reSigV4Signature  = regexp.MustCompile(`^[0-9a-fA-F]{40,128}$`)
	reSigV4Credential = regexp.MustCompile(`^(?:AKIA|ASIA)[0-9A-Z]{16}/[0-9]{8}/[a-z0-9-]+/[a-z0-9-]+/aws4_request$`)
	// STS session tokens are long plain base64.
	reSessionToken  = regexp.MustCompile(`^[A-Za-z0-9+/= ]{100,}$`)
	reShortBase64   = regexp.MustCompile(`^[A-Za-z0-9+/= ]{1,128}$`)
	reWholeJWT      = regexp.MustCompile(`^eyJ[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+\.[A-Za-z0-9_\-]+$`)
	reLongAlnum     = regexp.MustCompile(`[A-Za-z0-9]{20,}`)
	reHostAlnumRuns = regexp.MustCompile(`[A-Za-z0-9]{16,}`)
)

// unsignedQuery returns the raw query of a recognised signed URL without the parameters
// that carry the signature itself. A parameter is left out only when its value has the
// expected format; everything else is still scanned.
func unsignedQuery(u *url.URL) string {
	aws := isAWSHost(strings.ToLower(u.Hostname()))
	var keep []string
	for _, p := range strings.Split(u.RawQuery, "&") {
		k, v, _ := strings.Cut(p, "=")
		name, value := decodeForm(k), decodeLenient(v)
		var format *regexp.Regexp
		if aws {
			switch name {
			case "X-Amz-Signature":
				format = reSigV4Signature
			case "X-Amz-Credential":
				format = reSigV4Credential
			case "X-Amz-Security-Token":
				format = reSessionToken
			}
		} else {
			switch name {
			case "sig", "Signature":
				format = reShortBase64
			case "jwt":
				format = reWholeJWT
			}
		}
		if format != nil && format.MatchString(value) {
			continue
		}
		keep = append(keep, p)
	}
	return strings.Join(keep, "&")
}

// dropWordMatches blanks "sk-" matches that are the middle of ordinary words, such as
// the object name "task-management-export-2026-final.csv". Signed download URLs carry
// such names often. A real key has a long unbroken run and is kept.
func dropWordMatches(blob string) string {
	idx := reOpenAI.FindAllStringIndex(blob, -1)
	if idx == nil {
		return blob
	}
	b := []byte(blob)
	for _, m := range idx {
		if m[0] == 0 || !isLetter(blob[m[0]-1]) || reLongAlnum.MatchString(blob[m[0]:m[1]]) {
			continue
		}
		b[m[0]] = ' '
	}
	return string(b)
}

func isLetter(c byte) bool { return c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' }

// Host names often contain fragments such as "disk-usage-..." that look like a token
// prefix, so host matching is stricter than path and query matching.
var hostTokenShapes = []struct {
	re *regexp.Regexp
	// atBoundary: the prefix must start a label or follow "-". Prefixes containing "_"
	// do not occur in ordinary host names and match anywhere.
	atBoundary bool
}{
	{reStripe, false}, {reGitHub, false}, {reHuggingFace, false}, {reNPM, false},
	{reDigitalOcean, false}, {reShopify, false},
	{reOpenAI, true}, {reGitLab, true}, {reAWS, true}, {reGoogle, true}, {reSlack, true},
	{reSendGrid, true}, {rePyPI, true}, {reJWT, true},
}

// hostHasToken reports whether a host name carries something shaped like a secret.
func hostHasToken(host string) bool {
	for _, s := range hostTokenShapes {
		for _, m := range s.re.FindAllStringIndex(host, -1) {
			if s.atBoundary && m[0] > 0 && host[m[0]-1] != '.' && host[m[0]-1] != '-' {
				continue
			}
			// Require a random-looking run: "sk-load-balancer-production" has none.
			for _, run := range reHostAlnumRuns.FindAllString(host[m[0]:m[1]], -1) {
				if strings.ContainsAny(run, "0123456789") {
					return true
				}
			}
		}
	}
	return false
}

// RedactHost returns "***" for a host name that carries a token.
func RedactHost(host string) string {
	if hostHasToken(host) {
		return "***"
	}
	return host
}
