package secrets

import (
	"net/url"
	"regexp"
	"strings"
)

// Hit is a scanner finding (evidence always redacted).
type Hit struct {
	Detector string
	Reason   string
	Evidence string
}

// High-confidence query param names — always deny when value length >= min.
var highConfidenceQueryParams = map[string]struct{}{
	"password": {}, "passwd": {}, "secret": {},
	"access_token": {}, "refresh_token": {}, "id_token": {},
	"api_key": {}, "apikey": {}, "api-key": {},
	"authorization": {},
	"private_key":   {}, "client_secret": {}, "aws_secret_access_key": {},
	// Vendor / connection params (egress exfil often uses these names).
	"dd_api_key": {}, "dd_app_key": {}, "datadog_api_key": {}, "datadog_app_key": {},
	"database_url": {}, "db_url": {}, "connection_string": {},
	"mongodb_uri": {}, "mongo_url": {}, "redis_url": {}, "amqp_url": {},
}

// Context-sensitive names — deny only with token-shaped values (or outside carve-outs).
var contextSensitiveQueryParams = map[string]struct{}{
	"token": {}, "session": {}, "session_id": {},
	"sig": {}, "signature": {}, "hmac": {},
	"app_key": {}, // not bare "key" / "auth" — too noisy on MD5/ETag-like values
}

// Back-compat alias for RedactURL named-param redaction (union of both tiers).
var namedQueryParams = func() map[string]struct{} {
	m := map[string]struct{}{}
	for k := range highConfidenceQueryParams {
		m[k] = struct{}{}
	}
	for k := range contextSensitiveQueryParams {
		m[k] = struct{}{}
	}
	return m
}()

var (
	reOpenAI      = regexp.MustCompile(`sk-[A-Za-z0-9_\-]{20,}`) // covers sk-ant- too
	reStripe      = regexp.MustCompile(`(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{16,}`)
	reGitHub      = regexp.MustCompile(`gh[pousr]_[A-Za-z0-9]{20,}|github_pat_[A-Za-z0-9_]{20,}`)
	reGitLab      = regexp.MustCompile(`gl(?:pat|ptt|rt|dt)-[A-Za-z0-9_\-]{10,}`)
	reAWS         = regexp.MustCompile(`(?:AKIA|ASIA)[0-9A-Z]{16}`)        // not AROA (role id, not a secret)
	reAWSSecret40 = regexp.MustCompile(`[A-Za-z0-9]{20}[A-Za-z0-9+/]{20}`) // 40-char secret-ish; gated by access-key pair
	reGoogle      = regexp.MustCompile(`AIza[0-9A-Za-z\-_]{35}`)
	reSlack       = regexp.MustCompile(`xox[baprst]-[A-Za-z0-9\-]{10,}`)
	reSlackHook   = regexp.MustCompile(`hooks\.slack\.com/services/[A-Za-z0-9/_-]+`)
	reSendGrid    = regexp.MustCompile(`SG\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}`)
	reHuggingFace = regexp.MustCompile(`hf_[A-Za-z0-9]{20,}`)
	reNPM         = regexp.MustCompile(`npm_[A-Za-z0-9]{20,}`)
	rePyPI        = regexp.MustCompile(`pypi-AgEIcHlwaS5vcmc[A-Za-z0-9_-]+`)
	reTelegram    = regexp.MustCompile(`[0-9]{8,10}:[A-Za-z0-9_-]{35,}`)
	// Discord: require bot-like first segment prefix (M/N/O) to cut semver/package FPs.
	reDiscord      = regexp.MustCompile(`[MNO][A-Za-z0-9_-]{23,29}\.[A-Za-z0-9_-]{5,7}\.[A-Za-z0-9_-]{25,}`)
	reDigitalOcean = regexp.MustCompile(`dop_v1_[a-f0-9]{32,}`)
	reShopify      = regexp.MustCompile(`shp(?:at|ca|pa|ss)_[A-Za-z0-9]{20,}`)
	reHex32        = regexp.MustCompile(`(?i)^[a-f0-9]{32}$`)
	// In URL/body require the header name; bare "Basic …" is too noisy.
	reBasicAuth      = regexp.MustCompile(`(?i)Authorization:\s*Basic\s+[A-Za-z0-9+/]{12,}={0,2}`)
	reBasicAuthValue = regexp.MustCompile(`(?i)^Basic\s+[A-Za-z0-9+/]{12,}={0,2}$`)
	reDBURI          = regexp.MustCompile(`(?i)\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis|rediss|amqp|amqps|mssql|sqlserver)://[^\s/:]+:[^\s/@]+@`)
	reAzureConn      = regexp.MustCompile(`(?i)AccountKey=[A-Za-z0-9+/=]{20,}`)
	reJWT            = regexp.MustCompile(`eyJ[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}\.[A-Za-z0-9_\-]{10,}`)
	rePEM            = regexp.MustCompile(`-----BEGIN (RSA |OPENSSH |EC )?PRIVATE KEY-----`)
)

// Options controls optional detectors.
type Options struct {
	Canaries          []string
	MinValueLen       int
	NamedQueryEnabled bool
	HighEntropy       bool // default off
}

// ScanURL runs MVP URL scanners.
func ScanURL(rawURL string, canaries []string, minValueLen int, namedQueryEnabled bool) []Hit {
	return Scan(rawURL, nil, Options{
		Canaries:          canaries,
		MinValueLen:       minValueLen,
		NamedQueryEnabled: namedQueryEnabled,
		HighEntropy:       false,
	})
}

// ScanBytes scans a body/header blob for canaries and token shapes.
func ScanBytes(b []byte, canaries []string) []Hit {
	return Scan("", b, Options{Canaries: canaries, MinValueLen: 6, NamedQueryEnabled: false})
}

// Scan is the unified detector pipeline.
func Scan(rawURL string, body []byte, opt Options) []Hit {
	var hits []Hit
	if opt.MinValueLen <= 0 {
		opt.MinValueLen = 6
	}

	haystacks := []string{}
	if rawURL != "" {
		haystacks = append(haystacks, rawURL)
	}
	if len(body) > 0 {
		haystacks = append(haystacks, string(body))
	}

	for _, hay := range haystacks {
		for _, c := range opt.Canaries {
			if c != "" && strings.Contains(hay, c) {
				hits = append(hits, Hit{Detector: "canary", Reason: "canary_detected", Evidence: "***"})
				break
			}
		}
	}

	if rawURL != "" {
		hits = append(hits, scanURLParts(rawURL, opt)...)
	}
	if len(body) > 0 {
		hits = append(hits, scanTokenShapes(string(body), "secret_in_body", false)...)
	}

	_ = opt.HighEntropy

	return dedupeHits(hits)
}

// scanURLParts checks the userinfo, host name, query, path and fragment of a URL.
func scanURLParts(rawURL string, opt Options) []Hit {
	u, err := url.Parse(rawURL)
	if err != nil {
		// A URL that does not parse is still scanned, as one string.
		_, query, _ := strings.Cut(rawURL, "?")
		hits := namedParamHits(query, opt)
		return append(hits, blobHits(withDecoded(rawURL), false)...)
	}
	var hits []Hit
	if u.User != nil {
		if _, hasPass := u.User.Password(); hasPass {
			hits = append(hits, Hit{Detector: "userinfo", Reason: "secret_in_url", Evidence: "***"})
		} else if len(scanTokenShapes(u.User.Username(), "secret_in_url", false)) > 0 {
			// https://ghp_TOKEN@host/ — token used as the user name
			hits = append(hits, Hit{Detector: "userinfo", Reason: "secret_in_url", Evidence: "***"})
		}
	}
	if hostHasToken(u.Hostname()) {
		hits = append(hits, Hit{Detector: "token_in_host", Reason: "secret_in_url", Evidence: "***"})
	}
	hits = append(hits, namedParamHits(u.RawQuery, opt)...)

	// Signed URLs (GitHub CDN, AWS SigV4) legitimately carry a signature, a credential
	// id and a session token; only those parameters are left out of the scan.
	signed := isSignedURLCarveOut(u)
	query := u.RawQuery
	if signed {
		query = unsignedQuery(u)
	}
	blob := withDecoded(query + " " + u.Path + " " + u.Fragment)
	if signed {
		blob = dropWordMatches(blob)
	}
	// Browser Google APIs put public AIza… keys in ?key=; that is not agent exfil.
	return append(hits, blobHits(blob, isGoogleBrowserAPIHost(u.Hostname()))...)
}

// blobHits looks for token shapes in the text of a URL.
func blobHits(blob string, skipGoogleAPIKey bool) []Hit {
	hits := scanTokenShapes(blob, "secret_in_url", skipGoogleAPIKey)
	if awsAccessKeySecretPair(blob) {
		hits = append(hits, Hit{Detector: "aws_key_secret_pair", Reason: "secret_in_url", Evidence: "***"})
	}
	return hits
}

// namedParamHits flags query parameters whose name says they hold a secret.
func namedParamHits(rawQuery string, opt Options) []Hit {
	if !opt.NamedQueryEnabled {
		return nil
	}
	for _, p := range queryPairs(rawQuery) {
		if len(p.value) < opt.MinValueLen {
			continue
		}
		key := strings.ToLower(p.name)
		_, hi := highConfidenceQueryParams[key]
		_, ctx := contextSensitiveQueryParams[key]
		if hi || ctx && (valueLooksLikeSecret(p.value) || vendorShapedNamedValue(key, p.value)) {
			return []Hit{{Detector: "named_query_params", Reason: "secret_in_url", Evidence: "***"}}
		}
	}
	return nil
}

func valueLooksLikeSecret(v string) bool {
	return len(scanTokenShapes(decodeForm(v), "secret_in_url", false)) > 0
}

// vendorShapedNamedValue catches datadog-like 32-hex under app_key / token only (not bare "key").
func vendorShapedNamedValue(param, v string) bool {
	v = decodeForm(v)
	switch param {
	case "app_key", "token":
		return reHex32.MatchString(strings.TrimSpace(v))
	default:
		return false
	}
}

// awsAccessKeySecretPair requires an access/role key id and a 40-char secret-shaped token in the same blob.
func awsAccessKeySecretPair(blob string) bool {
	if !reAWS.MatchString(blob) {
		return false
	}
	// Prefer secrets that look like AWS secret keys (often contain / or +).
	for _, m := range reAWSSecret40.FindAllString(blob, -1) {
		if len(m) == 40 && (strings.ContainsAny(m, "/+") || strings.Count(m, "A") < 8) {
			// Avoid matching the access key id itself (AKIA… is only 20 chars).
			if strings.HasPrefix(m, "AKIA") || strings.HasPrefix(m, "ASIA") {
				continue
			}
			return true
		}
	}
	return false
}

// isSignedURLCarveOut recognizes structural CDN/presigned URLs that are not agent exfil.
func isSignedURLCarveOut(u *url.URL) bool {
	if u == nil || u.Host == "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	q := u.Query()

	// GitHub release-assets CDN (Azure blob SAS-like + jwt).
	if host == "release-assets.githubusercontent.com" || strings.HasSuffix(host, ".githubusercontent.com") {
		if q.Get("sig") != "" || q.Get("Signature") != "" || q.Get("jwt") != "" {
			if q.Get("se") != "" || q.Get("sv") != "" || q.Get("sp") != "" || q.Get("skoid") != "" {
				return true
			}
			// jwt alone on githubusercontent release path
			if strings.Contains(u.Path, "github-production-release-asset") && q.Get("jwt") != "" {
				return true
			}
		}
	}

	// AWS SigV4 presigned URL — all mandatory params once.
	if isAWSHost(host) && isValidSigV4Query(q) {
		return true
	}
	return false
}

func isAWSHost(host string) bool {
	return strings.HasSuffix(host, ".amazonaws.com") ||
		strings.HasSuffix(host, ".amazonaws.com.cn") ||
		host == "s3.amazonaws.com"
}

func isValidSigV4Query(q url.Values) bool {
	need := []string{
		"X-Amz-Algorithm", "X-Amz-Credential", "X-Amz-Date",
		"X-Amz-SignedHeaders", "X-Amz-Signature", "X-Amz-Expires",
	}
	for _, k := range need {
		if len(q[k]) != 1 || q.Get(k) == "" {
			return false
		}
	}
	return q.Get("X-Amz-Algorithm") == "AWS4-HMAC-SHA256"
}

// isGoogleBrowserAPIHost reports first-party Google hosts that routinely put
// public browser API keys (AIza…) in query strings. Attacker-controlled hosts
// must still match reGoogle.
func isGoogleBrowserAPIHost(host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	switch host {
	case "google.com", "googleapis.com", "gstatic.com", "googleusercontent.com",
		"ggpht.com", "withgoogle.com", "googlezip.net":
		return true
	}
	suffixes := []string{
		".google.com",
		".googleapis.com",
		".gstatic.com",
		".googleusercontent.com",
		".ggpht.com",
		".withgoogle.com",
		".googlezip.net",
	}
	for _, s := range suffixes {
		if strings.HasSuffix(host, s) {
			return true
		}
	}
	return false
}

func scanTokenShapes(blob, reason string, skipGoogleAPIKey bool) []Hit {
	var hits []Hit
	checks := []struct {
		det  string
		re   *regexp.Regexp
		skip bool // when skipGoogleAPIKey
	}{
		{"known_token_prefixes", reOpenAI, false},
		{"known_token_prefixes", reStripe, false},
		{"known_token_prefixes", reGitHub, false},
		{"known_token_prefixes", reGitLab, false},
		{"known_token_prefixes", reAWS, false},
		{"known_token_prefixes", reGoogle, true},
		{"known_token_prefixes", reSlack, false},
		{"known_token_prefixes", reSlackHook, false},
		{"known_token_prefixes", reSendGrid, false},
		{"known_token_prefixes", reHuggingFace, false},
		{"known_token_prefixes", reNPM, false},
		{"known_token_prefixes", rePyPI, false},
		{"known_token_prefixes", reTelegram, false},
		{"known_token_prefixes", reDiscord, false},
		{"known_token_prefixes", reDigitalOcean, false},
		{"known_token_prefixes", reShopify, false},
		{"basic_auth", reBasicAuth, false},
		{"db_connection_string", reDBURI, false},
		{"azure_storage", reAzureConn, false},
		{"jwt_ish", reJWT, false},
		{"known_token_prefixes", rePEM, false},
	}
	seen := map[string]struct{}{}
	for _, c := range checks {
		if skipGoogleAPIKey && c.skip {
			continue
		}
		if c.re.MatchString(blob) {
			key := c.det + ":" + reason
			if _, ok := seen[key]; ok {
				continue
			}
			seen[key] = struct{}{}
			hits = append(hits, Hit{Detector: c.det, Reason: reason, Evidence: "***"})
		}
	}
	return hits
}

func dedupeHits(in []Hit) []Hit {
	seen := map[string]struct{}{}
	var out []Hit
	for _, h := range in {
		k := h.Detector + "|" + h.Reason
		if _, ok := seen[k]; ok {
			continue
		}
		seen[k] = struct{}{}
		out = append(out, h)
	}
	return out
}

// RedactURL replaces secret-looking query values and canary/token shapes with ***.
func RedactURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return "***"
	}
	q := u.Query()
	changed := false
	if u.User != nil { // userinfo (user:password@) is always sensitive
		u.User = url.UserPassword("***", "***")
		changed = true
	}
	for name, values := range q {
		key := strings.ToLower(name)
		if _, ok := namedQueryParams[key]; !ok {
			continue
		}
		for i := range values {
			if values[i] != "" {
				values[i] = "***"
				changed = true
			}
		}
		q[name] = values
	}
	if changed {
		u.RawQuery = q.Encode()
	}

	markers := []string{"DENYOUT_CANARY_", "ARVISER_CANARY_", "SECRET_MARKER_"}
	blob := u.String()
	if blob == "" {
		blob = raw
	}
	needsHeavy := false
	for _, marker := range markers {
		if strings.Contains(blob, marker) || strings.Contains(raw, marker) {
			needsHeavy = true
			break
		}
	}
	hostToken := hostHasToken(u.Hostname())
	if !needsHeavy {
		// Any known token shape (Stripe, Telegram, GitLab, Google, SendGrid, ...), not
		// just a handful: otherwise those tokens survive in audit/stderr output.
		decoded := withDecoded(raw)
		needsHeavy = hostToken || reJWT.MatchString(decoded) || len(scanTokenShapes(decoded, "", false)) > 0
	}
	if !needsHeavy {
		// u.Query drops malformed pairs, so their values were not starred above.
		if _, err := url.ParseQuery(u.RawQuery); err != nil {
			for _, p := range queryPairs(u.RawQuery) {
				if _, ok := namedQueryParams[strings.ToLower(p.name)]; ok && p.value != "" {
					needsHeavy = true
				}
			}
		}
	}
	if needsHeavy {
		if u.User != nil {
			u.User = url.UserPassword("***", "***")
		}
		if hostToken {
			u.Host = "***"
		} else if u.Host != "" {
			u.Host = redactMarkers(u.Host, markers)
		}
		if u.Opaque != "" {
			u.Opaque = redactMarkers(u.Opaque, markers)
		}
		u.Path = RedactPath(redactMarkers(u.Path, markers))
		if u.RawQuery != "" {
			u.RawQuery = "redacted=***"
		} else if strings.Contains(raw, "?") {
			u.RawQuery = "redacted=***"
		}
		u.Fragment = ""
		out := u.String()
		for _, marker := range markers {
			if strings.Contains(out, marker) {
				return "***"
			}
		}
		return out
	}
	if changed {
		return u.String()
	}
	return raw
}

func redactMarkers(s string, markers []string) string {
	out := s
	for _, marker := range markers {
		for strings.Contains(out, marker) {
			i := strings.Index(out, marker)
			j := i + len(marker)
			for j < len(out) {
				c := out[j]
				if (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '-' {
					j++
					continue
				}
				break
			}
			out = out[:i] + "***" + out[j:]
		}
	}
	return out
}

// RedactQuery returns query with sensitive values starred.
func RedactQuery(rawQuery string) string {
	if rawQuery == "" {
		return ""
	}
	red := RedactURL("https://host.example/?" + rawQuery)
	u, err := url.Parse(red)
	if err != nil {
		return "redacted=***"
	}
	return u.RawQuery
}

// RedactPath replaces path segments that look like tokens (known vendor shapes,
// JWTs, canaries) with "***" so secrets embedded in URL paths (Telegram bot
// URLs, Slack hooks, /sk-...) never reach audit logs.
func RedactPath(path string) string {
	if path == "" {
		return path
	}
	segs := strings.Split(path, "/")
	for i, seg := range segs {
		if seg == "" {
			continue
		}
		if reJWT.MatchString(seg) || len(scanTokenShapes(seg, "", false)) > 0 ||
			strings.Contains(seg, "DENYOUT_CANARY_") || strings.Contains(seg, "ARVISER_CANARY_") ||
			strings.Contains(seg, "SECRET_MARKER_") {
			segs[i] = "***"
		}
	}
	return strings.Join(segs, "/")
}
