package hostguard

import (
	"fmt"
	"strconv"
	"strings"
)

// HelperRevision numbers the helper code in this build. Raise it when a fix in the
// helper, or in the proxy it runs, must reach installations whose helper is already
// running: an app upgrade does not replace the root-owned copy by itself.
//
//	1: Go 1.27.5 and golang.org/x/net 0.64.0 (GO-2026-7052 in HTTP/2, reachable from the proxy)
//	2: Browse no longer blocks ordinary sign-in traffic; WebSockets work in Browse
//	3: sites that are not inspected; certificate refusals are logged; "Allow this site"
//	   also covers a site a preset already allows; NODE_EXTRA_CA_CERTS in /etc/environment
const HelperRevision = 3

// MinHelperRevision is the oldest helper this app accepts without offering an update.
// Helpers that do not report a revision (v0.4.21 to v0.5.0) are revision 0.
const MinHelperRevision = 3

// revTagPrefix starts the caps tag that carries the helper revision ("rev1").
const revTagPrefix = "rev"

// RevisionTag is the caps tag for revision n.
func RevisionTag(n int) string { return revTagPrefix + strconv.Itoa(n) }

// ParseRevisionTag reads a "revN" tag. Anything else (no digits, signs, spaces, leading
// zeros, absurdly long numbers) is not a revision.
func ParseRevisionTag(tag string) (int, bool) {
	digits, ok := strings.CutPrefix(tag, revTagPrefix)
	if !ok || digits == "" || len(digits) > 6 || (len(digits) > 1 && digits[0] == '0') {
		return 0, false
	}
	for _, r := range digits {
		if r < '0' || r > '9' {
			return 0, false
		}
	}
	n, err := strconv.Atoi(digits)
	if err != nil {
		return 0, false
	}
	return n, true
}

// Helper capability tags advertised by a current helper-serve.
const (
	CapQUIC = "quic1"
	CapTUN  = "tun1"
	CapVPN  = "vpn1"
	CapCaps = "caps1" // helper understands the caps verb itself
	// CapCAPin: the helper uses only the administrator-approved CA.
	CapCAPin = "capin1"
	// CapProxyCap: the helper's own binary carries no file capability, and the proxy
	// serves redirected traffic only.
	CapProxyCap = "pcap1"
	// CapSeparate: the helper runs the proxy under its own user and owns the policy.
	CapSeparate = "sep1"
)

// RequiredProtectCaps are the minimum tags Protect On expects after refresh.
var RequiredProtectCaps = []string{CapQUIC, CapTUN, CapCAPin, CapProxyCap, CapSeparate}

// CapsReply is a parsed OK caps … line.
type CapsReply struct {
	OK      bool
	Caps    []string
	Version string // optional denyout version / build id
	// Revision is the helper's HelperRevision; 0 when it does not report one.
	Revision int
	Raw      string
}

// Outdated reports whether a reachable helper is older than this app needs.
func (c CapsReply) Outdated() bool { return c.OK && c.Revision < MinHelperRevision }

// FormatCapsReply builds the helper response for verb "caps".
func FormatCapsReply(version string, caps ...string) string {
	parts := []string{"OK", "caps", CapCaps}
	parts = append(parts, caps...)
	if v := strings.TrimSpace(version); v != "" {
		parts = append(parts, "version="+sanitizeCapToken(v))
	}
	return strings.Join(parts, " ")
}

func sanitizeCapToken(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, " ", "_")
	return s
}

// ParseCapsReply parses "OK caps caps1 quic1 tun1 …" (or legacy plain OK).
func ParseCapsReply(resp string) CapsReply {
	resp = strings.TrimSpace(resp)
	out := CapsReply{Raw: resp}
	if !strings.HasPrefix(resp, "OK") {
		return out
	}
	out.OK = true
	fields := strings.Fields(resp)
	for _, f := range fields {
		switch {
		case f == "OK" || f == "caps":
			continue
		case strings.HasPrefix(f, "version="):
			out.Version = strings.TrimPrefix(f, "version=")
		case strings.HasPrefix(f, revTagPrefix):
			// Older apps keep this as an unknown tag, which they ignore.
			if n, ok := ParseRevisionTag(f); ok && n > out.Revision {
				out.Revision = n
			}
		default:
			out.Caps = append(out.Caps, f)
		}
	}
	return out
}

// HasCap reports whether reply includes tag.
func (c CapsReply) HasCap(tag string) bool {
	for _, x := range c.Caps {
		if x == tag {
			return true
		}
	}
	return false
}

// MissingRequired returns required tags not present in the reply.
func (c CapsReply) MissingRequired(required []string) []string {
	var miss []string
	for _, r := range required {
		if !c.HasCap(r) {
			miss = append(miss, r)
		}
	}
	return miss
}

// CapsSatisfied is true when all required tags are present.
func CapsSatisfied(resp string, required []string) bool {
	c := ParseCapsReply(resp)
	if !c.OK {
		return false
	}
	return len(c.MissingRequired(required)) == 0
}

// ErrStaleHelperCaps means the helper is reachable but too old.
func ErrStaleHelperCaps(missing []string) error {
	return fmt.Errorf("%w: missing caps %s", ErrHelperUnavailable, strings.Join(missing, ","))
}
