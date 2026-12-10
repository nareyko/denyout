package hostguard

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseRequestLegacyAndJSON(t *testing.T) {
	const owner = 1000
	ok := []struct {
		line string
		want Request
	}{
		{"caps 0 0 -", Request{Verb: "caps", UID: owner}},
		{"apply 0 0 -", Request{Verb: "apply", UID: owner}},
		// A port, a CA and flags sent by older clients are accepted and ignored.
		{"apply 18443 5 - allow_quic", Request{Verb: "apply", UID: owner}},
		{"apply 18443 0 /some/where/ca.crt 0 ca_sha256=abcd", Request{Verb: "apply", UID: owner}},
		{`{"verb":"apply","port":443,"ca":"-","ca_sha256":"x","flags":["allow_quic"]}`, Request{Verb: "apply", UID: owner, JSON: true}},
		{"tun-start 0 0 real mitm", Request{Verb: "tun-start", UID: owner, Real: true, Mitm: true}},
		{"vpn-egress-apply 0 0 wg0", Request{Verb: "vpn-egress-apply", UID: owner, Iface: "wg0"}},
		{`{"verb":"VPN-EGRESS-APPLY","iface":"tailscale0"}`, Request{Verb: "vpn-egress-apply", UID: owner, Iface: "tailscale0", JSON: true}},
		{"policy-get 0 0 -", Request{Verb: "policy-get", UID: owner}},
		{"policy-set 0 0 allow=a.example fail=closed", Request{Verb: "policy-set", UID: owner, Changes: []string{"allow=a.example", "fail=closed"}}},
		{`{"verb":"policy-set","changes":["quic=allow"]}`, Request{Verb: "policy-set", UID: owner, Changes: []string{"quic=allow"}, JSON: true}},
	}
	for _, c := range ok {
		got, err := ParseRequest(c.line, owner)
		if err != nil {
			t.Errorf("%q: %v", c.line, err)
			continue
		}
		if !reflect.DeepEqual(got, c.want) {
			t.Errorf("%q:\n got  %+v\n want %+v", c.line, got, c.want)
		}
	}
}

func TestParseRequestRejects(t *testing.T) {
	bad := []string{
		"", "caps", "nope 0 0 -",
		"vpn-egress-apply 0 0 wg0;id", "vpn-egress-apply 0 0 -", "vpn-egress-apply 0 0 $(id)",
		"policy-set 0 0", "policy-set 0 0 -", "policy-set 0 0 nonsense", "policy-set 0 0 allow=a b",
		"policy-set 0 0 allow=$(id)", "policy-set 0 0 allow=*", "policy-set 0 0 profile=none",
		`{"verb":"policy-set"}`, `{"verb":"policy-set","changes":["allow=a\nb"]}`,
		`{"verb":"apply","port":443,"ca":"-","extra":1}`, // unknown field
		`{"verb":"apply"`, `{"verb":"rm"}`, `{"verb":"vpn-egress-apply","iface":"a b"}`,
	}
	for _, l := range bad {
		if _, err := ParseRequest(l, 1000); err == nil {
			t.Errorf("%q must be rejected", l)
		}
	}
}

// Who the peer is comes from the socket, never from the request.
func TestRequestCannotClaimRoot(t *testing.T) {
	for _, l := range []string{`{"verb":"remove","root":true}`, `{"verb":"remove","Root":true}`} {
		if r, err := ParseRequest(l, 1000); err == nil && r.Root {
			t.Fatalf("%q set Root", l)
		}
	}
}

func TestClientUIDIsNeverTrusted(t *testing.T) {
	r, err := ParseRequest("apply 18443 0 -", 1000)
	if err != nil || r.UID != 1000 {
		t.Fatalf("uid must be the owner: %+v %v", r, err)
	}
	r, _ = ParseRequest("remove 0 4242", 1000)
	if r.UID != 1000 {
		t.Fatal("foreign uid leaked into request")
	}
}

func TestMutatingTable(t *testing.T) {
	for v, want := range map[string]bool{"caps": false, "quic-stats": false, "tun-stats": false, "apply": true, "remove": true, "uninstall-helper": true, "vpn-egress-apply": true} {
		if got := (Request{Verb: v}).Mutating(); got != want {
			t.Errorf("%s mutating=%v want %v", v, got, want)
		}
	}
}

func TestEncodeReply(t *testing.T) {
	if got := encodeReply(Request{}, "OK quic1", nil); got != "OK quic1\n" {
		t.Errorf("legacy ok: %q", got)
	}
	if got := encodeReply(Request{}, "", errString("boom")); got != "ERR boom\n" {
		t.Errorf("legacy err: %q", got)
	}
	if got := encodeReply(Request{JSON: true}, "x", nil); !strings.Contains(got, `"ok":true`) {
		t.Errorf("json ok: %q", got)
	}
	if got := encodeReply(Request{JSON: true}, "", errString("boom")); !strings.Contains(got, `"error":"boom"`) || !strings.Contains(got, `"ok":false`) {
		t.Errorf("json err: %q", got)
	}
}

type errString string

func (e errString) Error() string { return string(e) }
