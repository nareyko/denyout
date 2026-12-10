package hostguard_test

import (
	"runtime"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/hostguard"
)

func TestRenderRulesContainsPort(t *testing.T) {
	spec := hostguard.Spec{ProxyPort: 18443, UID: 1000, CACert: "/tmp/ca.crt"}
	out, err := hostguard.Render(spec)
	if err != nil {
		if err == hostguard.ErrUnsupported {
			t.Skip("unsupported GOOS")
		}
		t.Fatal(err)
	}
	if !strings.Contains(out, "18443") {
		t.Fatalf("expected port in rules:\n%s", out)
	}
	switch runtime.GOOS {
	case "linux":
		if !strings.Contains(out, "skuid 1000") {
			t.Fatalf("linux rules missing uid:\n%s", out)
		}
		if !strings.Contains(out, "table inet denyout") {
			t.Fatalf("linux rules missing inet table:\n%s", out)
		}
		if !strings.Contains(out, "ip6 daddr") {
			t.Fatalf("linux rules missing ipv6:\n%s", out)
		}
		if strings.Contains(out, "meta mark") {
			t.Fatalf("no packet mark may skip the redirect:\n%s", out)
		}
		if !strings.Contains(out, "udp dport 443 counter drop") {
			t.Fatalf("linux rules missing QUIC drop counter by default:\n%s", out)
		}
		if !strings.Contains(out, "denyout-block-quic") {
			t.Fatalf("linux rules missing QUIC comment:\n%s", out)
		}
	case "darwin":
		if !strings.Contains(out, "user 1000") {
			t.Fatalf("darwin rules missing user:\n%s", out)
		}
		if !strings.Contains(out, "proto udp") {
			t.Fatalf("darwin rules missing QUIC block by default:\n%s", out)
		}
	case "windows":
		if !strings.Contains(out, "tcp.DstPort") {
			t.Fatalf("windows filter missing:\n%s", out)
		}
	}
}

func TestDryRunApply(t *testing.T) {
	err := hostguard.Apply(hostguard.Spec{ProxyPort: 18443, UID: 1000, DryRun: true})
	if err == hostguard.ErrUnsupported {
		t.Skip(err)
	}
	if err != nil {
		t.Fatal(err)
	}
}

func TestRenderAllowQUICSkipsUDPDrop(t *testing.T) {
	if runtime.GOOS != "linux" && runtime.GOOS != "darwin" {
		t.Skip("QUIC drop is Unix-oriented")
	}
	spec := hostguard.Spec{ProxyPort: 18443, UID: 1000, AllowQUIC: true}
	out, err := hostguard.Render(spec)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(out, "udp dport 443 drop") || strings.Contains(out, "proto udp") {
		t.Fatalf("AllowQUIC should omit UDP drop:\n%s", out)
	}
}

func TestRenderWithTUNPreview(t *testing.T) {
	spec := hostguard.Spec{ProxyPort: 18443, UID: 1000}
	out, err := hostguard.RenderWithTUNPreview(spec)
	if err != nil {
		if err == hostguard.ErrUnsupported {
			t.Skip(err)
		}
		t.Fatal(err)
	}
	if !strings.Contains(out, "T1 TUN preview") {
		t.Fatalf("missing preview banner:\n%s", out)
	}
	if !strings.Contains(out, "denyout-tun-quic") {
		t.Fatalf("missing T1 table:\n%s", out)
	}
	// Preview must not replace the T0 apply path content.
	if runtime.GOOS == "linux" && !strings.Contains(out, "denyout-block-quic") {
		t.Fatalf("T0 QUIC drop missing from preview render:\n%s", out)
	}
}

func TestLinuxRulesExemptOnlyTheProxyUser(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("linux only")
	}
	out, err := hostguard.Render(hostguard.Spec{ProxyPort: 18443, UID: 1000, ProxyUID: 987})
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out, "meta skuid 987 return") {
		t.Fatalf("proxy user not exempt:\n%s", out)
	}
	if strings.Contains(out, "meta mark") {
		t.Fatalf("mark exemption present:\n%s", out)
	}
}
