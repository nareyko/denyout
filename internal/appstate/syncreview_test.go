package appstate

import (
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/cloudsync"
)

func TestReviewSyncSettingsSeparatesWeakening(t *testing.T) {
	off, on := false, true
	local := State{AlwaysAllowHosts: []string{"kept.example.com", "removed.example.com"}}
	threat := ThreatSyncPrefs{BlockPhishing: true, BlockMalware: true, ThreatPollHours: 12}
	r := ReviewSyncSettings(local, threat, cloudsync.Settings{
		AlwaysAllowHosts:       []string{"kept.example.com", "new.example.com"},
		RememberedSignalAllows: []string{"h.example|$(x)<b>"},
		SensitiveSinksEnabled:  &off,
		BlockPhishing:          &off,
		BlockStronger:          &on,
		ThreatPollHours:        100,
	})
	if len(r.Weakening) != 5 {
		t.Fatalf("weakening %d: %q", len(r.Weakening), r.Weakening)
	}
	if text := strings.Join(r.Weakening, "\n"); strings.ContainsAny(text, "$<>") || !strings.Contains(text, "new.example.com") {
		t.Fatalf("dialog text: %s", text)
	}

	safe := local
	ApplySyncSettings(&safe, r.Safe)
	if len(safe.AlwaysAllowHosts) != 1 || safe.AlwaysAllowHosts[0] != "kept.example.com" {
		t.Fatalf("hosts %v", safe.AlwaysAllowHosts)
	}
	if len(safe.RememberedSignalAllows) != 0 || safe.SensitiveSinksEnabled != nil {
		t.Fatalf("%+v", safe)
	}
	p, _ := ThreatPrefsFromSettings(r.Safe)
	if !p.BlockPhishing || !p.BlockMalware || !p.BlockStronger || p.ThreatPollHours != 12 {
		t.Fatalf("safe threat prefs %+v", p)
	}
	p, _ = ThreatPrefsFromSettings(r.Full)
	if p.BlockPhishing || !p.BlockMalware || p.ThreatPollHours != 100 {
		t.Fatalf("full threat prefs %+v (an absent field must not turn a list off)", p)
	}
}

func TestReviewSyncSettingsNothingToConfirm(t *testing.T) {
	on := true
	local := State{AlwaysAllowHosts: []string{"a.example.com", "b.example.com"}}
	r := ReviewSyncSettings(local, ThreatSyncPrefs{BlockMalware: true, ThreatPollHours: 24}, cloudsync.Settings{
		AlwaysAllowHosts: []string{"A.example.com"}, BlockPhishing: &on, ThreatPollHours: 6, NotifyLevel: "quiet",
	})
	if len(r.Weakening) != 0 {
		t.Fatalf("%q", r.Weakening)
	}
}
