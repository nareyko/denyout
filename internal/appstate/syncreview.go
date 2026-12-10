package appstate

import (
	"fmt"
	"strings"

	"github.com/nareyko/denyout/internal/cloudsync"
)

// SyncReview is a remote settings document checked against this computer.
type SyncReview struct {
	// Full applies everything the remote sent. Use it only after the user agreed to
	// Weakening, or when Weakening is empty.
	Full cloudsync.Settings
	// Safe applies the same document without anything that lowers protection here.
	Safe cloudsync.Settings
	// Weakening describes, for the user, each change that lowers protection.
	Weakening []string
}

// ReviewSyncSettings separates the changes in a remote document that would lower
// protection on this computer. Tightening changes are in both results.
func ReviewSyncSettings(local State, threat ThreatSyncPrefs, remote cloudsync.Settings) SyncReview {
	r := SyncReview{Full: remote, Safe: remote}

	if remote.AlwaysAllowHosts != nil {
		kept, added := splitKnown(sanitizeSyncHosts(remote.AlwaysAllowHosts), local.AlwaysAllowHosts)
		if len(added) > 0 {
			r.Safe.AlwaysAllowHosts = kept
			r.Weakening = append(r.Weakening, "Always allow these sites (no blocking or secret checks): "+listForDisplay(added))
		}
	}
	if remote.RememberedSignalAllows != nil {
		kept, added := splitKnown(capStrings(remote.RememberedSignalAllows, 500, 253), local.RememberedSignalAllows)
		if len(added) > 0 {
			r.Safe.RememberedSignalAllows = kept
			r.Weakening = append(r.Weakening, "Allow these warnings: "+listForDisplay(added))
		}
	}
	sensitive := func(label string, remote, local *bool, safe **bool) {
		if remote != nil && !*remote && (local == nil || *local) {
			*safe = nil
			r.Weakening = append(r.Weakening, "Turn off "+label)
		}
	}
	sensitive("checks for sensitive destinations", remote.SensitiveSinksEnabled, local.SensitiveSinksEnabled, &r.Safe.SensitiveSinksEnabled)
	sensitive("checks for sensitive writes", remote.SensitiveWritesEnabled, local.SensitiveWritesEnabled, &r.Safe.SensitiveWritesEnabled)

	if _, ok := ThreatPrefsFromSettings(remote); ok {
		list := func(label string, on bool, remote *bool, full, safe **bool) {
			// An absent field means "no change", not "off".
			want := on
			if remote != nil {
				want = *remote
			}
			w, s := want, want || on
			*full, *safe = &w, &s
			if on && !want {
				r.Weakening = append(r.Weakening, "Turn off the "+label+" list")
			}
		}
		list("phishing", threat.BlockPhishing, remote.BlockPhishing, &r.Full.BlockPhishing, &r.Safe.BlockPhishing)
		list("malware", threat.BlockMalware, remote.BlockMalware, &r.Full.BlockMalware, &r.Safe.BlockMalware)
		list("stronger threat", threat.BlockStronger, remote.BlockStronger, &r.Full.BlockStronger, &r.Safe.BlockStronger)
		list("ads and trackers", threat.BlockAdsTrackers, remote.BlockAdsTrackers, &r.Full.BlockAdsTrackers, &r.Safe.BlockAdsTrackers)
		if threat.ThreatPollHours > 0 && remote.ThreatPollHours > threat.ThreatPollHours {
			r.Safe.ThreatPollHours = threat.ThreatPollHours
			r.Weakening = append(r.Weakening, fmt.Sprintf("Update threat lists less often (every %d hours instead of %d)", remote.ThreatPollHours, threat.ThreatPollHours))
		}
	}
	return r
}

// splitKnown divides in into entries already present in have and new ones.
func splitKnown(in, have []string) (known, added []string) {
	set := map[string]bool{}
	for _, h := range have {
		set[strings.ToLower(strings.TrimSpace(h))] = true
	}
	known = []string{}
	for _, v := range in {
		if set[strings.ToLower(v)] {
			known = append(known, v)
		} else {
			added = append(added, v)
		}
	}
	return known, added
}

// listForDisplay joins remote strings for a dialog. They are untrusted and some dialog
// tools interpret markup or variables, so only host-name characters are shown.
func listForDisplay(in []string) string {
	const max = 8
	var out []string
	for _, v := range in {
		if len(out) == max {
			return strings.Join(out, ", ") + fmt.Sprintf(" and %d more", len(in)-max)
		}
		out = append(out, strings.Map(func(r rune) rune {
			switch {
			case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z', r >= '0' && r <= '9', strings.ContainsRune(".-_|:", r):
				return r
			}
			return '?'
		}, v))
	}
	return strings.Join(out, ", ")
}
