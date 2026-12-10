package hostguard

import (
	"reflect"
	"slices"
	"testing"
	"time"
)

func TestPolicyChangesAreAllOrNothing(t *testing.T) {
	p := DefaultPolicy()
	got, err := p.With([]string{"allow=A.Example.", "profile=agent", "poll=0"})
	if err == nil || !reflect.DeepEqual(got, p) {
		t.Fatalf("a bad token must reject the whole change: %+v %v", got, err)
	}
	got, err = p.With([]string{"allow=A.Example.", "allow=*.b.example", "profile=agent"})
	if err != nil || !reflect.DeepEqual(got.Allow, []string{"a.example", "*.b.example"}) || got.Profile != "agent" {
		t.Fatalf("%+v %v", got, err)
	}
	if len(p.Allow) != 0 {
		t.Fatal("With must not modify the original")
	}
}

func TestPolicyRejectsBadHosts(t *testing.T) {
	for _, h := range []string{"", "*", "*.", "a b", "a,b", "$(id)", "a/b", "-a.example", "a;b", `a"b`} {
		if _, err := DefaultPolicy().With([]string{"allow=" + h}); err == nil {
			t.Errorf("%q accepted", h)
		}
	}
}

func TestWeakens(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	later := now.Add(time.Hour).Format(time.RFC3339)
	muchLater := now.Add(48 * time.Hour).Format(time.RFC3339)
	base, err := DefaultPolicy().With([]string{"profile=agent", "fail=closed", "allow=ok.example", "allow-until=t.example@" + later})
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		change string
		want   bool
	}{
		{"profile=browse", true},
		{"profile=agent", false},
		{"fail=open", true},
		{"fail=closed", false},
		{"quic=allow", true},
		{"quic=block", false},
		{"private=allow", true},
		{"tun=on", true},
		{"quic-mitm=on", true},
		{"allow=new.example", true},
		{"allow=ok.example", false},
		{"allow=t.example", true}, // temporary becomes permanent
		{"unallow=ok.example", false},
		{"allow-until=t.example@" + muchLater, true},
		{"allow-until=t.example@" + now.Add(time.Minute).Format(time.RFC3339), false},
		{"allow-until=new.example@" + later, true},
		{"allow-until=new.example@" + now.Add(-time.Minute).Format(time.RFC3339), false},
		{"feed:urlhaus-hosts=off", true},
		{"feed:urlhaus-hosts=on", false},
		{"ask=on", false},
		{"poll=24", false},
	}
	for _, c := range cases {
		next, err := base.With([]string{c.change})
		if err != nil {
			t.Errorf("%s: %v", c.change, err)
			continue
		}
		if got := Weakens(base, next, now); got != c.want {
			t.Errorf("%s: weakens=%v want %v", c.change, got, c.want)
		}
	}
}

// The tokens from PolicyChanges reproduce the target policy.
func TestPolicyChangesRoundTrip(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	ts := func(d time.Duration) string { return now.Add(d).Format(time.RFC3339) }
	from, err := DefaultPolicy().With([]string{"allow=a.example", "allow=b.example", "allow-until=c.example@" + ts(time.Hour), "quic=allow"})
	if err != nil {
		t.Fatal(err)
	}
	to, err := DefaultPolicy().With([]string{"profile=agent", "ask=on", "allow=b.example", "allow=c.example", "allow-until=d.example@" + ts(2*time.Hour), "fail=closed", "feed:urlhaus-hosts=off", "poll=12"})
	if err != nil {
		t.Fatal(err)
	}
	got, err := from.With(PolicyChanges(from, to, now))
	if err != nil {
		t.Fatal(err)
	}
	if rest := PolicyChanges(got, to, now); len(rest) != 0 {
		t.Fatalf("still differs: %v", rest)
	}
	if !slices.Equal(got.LiveAllow(now), to.LiveAllow(now)) {
		t.Fatalf("allow %v want %v", got.LiveAllow(now), to.LiveAllow(now))
	}
	if n := PolicyChanges(to, to, now); len(n) != 0 {
		t.Fatalf("no-op produced %v", n)
	}
}
