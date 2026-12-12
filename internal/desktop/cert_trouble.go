package desktop

import (
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/notify"
)

// A program that does not trust DenyOut's certificate keeps failing on one site. After
// a few refusals the user is told and may restart it, or choose not to inspect the
// site. Inspection is never switched off on its own: a program could fail handshakes
// on purpose to get an unscanned path.

const (
	certRejectLimit  = 3
	certRejectWindow = 5 * time.Minute
	certNotifyEvery  = 24 * time.Hour
	certMaxHosts     = 50
)

type certRejections struct {
	mu       sync.Mutex
	recent   map[string][]time.Time
	notified map[string]time.Time
	failing  []string // hosts over the limit, newest last
}

// add records one refusal and reports whether the user should be told now.
func (c *certRejections) add(host string, now time.Time) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.recent == nil || len(c.recent) > 1000 {
		c.recent, c.notified = map[string][]time.Time{}, map[string]time.Time{}
	}
	keep := []time.Time{now}
	for _, t := range c.recent[host] {
		if now.Sub(t) < certRejectWindow && len(keep) < certRejectLimit {
			keep = append(keep, t)
		}
	}
	c.recent[host] = keep
	if len(keep) < certRejectLimit {
		return false
	}
	c.failing = append(slices.DeleteFunc(c.failing, func(h string) bool { return h == host }), host)
	if len(c.failing) > certMaxHosts {
		c.failing = c.failing[1:]
	}
	if now.Sub(c.notified[host]) < certNotifyEvery {
		return false
	}
	c.notified[host] = now
	return true
}

func (c *certRejections) hosts() []string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.failing)
}

func (c *certRejections) forget(host string) {
	c.mu.Lock()
	defer c.mu.Unlock()
	delete(c.recent, host)
	c.failing = slices.DeleteFunc(c.failing, func(h string) bool { return h == host })
}

func (a *App) noteCertRejected(host string) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" || isIPLiteral(host) || !a.certs.add(host, time.Now()) {
		return
	}
	LogEvent("certificate_refused", map[string]any{"host": host})
	notify.Info("DenyOut", "A program keeps refusing DenyOut's certificate for "+host+
		". Restart that program, or open DenyOut to choose not to inspect the site.")
}

// UISkipInspection stops inspecting host. The protection service asks for the
// administrator password.
func (a *App) UISkipInspection(host string) error {
	h, ok := hostguard.NormalizePolicyHost(host)
	if !ok {
		return fmt.Errorf("%q is not a site name", host)
	}
	if !a.managedLive() {
		return fmt.Errorf("turn Protect computer on first")
	}
	if err := a.changeManagedPolicy([]string{"noinspect=" + h}); err != nil {
		return err
	}
	a.certs.forget(h)
	LogBlock("inspection_off", map[string]any{"host": h, "source": "ui"})
	return nil
}

// UIInspectAgain scans host again.
func (a *App) UIInspectAgain(host string) error {
	h, ok := hostguard.NormalizePolicyHost(host)
	if !ok {
		return fmt.Errorf("%q is not a site name", host)
	}
	if !a.managedLive() {
		return fmt.Errorf("turn Protect computer on first")
	}
	return a.changeManagedPolicy([]string{"inspect=" + h})
}

// UIDismissCertTrouble hides the notice for host.
func (a *App) UIDismissCertTrouble(host string) error {
	a.certs.forget(strings.ToLower(strings.TrimSpace(host)))
	return nil
}
