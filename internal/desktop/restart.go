package desktop

import (
	"strings"
	"sync"
	"time"

	"github.com/nareyko/denyout/internal/notify"
)

// A program that was already running when DenyOut's certificate went into the system
// store may have read the old store. These are the ones worth restarting.

type restartCache struct {
	mu   sync.Mutex
	at   time.Time
	list []string
}

// restartPrograms lists, at most every ten seconds, running programs that started
// before the certificate was installed. Empty while Protect computer is off.
func (a *App) restartPrograms() []string {
	if !a.managedLive() {
		return nil
	}
	c := &a.restartSeen
	c.mu.Lock()
	defer c.mu.Unlock()
	if time.Since(c.at) > 10*time.Second {
		c.at, c.list = time.Now(), programsOlderThanCA()
	}
	return c.list
}

func (a *App) notifyRestartPrograms() {
	a.restartSeen.mu.Lock()
	a.restartSeen.at = time.Time{}
	a.restartSeen.mu.Unlock()
	if list := a.restartPrograms(); len(list) > 0 {
		notify.Info("DenyOut", "Restart these so they trust DenyOut: "+strings.Join(list, ", ")+".")
	}
}
