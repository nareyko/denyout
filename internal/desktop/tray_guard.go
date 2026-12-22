package desktop

import "sync"

// trayGuard serialises access to the tray icon and removes it once. The D-Bus tray
// panics when it is touched after its connection closed: by our own Remove, or because
// the session bus went away at logout. Either way the icon is gone, so the rest of the
// app (stopping Protect, quitting) must carry on.
type trayGuard struct {
	mu     sync.Mutex
	gone   bool
	remove func()
}

// update runs fn unless the tray is gone.
func (g *trayGuard) update(fn func()) {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.gone {
		g.run(fn)
	}
}

// Remove takes the icon away. Later calls do nothing.
func (g *trayGuard) Remove() {
	g.mu.Lock()
	defer g.mu.Unlock()
	if !g.gone {
		g.run(g.remove)
		g.gone = true
	}
}

// run calls fn and treats a panic as a lost tray. The caller holds g.mu.
func (g *trayGuard) run(fn func()) {
	defer func() {
		if r := recover(); r != nil {
			g.gone = true
			AppendDesktopLog("WARN tray icon lost: %v", r)
		}
	}()
	fn()
}
