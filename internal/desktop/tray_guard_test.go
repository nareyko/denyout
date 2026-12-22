package desktop

import (
	"sync"
	"testing"
)

func TestTrayGuardRemovesOnce(t *testing.T) {
	removed, updated := 0, 0
	g := &trayGuard{remove: func() { removed++ }}
	g.update(func() { updated++ })
	var wg sync.WaitGroup
	for range 8 {
		wg.Go(g.Remove)
	}
	wg.Wait()
	g.update(func() { updated++ })
	if removed != 1 || updated != 1 {
		t.Fatalf("removed %d times, updated %d times", removed, updated)
	}
}

func TestTrayGuardSurvivesLostBus(t *testing.T) {
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_STATE_HOME", "")
	closed := func() { panic("dbus: connection closed by user") }
	g := &trayGuard{remove: closed}
	g.Remove() // the bus ended before we quit

	g = &trayGuard{remove: func() { t.Fatal("removed an icon that is already lost") }}
	g.update(closed)
	g.update(func() { t.Fatal("touched a lost tray") })
	g.Remove()
}
