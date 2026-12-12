package desktop

import (
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/nareyko/denyout/internal/hostguard"
)

// helperOutdated reports whether the Linux protection service is running but older
// than this app needs. It only asks the service, at most once per helperRevisionTTL;
// it never asks for a password.
func helperOutdated() bool {
	if helper.revision == nil || !helper.managed() {
		return false
	}
	revCache.mu.Lock()
	defer revCache.mu.Unlock()
	if revCache.at.IsZero() || time.Since(revCache.at) >= helperRevisionTTL {
		revCache.outdated = helper.revision().Outdated
		revCache.at = time.Now()
	}
	return revCache.outdated
}

// helperRevisionTTL is how long a revision answer is reused by snapshot polls.
const helperRevisionTTL = 60 * time.Second

var revCache struct {
	mu       sync.Mutex
	at       time.Time
	outdated bool
}

// forgetHelperRevision makes the next helperOutdated ask the service again.
func forgetHelperRevision() {
	revCache.mu.Lock()
	revCache.at = time.Time{}
	revCache.mu.Unlock()
}

// helperUpdateMu keeps a second click from starting a second password prompt.
var helperUpdateMu sync.Mutex

// UIUpdateHelper replaces an outdated protection service. It is only called when the
// user clicks Update: it is the one place that asks for the password for this. Cancel
// leaves the running service (and the notice) as they were.
func (a *App) UIUpdateHelper() error {
	if !helperUpdateMu.TryLock() {
		return errors.New("An update is already running.")
	}
	defer helperUpdateMu.Unlock()
	if helper.update == nil || !helper.managed() {
		return hostguard.ErrUnsupported
	}
	uid, _ := hostguard.CurrentUID()
	updated, err := helper.update(uid)
	forgetHelperRevision()
	fields := map[string]any{"uid": uid, "updated": updated}
	if err != nil {
		fields["err"] = err.Error()
	}
	LogEvent("helper_update", fields)
	return helperUpdateError(err)
}

// helperUpdateError turns an update failure into the message the Problems page shows.
func helperUpdateError(err error) error {
	switch {
	case err == nil:
		return nil
	case errors.Is(err, hostguard.ErrNotAuthorized):
		return errors.New("Update cancelled. Protection keeps running with the current service.")
	case errors.Is(err, hostguard.ErrHelperSourceOutdated):
		return fmt.Errorf("This copy of DenyOut cannot update the service. Reinstall DenyOut, then try again. (%v)", err)
	case errors.Is(err, hostguard.ErrHelperUpdateFailed):
		return fmt.Errorf("The update failed. Web traffic may be blocked for up to a minute, and protection may not be running. "+
			"Try Update again, or reinstall DenyOut and turn Protect on. Open diagnostics to see the log. (%v)", err)
	case errors.Is(err, hostguard.ErrHelperUpdateNotApplied):
		return fmt.Errorf("The service did not update. Open diagnostics and send us the log. (%v)", err)
	}
	return err
}
