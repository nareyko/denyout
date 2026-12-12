package hostguard

import (
	"errors"
	"fmt"
	"os"
	"runtime"
	"strconv"
	"time"
)

// ErrHelperSourceOutdated means the denyout-cli this app would install is not newer
// than the running helper. Nothing was changed and no password was asked.
var ErrHelperSourceOutdated = errors.New("denyout-cli is not newer than the running protection service")

// ErrHelperUpdateFailed means the installation ran with administrator rights and
// failed. Web traffic may be blocked for a short time (the hand-over guard expires).
var ErrHelperUpdateFailed = errors.New("the protection service update failed")

// ErrHelperUpdateNotApplied means the update ran but the helper still reports an old
// revision. It is not retried.
var ErrHelperUpdateNotApplied = errors.New("the protection service did not update")

// HelperUpdateCheck is what the app knows about the running helper's revision.
type HelperUpdateCheck struct {
	Running  bool // a helper answered
	Revision int  // its revision (0 before revisions existed)
	Outdated bool // Revision < MinHelperRevision
}

// CheckHelperRevision asks the running helper for its revision. It never asks for a
// password.
func CheckHelperRevision() HelperUpdateCheck {
	return checkRevision(helperCaps)
}

func checkRevision(caps func() (CapsReply, error)) HelperUpdateCheck {
	c, err := caps()
	if err != nil || !c.OK {
		return HelperUpdateCheck{}
	}
	return HelperUpdateCheck{Running: true, Revision: c.Revision, Outdated: c.Outdated()}
}

// helperUpdater holds what UpdateHelper touches, so tests can replace all of it.
type helperUpdater struct {
	caps           func() (CapsReply, error)
	source         func() (string, error) // the denyout-cli to install
	isInstalled    func(path string) bool // path is the root-owned copy itself
	sourceRevision func(path string) (int, error)
	isRoot         func() bool
	install        func(uid int) error                   // as root
	elevate        func(exe string, args []string) error // asks for the password
	settle         time.Duration                         // how long to wait for the new helper
	sleep          func(time.Duration)
}

func liveHelperUpdater() helperUpdater {
	return helperUpdater{
		caps:           helperCaps,
		source:         SelfExe,
		isInstalled:    isInstalledCopy,
		sourceRevision: binaryRevision,
		isRoot:         func() bool { return os.Geteuid() == 0 },
		install:        InstallHelper,
		elevate:        elevate,
		settle:         10 * time.Second,
		sleep:          time.Sleep,
	}
}

// UpdateHelper replaces a running helper whose revision is below MinHelperRevision with
// the denyout-cli of this installation. It returns false, nil when there is nothing to
// do. It asks for the administrator password at most once and never installs a binary
// that is not newer than the running helper. Protect stays as it was: the new helper
// restores it, and the installer keeps web traffic blocked while the helpers change.
func UpdateHelper(ownerUID int) (bool, error) {
	if runtime.GOOS != "linux" {
		return false, ErrUnsupported
	}
	if ElevateDisabledByEnv() {
		return false, fmt.Errorf("%w: %w", ErrNeedsAdmin, ErrElevateDisabled)
	}
	return liveHelperUpdater().run(ownerUID)
}

func (u helperUpdater) run(ownerUID int) (bool, error) {
	cur, err := u.caps()
	if err != nil {
		return false, fmt.Errorf("the protection service is not running: %w", err)
	}
	if !cur.Outdated() {
		return false, nil // current or newer: never downgrade
	}
	src, err := u.source()
	if err != nil {
		return false, err
	}
	if u.isInstalled(src) {
		return false, fmt.Errorf("%w: %s is the installed copy of the service", ErrHelperSourceOutdated, src)
	}
	rev, err := u.sourceRevision(src)
	if err != nil {
		return false, fmt.Errorf("check %s: %w", src, err)
	}
	if rev < MinHelperRevision || rev <= cur.Revision {
		return false, fmt.Errorf("%w: %s has revision %d, the service has %d. Reinstall DenyOut, then try again",
			ErrHelperSourceOutdated, src, rev, cur.Revision)
	}
	if u.isRoot() {
		err = u.install(ownerUID)
	} else {
		err = u.elevate(src, []string{"hostctl", "helper-install", "--uid", strconv.Itoa(ownerUID), "--no-elevate"})
		if errors.Is(err, ErrElevationRefused) {
			// Cancelled or refused: nothing ran; the old helper keeps protecting.
			return false, fmt.Errorf("%w: %w", ErrNotAuthorized, err)
		}
	}
	if err != nil {
		return false, fmt.Errorf("%w: %w", ErrHelperUpdateFailed, err)
	}
	deadline := time.Now().Add(u.settle)
	for {
		c, cerr := u.caps()
		if cerr == nil && c.OK && !c.Outdated() {
			return true, nil
		}
		if !time.Now().Before(deadline) {
			if cerr != nil {
				return true, fmt.Errorf("%w: %w", ErrHelperUpdateNotApplied, cerr)
			}
			return true, fmt.Errorf("%w: it reports revision %d, this app needs %d", ErrHelperUpdateNotApplied, c.Revision, MinHelperRevision)
		}
		u.sleep(200 * time.Millisecond)
	}
}

// UpdateSourcePath is the denyout-cli an update would install, or "" when that is the
// helper's own root-owned copy (installing it would change nothing).
func UpdateSourcePath() string {
	p, err := SelfExe()
	if err != nil || isInstalledCopy(p) {
		return ""
	}
	return p
}
