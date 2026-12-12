package desktop

// Browsers keep their own list of trusted certificates (see hostguard). The desktop,
// which runs as the user, adds the protection CA when protection turns on, repeats that
// while it is on, and removes it when protection turns off.

import (
	"errors"
	"path/filepath"
	"strings"

	"github.com/nareyko/denyout/internal/hostguard"
	"github.com/nareyko/denyout/internal/notify"
)

// browserTrustEverySeconds is how soon a browser installed, or a profile created, while
// protection is on gets the certificate.
const browserTrustEverySeconds = 10

// certutilPackageNeeded is replaced in tests.
var certutilPackageNeeded = hostguard.CertutilPackageNeeded

// certutilNote is what a confirmation dialog says before Protect is turned on while
// certutil is missing. It is empty when there is nothing to install.
func certutilNote(helperOK bool) string {
	pkg := certutilPackageNeeded()
	if pkg == "" {
		return ""
	}
	password := "with the same administrator password"
	if helperOK {
		password = "and your system asks for an administrator password to do it"
	}
	return "Browsers need one more system package, " + pkg + ". DenyOut installs it " + password +
		". If that does not work, protection still turns on, but browsers show certificate errors until the package is installed."
}

// trustBrowsersLocked adds the CA at certPath to the user's browsers. Hold a.trustMu.
func (a *App) trustBrowsersLocked(certPath string) {
	updated, err := helper.trustCA(certPath)
	msg := ""
	switch {
	case errors.Is(err, hostguard.ErrNoCertutil):
		msg = err.Error()
		if a.certutilNoted.CompareAndSwap(false, true) {
			notify.Emit(notify.KindProtectFailed, "DenyOut", "Browsers will show certificate errors until libnss3-tools is installed. Run: sudo apt install libnss3-tools")
		}
	case err != nil:
		msg = err.Error()
	}
	if msg != "" && msg != a.trustErr {
		AppendDesktopLog("WARN browser CA trust (NSS): %s", msg)
	}
	a.trustErr = msg
	if len(updated) == 0 {
		return
	}
	AppendDesktopLog("INFO browser CA trusted: %s", strings.Join(updated, ", "))
	if open := helper.running(updated); len(open) > 0 {
		notify.Emit(notify.KindProtectFailed, "DenyOut", "Restart "+strings.Join(open, " and ")+" if it shows certificate errors.")
	}
}

// syncBrowserTrust covers browsers and profiles that appeared after protection was
// turned on, and certutil being installed later.
func (a *App) syncBrowserTrust() {
	a.trustMu.Lock()
	defer a.trustMu.Unlock()
	// Checked under trustMu, so that this cannot add the certificate back after
	// turning protection off removed it.
	a.mu.Lock()
	on := a.proxyd != nil && a.state.ComputerEnabled
	a.mu.Unlock()
	if on {
		a.trustBrowsersLocked(filepath.Join(CADir(), "ca.crt"))
	}
}

// untrustBrowsers removes the CA from the user's browsers, and from what Node tools
// are told to trust, once protection is off.
func (a *App) untrustBrowsers() {
	a.trustMu.Lock()
	defer a.trustMu.Unlock()
	withdrawNodeCA(helper.caCert)
	a.setNodeCANote("")
	if err := helper.untrust(); err != nil {
		AppendDesktopLog("WARN browser CA removal (NSS): %v", err)
	}
}
