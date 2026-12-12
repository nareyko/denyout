package hostguard

import (
	"bytes"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
)

// ElevateApply re-executes `denyout hostctl apply` with admin rights (macOS, Windows;
// Linux uses Enable).
// Tries the privileged helper first (no password) when available.
// allowQUIC=false (default product path) drops UDP/443 so browsers use TCP MITM.
func ElevateApply(proxyPort int, caCert string, uid int, allowQUIC bool) error {
	// Test/CI: skip helper too so suites never mutate live hostguard.
	if ElevateDisabledByEnv() {
		return fmt.Errorf("%w: %w", ErrNeedsAdmin, ErrElevateDisabled)
	}
	if uid == 0 {
		if u, err := CurrentUID(); err == nil {
			uid = u
		}
	}
	if err := HelperApply(proxyPort, caCert, uid, allowQUIC); err == nil {
		return nil
	}
	exe, err := SelfExe()
	if err != nil {
		return err
	}
	args := []string{"hostctl", "apply",
		"--port", strconv.Itoa(proxyPort),
		"--ca", caCert,
		"--uid", strconv.Itoa(uid),
		"--no-elevate",
	}
	if allowQUIC {
		args = append(args, "--allow-quic")
	}
	return elevate(exe, args)
}

// ElevateRemove re-executes hostctl remove with admin rights.
func ElevateRemove(proxyPort int, uid int) error {
	if ElevateDisabledByEnv() {
		return fmt.Errorf("%w: %w", ErrNeedsAdmin, ErrElevateDisabled)
	}
	if err := HelperRemove(proxyPort, uid); err == nil {
		return nil
	}
	exe, err := elevationExe()
	if err != nil {
		return err
	}
	args := []string{"hostctl", "remove",
		"--port", strconv.Itoa(proxyPort),
		"--uid", strconv.Itoa(uid),
		"--no-elevate",
	}
	return elevate(exe, args)
}

// ElevateTeardown re-executes hostctl teardown (redirect Remove + system CA uninstall).
// Prefer the helper when available; helper teardown also removes the helper unit.
func ElevateTeardown(proxyPort int, uid int) error {
	if err := HelperTeardown(proxyPort, uid); err == nil {
		return nil
	}
	exe, err := elevationExe()
	if err != nil {
		return err
	}
	args := []string{"hostctl", "teardown",
		"--port", strconv.Itoa(proxyPort),
		"--uid", strconv.Itoa(uid),
		"--no-elevate",
	}
	return elevate(exe, args)
}

// ElevateInstallHelper installs/restarts denyout-hostguard.service from the
// current denyout-cli binary (Linux). Used when caps are stale after upgrade.
func ElevateInstallHelper(ownerUID int) error {
	if runtime.GOOS != "linux" {
		return InstallHelper(ownerUID)
	}
	if os.Geteuid() == 0 {
		return InstallHelper(ownerUID)
	}
	exe, err := SelfExe()
	if err != nil {
		return err
	}
	args := []string{"hostctl", "helper-install", "--uid", strconv.Itoa(ownerUID), "--no-elevate"}
	return elevate(exe, args)
}

// ElevateUninstallHelper stops/removes denyout-hostguard.service (Linux).
// Used as a belt-and-suspenders step after uninstall teardown.
func ElevateUninstallHelper() error {
	if runtime.GOOS != "linux" {
		return UninstallHelper()
	}
	if _, err := os.Stat("/etc/systemd/system/denyout-hostguard.service"); os.IsNotExist(err) {
		// Unit already gone — best-effort socket/state cleanup if root.
		_ = UninstallHelper()
		return nil
	}
	if err := HelperUninstallHelper(); err == nil {
		return nil
	}
	if os.Geteuid() == 0 {
		return UninstallHelper()
	}
	exe, err := elevationExe()
	if err != nil {
		return err
	}
	args := []string{"hostctl", "helper-uninstall", "--no-elevate"}
	return elevate(exe, args)
}

func elevate(exe string, args []string) error {
	switch runtime.GOOS {
	case "linux":
		return elevateLinux(exe, args)
	case "darwin":
		return elevateDarwin(exe, args)
	case "windows":
		return elevateWindows(exe, args)
	default:
		return ErrUnsupported
	}
}

func elevateLinux(exe string, args []string) error {
	// Unit tests / CI: never block on a pkexec GUI (hangs headless runners).
	if ElevateDisabledByEnv() {
		return fmt.Errorf("%w (linux): %w", ErrNeedsAdmin, ErrElevateDisabled)
	}
	var cmd *exec.Cmd
	if _, err := exec.LookPath("pkexec"); err == nil {
		// Never pass a polkit action flag to pkexec: modern pkexec has no such option and
		// treats the flag token as PROGRAM ("Cannot run program …: No such file"), which
		// broke Protect whenever com.denyout.hostctl.policy was installed.
		// Custom auth copy still comes from that policy when exec.path is annotated.
		cmd = exec.Command("pkexec", append([]string{exe}, args...)...)
	} else {
		cmd = exec.Command("sudo", append([]string{"-n", exe}, args...)...)
	}
	return runElevate(cmd, "linux")
}

func elevateDarwin(exe string, args []string) error {
	return runElevate(darwinElevateCmd(exe, args), "darwin")
}

func elevateWindows(exe string, args []string) error {
	return runElevate(windowsElevateCmd(exe, args), "windows")
}

// The elevation scripts are constants; the command to run is passed to them as data.
const (
	osascriptElevate = `on run argv
do shell script (item 2 of argv) with administrator privileges
end run`
	powershellElevate = `Start-Process -FilePath $env:DENYOUT_ELEVATE_EXE -ArgumentList $env:DENYOUT_ELEVATE_ARGS -Verb RunAs -Wait`
)

func darwinElevateCmd(exe string, args []string) *exec.Cmd {
	quoted := shellQuote(exe)
	for _, a := range args {
		quoted += " " + shellQuote(a)
	}
	return exec.Command("osascript", "-e", osascriptElevate, "denyout", quoted)
}

func windowsElevateCmd(exe string, args []string) *exec.Cmd {
	cmd := exec.Command("powershell", "-NoProfile", "-Command", powershellElevate)
	cmd.Env = append(os.Environ(),
		"DENYOUT_ELEVATE_EXE="+exe,
		"DENYOUT_ELEVATE_ARGS="+strings.Join(args, " "))
	return cmd
}

func runElevate(cmd *exec.Cmd, platform string) error {
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	out := strings.TrimSpace(stdout.String())
	errOut := strings.TrimSpace(stderr.String())
	if err == nil {
		if out != "" {
			fmt.Fprintln(os.Stderr, out)
		}
		return nil
	}
	detail := strings.TrimSpace(strings.Join([]string{out, errOut, err.Error()}, "\n"))
	code := -1
	var ee *exec.ExitError
	if errors.As(err, &ee) {
		code = ee.ExitCode()
	}
	if elevationRefused(filepath.Base(cmd.Path), code, errOut) {
		return fmt.Errorf("%w (%s): %w: %s", ErrNeedsAdmin, platform, ErrElevationRefused, detail)
	}
	// Still ErrNeedsAdmin for existing callers; the command itself ran and failed.
	return fmt.Errorf("%w (%s): %s", ErrNeedsAdmin, platform, detail)
}

// ErrElevationRefused means the password prompt was dismissed or the user is not
// allowed to elevate: the command did not run. Errors from runElevate without it mean
// the command ran (or could not be started) and failed.
var ErrElevationRefused = errors.New("administrator authorisation was refused or cancelled")

// elevationRefused tells a refused or cancelled prompt from a command that ran and
// failed. pkexec: 126 = dialog dismissed, 127 = not authorised (a program pkexec
// cannot find also gives 127, with "Cannot run program" on stderr). sudo -n exits 1
// for its own refusals and says so on stderr; 1 from the command itself has other text.
func elevationRefused(prog string, code int, stderr string) bool {
	switch prog {
	case "pkexec":
		return (code == 126 || code == 127) && !strings.Contains(stderr, "Cannot run program")
	case "sudo":
		if code != 1 {
			return false
		}
		for _, m := range []string{"sudo: a password is required", "is not in the sudoers file",
			"is not allowed to execute", "sudo: a terminal is required", "incorrect password attempt"} {
			if strings.Contains(stderr, m) {
				return true
			}
		}
	}
	return false
}

func shellQuote(s string) string {
	if s == "" {
		return `''`
	}
	return `'` + strings.ReplaceAll(s, `'`, `'"'"'`) + `'`
}
