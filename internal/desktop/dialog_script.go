package desktop

import (
	"os"
	"os/exec"
)

// Dialog scripts for PowerShell and AppleScript are constants. Everything shown in them
// (including host names taken from the network) is passed as data, as environment
// variables or script arguments, and is never part of the script source.

const (
	envDialogText  = "DENYOUT_DIALOG_TEXT"
	envDialogTitle = "DENYOUT_DIALOG_TITLE"
)

// maxDialogValue keeps a value within the Windows environment variable limit.
const maxDialogValue = 8000

// dialogExecEnv runs a dialog tool with extra environment variables.
var dialogExecEnv = func(env []string, name string, args ...string) ([]byte, error) {
	cmd := exec.Command(name, args...)
	cmd.Env = append(os.Environ(), env...)
	return cmd.Output()
}

func clampDialogValue(s string) string {
	if r := []rune(s); len(r) > maxDialogValue {
		return string(r[:maxDialogValue])
	}
	return s
}

// runPowershellDialog runs a constant script that reads the text and title from the
// environment.
func runPowershellDialog(script, text, title string) ([]byte, error) {
	env := []string{
		envDialogText + "=" + clampDialogValue(text),
		envDialogTitle + "=" + clampDialogValue(title),
	}
	return dialogExecEnv(env, "powershell", "-NoProfile", "-Command", script)
}

// runOsascript runs a constant "on run argv" script. Values are item 2 onwards; item 1 is
// a fixed word so that no value can be read as an osascript option.
func runOsascript(script string, values ...string) ([]byte, error) {
	args := append([]string{"-e", script, "denyout"}, values...)
	return dialogExec(false, "osascript", args...)
}
