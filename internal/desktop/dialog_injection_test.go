package desktop

import (
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/nareyko/denyout/internal/audit"
)

// hostileText would run a command if it were ever treated as PowerShell, AppleScript or
// shell source.
const hostileText = `x$(New-Item -Path $env:DENYOUT_MARKER)"; New-Item -Path $env:DENYOUT_MARKER; "'` +
	"`" + `$(touch /tmp/never)\" & (do shell script "id") & "`

// everyScriptDialog calls each dialog that is implemented with a script, with hostile
// values in every position that can carry outside text.
func everyScriptDialog() {
	ev := audit.Event{}
	ev.Network.DestHost = hostileText
	ev.Reasons = []string{hostileText}
	runAskDialog(hostileText)
	nativeAllowDialogProfile(hostileText, "host_not_allowed", hostileText)
	nativeDenialsChooser([]audit.Event{ev})
	nativeConfirm(hostileText, hostileText, "Yes", "No")
	nativeEntry(hostileText, hostileText, hostileText)
	nativeDecisionDialogSyncOpts(hostileText, hostileText, false, false)
	nativeFirstRunChoice()
}

func TestPowershellDialogsKeepTextOutOfTheScript(t *testing.T) {
	installFakeDialog(t, "windows")
	constants := []string{powershellAsk, powershellDenials, powershellConfirm, powershellFirstRun}
	calls := 0
	dialogExecEnv = func(env []string, name string, args ...string) ([]byte, error) {
		calls++
		if name != "powershell" || len(args) != 3 || !slices.Contains(constants, args[2]) {
			t.Fatalf("script is not one of the constants: %q %q", name, args)
		}
		if !slices.ContainsFunc(env, func(e string) bool { return strings.HasPrefix(e, envDialogText+"=") }) {
			t.Fatalf("text not passed as data: %q", env)
		}
		return nil, nil
	}
	dialogExec = func(_ bool, name string, args ...string) ([]byte, error) {
		t.Fatalf("unexpected command %q %q", name, args)
		return nil, nil
	}
	everyScriptDialog()
	if calls < 6 {
		t.Fatalf("only %d dialogs ran", calls)
	}
}

func TestOsascriptDialogsKeepTextOutOfTheScript(t *testing.T) {
	installFakeDialog(t, "darwin")
	constants := []string{osascriptAsk, osascriptDenials, osascriptConfirm, osascriptEntry, osascriptDecision, osascriptFirstRun}
	calls := 0
	dialogExec = func(_ bool, name string, args ...string) ([]byte, error) {
		calls++
		if name != "osascript" || len(args) < 4 || args[0] != "-e" || !slices.Contains(constants, args[1]) || args[2] != "denyout" {
			t.Fatalf("script is not one of the constants: %q %q", name, args)
		}
		return nil, nil
	}
	everyScriptDialog()
	if calls < 7 {
		t.Fatalf("only %d dialogs ran", calls)
	}
}

// With a PowerShell interpreter available, run every script for real against a stand-in
// message box: hostile text must be displayed verbatim and execute nothing.
func TestPowershellScriptsDoNotEvaluateText(t *testing.T) {
	pwsh, err := exec.LookPath("pwsh")
	if err != nil {
		t.Skip("pwsh not installed")
	}
	const stub = `Add-Type -TypeDefinition 'namespace System.Windows { public static class MessageBox {
  static string Out(string text) { System.Console.WriteLine("SHOWN:" + text); return "Cancel"; }
  public static string Show(string a, string b, string c, string d) { return Out(a); }
  public static string Show(string a, string b, string c, string d, string e) { return Out(a); }
}}'
`
	for name, script := range map[string]string{
		"ask": powershellAsk, "denials": powershellDenials, "confirm": powershellConfirm, "firstrun": powershellFirstRun,
	} {
		script = strings.Replace(script, "Add-Type -AssemblyName PresentationFramework", "", 1)
		marker := filepath.Join(t.TempDir(), "marker")
		cmd := exec.Command(pwsh, "-NoProfile", "-Command", stub+script)
		cmd.Env = append(os.Environ(), envDialogText+"="+hostileText, envDialogTitle+"="+hostileText, "DENYOUT_MARKER="+marker)
		out, err := cmd.CombinedOutput()
		if err != nil || !strings.Contains(string(out), "SHOWN:"+hostileText) {
			t.Fatalf("%s: %v\n%s", name, err, out)
		}
		if _, err := os.Stat(marker); err == nil {
			t.Fatalf("%s: text was evaluated", name)
		}
	}
}
