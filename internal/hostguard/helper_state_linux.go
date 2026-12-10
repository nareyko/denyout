//go:build linux

package hostguard

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/nareyko/denyout/internal/privexec"
)

var helperSpecFile = filepath.Join(helperStateDir, "helper_state.json")

func persistHelperState(spec Spec) {
	b, err := encodeHelperStatePolicy(spec, ConfiguredFailPolicy())
	if err != nil {
		return
	}
	_ = os.MkdirAll(helperStateDir, 0o755)
	tmp, err := os.CreateTemp(helperStateDir, ".helper_state-*")
	if err != nil {
		return
	}
	name := tmp.Name()
	defer os.Remove(name)
	if err := tmp.Chmod(0o600); err != nil {
		tmp.Close()
		return
	}
	if _, err := tmp.Write(b); err != nil {
		tmp.Close()
		return
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return
	}
	if tmp.Close() == nil {
		_ = os.Rename(name, helperSpecFile)
	}
}

func forgetHelperState() { _ = os.Remove(helperSpecFile) }

// reconcileHelperOnStart restores Protect after a reboot or a helper restart.
//
// The state file exists from Protect On until an authorised Protect Off, so if it is
// there the proxy is started again and the rules are re-applied: protection does not
// depend on the desktop being started. A file left by an earlier release is honoured only
// while its rules are still in the kernel, because nothing guaranteed a running proxy.
func reconcileHelperOnStart(ownerUID int) {
	b, err := os.ReadFile(helperSpecFile)
	if err != nil {
		return
	}
	spec, err := decodeHelperState(b, ownerUID)
	if err != nil {
		forgetHelperState()
		return
	}
	if helperStateIsLegacy(b) {
		if _, err := privexec.Output("nft", "list", "table", "inet", "denyout"); err != nil {
			forgetHelperState()
			return
		}
	}
	p := fx.loadPolicy()
	fx.setFailPolicy(failPolicyOf(p))
	managedProxy.preferred = spec.ProxyPort
	if _, err := enableProtect(p, ownerUID); err != nil {
		fmt.Fprintf(os.Stderr, "denyout helper: restore protection: %v\n", err)
		// Keep the intent. The watchdog applies the fail policy until the proxy runs.
		spec.AllowQUIC = p.AllowQUIC
		lastApplyMu.Lock()
		lastApplySpec, lastApplyOK, tunSuppressed = spec, true, false
		lastApplyMu.Unlock()
		if p.FailClosed {
			_ = redirector.Apply(spec)
			writeHelperState("blocked proxy_down")
		} else {
			_ = redirector.Remove(spec)
			writeHelperState("degraded proxy_down")
		}
		return
	}
	writeHelperState("protected restored_after_restart")
}
