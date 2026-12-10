//go:build linux

package tun

import (
	"fmt"
	"os/user"

	"github.com/nareyko/denyout/internal/privexec"
)

// proxyUIDRange is the filtering proxy's account as an `ip rule` uidrange, or "".
func proxyUIDRange() string {
	u, err := user.Lookup("denyout-proxy") // hostguard.ProxyUser
	if err != nil {
		return ""
	}
	return u.Uid + "-" + u.Uid
}

// ApplyVPNEgress installs mark→table→iface routes (root). Caller must gate with WantVPNEgressApply.
func ApplyVPNEgress(iface string) error {
	if err := ValidateVPNEgressIface(iface); err != nil {
		return err
	}
	if !WantVPNEgressApply() {
		return fmt.Errorf("tun: vpn egress apply disabled (set %s=1)", EnvVPNEgressE2E)
	}
	tbl, mark, prio := fmt.Sprintf("%d", VPNTableID), fmt.Sprintf("0x%x", DenyOutMark), fmt.Sprintf("%d", VPNRulePriority)
	if err := privexec.Run("ip", "route", "replace", "default", "dev", iface, "table", tbl); err != nil {
		return fmt.Errorf("tun: vpn egress apply: %w", err)
	}
	privexec.Best("ip", "rule", "del", "fwmark", mark, "lookup", tbl, "priority", prio)
	if err := privexec.Run("ip", "rule", "add", "fwmark", mark, "lookup", tbl, "priority", prio); err != nil {
		return fmt.Errorf("tun: vpn egress apply: %w", err)
	}
	// The filtering proxy does not mark its packets; route it by the user it runs as.
	if uid := proxyUIDRange(); uid != "" {
		privexec.Best("ip", "rule", "del", "uidrange", uid, "lookup", tbl, "priority", prio)
		if err := privexec.Run("ip", "rule", "add", "uidrange", uid, "lookup", tbl, "priority", prio); err != nil {
			return fmt.Errorf("tun: vpn egress apply: %w", err)
		}
	}
	return nil
}

// RemoveVPNEgress deletes DenyOut VPN policy routing (best-effort).
func RemoveVPNEgress() error {
	if uid := proxyUIDRange(); uid != "" {
		privexec.Best("ip", "rule", "del", "uidrange", uid, "lookup", fmt.Sprintf("%d", VPNTableID), "priority", fmt.Sprintf("%d", VPNRulePriority))
	}
	privexec.Best("ip", "rule", "del", "fwmark", fmt.Sprintf("0x%x", DenyOutMark), "lookup", fmt.Sprintf("%d", VPNTableID), "priority", fmt.Sprintf("%d", VPNRulePriority))
	privexec.Best("ip", "route", "flush", "table", fmt.Sprintf("%d", VPNTableID))
	return nil
}
