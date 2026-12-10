package hostguard

import (
	"os/exec"

	"github.com/nareyko/denyout/internal/privexec"
)

// CertutilPackageNeeded names the system package to install so that browsers can be
// made to trust Protect. It is empty when certutil is already there, or when this
// system has no package manager DenyOut knows.
func CertutilPackageNeeded() string {
	if _, ok := privexec.NSSToolsPackage(); !ok {
		return ""
	}
	if _, err := exec.LookPath("certutil"); err == nil {
		return ""
	}
	pkg, _ := privexec.NSSToolsPackage()
	return pkg
}

// InstallCertutil installs that package, if it is still needed. It needs root.
func InstallCertutil() error {
	if CertutilPackageNeeded() == "" {
		return nil
	}
	return privexec.InstallNSSTools()
}
