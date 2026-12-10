package hostguard

import "errors"

// DesktopCANickname is the NSS / Keychain / store nickname for the Protect CA.
const DesktopCANickname = "DenyOut CA"

// LinuxSystemCACert is the Debian/Ubuntu ca-certificates path written by installCA.
const LinuxSystemCACert = "/usr/local/share/ca-certificates/denyout.crt"

// LinuxSystemCAHashLink is the OpenSSL hash symlink; may dangle after crt removal
// until update-ca-certificates runs (or must be removed manually).
const LinuxSystemCAHashLink = "/etc/ssl/certs/denyout.pem"

// ErrNoCertutil means browser trust cannot be changed until certutil is installed.
var ErrNoCertutil = errors.New("certutil not found (install libnss3-tools)")
