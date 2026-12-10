package hostguard

import (
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

// maxCABytes caps how much of a CA certificate or key file is read.
const maxCABytes = 64 << 10

// readOwnedFile reads a small regular file that belongs to ownerUID or root. The file is
// opened once without following a final symlink, and every check is made on the open
// descriptor, so what was checked is what gets read.
func readOwnedFile(path string, ownerUID int) ([]byte, error) {
	if path == "" {
		return nil, fmt.Errorf("empty CA path")
	}
	f, err := openNoFollow(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !fi.Mode().IsRegular() {
		return nil, fmt.Errorf("%s must be a regular file", filepath.Base(path))
	}
	if !fileOwnedByOrRoot(fi, ownerUID) {
		return nil, fmt.Errorf("%s must be owned by the desktop user or root", filepath.Base(path))
	}
	data, err := io.ReadAll(io.LimitReader(f, maxCABytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxCABytes {
		return nil, fmt.Errorf("%s is too large", filepath.Base(path))
	}
	return data, nil
}

// parseCACert takes the first PEM block of data, requires it to be a CA certificate and
// returns it re-encoded (nothing else from the input is carried over) with its SHA-256.
func parseCACert(data []byte) (canonical []byte, sum string, err error) {
	blk, _ := pem.Decode(data)
	if blk == nil || blk.Type != "CERTIFICATE" {
		return nil, "", fmt.Errorf("ca file is not a PEM certificate")
	}
	crt, err := x509.ParseCertificate(blk.Bytes)
	if err != nil {
		return nil, "", fmt.Errorf("ca file: %w", err)
	}
	if !crt.IsCA {
		return nil, "", fmt.Errorf("ca file is not a CA certificate")
	}
	h := sha256.Sum256(crt.Raw)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Raw}), hex.EncodeToString(h[:]), nil
}

// readCACert is readOwnedFile followed by parseCACert.
func readCACert(path string, ownerUID int) (canonical []byte, sum string, err error) {
	data, err := readOwnedFile(path, ownerUID)
	if err != nil {
		return nil, "", err
	}
	return parseCACert(data)
}

// stageCA copies the certificate into a private temporary directory, so the OS trust
// tools only ever see the validated bytes and never reopen the original path.
func stageCA(path string, ownerUID int) (staged string, cleanup func(), err error) {
	cert, _, err := readCACert(path, ownerUID)
	if err != nil {
		return "", nil, err
	}
	dir, err := os.MkdirTemp("", "denyout-ca-*")
	if err != nil {
		return "", nil, err
	}
	cleanup = func() { _ = os.RemoveAll(dir) }
	staged = filepath.Join(dir, "denyout-ca.crt")
	if err := os.WriteFile(staged, cert, 0o600); err != nil {
		cleanup()
		return "", nil, err
	}
	return staged, cleanup, nil
}
