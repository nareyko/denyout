package hostguard

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func TestHelperPeerAuthorized(t *testing.T) {
	cases := []struct {
		owner, peer int
		want        bool
	}{
		{1000, 1000, true}, {1000, 0, true}, {1000, 1001, false},
		{0, 1001, false}, {0, 0, false}, {1000, -1, false}, {-5, 1000, false},
	}
	for _, c := range cases {
		if got := helperPeerAuthorized(c.owner, c.peer); got != c.want {
			t.Errorf("owner=%d peer=%d got %v want %v", c.owner, c.peer, got, c.want)
		}
	}
}

func writeCert(t *testing.T, dir string, isCA bool) string {
	t.Helper()
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "t"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
		IsCA: isCA, BasicConstraintsValid: true}
	der, err := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(dir, "ca.pem")
	if err := os.WriteFile(p, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func TestReadCACert(t *testing.T) {
	dir := t.TempDir()
	owner := os.Getuid()
	good := writeCert(t, dir, true)
	canonical, sum, err := readCACert(good, owner)
	if err != nil || !validCASum(sum) {
		t.Fatalf("valid CA rejected: %v %q", err, sum)
	}
	if _, _, err := readCACert(writeCert(t, t.TempDir(), false), owner); err == nil {
		t.Error("non-CA cert accepted")
	}
	junk := filepath.Join(dir, "junk")
	_ = os.WriteFile(junk, []byte("not a certificate\n"), 0o600)
	if _, _, err := readCACert(junk, owner); err == nil {
		t.Error("non-PEM file accepted")
	}
	big := filepath.Join(dir, "big.pem")
	_ = os.WriteFile(big, append(append([]byte{}, canonical...), make([]byte, maxCABytes)...), 0o600)
	if _, _, err := readCACert(big, owner); err == nil {
		t.Error("oversized file accepted")
	}
	if _, _, err := readCACert(dir, owner); err == nil {
		t.Error("directory accepted")
	}
	link := filepath.Join(dir, "link.pem")
	if err := os.Symlink(good, link); err == nil {
		if _, _, err := readCACert(link, owner); err == nil {
			t.Error("symlink accepted")
		}
	}
}

func TestStageCAKeepsOnlyTheCertificateBlock(t *testing.T) {
	src := writeCert(t, t.TempDir(), true)
	first, err := os.ReadFile(src)
	if err != nil {
		t.Fatal(err)
	}
	other, err := os.ReadFile(writeCert(t, t.TempDir(), true))
	if err != nil {
		t.Fatal(err)
	}
	all := append([]byte("leading text\n"), first...)
	all = append(all, other...)
	all = append(all, "trailing text\n"...)
	if err := os.WriteFile(src, all, 0o600); err != nil {
		t.Fatal(err)
	}
	staged, cleanup, err := stageCA(src, os.Getuid())
	if err != nil {
		t.Fatal(err)
	}
	defer cleanup()
	got, err := os.ReadFile(staged)
	if err != nil || !bytes.Equal(got, first) {
		t.Fatalf("staged file must be exactly the first certificate: %v\n%s", err, got)
	}
}
