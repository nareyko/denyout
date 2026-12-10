package desktop

import (
	"testing"

	"github.com/nareyko/denyout/internal/hostguard"
)

type trustCalls struct{ trust, untrust int }

func countTrust(t *testing.T) *trustCalls {
	t.Helper()
	c := &trustCalls{}
	helper.trustCA = func(string) ([]string, error) { c.trust++; return nil, nil }
	helper.untrust = func() error { c.untrust++; return nil }
	return c
}

func TestBrowserTrustFollowsProtection(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Enabled: true, Port: 18443, Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	c := countTrust(t)
	a := newManagedApp(t)

	a.syncBrowserTrust()
	if c.trust != 0 {
		t.Fatal("trusted while protection is off")
	}
	a.attachManagedProtection()
	if c.trust != 1 || c.untrust != 0 {
		t.Fatalf("attach: %+v", *c)
	}
	a.syncBrowserTrust()
	if c.trust != 2 {
		t.Fatalf("periodic check: %+v", *c)
	}

	a.pollHelper() // records the current state
	f.st.Enabled = false
	a.pollHelper() // turned off from the command line
	if c.untrust != 1 {
		t.Fatalf("turned off outside: %+v", *c)
	}
	a.syncBrowserTrust()
	if c.trust != 2 {
		t.Fatalf("added back after Off: %+v", *c)
	}
}

func TestBrowserTrustRemovedWhenOffAtStart(t *testing.T) {
	f := &fakeHelper{st: hostguard.ManagedStatus{Policy: hostguard.DefaultPolicy()}}
	useFakeHelper(t, f)
	c := countTrust(t)
	newManagedApp(t).attachManagedProtection()
	if c.untrust != 1 || c.trust != 0 {
		t.Fatalf("%+v", *c)
	}
}

func TestBrowserTrustWithoutCertutilNotifiesOnce(t *testing.T) {
	useFakeHelper(t, &fakeHelper{})
	helper.trustCA = func(string) ([]string, error) { return nil, hostguard.ErrNoCertutil }
	a := newManagedApp(t)
	a.useHelperCA()
	a.useHelperCA()
	if !a.certutilNoted || a.trustErr == "" {
		t.Fatal("missing certutil was not recorded")
	}
	helper.trustCA = func(string) ([]string, error) { return []string{"Firefox"}, nil }
	a.useHelperCA()
	if a.trustErr != "" {
		t.Fatal("error not cleared once certutil is installed")
	}
}

func TestStopPreviousInstancesSparesCertutil(t *testing.T) {
	if isDenyoutDesktopOrProxyd("/usr/bin/certutil -d sql:/home/u/.pki/nssdb -A -t C,, -n DenyOut CA -i ca.crt") {
		t.Fatal("certutil would be killed")
	}
}
