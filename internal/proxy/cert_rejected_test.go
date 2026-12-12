package proxy

import (
	"errors"
	"testing"
)

func TestClientRejectedCert(t *testing.T) {
	mac := errors.New("local error: tls: bad record MAC")
	for _, c := range []struct {
		name string
		err  error
		tail []byte
		want bool
	}{
		{"go client", errors.New("remote error: tls: unknown certificate authority"), nil, true},
		{"openssl unknown_ca", mac, []byte{21, 3, 3, 0, 2, 2, 48}, true},
		{"openssl certificate_unknown", mac, []byte{21, 3, 3, 0, 2, 2, 46}, true},
		{"other alert", mac, []byte{21, 3, 3, 0, 2, 2, 40}, false},
		{"warning only", mac, []byte{21, 3, 3, 0, 2, 1, 48}, false},
		{"garbage", mac, []byte{23, 3, 3, 0, 2, 2, 48}, false},
		{"closed", errors.New("EOF"), nil, false},
	} {
		if got := clientRejectedCert(c.err, c.tail); got != c.want {
			t.Errorf("%s: %v", c.name, got)
		}
	}
}
