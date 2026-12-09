package hostguard

import (
	"os"
	"path/filepath"
	"testing"
)

// A CA path with a space ("/home/Jane Doe/...") must survive the JSON request form.
func TestParseRequestJSONApplyWithSpaceInCAPath(t *testing.T) {
	dir := filepath.Join(t.TempDir(), "Jane Doe")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	ca := writeCert(t, dir, true)
	owner := os.Getuid()
	line := `{"verb":"apply","port":18443,"ca":"` + ca + `","flags":["allow_quic"]}`
	r, err := ParseRequest(line, owner)
	if err != nil {
		t.Fatalf("JSON apply with a space in the path rejected: %v", err)
	}
	if r.CA != ca || !r.AllowQUIC {
		t.Fatalf("parsed %+v", r)
	}
}
