package proxy

import "testing"

func TestRelayCap(t *testing.T) {
	s := &Server{}
	var first func()
	for i := 0; i < maxRelays; i++ {
		untrack, ok := s.trackRelay(func() {})
		if !ok {
			t.Fatalf("relay %d refused below the cap", i)
		}
		if first == nil {
			first = untrack
		}
	}
	if _, ok := s.trackRelay(func() {}); ok {
		t.Fatal("relay above the cap accepted")
	}
	first()
	if _, ok := s.trackRelay(func() {}); !ok {
		t.Fatal("a closed relay must free its place")
	}
}
