package desktop

import (
	"testing"
	"time"
)

func TestCertRejectionsNeedRepeats(t *testing.T) {
	var c certRejections
	now := time.Now()
	for i := range certRejectLimit - 1 {
		if c.add("h.example", now.Add(time.Duration(i)*time.Second)) || len(c.hosts()) != 0 {
			t.Fatal("told too early")
		}
	}
	if !c.add("h.example", now.Add(time.Minute)) || len(c.hosts()) != 1 {
		t.Fatal("not told")
	}
	if c.add("h.example", now.Add(2*time.Minute)) {
		t.Fatal("told twice")
	}
	for i := range certRejectLimit {
		if c.add("slow.example", now.Add(time.Duration(i)*certRejectWindow)) {
			t.Fatal("spread-out refusals are not a pattern")
		}
	}
	c.forget("h.example")
	if len(c.hosts()) != 0 {
		t.Fatal(c.hosts())
	}
}
