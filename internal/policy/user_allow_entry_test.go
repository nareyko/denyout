package policy

import "testing"

func TestUserAllowEntryIgnoresPresetAndProfileRules(t *testing.T) {
	e := &Engine{Cfg: &Config{Allow: []Rule{
		{Host: "preset.example"},
		{Host: "list.example", Reason: "profile"},
		{Host: "*.user.example", Reason: "user_always"},
		{Host: "once.example", Reason: "user_once"},
	}}}
	for host, want := range map[string]string{
		"preset.example": "", "list.example": "",
		"a.user.example": "*.user.example", "user.example": "", "once.example": "once.example",
	} {
		if got, ok := e.UserAllowEntry(host); got != want || ok != (want != "") {
			t.Errorf("%s: got %q %v, want %q", host, got, ok, want)
		}
	}
}
