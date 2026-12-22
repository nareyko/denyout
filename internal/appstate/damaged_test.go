package appstate

import (
	"os"
	"testing"
)

func saveForDamage(t *testing.T) []byte {
	t.Helper()
	t.Setenv("HOME", t.TempDir())
	t.Setenv("XDG_CONFIG_HOME", "")
	st := DefaultState()
	st.SetupDone, st.ProtectionOn, st.FailPolicy = true, true, "closed"
	st.AlwaysAllowHosts = []string{"example.com"}
	if err := SaveState(st); err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(appStatePath())
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestDamagedStateUsesLastCopy(t *testing.T) {
	good := saveForDamage(t)
	for name, bad := range map[string][]byte{"truncated": good[:len(good)/2], "empty": {}} {
		t.Run(name, func(t *testing.T) {
			if err := os.WriteFile(appStatePath(), bad, 0o600); err != nil {
				t.Fatal(err)
			}
			st, err := LoadStateChecked()
			if err == nil {
				t.Fatal("damage not reported")
			}
			if !st.ProtectionOn || !st.SetupDone || st.FailPolicy != "closed" || len(st.AlwaysAllowHosts) != 1 {
				t.Fatalf("settings lost: %+v", st)
			}
			if err := SaveState(st); err != nil {
				t.Fatal(err)
			}
			if kept, err := os.ReadFile(DamagedPath()); err != nil || string(kept) != string(bad) {
				t.Fatalf("damaged file not kept: %q %v", kept, err)
			}
			if _, err := LoadStateChecked(); err != nil {
				t.Fatalf("still damaged after a save: %v", err)
			}
		})
	}
}

func TestDamagedStateWithoutCopyIsReported(t *testing.T) {
	good := saveForDamage(t)
	_ = os.Remove(backupPath(appStatePath()))
	_ = os.WriteFile(appStatePath(), good[:20], 0o600)
	st, err := LoadStateChecked()
	if err == nil || st.SetupDone {
		t.Fatalf("want defaults and an error, got %v %+v", err, st)
	}
}

func TestWrongValueKeepsOtherSettings(t *testing.T) {
	saveForDamage(t)
	_ = os.WriteFile(appStatePath(), []byte(`{"schema_version":2,"decision_timeout_sec":"soon","protection_on":true}`), 0o600)
	st, err := LoadStateChecked()
	if err == nil || !st.ProtectionOn {
		t.Fatalf("err=%v protection_on=%v", err, st.ProtectionOn)
	}
}

func TestMissingStateIsAFreshStart(t *testing.T) {
	saveForDamage(t)
	_ = os.Remove(appStatePath()) // removed on purpose: do not bring the copy back
	if st, err := LoadStateChecked(); err != nil || st.SetupDone {
		t.Fatalf("err=%v setup_done=%v", err, st.SetupDone)
	}
}

func TestCopyDoesNotKeepAnOldToken(t *testing.T) {
	saveForDamage(t)
	st := LoadState()
	st.AccountToken = "secret-token"
	_ = SaveState(st)
	st.AccountToken = ""
	_ = SaveState(st)
	b, err := os.ReadFile(backupPath(appStatePath()))
	if err != nil || len(b) == 0 {
		t.Fatal(err)
	}
	if got, _ := parseState(b); got.AccountToken != "" {
		t.Fatal("token left in the copy")
	}
}
