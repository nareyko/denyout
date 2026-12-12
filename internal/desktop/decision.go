package desktop

import (
	"fmt"
	"os/exec"
	"strings"
	"sync"
	"time"
)

// Decision actions returned by presenters / native dialogs.
const (
	DecisionKeep       = "keep"
	DecisionAllow      = "allow"
	DecisionLater      = "later"
	DecisionOpen       = "open"
	DecisionKeepTimed  = "keep_timed:"  // suffix duration e.g. keep_timed:1h
	DecisionAllowTimed = "allow_timed:" // suffix duration
	// decisionLaterTimeout is internal — mapped to DecisionLater with source=timeout.
	decisionLaterTimeout = "later_timeout"
)

// DecisionPrompt is one hard-block decision (compact dialog / in-app modal).
type DecisionPrompt struct {
	ID          string
	Host        string
	Reason      string
	Why         string
	URL         string
	Timeout     time.Duration
	Taught      bool
	Kind        string // ""|"hard" (default) or "ask" (My agents host Ask)
	ProfileName string
	ProfileID   string // wrap agent id; timed Allow is session-only (no PC TimedAllows)
	Batch       bool   // multi-host queue: one action applies to every site
	MultiAgent  bool   // batch spans more than one wrap profile — UI plural copy
	NoAllow     bool   // allowing would release nothing here (canary, deny list, address)
}

// Ask action strings (Kind == "ask").
const (
	AskOnce   = "once"
	AskAlways = "always"
	AskDeny   = "deny"
)

// DecisionPresenter shows a compact decision UI and returns an action string.
// nil -> native zenity/kdialog fallback.
type DecisionPresenter func(p DecisionPrompt) string

var (
	decisionPresMu sync.Mutex
	decisionPres   DecisionPresenter
)

// SetDecisionPresenter registers the in-app (Wails) decision UI. Pass nil to clear.
func SetDecisionPresenter(fn DecisionPresenter) {
	decisionPresMu.Lock()
	decisionPres = fn
	decisionPresMu.Unlock()
}

func getDecisionPresenter() DecisionPresenter {
	decisionPresMu.Lock()
	defer decisionPresMu.Unlock()
	return decisionPres
}

func decisionTimeout(a *App) time.Duration {
	a.mu.Lock()
	sec := a.state.DecisionTimeoutSec
	a.mu.Unlock()
	if sec <= 0 {
		return 15 * time.Second
	}
	return time.Duration(sec) * time.Second
}

func reaskInterval(a *App) time.Duration {
	a.mu.Lock()
	sec := a.state.ReaskIntervalSec
	a.mu.Unlock()
	if sec <= 0 {
		return time.Minute
	}
	return time.Duration(sec) * time.Second
}

var (
	promptThrottleMu sync.Mutex
	promptLastAt     = map[string]time.Time{}
	ignoreCount      = map[string]int{}
)

func shouldThrottlePrompt(key string, every time.Duration) bool {
	promptThrottleMu.Lock()
	defer promptThrottleMu.Unlock()
	last, ok := promptLastAt[key]
	if ok && time.Since(last) < every {
		return true
	}
	promptLastAt[key] = time.Now()
	return false
}

func notePromptIgnore(key string) int {
	promptThrottleMu.Lock()
	defer promptThrottleMu.Unlock()
	ignoreCount[key]++
	return ignoreCount[key]
}

func clearPromptIgnore(key string) {
	promptThrottleMu.Lock()
	delete(ignoreCount, key)
	promptThrottleMu.Unlock()
}

func (a *App) presentHardBlockDecision(p DecisionPrompt) string {
	if p.Timeout <= 0 {
		p.Timeout = decisionTimeout(a)
	}
	if p.ID == "" {
		p.ID = fmt.Sprintf("%d", time.Now().UnixNano())
	}
	LogBlock("hardblock_shown", map[string]any{
		"host": p.Host, "reason": p.Reason, "batch": p.Batch, "profile_id": p.ProfileID,
	})
	// Away or fullscreen quiet: do not steal focus; safe default = Decide later.
	if a != nil && (a.isAway() || a.isFullscreenQuiet()) {
		a.noteAwayUnread(p.Host, awayUnreadWaiting)
		key := postBlockKey(p.Host, p.Reason)
		notePromptIgnore(key)
		LogBlock("hardblock_answered", map[string]any{
			"host": p.Host, "reason": p.Reason, "action": DecisionLater, "source": "away_or_fullscreen",
		})
		return DecisionLater
	}
	var action string
	source := "ui"
	if fn := getDecisionPresenter(); fn != nil {
		action = fn(p)
	} else {
		action = nativeDecisionDialog(p)
	}
	if action == decisionLaterTimeout {
		source = "timeout"
		action = DecisionLater
	}
	LogBlock("hardblock_answered", map[string]any{
		"host": p.Host, "reason": p.Reason, "action": action, "source": source, "profile_id": p.ProfileID,
	})
	return action
}

func decisionBody(p DecisionPrompt) string {
	var b strings.Builder
	b.WriteString(p.Host)
	b.WriteByte('\n')
	b.WriteString(p.Why)
	if p.URL != "" {
		b.WriteByte('\n')
		b.WriteString(p.URL)
	}
	b.WriteString("\n\n")
	if p.NoAllow {
		b.WriteString("Allowing the site would not release this block. Keep blocked or Decide later.\n")
		return b.String()
	}
	if !p.Taught {
		b.WriteString("This is how DenyOut protects you. Choose Keep blocked, Allow this site (trust fully except canaries), or Decide later.\n")
	} else {
		b.WriteString("Keep blocked, Allow this site (trust fully), or Decide later.\n")
	}
	return b.String()
}

// PresentDecisionNative shows the compact OS decision dialog (exported for Wails fallback).
func PresentDecisionNative(p DecisionPrompt) string {
	return nativeDecisionDialog(p)
}

// nativeDecisionDialog is the compact OS dialog when the main window is not presenting.
func nativeDecisionDialog(p DecisionPrompt) string {
	title := "DenyOut blocked something"
	text := decisionBody(p)
	timeout := p.Timeout
	if timeout <= 0 {
		timeout = 15 * time.Second
	}

	wrapAgent := strings.TrimSpace(p.ProfileID) != ""
	done := make(chan string, 1)
	go func() {
		done <- nativeDecisionDialogSyncOpts(title, text, wrapAgent, p.NoAllow)
	}()
	select {
	case a := <-done:
		if a == "" {
			return DecisionLater
		}
		return a
	case <-time.After(timeout):
		return decisionLaterTimeout
	}
}

const osascriptDecision = `on run argv
set r to button returned of (display dialog (item 2 of argv) buttons {"Decide later","Allow this site","Keep blocked"} default button "Decide later" with title (item 3 of argv))
return r
end run`

func nativeDecisionDialogSyncOpts(title, text string, wrapAgent, noAllow bool) string {
	switch dialogGOOS {
	case "linux":
		if zenity, err := exec.LookPath("zenity"); err == nil {
			choices := []string{
				"Keep blocked",
				"Keep blocked for 15 minutes",
				"Keep blocked for 1 hour",
			}
			if !noAllow {
				choices = append(choices, "Allow this site")
				if !wrapAgent {
					choices = append(choices, "Allow for 15 minutes", "Allow for 1 hour")
				}
			}
			choices = append(choices, "Decide later", "Open DenyOut")
			args := []string{
				"--list",
				"--title=" + title,
				"--text=" + text,
				"--column=Choice",
				"--hide-header",
				"--width=480",
				"--height=320",
			}
			args = append(args, choices...)
			cmd := exec.Command(zenity, args...)
			out, err := cmd.Output()
			if err != nil {
				return DecisionLater
			}
			return mapDecisionLabel(strings.TrimSpace(string(out)))
		}
		if kdialog, err := exec.LookPath("kdialog"); err == nil {
			// menu returns selected tag
			args := []string{"--title", title, "--menu", text,
				"keep", "Keep blocked",
				"keep_15m", "Keep blocked for 15 minutes",
				"keep_1h", "Keep blocked for 1 hour",
			}
			if !noAllow {
				args = append(args, "allow", "Allow this site")
				if !wrapAgent {
					args = append(args,
						"allow_15m", "Allow for 15 minutes",
						"allow_1h", "Allow for 1 hour",
					)
				}
			}
			args = append(args, "later", "Decide later", "open", "Open DenyOut")
			cmd := exec.Command(kdialog, args...)
			out, err := cmd.Output()
			if err != nil {
				return DecisionLater
			}
			return mapDecisionTag(strings.TrimSpace(string(out)))
		}
	case "darwin":
		script := osascriptDecision
		if noAllow {
			script = strings.Replace(script, `"Allow this site",`, "", 1)
		}
		out, err := runOsascript(script, text, title)
		if err != nil {
			return DecisionLater
		}
		return mapDecisionLabel(strings.TrimSpace(string(out)))
	}
	// Last resort: Keep vs Allow (cancel = later)
	if noAllow {
		if nativeConfirm(title, text+"\n\nKeep it blocked?", "Keep blocked", "Decide later") {
			return DecisionKeep
		}
		return DecisionLater
	}
	if nativeConfirm(title, text+"\n\nAllow this site?", "Allow this site", "Keep blocked") {
		return DecisionAllow
	}
	return DecisionKeep
}

func mapDecisionLabel(s string) string {
	switch s {
	case "Keep blocked":
		return DecisionKeep
	case "Keep blocked for 15 minutes":
		return DecisionKeepTimed + "15m"
	case "Keep blocked for 1 hour":
		return DecisionKeepTimed + "1h"
	case "Allow this site":
		return DecisionAllow
	case "Allow for 15 minutes":
		return DecisionAllowTimed + "15m"
	case "Allow for 1 hour":
		return DecisionAllowTimed + "1h"
	case "Open DenyOut":
		return DecisionOpen
	case "Decide later", "":
		return DecisionLater
	default:
		return mapDecisionTag(s)
	}
}

func mapDecisionTag(s string) string {
	switch s {
	case "keep":
		return DecisionKeep
	case "keep_15m":
		return DecisionKeepTimed + "15m"
	case "keep_1h":
		return DecisionKeepTimed + "1h"
	case "allow":
		return DecisionAllow
	case "allow_15m":
		return DecisionAllowTimed + "15m"
	case "allow_1h":
		return DecisionAllowTimed + "1h"
	case "open":
		return DecisionOpen
	default:
		return DecisionLater
	}
}

func parseTimedSuffix(action, prefix string) (time.Duration, bool) {
	if !strings.HasPrefix(action, prefix) {
		return 0, false
	}
	switch strings.TrimPrefix(action, prefix) {
	case "15m":
		return 15 * time.Minute, true
	case "1h":
		return time.Hour, true
	case "tomorrow":
		// Until local tomorrow 00:00 - approximate 24h for v1.
		return 24 * time.Hour, true
	default:
		return 0, false
	}
}
