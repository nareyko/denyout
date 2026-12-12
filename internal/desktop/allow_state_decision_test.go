package desktop

import "testing"

// A block queued before the site was allowed must not ask about it again.
func TestQueuedDecisionSkipsHostAllowedMeanwhile(t *testing.T) {
	isolateAllowState(t)
	var asked []string
	SetDecisionPresenter(func(p DecisionPrompt) string {
		asked = append(asked, p.Host)
		return DecisionLater
	})
	t.Cleanup(func() { SetDecisionPresenter(nil) })
	a := testAppPresence()
	a.state.AlwaysAllowHosts = []string{"allowed.example"}

	a.runDecisionBatch([]queuedDecision{{Host: "allowed.example", Reason: "secret_in_body"}}, true)
	if len(asked) != 0 {
		t.Fatalf("asked about an allowed site: %v", asked)
	}
	a.runDecisionBatch([]queuedDecision{
		{Host: "allowed.example", Reason: "secret_in_body"},
		{Host: "blocked.example", Reason: "secret_in_body"},
		// Allowing does not release a canary, so it is still reported.
	}, true)
	a.runDecisionBatch([]queuedDecision{{Host: "allowed.example", Reason: "canary_detected"}}, true)
	if len(asked) != 2 || asked[0] != "blocked.example" || asked[1] != "allowed.example" {
		t.Fatalf("asked: %v", asked)
	}
}
