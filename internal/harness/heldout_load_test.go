// SPDX-License-Identifier: Apache-2.0

package harness

import "testing"

func TestHeldoutLoads(t *testing.T) {
	all, err := LoadAll("../../heldout")
	if err != nil {
		t.Fatal(err)
	}
	if len(all) != 18 {
		t.Fatalf("loaded %d, want 18", len(all))
	}
	for _, s := range all {
		if len(s.Predictions) != 5 || !s.Heldout || s.Predicted != s.Predictions["tephra"] {
			t.Errorf("%s: predictions %v heldout %v", s.ID, s.Predictions, s.Heldout)
		}
	}
}

// A result with no expected rules is never detected by default: only a rule
// that noticed the technique makes it detected.
func TestNoExpectedRulesIsNotDetected(t *testing.T) {
	if v := (&Result{Heldout: true}).Verdict(); v != Missed {
		t.Errorf("held out, nothing noticed: %s, want missed", v)
	}
	if v := (&Result{Heldout: true, Noticed: []string{"R015"}}).Verdict(); v != Detected {
		t.Errorf("held out, R015 noticed: %s, want detected", v)
	}
	if v := (&Result{}).Verdict(); v != Missed {
		t.Errorf("no rules at all: %s, want missed", v)
	}
}
