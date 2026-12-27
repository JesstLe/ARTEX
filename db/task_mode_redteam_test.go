package db

import (
	"errors"
	"testing"
)

func TestNormalizeTaskModeRedTeam(t *testing.T) {
	for _, in := range []string{"redteam", " RedTeam "} {
		mode, profile, classes, err := NormalizeTaskModeAndCoverage(in, "", nil)
		if err != nil || mode != TaskModeRedTeam || profile != "" || len(classes) != 0 {
			t.Fatalf("%q: mode %q profile %q classes %v err %v", in, mode, profile, classes, err)
		}
	}
	for _, existing := range []string{TaskModeGoal, TaskModeCoverage, TaskModeCTF} {
		if mode, _, _, err := NormalizeTaskModeAndCoverage(existing, "", nil); err != nil || mode != existing {
			t.Fatalf("existing mode %q: %q %v", existing, mode, err)
		}
	}
	if _, _, _, err := NormalizeTaskModeAndCoverage("attack", "", nil); !errors.Is(err, ErrTaskModeInvalid) {
		t.Fatalf("invalid mode: %v", err)
	}
}
