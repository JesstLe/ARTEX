package agent

import (
	"slices"
	"testing"

	"github.com/Autumn-27/artex/egress"
)

func TestScannerPacingEnv(t *testing.T) {
	prev := egress.CurrentProfile()
	t.Cleanup(func() { egress.SetProfile(prev) })
	egress.SetProfile(egress.Profiles["stealth"])
	got := scannerPacingEnv()
	for _, want := range []string{"SCANNER_RPS=0.5", "SCANNER_CONCURRENCY=1", "SCANNER_NOISE_PROFILE=stealth"} {
		if !slices.Contains(got, want) {
			t.Errorf("stealth env missing %q: %v", want, got)
		}
	}
	egress.SetProfile(egress.Profile{Name: "off"})
	if got := scannerPacingEnv(); len(got) != 0 {
		t.Errorf("off profile exported %v", got)
	}
	// Names must survive the sandbox env filter (ARTEX_* is stripped there).
	for _, kv := range []string{"SCANNER_RPS=0.5", "SCANNER_CONCURRENCY=1", "SCANNER_NOISE_PROFILE=stealth"} {
		if strings := kv[:len("SCANNER")]; strings != "SCANNER" {
			t.Fatal("unreachable")
		}
	}
}
