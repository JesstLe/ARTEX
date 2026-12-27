package agent

import (
	"strconv"
	"strings"

	"github.com/Autumn-27/artex/egress"
)

// scannerPacingEnv exposes the active noise profile to worker Bash commands
// using names that survive sandbox.FilterPanelEnv (ARTEX_* names are stripped
// as forbidden secrets). The nmap shim reads them as default rate/concurrency
// limits, so a raw scanner cannot outrun the configured noise profile just by
// omitting --max-rate. Non-numeric or off profiles add nothing.
func scannerPacingEnv() []string {
	p := egress.CurrentProfile()
	if p.RPS <= 0 {
		return nil
	}
	rps := strconv.FormatFloat(p.RPS, 'f', -1, 64)
	out := []string{"SCANNER_RPS=" + rps}
	if p.MaxPerHost > 0 {
		out = append(out, "SCANNER_CONCURRENCY="+strconv.Itoa(p.MaxPerHost))
	}
	if name := strings.TrimSpace(p.Name); name != "" && name != "off" {
		out = append(out, "SCANNER_NOISE_PROFILE="+name)
	}
	return out
}
