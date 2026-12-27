package agent

import (
	"context"
	"encoding/json"
	"time"

	"github.com/Autumn-27/artex/internal/pqc"
	actool "github.com/Autumn-27/norma/tool"
)

// pqcProbe performs read-only TLS handshakes against one in-scope endpoint to
// assess post-quantum readiness (hybrid ML-KEM support, classical fallback,
// certificate algorithms and harvest-now-decrypt-later exposure). It uses the
// same target-gate + sandbox egress dialer as RawHTTP/RaceHTTP and sends no HTTP
// application data.
func (t *ToolSet) pqcProbe() actool.CoreTool {
	return t.writeExpTool("pqc_probe",
		"Read-only post-quantum TLS readiness probe for one in-scope endpoint (TLS handshakes only, no HTTP data sent). Reports TLS 1.2/1.3 classical support, TLS 1.3 hybrid ML-KEM support (X25519MLKEM768 / SecP256r1MLKEM768 / SecP384r1MLKEM1024), negotiated curve/cipher, certificate public-key/signature algorithms, an overall grade (pqc_ready | hybrid_kem_only | classical_only | unreachable) and findings such as downgrade/classical fallback and harvest-now-decrypt-later exposure. Go through the task target gate and egress policy; stay within authorized scope.",
		obj(map[string]any{
			"host":       str("target host name or IP (in task scope)"),
			"port":       intp("TCP port (default 443)"),
			"sni":        str("optional TLS SNI override (defaults to host)"),
			"timeout_ms": intp("handshake timeout in milliseconds (default 5000, max 15000)"),
		}, "host"),
		func(ctx context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Host      string `json:"host"`
				Port      int    `json:"port"`
				SNI       string `json:"sni"`
				TimeoutMS int    `json:"timeout_ms"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			if a.Port == 0 {
				a.Port = 443
			}
			if err := pqc.ValidateTarget(a.Host, a.Port); err != nil {
				return actool.Errorf("pqc_probe: " + err.Error()), nil
			}
			timeout := time.Duration(a.TimeoutMS) * time.Millisecond
			if timeout <= 0 {
				timeout = 5 * time.Second
			}
			if timeout > 15*time.Second {
				timeout = 15 * time.Second
			}
			res := pqc.Probe(ctx, a.Host, a.Port, a.SNI, pqc.DialContext(wirePolicyDial(ctx, "pqc_probe")), timeout)
			return jsonResult(res)
		})
}
