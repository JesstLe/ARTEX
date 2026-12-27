package agent

import (
	"context"
	"encoding/json"

	"github.com/Autumn-27/artex/internal/jwtaudit"
	actool "github.com/Autumn-27/norma/tool"
)

// jwtAudit is an offline, read-only JWT/JWS audit tool for web/API engagements:
// decodes header/claims, flags alg=none, missing exp/iss/aud, jku/x5u/jwk
// header trust issues, kid path tricks, expired/not-yet-valid tokens and cracks
// weak HMAC secrets from a small dictionary. It sends no network request.
func (t *ToolSet) jwtAudit() actool.CoreTool {
	return t.writeExpTool("jwt_audit",
		"Offline, read-only JWT/JWS token audit (no network sent): decodes header and claims, checks exp/nbf/iat and standard claims, flags alg=none / unsigned tokens, jku/x5u/jwk/x5c header trust issues, path-like kid, expired or non-expiring tokens, and tries a small built-in dictionary of weak HMAC secrets (HS256/384/512). Pass a token copied from traffic, cookies, Authorization headers, local storage or responses; report what it proves as observed data, not a vulnerability by itself.",
		obj(map[string]any{
			"token": str("compact JWT/JWS token (optional leading 'Bearer ')"),
		}, "token"),
		func(_ context.Context, in json.RawMessage) (actool.Result, error) {
			var a struct {
				Token string `json:"token"`
			}
			if err := json.Unmarshal(in, &a); err != nil {
				return actool.Errorf("invalid input: " + err.Error()), nil
			}
			return jsonResult(jwtaudit.Audit(a.Token))
		})
}
