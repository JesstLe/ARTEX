// Package jwtaudit performs offline, read-only analysis of JWT/JWS tokens:
// header/payload decoding, standard-claim checks (exp/nbf/iat), dangerous
// header options (alg=none, jku/x5u, kid tricks) and weak-HMAC-secret detection
// against a small built-in dictionary. It never sends network requests.
package jwtaudit

import (
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"encoding/base64"
	"encoding/json"
	"hash"
	"strings"
	"time"
)

// Result is the offline audit result of one token.
type Result struct {
	Format      string         `json:"format"`
	Algorithm   string         `json:"algorithm,omitempty"`
	Type        string         `json:"type,omitempty"`
	KeyID       string         `json:"kid,omitempty"`
	Claims      map[string]any `json:"claims,omitempty"`
	Expired     bool           `json:"expired"`
	NotYetValid bool           `json:"not_yet_valid"`
	IssuedAt    string         `json:"issued_at,omitempty"`
	ExpiresAt   string         `json:"expires_at,omitempty"`
	WeakSecret  string         `json:"weak_secret,omitempty"`
	SignatureOK string         `json:"signature_check"` // none | weak-secret-found | unverified
	Findings    []string       `json:"findings,omitempty"`
}

var weakSecrets = []string{
	"secret", "password", "123456", "changeme", "jwtsecret", "your-256-bit-secret",
	"supersecret", "admin", "test", "qwerty", "letmein", "minisign", "mysecret",
	"secretkey", "jwt_secret", "jwt-secret", "private", "key", "1234567890",
	"default", "s3cr3t", "topsecret", "auth", "token", "access",
}

func b64url(seg string) ([]byte, error) {
	return base64.RawURLEncoding.DecodeString(strings.TrimRight(seg, "="))
}

// Audit decodes and analyses one compact JWS token. It never panics on
// malformed input; parse errors are reported in Findings with Format "invalid".
func Audit(token string) Result {
	res := Result{Format: "invalid", SignatureOK: "none"}
	token = strings.TrimSpace(token)
	if strings.HasPrefix(strings.ToLower(token), "bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		res.Findings = append(res.Findings, "not a compact JWS (expected 3 dot-separated parts)")
		return res
	}
	res.Format = "JWS"
	headerRaw, err := b64url(parts[0])
	if err != nil {
		res.Findings = append(res.Findings, "invalid base64url header")
		return res
	}
	var header map[string]any
	if err := json.Unmarshal(headerRaw, &header); err != nil {
		res.Findings = append(res.Findings, "invalid JSON header")
		return res
	}
	res.Algorithm = str(header["alg"])
	res.Type = str(header["typ"])
	res.KeyID = str(header["kid"])
	if res.Algorithm == "" {
		res.Findings = append(res.Findings, "missing alg header")
	} else if strings.EqualFold(res.Algorithm, "none") {
		res.Findings = append(res.Findings, "alg=none: token is unsigned and can be forged by any client")
	}
	for _, h := range []string{"jku", "x5u", "jwk", "x5c"} {
		if _, ok := header[h]; ok {
			res.Findings = append(res.Findings, "header "+h+" present: key-source trust can enable SSRF/key-injection attacks if the server fetches it")
		}
	}
	if res.KeyID != "" && (strings.Contains(res.KeyID, "..") || strings.ContainsAny(res.KeyID, "/\\")) {
		res.Findings = append(res.Findings, "kid contains path-like characters: possible path traversal / injection against key lookup")
	}
	payloadRaw, err := b64url(parts[1])
	if err != nil {
		res.Findings = append(res.Findings, "invalid base64url payload")
		return res
	}
	if err := json.Unmarshal(payloadRaw, &res.Claims); err != nil {
		res.Findings = append(res.Findings, "invalid JSON payload")
		return res
	}
	now := time.Now()
	if exp, ok := num(res.Claims["exp"]); ok {
		res.ExpiresAt = time.Unix(int64(exp), 0).UTC().Format(time.RFC3339)
		res.Expired = now.Unix() > int64(exp)
		if res.Expired {
			res.Findings = append(res.Findings, "token is expired (exp in the past)")
		} else if int64(exp)-now.Unix() > 365*24*3600 {
			res.Findings = append(res.Findings, "token lifetime exceeds one year")
		}
	} else {
		res.Findings = append(res.Findings, "missing exp claim (non-expiring token)")
	}
	if nbf, ok := num(res.Claims["nbf"]); ok && now.Unix() < int64(nbf) {
		res.NotYetValid = true
		res.Findings = append(res.Findings, "token is not yet valid (nbf in the future)")
	}
	if iat, ok := num(res.Claims["iat"]); ok {
		res.IssuedAt = time.Unix(int64(iat), 0).UTC().Format(time.RFC3339)
	} else {
		res.Findings = append(res.Findings, "missing iat claim")
	}
	if _, ok := res.Claims["iss"]; !ok {
		res.Findings = append(res.Findings, "missing iss claim")
	}
	if _, ok := res.Claims["aud"]; !ok {
		res.Findings = append(res.Findings, "missing aud claim")
	}
	res.SignatureOK = "unverified"
	if strings.EqualFold(res.Algorithm, "none") || res.Algorithm == "" {
		res.SignatureOK = "none"
		if parts[2] != "" && res.Algorithm == "" {
			res.Findings = append(res.Findings, "signature present but alg missing")
		}
		return res
	}
	if strings.HasPrefix(strings.ToUpper(res.Algorithm), "HS") {
		sig, err := b64url(parts[2])
		if err != nil || len(sig) == 0 {
			res.Findings = append(res.Findings, "empty or invalid HMAC signature")
			return res
		}
		var hfunc func() hash.Hash
		switch strings.ToUpper(res.Algorithm) {
		case "HS256":
			hfunc = sha256.New
		case "HS384":
			hfunc = sha512.New384
		case "HS512":
			hfunc = sha512.New
		}
		if hfunc != nil {
			signingInput := []byte(parts[0] + "." + parts[1])
			for _, cand := range weakSecrets {
				mac := hmac.New(hfunc, []byte(cand))
				mac.Write(signingInput)
				if hmac.Equal(mac.Sum(nil), sig) {
					res.WeakSecret = cand
					res.SignatureOK = "weak-secret-found"
					res.Findings = append(res.Findings, "HMAC signature cracked with a common weak secret")
					break
				}
			}
		}
	}
	return res
}

func str(v any) string {
	s, _ := v.(string)
	return s
}

func num(v any) (float64, bool) {
	switch n := v.(type) {
	case float64:
		return n, true
	case int64:
		return float64(n), true
	}
	return 0, false
}
