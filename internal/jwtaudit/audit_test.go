package jwtaudit

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"
)

func enc(v any) string {
	b, _ := json.Marshal(v)
	return base64.RawURLEncoding.EncodeToString(b)
}

func hs256Token(secret string, claims map[string]any) string {
	h := enc(map[string]any{"alg": "HS256", "typ": "JWT"})
	p := enc(claims)
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(h + "." + p))
	return h + "." + p + "." + base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
}

func TestWeakSecretAndClaims(t *testing.T) {
	tok := hs256Token("secret", map[string]any{"sub": "alice", "exp": 4102444800, "iat": 1700000000})
	res := Audit("Bearer " + tok)
	if res.Format != "JWS" || res.Algorithm != "HS256" || res.WeakSecret != "secret" || res.SignatureOK != "weak-secret-found" {
		t.Fatalf("unexpected result: %+v", res)
	}
	if res.Expired || res.NotYetValid {
		t.Fatalf("time checks wrong: %+v", res)
	}
	joined := strings.Join(res.Findings, ";")
	if !strings.Contains(joined, "missing iss") || !strings.Contains(joined, "missing aud") {
		t.Fatalf("missing claim findings: %v", res.Findings)
	}
}

func TestAlgNoneAndJku(t *testing.T) {
	h := enc(map[string]any{"alg": "none", "jku": "https://evil.example/jwks.json", "kid": "../keys/1"})
	p := enc(map[string]any{"sub": "admin"})
	res := Audit(h + "." + p + ".")
	if res.SignatureOK != "none" || res.Algorithm != "none" {
		t.Fatalf("alg none wrong: %+v", res)
	}
	f := strings.Join(res.Findings, ";")
	for _, want := range []string{"alg=none", "jku present", "path-like", "missing exp"} {
		if !strings.Contains(f, want) {
			t.Errorf("findings missing %q: %v", want, res.Findings)
		}
	}
}

func TestMalformedAndExpired(t *testing.T) {
	if res := Audit("not-a-jwt"); res.Format != "invalid" || len(res.Findings) == 0 {
		t.Fatalf("malformed token: %+v", res)
	}
	tok := hs256Token("unknown-secret-value", map[string]any{"exp": 1, "iat": 1})
	res := Audit(tok)
	if !res.Expired || res.SignatureOK != "unverified" || res.WeakSecret != "" {
		t.Fatalf("expired/unknown secret: %+v", res)
	}
	f := strings.Join(res.Findings, ";")
	if !strings.Contains(f, "expired") || !strings.Contains(f, "missing exp") && false {
		t.Fatalf("expired finding missing: %v", res.Findings)
	}
}
