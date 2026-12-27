package egress

import (
	"net/http"
	"net/http/httptest"
	"slices"
	"testing"
)

func clearTargetEnv(t *testing.T) {
	t.Helper()
	t.Setenv("ARTEX_TARGET_USER_AGENT", "")
	t.Setenv("ARTEX_TARGET_USER_AGENTS", "")
	t.Setenv("ARTEX_TARGET_HEADERS", "")
}

func TestStealthProfileExists(t *testing.T) {
	clearTargetEnv(t)
	p, ok := ProfileByName("Stealth")
	if !ok || p.Name != "stealth" || p.RPS != 0.5 || p.MaxPerHost != 1 || p.Jitter != 1.0 {
		t.Fatalf("ProfileByName(Stealth): name=%q rps=%g maxPerHost=%d jitter=%g ok=%v", p.Name, p.RPS, p.MaxPerHost, p.Jitter, ok)
	}
	if Profiles["stealth"].RPS <= 0 {
		t.Fatal("stealth profile has no rate")
	}
}

func TestTargetUserAgentPool(t *testing.T) {
	clearTargetEnv(t)
	t.Setenv("ARTEX_TARGET_USER_AGENTS", "Mozilla/5.0 (X11; Linux) A|Mozilla/5.0 (Windows NT 10.0) B| |dup|dup")
	pool := targetUserAgentPool()
	want := []string{"Mozilla/5.0 (X11; Linux) A", "Mozilla/5.0 (Windows NT 10.0) B", "dup"}
	if !slices.Equal(pool, want) {
		t.Fatalf("pool = %q, want %q", pool, want)
	}
	p, ok := ProfileByName("quiet")
	if !ok || len(p.UserAgents) != len(want) || p.UserAgent != "" {
		t.Fatalf("profile with pool: name=%q pool=%d ua=%q ok=%v", p.Name, len(p.UserAgents), p.UserAgent, ok)
	}
}

// A request without a User-Agent gets a random member of the pool; an explicit
// one is left alone.
func TestUserAgentPoolAppliedPerRequest(t *testing.T) {
	p := Profile{Name: "qa", RPS: 1000, Burst: 100, MaxPerHost: 4, MaxGlobal: 100, UserAgents: []string{"ua-a", "ua-b"}}
	rr := &recordRT{}
	tr := New(p).Transport("ua-pool-test", rr)
	seen := map[string]bool{}
	for range 40 {
		req := httptest.NewRequest(http.MethodGet, "http://a.example/", nil)
		resp, err := tr.RoundTrip(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		ua := rr.got.Header.Get("User-Agent")
		if ua != "ua-a" && ua != "ua-b" {
			t.Fatalf("UA = %q, want a pool member", ua)
		}
		seen[ua] = true
	}
	if !seen["ua-a"] || !seen["ua-b"] {
		t.Fatalf("pool was not sampled: %v", seen)
	}
	req := httptest.NewRequest(http.MethodGet, "http://a.example/", nil)
	req.Header.Set("User-Agent", "custom/1")
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := rr.got.Header.Get("User-Agent"); got != "custom/1" {
		t.Fatalf("explicit UA overwritten: %q", got)
	}
}

func TestTargetHeaderDefaults(t *testing.T) {
	clearTargetEnv(t)
	t.Setenv("ARTEX_TARGET_HEADERS", "Accept-Language: en-US,en;q=0.9|Accept: text/html|Host: evil.example|Cookie: a=b|X-Amz-Security-Token: secret|X-Custom: value|accept: text/plain|bad name: x|x: bad\nvalue")
	got := targetHeaderDefaults()
	if len(got) != 2 || got["accept-language"] != "en-US,en;q=0.9" || got["accept"] != "text/html" {
		t.Fatalf("headers = %+v", got)
	}
	p := Profile{Name: "qa", RPS: 1000, Burst: 100, MaxPerHost: 4, MaxGlobal: 100, Headers: got}
	rr := &recordRT{}
	tr := New(p).Transport("hdr-test", rr)
	req := httptest.NewRequest(http.MethodGet, "http://a.example/", nil)
	resp, err := tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if rr.got.Header.Get("Accept-Language") != "en-US,en;q=0.9" || rr.got.Header.Get("Accept") != "text/html" {
		t.Fatalf("defaults not applied: %v", rr.got.Header)
	}
	req = httptest.NewRequest(http.MethodGet, "http://a.example/", nil)
	req.Header.Set("Accept-Language", "fr-FR")
	resp, err = tr.RoundTrip(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if got := rr.got.Header.Get("Accept-Language"); got != "fr-FR" {
		t.Fatalf("explicit Accept-Language overwritten: %q", got)
	}
}

func TestProfileCloneIsolation(t *testing.T) {
	p := Profile{Name: "qa", RPS: 1000, Burst: 10, MaxPerHost: 1, MaxGlobal: 10,
		UserAgents: []string{"ua-original"}, Headers: map[string]string{"accept": "application/json"}}
	g := New(p)
	// Mutating the caller's slice/map after New must not touch the governor.
	p.UserAgents[0] = "ua-changed"
	p.Headers["accept"] = "text/html"
	got := g.Profile()
	if got.UserAgents[0] != "ua-original" || got.Headers["accept"] != "application/json" {
		t.Fatalf("governor shares caller storage: %+v", got)
	}
	// Mutating a returned copy must not touch the governor either.
	got.UserAgents[0] = "ua-via-copy"
	got.Headers["accept"] = "text/plain"
	again := g.Profile()
	if again.UserAgents[0] != "ua-original" || again.Headers["accept"] != "application/json" {
		t.Fatalf("returned profile shares governor storage: %+v", again)
	}
}
