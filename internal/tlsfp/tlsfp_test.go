package tlsfp

import (
	"crypto/tls"
	"crypto/x509"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
)

func TestProfileFromEnv(t *testing.T) {
	for _, name := range []string{"chrome", "firefox", "safari", "edge", "randomized"} {
		t.Setenv("ARTEX_TLS_PROFILE", name)
		p, ok := Current()
		if !ok || p.Name != name || len(p.CipherIDs) == 0 || len(p.Curves) == 0 || len(p.ALPN) == 0 {
			t.Errorf("%s: %+v ok=%v", name, p, ok)
		}
	}
	for _, name := range []string{"", "native", "off", "none"} {
		t.Setenv("ARTEX_TLS_PROFILE", name)
		if _, ok := Current(); ok {
			t.Errorf("%q enabled", name)
		}
	}
	t.Setenv("ARTEX_TLS_PROFILE", "unknown")
	if _, ok := Current(); ok {
		t.Error("unknown profile enabled")
	}
}

func TestApplyTransportOffAndProfiled(t *testing.T) {
	t.Setenv("ARTEX_TLS_PROFILE", "off")
	tr := &http.Transport{}
	if got := ApplyTransport(tr); got != tr {
		t.Fatal("off profile cloned/replaced the transport")
	}
	t.Setenv("ARTEX_TLS_PROFILE", "chrome")
	prof, ok := Current()
	if !ok {
		t.Fatal("chrome profile unavailable")
	}
	// Proxied transport: crypto/tls settings only, no DialTLSContext replacement.
	proxyURL, _ := url.Parse("http://203.0.113.10:3128")
	ptr := &http.Transport{Proxy: http.ProxyURL(proxyURL)}
	got := ApplyTransport(ptr)
	if got == ptr || got.DialTLSContext != nil {
		t.Fatalf("proxy transport: same=%v dialTLS=%v", got == ptr, got.DialTLSContext != nil)
	}
	cfg := got.TLSClientConfig
	if cfg == nil || len(cfg.CipherSuites) == 0 || len(cfg.NextProtos) == 0 || cfg.MinVersion != tls.VersionTLS12 {
		t.Fatalf("TLS config not profiled: %+v", cfg)
	}
	if cfg.CipherSuites[0] != prof.CipherIDs[0] || cfg.NextProtos[0] != "h2" {
		t.Fatalf("TLS config differs from profile: %+v", cfg)
	}

	// Direct transport gets a uTLS DialTLSContext and completes a real handshake.
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	pool := x509.NewCertPool()
	pool.AddCert(srv.Certificate())
	dtr := &http.Transport{TLSClientConfig: &tls.Config{RootCAs: pool}}
	dgot := ApplyTransport(dtr)
	if dgot.DialTLSContext == nil {
		t.Fatal("direct transport has no uTLS DialTLSContext")
	}
	client := &http.Client{Transport: dgot}
	resp, err := client.Get(srv.URL)
	if err != nil {
		t.Fatalf("uTLS request failed: %v", err)
	}
	resp.Body.Close()
	if resp.StatusCode != 200 || resp.ProtoMajor != 1 {
		t.Fatalf("status=%d proto=%s", resp.StatusCode, resp.Proto)
	}
}
