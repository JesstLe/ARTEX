package pqc

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"
	"time"
)

func probeURL(t *testing.T, raw string) Result {
	t.Helper()
	host, portStr, err := net.SplitHostPort(raw)
	if err != nil {
		t.Fatal(err)
	}
	port, err := strconv.Atoi(portStr)
	if err != nil {
		t.Fatal(err)
	}
	var d net.Dialer
	return Probe(context.Background(), host, port, "", d.DialContext, 3*time.Second)
}

func TestProbeHybridCapableServer(t *testing.T) {
	srv := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	defer srv.Close()
	res := probeURL(t, srv.Listener.Addr().String())
	if res.Error != "" {
		t.Fatalf("default handshake error: %s", res.Error)
	}
	if !res.PQHybrid || res.PQCurve == "" {
		t.Fatalf("PQ hybrid not detected: %+v", res)
	}
	if !res.TLS12 && !res.TLS13Classical {
		t.Fatalf("classical probes failed: %+v", res)
	}
	if res.CertIsPQ {
		t.Fatalf("ECDSA cert reported as PQ: %+v", res)
	}
	if res.Grade != "hybrid_kem_only" {
		t.Fatalf("grade = %q, want hybrid_kem_only (%+v)", res.Grade, res)
	}
}

func TestProbeClassicalOnlyServer(t *testing.T) {
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {}))
	srv.TLS = &tls.Config{
		MinVersion:       tls.VersionTLS12,
		MaxVersion:       tls.VersionTLS12,
		CurvePreferences: []tls.CurveID{tls.X25519, tls.CurveP256},
	}
	srv.StartTLS()
	defer srv.Close()
	res := probeURL(t, srv.Listener.Addr().String())
	if res.Error != "" {
		t.Fatalf("default handshake error: %s", res.Error)
	}
	if res.PQHybrid {
		t.Fatalf("classical-only server reported PQ hybrid: %+v", res)
	}
	if !res.TLS12 {
		t.Fatalf("TLS 1.2 not detected: %+v", res)
	}
	if res.Grade != "classical_only" {
		t.Fatalf("grade = %q, want classical_only (%+v)", res.Grade, res)
	}
}

func TestValidateTarget(t *testing.T) {
	if err := ValidateTarget("192.0.2.10", 443); err != nil {
		t.Errorf("valid target rejected: %v", err)
	}
	for _, bad := range []struct {
		host string
		port int
	}{{"", 443}, {"a b", 443}, {"192.0.2.10", 0}, {"192.0.2.10", 70000}} {
		if err := ValidateTarget(bad.host, bad.port); err == nil {
			t.Errorf("invalid target accepted: %+v", bad)
		}
	}
}
