// Package tlsfp applies an opt-in TLS/ClientHello fingerprint profile
// (ARTEX_TLS_PROFILE) to ARTEX-owned HTTP transports.
//
// Profiles: native/off (default, no change), chrome, firefox, safari, edge,
// randomized. With a profile set:
//   - every HTTP transport gets a browser-like crypto/tls configuration
//     (TLS 1.2+1.3 bounds, cipher-suite and curve preferences, ALPN h2/http1.1);
//   - a direct (no-proxy) transport additionally performs the handshake through
//     uTLS with the matching ClientHello profile, so the ClientHello order and
//     extension set (JA3/JA3S-style fingerprint) no longer look like Go's.
//
// Proxy transports keep crypto/tls (Go's Transport cannot use uTLS inside a
// CONNECT tunnel without replacing its whole dial/proxy stack), but still carry
// the profile's cipher/curve/ALPN settings. HTTP/2 stays Go's standard client.
package tlsfp

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"net/http"
	"os"
	"strings"
	"time"

	utls "github.com/refraction-networking/utls"
)

// Profile is one TLS fingerprint profile.
type Profile struct {
	Name       string
	HelloID    utls.ClientHelloID
	CipherIDs  []uint16 // TLS 1.2 cipher suites, browser-like order
	Curves     []tls.CurveID
	MinVersion uint16
	MaxVersion uint16
	ALPN       []string
}

// ProfileFromEnv reads ARTEX_TLS_PROFILE. Unset, "off" or "native" disables
// the profile. Unknown names are treated as off by the caller (see Current).
func ProfileFromEnv() (Profile, bool) {
	name := strings.ToLower(strings.TrimSpace(os.Getenv("ARTEX_TLS_PROFILE")))
	switch name {
	case "", "off", "native", "none":
		return Profile{Name: "native"}, false
	case "chrome":
		return Profile{
			Name: "chrome", HelloID: utls.HelloChrome_Auto,
			CipherIDs: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
			},
			Curves:     []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
			ALPN: []string{"h2", "http/1.1"},
		}, true
	case "firefox":
		return Profile{
			Name: "firefox", HelloID: utls.HelloFirefox_Auto,
			CipherIDs: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			Curves:     []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384, tls.CurveP521},
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
			ALPN: []string{"h2", "http/1.1"},
		}, true
	case "safari":
		return Profile{
			Name: "safari", HelloID: utls.HelloSafari_Auto,
			CipherIDs: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
			Curves:     []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
			ALPN: []string{"h2", "http/1.1"},
		}, true
	case "edge":
		return Profile{
			Name: "edge", HelloID: utls.HelloEdge_Auto,
			CipherIDs: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384,
				tls.TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384,
			},
			Curves:     []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384},
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
			ALPN: []string{"h2", "http/1.1"},
		}, true
	case "randomized", "random":
		return Profile{
			Name: "randomized", HelloID: utls.HelloRandomizedALPN,
			CipherIDs: []uint16{
				tls.TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256,
				tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
			},
			Curves:     []tls.CurveID{tls.X25519, tls.CurveP256},
			MinVersion: tls.VersionTLS12, MaxVersion: tls.VersionTLS13,
			ALPN: []string{"h2", "http/1.1"},
		}, true
	}
	return Profile{Name: "native"}, false
}

// Current returns the active profile and whether it is enabled.
func Current() (Profile, bool) { return ProfileFromEnv() }

// ApplyTransport returns a transport carrying the active TLS profile. When the
// profile is disabled the same pointer is returned untouched.
//
// A direct transport (Proxy == nil) also gets a uTLS DialTLSContext; it dials
// through the transport's existing DialContext, so pinned/sandbox dialers stay
// in force. Because Go's Transport only enables HTTP/2 for *tls.Conn values, the
// uTLS path negotiates HTTP/1.1 via ALPN; proxied transports keep Go's HTTP/2
// with the browser-like TLS settings.
func ApplyTransport(tr *http.Transport) *http.Transport {
	if tr == nil {
		return nil
	}
	prof, ok := Current()
	if !ok {
		return tr
	}
	out := tr.Clone()
	cfg := out.TLSClientConfig
	if cfg == nil {
		cfg = &tls.Config{}
	} else {
		cfg = cfg.Clone()
	}
	if cfg.MinVersion == 0 || cfg.MinVersion < prof.MinVersion {
		cfg.MinVersion = prof.MinVersion
	}
	if cfg.MaxVersion == 0 || cfg.MaxVersion > prof.MaxVersion {
		cfg.MaxVersion = prof.MaxVersion
	}
	if len(cfg.CipherSuites) == 0 {
		cfg.CipherSuites = append([]uint16(nil), prof.CipherIDs...)
	}
	if len(cfg.CurvePreferences) == 0 {
		cfg.CurvePreferences = append([]tls.CurveID(nil), prof.Curves...)
	}
	if len(cfg.NextProtos) == 0 {
		cfg.NextProtos = append([]string(nil), prof.ALPN...)
	}
	out.TLSClientConfig = cfg
	out.ForceAttemptHTTP2 = true
	if out.Proxy == nil && out.DialTLSContext == nil && out.DialTLS == nil {
		dial := out.DialContext
		if dial == nil {
			d := &net.Dialer{Timeout: 30 * time.Second, KeepAlive: 30 * time.Second}
			dial = d.DialContext
		}
		directTLS := cfg
		out.DialTLSContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			raw, err := dial(ctx, network, addr)
			if err != nil {
				return nil, err
			}
			host, _, splitErr := net.SplitHostPort(addr)
			if splitErr != nil {
				_ = raw.Close()
				return nil, errors.New("tlsfp: invalid address " + addr)
			}
			sni := directTLS.ServerName
			if sni == "" {
				sni = host
			}
			ucfg := &utls.Config{
				ServerName:         sni,
				RootCAs:            directTLS.RootCAs,
				InsecureSkipVerify: directTLS.InsecureSkipVerify,
				MinVersion:         directTLS.MinVersion,
				MaxVersion:         directTLS.MaxVersion,
				// Go's Transport treats a custom DialTLS conn as opaque and speaks
				// HTTP/1.1 over it; negotiate exactly that so ALPN agrees.
				NextProtos: []string{"http/1.1"},
			}
			uconn := utls.UClient(raw, ucfg, prof.HelloID)
			if err := uconn.HandshakeContext(ctx); err != nil {
				_ = raw.Close()
				return nil, err
			}
			return uconn, nil
		}
	}
	return out
}

// DefaultTransport returns http.DefaultTransport wrapped with the active TLS
// profile, or http.DefaultTransport itself when the profile is off.
func DefaultTransport() http.RoundTripper {
	base, ok := http.DefaultTransport.(*http.Transport)
	if !ok {
		return http.DefaultTransport
	}
	if _, enabled := Current(); !enabled {
		return http.DefaultTransport
	}
	tr := base.Clone()
	// http.DefaultTransport.Proxy is always non-nil (ProxyFromEnvironment); when
	// no proxy environment is set, clear it so the direct path may use uTLS.
	if tr.Proxy != nil && os.Getenv("HTTP_PROXY") == "" && os.Getenv("HTTPS_PROXY") == "" &&
		os.Getenv("http_proxy") == "" && os.Getenv("https_proxy") == "" {
		tr.Proxy = nil
	}
	return ApplyTransport(tr)
}
