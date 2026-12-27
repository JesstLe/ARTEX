// Package pqc probes a TLS endpoint's post-quantum readiness with read-only
// handshakes (no application data is sent). It checks whether the server accepts
// TLS 1.3 hybrid ML-KEM key exchange (X25519MLKEM768 / SecP256r1MLKEM768 /
// SecP384r1MLKEM1024), whether classical TLS 1.3/1.2 fallbacks remain, and what
// certificate public-key / signature algorithms the endpoint presents.
package pqc

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/asn1"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"time"
)

// DialContext dials a target; the caller wires it through the target gate and
// sandbox egress policy (agent.wirePolicyDial).
type DialContext func(ctx context.Context, network, addr string) (net.Conn, error)

// Result is the PQC readiness assessment of one TLS endpoint.
type Result struct {
	Host                   string   `json:"host"`
	Port                   int      `json:"port"`
	TLS12                  bool     `json:"tls12_supported"`
	TLS13Classical         bool     `json:"tls13_classical_supported"`
	PQHybrid               bool     `json:"pq_hybrid_supported"`
	PQCurve                string   `json:"pq_curve,omitempty"`
	NegotiatedVersion      string   `json:"negotiated_version,omitempty"`
	NegotiatedCurve        string   `json:"negotiated_curve,omitempty"`
	CipherSuite            string   `json:"cipher_suite,omitempty"`
	CertPublicKeyAlgorithm string   `json:"cert_public_key_algorithm,omitempty"`
	CertSignatureAlgorithm string   `json:"cert_signature_algorithm,omitempty"`
	CertIsPQ               bool     `json:"cert_is_pq"`
	Grade                  string   `json:"grade"` // pqc_ready | hybrid_kem_only | classical_only | unreachable
	Findings               []string `json:"findings,omitempty"`
	Error                  string   `json:"error,omitempty"`
}

var pqCurves = []tls.CurveID{tls.X25519MLKEM768, tls.SecP256r1MLKEM768, tls.SecP384r1MLKEM1024}
var classicalCurves = []tls.CurveID{tls.X25519, tls.CurveP256, tls.CurveP384}

// Probe runs the readiness handshakes against host:port.
func Probe(ctx context.Context, host string, port int, sni string, dial DialContext, timeout time.Duration) Result {
	if timeout <= 0 || timeout > 15*time.Second {
		timeout = 5 * time.Second
	}
	if strings.TrimSpace(sni) == "" {
		sni = host
	}
	res := Result{Host: host, Port: port}
	if dial == nil {
		var d net.Dialer
		dial = d.DialContext
	}
	base := func(min, max uint16, curves []tls.CurveID) *tls.Config {
		return &tls.Config{
			InsecureSkipVerify: true, // readiness handshake only; no data sent
			ServerName:         sni,
			MinVersion:         min,
			MaxVersion:         max,
			CurvePreferences:   curves,
			NextProtos:         []string{"http/1.1"},
		}
	}
	// Default profile first: detects what a normal client negotiates (Go 1.26
	// defaults include ML-KEM hybrids when the server supports them).
	if st, err := handshake(ctx, dial, host, port, base(tls.VersionTLS12, tls.VersionTLS13, nil), timeout); err == nil {
		res.NegotiatedVersion = versionName(st.Version)
		res.NegotiatedCurve = curveName(st.CurveID)
		res.CipherSuite = tls.CipherSuiteName(st.CipherSuite)
		if len(st.PeerCertificates) > 0 {
			res.CertPublicKeyAlgorithm, res.CertSignatureAlgorithm, res.CertIsPQ = certAlgorithms(st.PeerCertificates[0])
		}
	} else {
		res.Error = err.Error()
	}

	if _, err := handshake(ctx, dial, host, port, base(tls.VersionTLS12, tls.VersionTLS12, classicalCurves), timeout); err == nil {
		res.TLS12 = true
	}
	if _, err := handshake(ctx, dial, host, port, base(tls.VersionTLS13, tls.VersionTLS13, classicalCurves), timeout); err == nil {
		res.TLS13Classical = true
	}
	if st, err := handshake(ctx, dial, host, port, base(tls.VersionTLS13, tls.VersionTLS13, pqCurves), timeout); err == nil {
		res.PQHybrid = true
		res.PQCurve = curveName(st.CurveID)
		if len(st.PeerCertificates) > 0 && res.CertPublicKeyAlgorithm == "" {
			res.CertPublicKeyAlgorithm, res.CertSignatureAlgorithm, res.CertIsPQ = certAlgorithms(st.PeerCertificates[0])
		}
	}

	switch {
	case !res.TLS12 && !res.TLS13Classical && !res.PQHybrid:
		res.Grade = "unreachable"
		if res.Error == "" {
			res.Error = "no TLS handshake succeeded"
		}
	case res.PQHybrid && res.CertIsPQ:
		res.Grade = "pqc_ready"
	case res.PQHybrid:
		res.Grade = "hybrid_kem_only"
	default:
		res.Grade = "classical_only"
	}
	if res.TLS12 {
		res.Findings = append(res.Findings, "TLS 1.2 accepted: classical (non-PQ) key exchange remains available on the same endpoint")
	}
	if !res.PQHybrid {
		res.Findings = append(res.Findings, "TLS 1.3 hybrid ML-KEM key exchange not accepted: classical key exchange only (harvest-now-decrypt-later exposure)")
	} else if res.PQCurve != "" {
		res.Findings = append(res.Findings, "TLS 1.3 hybrid post-quantum key exchange accepted: "+res.PQCurve)
	}
	if res.CertPublicKeyAlgorithm != "" && !res.CertIsPQ {
		res.Findings = append(res.Findings, fmt.Sprintf("certificate authentication is classical (%s / %s); not ML-DSA/SLH-DSA", res.CertPublicKeyAlgorithm, res.CertSignatureAlgorithm))
	} else if res.CertIsPQ {
		res.Findings = append(res.Findings, "certificate public key is post-quantum: "+res.CertPublicKeyAlgorithm)
	}
	return res
}

func handshake(ctx context.Context, dial DialContext, host string, port int, cfg *tls.Config, timeout time.Duration) (tls.ConnectionState, error) {
	var st tls.ConnectionState
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	raw, err := dial(ctx, "tcp", net.JoinHostPort(host, strconv.Itoa(port)))
	if err != nil {
		return st, err
	}
	conn := tls.Client(raw, cfg)
	if err := conn.HandshakeContext(ctx); err != nil {
		_ = conn.Close()
		return st, err
	}
	st = conn.ConnectionState()
	_ = conn.Close()
	return st, nil
}

func versionName(v uint16) string {
	switch v {
	case tls.VersionTLS13:
		return "TLS 1.3"
	case tls.VersionTLS12:
		return "TLS 1.2"
	}
	return fmt.Sprintf("0x%04x", v)
}

func curveName(c tls.CurveID) string {
	switch c {
	case tls.X25519:
		return "X25519"
	case tls.CurveP256:
		return "P-256"
	case tls.CurveP384:
		return "P-384"
	case tls.CurveP521:
		return "P-521"
	case tls.X25519MLKEM768:
		return "X25519MLKEM768"
	case tls.SecP256r1MLKEM768:
		return "SecP256r1MLKEM768"
	case tls.SecP384r1MLKEM1024:
		return "SecP384r1MLKEM1024"
	}
	return fmt.Sprintf("curve-%d", c)
}

// certAlgorithms returns the leaf public-key and signature algorithms, plus
// whether the public key uses a known post-quantum OID (ML-DSA/SLH-DSA).
func certAlgorithms(cert *x509.Certificate) (pub, sig string, isPQ bool) {
	pub = cert.PublicKeyAlgorithm.String()
	sig = cert.SignatureAlgorithm.String()
	if cert.PublicKeyAlgorithm == x509.UnknownPublicKeyAlgorithm {
		if oid, ok := spkiOID(cert.RawSubjectPublicKeyInfo); ok {
			pub = "OID " + oid.String()
			isPQ = isPQOID(oid)
		}
	}
	if cert.SignatureAlgorithm == x509.UnknownSignatureAlgorithm {
		// Signature algorithm OID is carried in the certificate's signature
		// algorithm identifier; report a generic label if Go did not name it.
		sig = "unknown"
	}
	// Classic algorithms are not post-quantum; an unknown OID is only reported
	// as PQ when it matches ML-DSA/SLH-DSA.
	if cert.PublicKeyAlgorithm != x509.UnknownPublicKeyAlgorithm {
		isPQ = false
	}
	return pub, sig, isPQ
}

type spkiASN1 struct {
	Algorithm struct {
		Algorithm  asn1.ObjectIdentifier
		Parameters asn1.RawValue `asn1:"optional"`
	}
	PublicKey asn1.BitString
}

func spkiOID(raw []byte) (asn1.ObjectIdentifier, bool) {
	var s spkiASN1
	if _, err := asn1.Unmarshal(raw, &s); err != nil {
		return nil, false
	}
	if len(s.Algorithm.Algorithm) == 0 {
		return nil, false
	}
	return s.Algorithm.Algorithm, true
}

// isPQOID reports whether oid is in the NIST post-quantum signature OID arcs:
// id-ML-DSA (2.16.840.1.101.3.4.3.17..19) and id-SLH-DSA (2.16.840.1.101.3.4.3.20+).
func isPQOID(oid asn1.ObjectIdentifier) bool {
	prefix := asn1.ObjectIdentifier{2, 16, 840, 1, 101, 3, 4, 3}
	if len(oid) <= len(prefix) {
		return false
	}
	for i := range prefix {
		if oid[i] != prefix[i] {
			return false
		}
	}
	return oid[len(prefix)] >= 17
}

// ErrInvalidTarget is returned for bad host/port input.
var ErrInvalidTarget = errors.New("invalid target host or port")

// ValidateTarget checks host/port input for the agent tool.
func ValidateTarget(host string, port int) error {
	if strings.TrimSpace(host) == "" || port < 1 || port > 65535 || strings.ContainsAny(host, " \t\r\n/") {
		return ErrInvalidTarget
	}
	return nil
}
