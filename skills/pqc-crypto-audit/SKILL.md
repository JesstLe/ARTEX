---
name: pqc-crypto-audit
description: "Invoke this skill when an authorized engagement needs a post-quantum cryptography (PQC) readiness and crypto-agility assessment of TLS endpoints: TLS 1.3 hybrid ML-KEM key exchange support, classical TLS 1.2/1.3 fallback and downgrade paths, certificate public-key/signature algorithms, harvest-now-decrypt-later exposure, and migration priorities."
---

# Post-quantum TLS readiness and crypto-agility audit

Use this skill to assess whether an in-scope TLS endpoint can resist a future
cryptographically relevant quantum computer, and where its classical fallback
leaves it open to **harvest-now-decrypt-later** collection today. It is a
read-only handshake assessment, not cryptanalysis: never claim a real quantum
break or copy private keys.

## Boundaries

- Only probe hosts/ports in the authorized task scope; use `network_access` / task
  scope for anything new, and keep the active noise profile's pacing.
- `pqc_probe` performs TLS handshakes only (no HTTP request is sent). Do not use it
  for denial-of-service, flooding or repeated loops; one probe per endpoint and port
  is normally enough.
- Stay within the rules of engagement: no destructive configuration changes, no
  payloads, no attempts to downgrade third-party clients.
- Treat returned findings as observed facts, not proof of compromise; report
  migration risk and exposure, not fabricated cryptanalytic breaks.

## Workflow

### 1. Inventory TLS endpoints

Collect in-scope `host:port` pairs from the asset graph, scan output and recorded
traffic (`list_assets`, `ingest_scan_output`, traffic views). Prioritize internet-
facing HTTPS, VPN, mail, API gateways and certificate endpoints.

### 2. Probe readiness with `pqc_probe`

```
pqc_probe(host="192.0.2.10", port=443, timeout_ms=5000)
```

The result reports:

| Field | Meaning |
| --- | --- |
| `tls12_supported` | TLS 1.2 handshake accepted (classical key exchange fallback) |
| `tls13_classical_supported` | TLS 1.3 accepted with classical curves only (X25519/P-256/P-384) |
| `pq_hybrid_supported` | TLS 1.3 accepted with only hybrid ML-KEM groups (`X25519MLKEM768`, `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`) |
| `pq_curve` | Negotiated hybrid group when supported |
| `negotiated_version` / `negotiated_curve` / `cipher_suite` | What a default client negotiates |
| `cert_public_key_algorithm` / `cert_signature_algorithm` / `cert_is_pq` | Leaf certificate algorithms; PQ OIDs (ML-DSA/SLH-DSA) are flagged |
| `grade` | `pqc_ready` (hybrid KEM + PQ certificate), `hybrid_kem_only`, `classical_only`, `unreachable` |
| `findings` | Concrete gaps such as TLS 1.2 classical fallback or non-PQ certificate |

### 3. Interpret and record

- **Classical-only (`hybrid_kem_only` absent)** → data collected today is exposed
  to harvest-now-decrypt-later; record a fact with the probe evidence and prioritize
  PQC migration.
- **TLS 1.2 accepted** → classical fallback/downgrade surface remains; check
  whether policy requires TLS 1.3-only or hybrid groups.
- **Hybrid KEM but classical certificate** (`hybrid_kem_only`) → key exchange is
  hybrid-ready, authentication still relies on RSA/ECDSA/Ed25519 and needs ML-DSA
  or SLH-DSA certificates/chain support.
- **Certificate algorithms** → deterministic/classical RSA, ECDSA and Ed25519 are
  not post-quantum; only flagged ML-DSA/SLH-DSA OIDs are reported as PQ. Treat
  unknown OIDs as needing validation with the operator.
- **Unreachable** → nothing proven; record a blocked fact with the error and a
  `revisit_condition` instead of claiming the endpoint is classical.

Record findings through `record_fact` / `report_finding` with the probe output as
verbatim evidence (`tool_output`), and link the asset ids of the endpoint.

### 4. Recommend migration priorities

- Enable TLS 1.3 hybrid ML-KEM groups (X25519MLKEM768, and NIST curves if required)
  while keeping a documented classical fallback only where interoperability demands it.
- Plan CA and leaf certificate migration to ML-DSA (or SLH-DSA where appropriate)
  and hybrid certificate chains.
- Inventory long-lived secrets and data whose confidentiality must survive
  post-quantum attacks; prioritize HNDL-sensitive traffic.
- Re-test after changes; compare the new `pqc_probe` result with the recorded
  baseline.

## Tool notes

- `pqc_probe` runs Go's crypto/tls against the endpoint through the task target
  gate and sandbox egress policy (same dialer path as RawHTTP/RaceHTTP).
- Go 1.26 on this build supports hybrid ML-KEM groups; certificate parsing reports
  classical algorithms and PQ OIDs when the endpoint presents them.
- Shell tools (`openssl s_client`, scanners) may have their own TLS stack; verify
  `command -v` before relying on them and prefer `pqc_probe` for consistency.
