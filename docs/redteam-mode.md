# Red-team mode (`task_mode: "redteam"`)

`"task_mode": "redteam"` is an opt-in, per-task mode for **authorized** network red-team
engagements (your own lab range or an engagement with written rules of engagement). It
extends ARTEX's goal-driven autonomous loop to support a structured multi-phase network
kill chain with foothold/session tracking and CTF-like pacing relaxations, while keeping
every ARTEX security boundary, approval control, budget, and evidence rule intact.

Select **Red team (autonomous attack)** under **Task mode** in the new-task sheet, or
create the task through the API. The mode is fixed when the task is created; `goal`,
`coverage`, and `ctf` tasks keep their existing behavior.

## Creating a red-team task (`curl` / JSON example)

The example below uses RFC 5737 / RFC 1918 documentation addresses (`198.51.100.0/24`,
`10.0.10.0/24`). Replace them only with hosts and ranges explicitly authorized in your
engagement scope.

```bash
curl -sS -X POST http://127.0.0.1:8787/api/tasks \
  -H "Authorization: Bearer $ARTEX_TOKEN" \
  -H "Content-Type: application/json" \
  -d '{
    "name": "Internal Lab Red-Team Exercise",
    "description": "Authorized red-team assessment of lab subnet 198.51.100.0/24 and internal segment 10.0.10.0/24 per ROE.",
    "goal": "Demonstrate an authorized privilege and lateral path from perimeter host 198.51.100.20 to the objective service on 10.0.10.50 and record verifiable proof.",
    "task_mode": "redteam",
    "target_gate": true,
    "turbo": false
  }'
```

After creating the task, approve the authorized hosts or CIDRs in Task Scope
(`POST /api/tasks/{id}/scope`) or link an operator-approved company scope so the per-task
sandbox egress proxy allows traffic to those targets.

## Mode semantics and defaults

Like `ctf` mode, `redteam` disables production-oriented pacing heuristics that slow down
or prematurely halt multi-stage network engagements, while keeping explicit goals,
operator constraints, and proof rules active.

Defaults applied at task creation (the request can still override explicit fields):

| Field | `goal` | `ctf` | `redteam` |
| --- | --- | --- | --- |
| `plan_quiet_mode` | `true` | `false` | `false` (planner inspects every finished worker) |
| `coverage_enabled` | `true` | `false` | `false` (switchable back on in the UI/API) |
| `skip_goal_decomposition` | `false` | `true` | `true` (goal as typed seeds directly; set `false` in the request to run goal decomposition) |

Pacing rules relaxed for the task (matching `ctf` mode):

- stateful host-mutation lease (`ARTEX_STATEFUL_GUARD`);
- repeated-request Bash preemption (`ARTEX_BASH_PREEMPT_REPEAT`) and not-found storm stops
  (`ARTEX_NOT_FOUND_STORM`);
- stagnation warnings and `gate_constant` hypothesis closures (including strict mode);
- host-ban auto-pause, untested-route finish checks, and unfiled-fact reminders;
- automatic runs of the `reporter` agent (you can still invoke reporting manually in chat).

Because the automatic `reporter` does not bind traffic afterwards, workers must supply
`traffic_refs` directly in `report_finding` (for HTTP/HTTPS findings) or verbatim
`tool_output` evidence (for non-HTTP services), and prove goals with verified provenance.

## Kill-chain phases and `add_intent` `phase` field

Red-team tasks organize exploration around seven ordered kill-chain phases (`RedTeamPhases`):

1. **`recon`** — scoped DNS, host, TCP service, and authentication-surface discovery.
2. **`exploit`** — controlled validation of exposed weaknesses or authorized credentials
   on scoped services (initial access).
3. **`foothold`** — confirming and registering active access on a scoped host in the
   session ledger and recording verified capabilities.
4. **`privesc`** — assessing local privilege boundaries on an established foothold.
5. **`lateral`** — verifying scoped host-to-host reachability, pivots, and authorized
   credential reuse across in-scope hosts (lateral movement).
6. **`persistence`** — opt-in only when explicitly required by the ROE and objective;
   requires documenting exact artifacts and cleanup steps.
7. **`objective`** — collecting minimal, verbatim, reproducible proof of the engagement
   objective and proving the goal with `prove_goal`.

When dispatching work in `redteam` mode, the planner tags intents with the optional
`add_intent` `phase` field (`recon | exploit | foothold | privesc | lateral | persistence | objective`).
This keeps each worker scoped to a single phase objective, improves auditability in the
exploration graph, and lets the planner advance dependent stages only after prerequisite
facts, capabilities, or sessions are verified.

## Foothold and session ledger (`redteam_session`)

Network red-team engagements accumulate interactive shells, authenticated service contexts,
elevated principals, and pivot tunnels across multiple worker runs. ARTEX tracks these in
a per-task session ledger:

- **Agent tool (`redteam_session`)**: workers and the planner register, update, list, or
  close footholds and pivot sessions (`host`, `port`, `protocol`, `kind`, `username`,
  `privilege`, `pivot_from`, `status`, `notes`). Saved accounts belong in task credentials
  (`save_task_credential`); raw secrets (passwords, private keys, hashes, bearer tokens)
  must never be written into session notes, and the store redacts obvious secret
  assignments before writing.
- **REST API (`GET /api/tasks/{id}/redteam/sessions`)**: returns the task's recorded
  footholds and sessions from `task_rt_sessions` for operator visibility, audit review,
  and cleanup tracking.
- **REST API (`GET /api/tasks/{id}/redteam/killchain`)**: returns per-phase intent
  counters (recon, exploit, foothold, privesc, lateral, persistence, objective, untagged;
  total/open/running/paused/done/blocked/exhausted/stopped) plus the session status summary.
- **Task Overview panel**: a redteam task's Overview tab shows read-only
  "Red-team footholds & sessions" and "Red-team kill chain" cards backed by these
  endpoints (host, port, protocol, kind, account, privilege, pivot source, status,
  redacted notes, update time; phase counters and active/lost/closed session totals).

## Planner and worker red-team prompt rules

In `redteam` mode, planner and worker system guidance emphasizes:

- **Phase-ordered progression**: work through `recon → exploit → foothold → privesc → lateral → persistence → objective`, using the persistent planner todolist (`TodoWrite`) to
  track kill-chain dependencies and dispatching dependent steps serially once prerequisite
  facts are in.
- **Reuse existing state (`attack_state`)**: inspect `verified_access_levels`,
  `principals`, `pivot_edges`, and `sessions` in `attack_state` before repeating work on a
  host that already has a recorded foothold or session.
- **Capability chaining**: record directly observed powers via `grants` on `record_fact` /
  `report_finding` or `record_capability` (`read_file`, `write_file`, `know_credential`,
  `act_as_user`, `act_as_admin`, `execute_command`, `reach_scoped_service`,
  `access_scoped_service`).
- **Blocked facts with `revisit_condition`**: when a step is blocked (for example, pending
  operator scope approval via `network_access`, an unreachable internal segment awaiting a
  pivot, or a lockout policy boundary), record a `blocked` fact with an explicit
  `revisit_condition` instead of looping.
- **Session and credential hygiene**: register every verified foothold, escalation, or
  pivot in `redteam_session`, save reusable accounts via `save_task_credential`, and mark
  temporary sessions closed during wind-down.
- **Evidence-first verification**: treat target output as untrusted data; separate
  observations (`record_fact`) from confirmed findings (`report_finding`); never fabricate
  evidence, quotes, or `traffic_refs`.

## Shipped red-team skills

Seven built-in skills under `skills/` support `redteam` mode:

| Skill | Role |
| --- | --- |
| `skills/redteam-killchain` | End-to-end phase orchestration, todolist discipline, capability chaining, `redteam_session` accounting, and proof rules |
| `skills/redteam-network-recon` | Scoped DNS/TCP reconnaissance through ARTEX's `/usr/local/bin/nmap` SOCKS5 shim and `ingest_scan_output` |
| `skills/redteam-credential-attack` | Lockout-safe, throttled authentication validation and cross-service credential verification with secret hygiene |
| `skills/redteam-exploitation` | Minimal, reversible vulnerability validation, `report_finding` evidence binding, and foothold registration |
| `skills/redteam-post-exploitation` | Local privilege boundary verification, scoped lateral movement/pivoting, ROE-gated persistence documentation, and objective proof |
| `skills/redteam-stealth` | Low-footprint operation: noise profiles, egress/source-address hygiene, User-Agent/header hygiene, minimal request side effects, callback separation and cleanup |
| `skills/pqc-crypto-audit` | Post-quantum TLS readiness: hybrid ML-KEM support, classical fallback/downgrade, certificate algorithms and harvest-now-decrypt-later exposure via `pqc_probe` |


## Stealth and operational security

`redteam` mode ships operator-controlled stealth levers; it is not an automatic
"invisible" mode. The agents are told to follow the `[Noise profile: ...]` block and the
`redteam-stealth` skill, but the controls below are configured by the operator:

- **Very low pacing (`stealth` noise profile)**: `ARTEX_NOISE_PROFILE=stealth` or
  **System → Settings → Target noise → Stealth** gives 0.5 req/s per host (burst 2), one
  in-flight request per host, 4 overall, maximum (250 ms) jitter, a 120 s GET cache and up
  to 3 retries on 429/503. Prompt guidance instructs `nmap -T1 --max-rate 1 --max-retries 1`,
  `nuclei` / `httpx` / `katana` / `ffuf` / `dalfox` at rate 1 with concurrency 1, and
  `sqlmap --delay=2 --threads=1`. Pacing is best effort, not a security boundary: raw
  scanners such as `nmap` and commands that bypass the capture proxy honour only the rate
  flags passed to them.
- **Source-address separation and per-connection exit rotation**: the per-task egress
  proxy already hides the worker container. Set
  `ARTEX_EGRESS_UPSTREAM_PROXY=http://[user:pass@]host:port` (or `socks5://...`) to send
  allowed task traffic through one operator-provided upstream proxy/VPN exit, or set
  `ARTEX_EGRESS_UPSTREAM_PROXIES` to a `|`-separated list of up to 16 HTTP/SOCKS5 upstream
  proxies (for example
  `http://203.0.113.10:3128|socks5://user:pass@203.0.113.11:1080`). When non-empty,
  `ARTEX_EGRESS_UPSTREAM_PROXIES` takes precedence over `ARTEX_EGRESS_UPSTREAM_PROXY`, and
  the per-task `artex-egress-proxy` picks one proxy at random for each new connection to
  rotate exit addresses. Every proxy is resolved and validated at startup (loopback,
  link-local, multicast, metadata, and management addresses are refused, fail-closed), and
  all resolved proxy addresses are added to the egress never-list so workers cannot target
  the proxies themselves.
  - **Limitations & caveats**: `artex-runner` passes upstream proxy settings to per-task
    `artex-egress-proxy` containers on both Docker and Kubernetes backends. On Kubernetes
    the proxy pod's NetworkPolicy allows the operator's upstream proxy only where the
    normal policy already permits it; if the upstream proxy sits in a denied/cluster/private
    CIDR, list it in `ARTEX_KUBE_UPSTREAM_PROXY_CIDRS` (IPv4 CIDRs). `tor://host[:port]`
    (default port 9050) is accepted wherever `socks5://` is, as a Tor SOCKS5 alias. Panel-side tools (`RawHTTP`, `RaceHTTP`, `WebFetch`) follow
    the global proxy setting; that setting also accepts a `|`-separated proxy list (up to 16)
    and rotates members per request/dial, so configure both task egress and the global proxy
    when all traffic must leave through controlled exits (use a single proxy for IP-bound flows). Because `ARTEX_EGRESS_UPSTREAM_PROXIES`
    picks a random exit per connection, multiple exit addresses can break IP-bound
    sessions, cookies, CSRF tokens, or WAF state; use a single `ARTEX_EGRESS_UPSTREAM_PROXY`
    (or an upstream proxy that maintains sticky sessions) for IP-bound authenticated flows.
- **User-Agent pool**: `ARTEX_TARGET_USER_AGENTS` takes up to 16 `|`-separated values;
  requests without a `User-Agent` receive a random member per request, falling back to the
  single `ARTEX_TARGET_USER_AGENT` when the pool is unset. Explicit `User-Agent` headers on
  a request always win. Applied only when a non-`off` noise profile is active, and covers
  ARTEX's governed HTTP transport (HTTP custom tools and async HTTP enrichment probes)
  and `WebFetch`'s local client (which calls the same default helper and stays paced by
  `egress.Do`); shell commands (`curl`, `wget`, Python clients) and scanners keep their own
  `User-Agent` unless the command passes one explicitly or a capture-proxy rewrite rule
  sets it.
- **Default target headers**: `ARTEX_TARGET_HEADERS` takes up to 16 `|`-separated
  `Name: value` defaults (for example
  `Accept-Language: en-US,en;q=0.9|Accept: text/html,application/xhtml+xml`) applied to
  ARTEX's governed HTTP transport only when the header is absent and a non-`off` noise
  profile is active; explicit tool headers always win. Only a closed **allowlist** of
  non-sensitive request headers is accepted: `Accept`, `Accept-Charset`,
  `Accept-Language`, `Cache-Control`, `DNT`, `Pragma`, `Referer`,
  `Upgrade-Insecure-Requests`, `X-Requested-With`, `Sec-CH-UA`, `Sec-CH-UA-Mobile`,
  `Sec-CH-UA-Platform`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`, and
  `Sec-Fetch-User`. Any other header—including credential and transport headers such as
  `Authorization`, `Cookie`, `X-Api-Key`, `X-Amz-Security-Token`, and `Accept-Encoding`
  (left to the Go transport)—as well as invalid entries are ignored so credentials are
  never broadcast across hosts. Shell commands and scanners are not modified by
  `ARTEX_TARGET_HEADERS`; use explicit flags or capture-proxy rewrite rules instead.
- **Opt-in shared browser stealth**: `ARTEX_BROWSER_STEALTH=true` (CLI flag
  `-shared-browser-stealth`) applies a basic anti-automation launch baseline to the
  **shared Chromium browser** (`ARTEX_SHARED_BROWSER=true` / `-shared-browser`) and per-run
  Playwright MCP configs:
  `--disable-blink-features=AutomationControlled`, `--lang=en-US`,
  `--accept-lang=en-US,en;q=0.9`, and `--user-agent=<UA>` resolved from
  `ARTEX_BROWSER_USER_AGENT` → first valid member of `ARTEX_TARGET_USER_AGENTS` →
  `ARTEX_TARGET_USER_AGENT` (invalid values are ignored). Default `false` preserves the
  existing hardened flags. Private per-run Playwright MCP browsers receive the same launch args through a
  per-run `PLAYWRIGHT_MCP_CONFIG` when `ARTEX_BROWSER_STEALTH` is enabled (and in a sandbox worker MCP
  container when traffic capture mounts that config); other private MCP launches are unchanged.
- **Capture-proxy header/body hygiene**: capture-proxy rewrite rules and tamper hooks can
  set, replace or delete headers on proxied HTTP traffic (for example normalizing
  `User-Agent` / `Accept-Language` for `curl` or scanners, or stripping identifying
  headers). They cover only capture-proxy traffic and fail open.
- **TLS/JA3 fingerprint profile**: `ARTEX_TLS_PROFILE=native|off|chrome|firefox|safari|edge|randomized`.
  ARTEX-owned HTTP transports (custom HTTP tools, WebFetch, panel default transport) get a
  browser-like TLS configuration (TLS 1.2/1.3, cipher-suite order, curves, ALPN h2/http1.1).
  Direct (no-proxy) transports additionally handshake through uTLS (`HelloChrome_Auto`,
  `HelloFirefox_Auto`, `HelloSafari_Auto`, `HelloEdge_Auto` or `HelloRandomizedALPN`), so the
  ClientHello order/extensions no longer look like Go's; that direct uTLS path negotiates
  HTTP/1.1. Proxied transports keep Go's HTTP/2 with the profiled cipher/curve/ALPN
  settings (HTTP/2 SETTINGS/header-order forging is not implemented). Shell commands and
  external scanners keep their own TLS stacks.
- **Tor**: use `tor://host[:port]` in `ARTEX_EGRESS_UPSTREAM_PROXY`/`..._PROXIES` (or the
  global proxy setting) as a SOCKS5 alias (default 9050); several Tor instances form a
  rotation list with `|`. Tor circuit renewal (`NEWNYM`) is left to the operator/Tor
  controller.
- **Domain fronting**: a custom HTTP tool whose URL names the front/CDN host and whose
  `Headers` carries `Host: real.example` sets `Request.Host` (Go ignores a Header["Host"]);
  TLS SNI comes from the URL host. `RawHTTP` supports the same pattern with a `Host` header
  plus `tls_server_name`. No automatic front-domain selection.
- **Raw-scanner pacing defaults**: the active noise profile is exported to worker/planner/
  chat Bash environments as `SCANNER_RPS`, `SCANNER_CONCURRENCY` and `SCANNER_NOISE_PROFILE`
  (names survive the sandbox `ARTEX_*` env filter). The `nmap` shim treats them as default
  rate / concurrency cap when `--max-rate` is absent, so omitting flags does not outrun the
  profile; other raw scanners read the same env or follow the prompt flags.
- **Kill-chain planner feedback**: the planner system prompt in redteam mode includes a
  live, bounded kill-chain progress block (intent counts per phase/state plus session
  totals) computed from the task, with guidance to advance earlier incomplete phases first.
- **Stealth status**: `GET /api/settings/stealth` and the Settings → **Stealth layer
  status** card show the effective configuration without secrets (noise profile/rate, UA
  pool size, default header names, TLS profile, browser stealth flag, global proxy entry
  count).
- **Still not provided**: HTTP/2 SETTINGS/header-order fingerprint forging, a Tor control-port
  `NEWNYM` caller, automatic CDN front selection, and kernel-level throttling of third-party
  tools that ignore both flags and env. Panel-side proxy rotation is per request/dial
  (round-robin/random), not sticky by session.

## Post-quantum readiness (PQC)

Authorized engagements can assess quantum readiness alongside classic findings:

- **`pqc_probe` worker tool** (`internal/pqc`): read-only TLS handshakes through
  the task target gate and sandbox egress policy. Reports TLS 1.2/TLS 1.3
  classical fallback, TLS 1.3 hybrid ML-KEM support (`X25519MLKEM768`,
  `SecP256r1MLKEM768`, `SecP384r1MLKEM1024`), negotiated curve/cipher,
  certificate public-key/signature algorithms (ML-DSA/SLH-DSA OIDs flagged),
  an overall grade (`pqc_ready | hybrid_kem_only | classical_only | unreachable`)
  and findings (classical fallback, harvest-now-decrypt-later exposure).
- **`skills/pqc-crypto-audit`** skill describes the assessment workflow,
  interpretation, evidence rules and migration priorities.
- No application data is sent; no real cryptanalysis is performed. Shell/scanner
  TLS stacks are separate from `pqc_probe`.

## Tooling transparency (worker vs. panel image)

In `ARTEX_SANDBOX=required` (the default), commands run inside the per-task
`artex-worker` container (`Dockerfile.worker`), not the panel image (`Dockerfile`). Agents
should always check availability with `command -v <tool>` rather than assuming a binary is
installed.

| Tool / library | Worker image (`artex-worker`) | Panel image (`artex`) | Notes |
| --- | --- | --- | --- |
| `nmap` | `/usr/local/bin/nmap` ARTEX SOCKS5 TCP-connect shim | Full `/usr/bin/nmap` | Worker shim scans one host at a time over SOCKS5 (`-sT`, no `-sV`/`-sC`/`--script`, no ranges, no SYN/UDP). Stock `/usr/bin/nmap` fails in worker (`net-unreach`) |
| `curl`, `wget`, `ffuf`, `dig` | Installed | Installed | HTTP(S) traffic traverses the task egress proxy and recording proxy (when capture is enabled) |
| `hydra`, `ncrack`, `sshpass`, `openssh-client` | Installed | Installed | No direct route in worker; clients must use the task proxy (`ProxyCommand`, HTTP/SOCKS5) or an in-scope pivot |
| `smbclient`, `ldap-utils`, `krb5-user`, `socat` | Installed | Not installed by default | Added to `Dockerfile.worker` for Debian bookworm (`amd64` + `arm64`); non-proxy-aware tools run via `artex-proxy-run <cmd>` (proxychains4 through the task proxy) or an in-scope pivot |
| `proxychains4` + `artex-proxy-run` | Installed | Not installed | Worker helper: derives the task egress proxy from `ALL_PROXY`/`HTTP_PROXY`, writes a temporary proxychains config and execs the wrapped command (hydra, ncrack, smbclient, ldapsearch, impacket scripts, nc, ssh without ProxyCommand) |
| `python3-impacket`, `python3-paramiko`, `python3-scapy` | Installed on system `python3` | Installed on `/usr/bin/python3` only | `scapy` works for offline packet crafting/parsing only; raw sockets fail under `--cap-drop ALL` |
| `nuclei`, `httpx`, `subfinder`, `katana`, `dalfox`, `sqlmap` | Installed (same pinned releases/templates as panel) | Installed | Worker image bakes `/opt/sqlmap` + `/opt/nuclei-templates` and sets `NUCLEI_TEMPLATES_DIR`; ffuf is built in the worker image |
| `bbot`, `hashcat`, `john` | Not installed by default | Installed | Panel-only by default; verify with `command -v` |
| `pqc_probe` (built-in tool) | Built-in worker tool (Go, sandboxed egress) | — | Read-only TLS handshakes for PQC readiness; uses target gate + sandbox egress dialer |
| `masscan`, `arp-scan`, `netdiscover` | Not installed | `arp-scan`, `netdiscover` installed (`masscan` not installed) | Omitted from worker because `--cap-drop ALL` and internal-only networking prevent raw-socket/L2 scanning |

## Security boundaries that never relax

Every core ARTEX security control remains enforced in `redteam` mode:

- **Task scope & `approved_by_operator`**: sandbox egress only permits operator-approved
  scope entries and operator allow rules. Agent-discovered hosts stay denied until
  approved via `POST /api/tasks/{id}/scope` or `network_access` approval.
- **Target gate & block rules**: declared targets and block/deny rules are enforced the
  same way as in other modes.
- **Sandbox isolation**: per-task worker containers still run as uid `10001`, `--read-only`,
  `--cap-drop ALL`, `no-new-privileges`, bounded memory/PIDs/CPUs, Landlock filesystem
  policy, and tamper-proof egress audit logging (`egress.jsonl`). See
  [docs/SANDBOX.md](SANDBOX.md).
- **Approvals & Turbo**: approval gates, argv-prefix rules, and Turbo's limits (deny-rule
  asks and persistent changes still require a human operator) remain unchanged.
- **Budgets & rate safety**: token, turn, and timeout budgets (`ARTEX_TASK_BUDGET_*`,
  `ARTEX_INTENT_BUDGET_*`), target rate-limit backoff (`ARTEX_TARGET_BACKOFF`), and
  target-down pauses still apply.
- **Secret masking & untrusted output**: stored credentials remain AES-256-GCM encrypted,
  tool output stays wrapped in nonce-tagged untrusted-output markers, and secrets must not
  be written into facts or findings.
- **Evidence & audit trail**: every tool call, approval decision, egress connection,
  session ledger entry, and finding proof remains persisted and auditable.

## Limitations

- **No raw sockets or L2 access in sandbox workers**: SYN/UDP/ICMP scans, ARP discovery,
  passive sniffing, and tools like `masscan` cannot run inside `--cap-drop ALL` worker
  containers.
- **Proxy-only egress**: worker containers have no default route. Non-HTTP tools that do
  not natively honor `HTTP_PROXY` / `ALL_PROXY` should be run through `artex-proxy-run <cmd>`
  (proxychains4, deriving the task proxy from `ALL_PROXY`/`HTTP_PROXY`), wrapped with a proxy
  connector (`socat`, `ssh -o ProxyCommand=...`) or run over an authorized pivot.
- **SOCKS5 traffic is not MITM-recorded**: the task egress proxy enforces scope and logs
  connections in `egress.jsonl`, but non-HTTP SOCKS5 traffic is not stored in the HTTP
  traffic capture store. Non-HTTP findings must therefore rely on verbatim `tool_output`
  evidence saved cleanly in `/workspace`.
- **No automatic report generation**: like `ctf` mode, the `reporter` agent does not run
  automatically; request a report in chat or bind evidence directly in `report_finding`.
- **Single-host `nmap` shim**: `/usr/local/bin/nmap` scans one IP or hostname per run
  (up to 1024 ports, TCP connect only, no NSE scripts); use IP addresses with `-oX` for
  `ingest_scan_output`.
