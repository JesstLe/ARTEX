---
name: redteam-stealth
description: "Invoke this skill when a redteam task must stay low-footprint during an authorized engagement: pacing and noise profiles, egress and source-address hygiene, User-Agent/header hygiene, reducing request bursts and 404 storms, callback separation, and cleanup of footholds and uploaded artifacts."
---

# Red-team stealth and operational security

This skill covers keeping an authorized, scope-bounded red-team engagement quiet and
clean: low request rates, consistent but non-identifying HTTP metadata, a deliberate
egress path, minimal side effects, and cleanup of what the engagement created.

## Boundaries

- Stay inside the task scope and the engagement's rules of engagement. Stealth never
  widens scope: no out-of-scope targets, redirectors, or third-party systems unless the
  operator explicitly approved them.
- Do not spoof another person's identity, credentials, or authorization. User-Agent and
  accept headers are ordinary client metadata, not a claim of authority.
- Keep destructive actions off unless the goal requires them; clean up test artifacts
  and sessions you created when the ROE allows it, and document what was created.
- Approval gates, the target gate, the task egress proxy and the sandbox still apply.
  Never bypass the task proxy or the [Noise profile: ...] block to move faster.

## Controls and ownership

| Control / env var | Controlled by | Scope & real limits |
| --- | --- | --- |
| `ARTEX_NOISE_PROFILE=stealth` (or **System → Settings → Target noise**) | Operator | 0.5 req/s per host (burst 2), 1 in flight per host, 4 overall, jitter up to 250 ms, 120 s GET cache, up to 3 retries on 429/503. Paces ARTEX HTTP clients (`WebFetch`, HTTP custom tools, enrich) and capture-proxied `Bash` HTTP calls (rate + jitter only). Raw scanners (`nmap`) and unproxied commands honour only the flags the agent passes. |
| `ARTEX_EGRESS_UPSTREAM_PROXY` / `ARTEX_EGRESS_UPSTREAM_PROXIES` | Operator | Routes per-task `artex-egress-proxy` traffic through one HTTP/SOCKS5 upstream proxy or a `\|`-separated pool (≤16, takes precedence; random pick per new connection on Docker runner; all proxy IPs added to never-list). Kubernetes backend passes both to the egress-proxy pod (add `ARTEX_KUBE_UPSTREAM_PROXY_CIDRS` if the proxy sits in a denied CIDR); `tor://host[:port]` (default 9050) is accepted as a SOCKS5 alias. Panel tools (`RawHTTP`, `RaceHTTP`, `WebFetch`) follow the global proxy setting, which also accepts a `\|`-separated list (≤16) rotated per request/dial. Rotating exits can break IP-bound sessions. |
| `ARTEX_TARGET_USER_AGENTS` / `ARTEX_TARGET_USER_AGENT` | Operator | `\|`-separated UA pool (≤16, random per request; falls back to single UA). Applied only when a non-`off` noise profile is active on ARTEX's governed HTTP transport (HTTP custom tools, async HTTP enrich) and on `WebFetch` (local client). Explicit `User-Agent` wins. Shell commands and scanners are unaffected. |
| `ARTEX_TARGET_HEADERS` | Operator | `\|`-separated `Name: value` defaults (≤16) added when absent under a non-`off` noise profile on ARTEX's governed HTTP transport. Explicit headers win; only a closed allowlist of 16 non-sensitive headers (`Accept`, `Accept-Charset`, `Accept-Language`, `Cache-Control`, `DNT`, `Pragma`, `Referer`, `Upgrade-Insecure-Requests`, `X-Requested-With`, `Sec-CH-UA*`, `Sec-Fetch-*`) is accepted (all other headers including credentials and `Accept-Encoding` are ignored). Shell commands and scanners are unaffected. |
| `ARTEX_BROWSER_STEALTH=true` (`-shared-browser-stealth`) + `ARTEX_BROWSER_USER_AGENT` | Operator | Opt-in for **shared Chromium** (`ARTEX_SHARED_BROWSER=true`) and Playwright MCP per-run configs: adds `--disable-blink-features=AutomationControlled`, `--lang=en-US`, `--accept-lang=en-US,en;q=0.9`, and `--user-agent` (`ARTEX_BROWSER_USER_AGENT` → first valid `ARTEX_TARGET_USER_AGENTS` → `ARTEX_TARGET_USER_AGENT`). Private Playwright MCP browsers get the same launch args through a per-run `PLAYWRIGHT_MCP_CONFIG` when `ARTEX_BROWSER_STEALTH` is enabled on the panel (and in a sandbox worker MCP when capture mounts that config); other private MCP launches are unchanged. |
| Capture-proxy rewrite rules & tamper hooks | Operator | Set, replace or strip headers on capture-proxied HTTP traffic (including `curl` / scanners using the proxy). Fail open; cover capture-proxy traffic only. |
| Scanner rate flags, explicit `curl` headers, `redteam_session`, `record_capability`, `save_task_credential`, cleanup | Agent | Agent enforces low-and-slow flags from `[Noise profile: ...]`, passes explicit non-identifying headers when needed, tracks/reuses/closes sessions, stores accounts without leaking secrets, and preserves verbatim evidence. |

## Phase checklist

### 1. Know the configured noise profile

The prompt carries a `[Noise profile: <name> ...]` block when the operator enabled one.
Follow its scanner flags exactly (`stealth` emits `nmap -T1 --max-rate 1 --max-retries 1`,
`nuclei -rate-limit 1 -c 1`, `httpx -rl 1 -t 1`, `katana -rl 1 -c 1`,
`ffuf -rate 1 -t 1`, `dalfox scan --rate-limit 1 --workers 1`, and
`sqlmap --delay=2 --threads=1`). The operator selects `stealth` (0.5 req/s per host,
burst 2, 1 in flight per host, 4 overall, max 250 ms jitter) or `quiet` under
**System → Settings → Target noise** / `ARTEX_NOISE_PROFILE`. An agent cannot change the
global profile; report the requested profile when it matters.

- One host at a time, one scanner per host; do not run two scanners against the same host.
- On 429, 503 or a challenge page, stop and back off; never raise the rate to meet a deadline.
- Prefer read-only and passive checks; reuse sessions and already-known facts instead of
  repeating requests. Avoid wide 404 sweeps and repeated identical requests.

### 2. Egress and source address

- In sandbox mode the worker has no default route: all traffic goes through the task's
  egress proxy. Keep `HTTP_PROXY` / `HTTPS_PROXY` / `ALL_PROXY` intact; never try to bypass
  the proxy or reach targets directly. For binaries that do not honor those variables
  (hydra, ncrack, smbclient, ldapsearch, impacket scripts, nc, ssh without ProxyCommand)
  run them as `artex-proxy-run <command> [args...]` (proxychains4 through the task proxy).
- The operator controls task exit addresses with `ARTEX_EGRESS_UPSTREAM_PROXY` (single
  HTTP or SOCKS5 proxy) or `ARTEX_EGRESS_UPSTREAM_PROXIES` (`|`-separated list of up to 16
  HTTP/SOCKS5 proxies, random exit per new connection on the Docker runner backend). Panel
  tools (`RawHTTP`, `RaceHTTP`, `WebFetch`) follow the global proxy setting; if the operator
  configured several global proxies they rotate per request/dial. Ask the operator rather
  than assuming an upstream proxy is configured.
- **IP-bound session caution**: if `ARTEX_EGRESS_UPSTREAM_PROXIES` rotates exit addresses
  per connection, IP-bound sessions, cookies, CSRF tokens or WAF state may reset mid-flow.
  If you observe unexpected session invalidation across consecutive requests, flag it to
  the operator so they can switch to a single `ARTEX_EGRESS_UPSTREAM_PROXY` or sticky exit.
- Raw scanners and `Bash` tools need to be able to use the proxy; check whether a tool
  supports HTTP/SOCKS proxies (`command -v`, `--help`) before relying on it.

### 3. HTTP metadata hygiene

- When a non-`off` noise profile is active, ARTEX's governed HTTP transport (HTTP custom
  tools and async HTTP enrichment probes) applies `ARTEX_TARGET_USER_AGENTS` (`|`-separated
  pool, up to 16 entries, random per request; falls back to `ARTEX_TARGET_USER_AGENT`) when
  `User-Agent` is absent, and `ARTEX_TARGET_HEADERS` (`|`-separated `Name: value` defaults,
  up to 16 headers from a closed allowlist of non-sensitive headers: `Accept`,
  `Accept-Charset`, `Accept-Language`, `Cache-Control`, `DNT`, `Pragma`, `Referer`,
  `Upgrade-Insecure-Requests`, `X-Requested-With`, `Sec-CH-UA`, `Sec-CH-UA-Mobile`,
  `Sec-CH-UA-Platform`, `Sec-Fetch-Dest`, `Sec-Fetch-Mode`, `Sec-Fetch-Site`,
  `Sec-Fetch-User`; any other header including credentials such as `Authorization`,
  `Cookie`, `X-Api-Key`, `X-Amz-Security-Token`, and `Accept-Encoding` is ignored) when
  those headers are absent. Explicit headers on a tool call always win.
- `WebFetch` is rate/jitter/concurrency-paced by the noise profile and its local client
  applies `ARTEX_TARGET_USER_AGENTS` / `ARTEX_TARGET_HEADERS` (noise profile active);
  shell commands (`curl`, `wget`, Python `requests`, scanners) do **not** use those env vars.
  Pass explicit `-A` / `-H` flags when consistent browser-like metadata is required, or ask
  the operator to configure capture-proxy rewrite rules for the engagement's origins.
- Avoid introducing identifying headers (`X-Forwarded-For`, `Via`, debug headers, internal
  hostnames, personal tokens). The operator's rewrite rules/tamper hooks can strip or
  normalize headers on capture-proxy traffic.
- `task_user_agents` adds the stable `ARTEX-Assessment/...` label on purpose; enable it
  only when the program asks for attribution.

### 4. Footholds, callbacks and evidence

- Record footholds and pivots with `redteam_session` (host, port, protocol, kind, account,
  privilege, pivot source, status) and obtained accesses with `record_capability`; reuse
  them instead of opening parallel sessions.
- Keep callback/OOB infrastructure separated per engagement when the operator provides
  it; never put tokens, passwords, hashes or keys into `notes`, facts or summaries. Use
  `save_task_credential` for accounts.
- Evidence still wins over quiet: every fact/finding needs recorded `traffic_refs` (for
  HTTP/HTTPS) or verbatim `tool_output` tied to a recorded tool result (for non-HTTP
  services). Never fabricate evidence, quotes or `traffic_refs`, and never sacrifice proof
  for stealth.

### 5. Cleanup

- Close sessions you no longer need (`redteam_session` action `close`, `status: closed`)
  and report stale or lost footholds.
- When the ROE allows, remove temporary files, accounts or artifacts you created and note
  what was removed. Record persistence only when explicitly required by the ROE and
  objective, with exact artifacts and a cleanup step.

## What ARTEX does not do

- TLS/JA3 profile (`ARTEX_TLS_PROFILE=chrome|firefox|safari|edge|randomized`) affects
  ARTEX-owned HTTP transports; direct (no-proxy) transports use uTLS ClientHello profiles
  (HTTP/1.1 on that path), proxied transports carry browser-like TLS cipher/curve/ALPN
  settings with Go's HTTP/2. It does not forge HTTP/2 SETTINGS/header order, and shell
  commands/scanners keep their own TLS stack.
- Tor: use `tor://host[:port]` as a SOCKS5 alias (default 9050); circuit renewal
  (`NEWNYM`) is operator-side. Domain fronting: custom HTTP tool `Host` header (URL =
  front/CDN host, Host = real host) and RawHTTP `tls_server_name` + `Host`; no automatic
  front selection.
- Raw-scanner pacing: the panel exports `SCANNER_RPS` / `SCANNER_CONCURRENCY` to Bash;
  the `nmap` shim honors them by default. Other tools must read the env or follow the
  noise-profile flags themselves.
- Global proxy lists rotate per request/dial, not sticky by session; task egress proxy
  lists rotate per connection on both Docker and Kubernetes.
- Browser stealth (`ARTEX_BROWSER_STEALTH=true` / `-shared-browser-stealth`) sets basic
  launch flags (`AutomationControlled`, `en-US` locale, optional `--user-agent`) for the
  opt-in shared Chromium browser and for Playwright MCP configs written per run; it does
  not spoof TLS/canvas/WebGL fingerprints,
  or bypass human verification challenges.
- Pacing is best effort: raw scanners that ignore proxy/rate flags are limited only by the
  flags you pass; the `[Noise profile: ...]` block is the brake.

## Tool check (documentation examples)

```sh
command -v nmap nuclei httpx ffuf sqlmap hydra sshpass socat
# low-and-slow examples against RFC 5737 documentation addresses
nmap -T1 --max-rate 1 --max-retries 1 -oX scan.xml 192.0.2.10
curl -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36' \
  -H 'Accept-Language: en-US,en;q=0.9' \
  --max-time 20 https://198.51.100.20/login -o /dev/null
```

Only use the addresses and flags approved for the engagement.
