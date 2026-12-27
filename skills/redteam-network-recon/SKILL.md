---
name: redteam-network-recon
description: "Invoke this skill during the recon phase of an authorized red-team engagement to inventory scoped hosts, open TCP services, DNS records, and network service banners through ARTEX's sandboxed worker egress proxy and record structured assets and facts."
---

# Red-team network reconnaissance

This skill covers authorized host, DNS, and TCP service discovery in ARTEX `redteam` mode.
Its goal is to build an accurate, scope-compliant inventory of reachable services that
informs later kill-chain phases without producing false negatives from sandbox networking.

## Authorization and boundaries

- Scan only IP addresses, CIDRs, and hostnames explicitly approved in the task scope.
- Never scan out-of-scope ranges, management networks, loopback, or cloud metadata
  endpoints (the task egress proxy denies them and logs every attempt).
- If reconnaissance uncovers a new internal host or subdomain relevant to the objective,
  record it as an observed fact and request operator approval through `network_access`
  before probing it.
- Keep scan rates respectful of the target environment; follow any operator constraints
  or noise profile settings.
- Use documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `10.0.0.0/8`, `192.168.0.0/16`) in examples and templates.

## Worker sandbox networking facts

In `ARTEX_SANDBOX=required` mode, the worker container has **no default route**, drops all
Linux capabilities (`--cap-drop ALL`), and routes allowed TCP egress through the per-task
proxy (`artex-egress-<id>`):

- `/usr/local/bin/nmap` is ARTEX's SOCKS5 TCP-connect shim (`cmd/artex-nmap`). It supports
  single IP or hostname targets and flags `-sT -Pn -n -6 -p -oN -oX --open --reason -v -d
  -T --max-rate --max-retries --unprivileged` (capped at 1024 connections per run, 16 in
  flight, 10 s per connection, 5 min total).
- The shim refuses raw SYN (`-sS`), UDP (`-sU`), OS detection (`-O`), `-A`, version probes
  (`-sV`), NSE scripts (`-sC`, `--script`), and CIDR/range targets.
- Stock `/usr/bin/nmap` ignores `ALL_PROXY` and has no route, so it reports every port as
  `filtered (net-unreach)`. Never treat stock `/usr/bin/nmap` output as evidence that a
  port is closed or filtered.
- A shim result of `open` confirms the proxy completed a TCP handshake; `inconclusive`
  means the port may be closed, filtered, unreachable, or denied by egress policy.
- For `ingest_scan_output`, scan IP addresses with `-oX` (hostname scans omit resolved IPs
  in XML output because the proxy resolves names).

## Phase checklist

### 1. Scope and DNS inventory

- [ ] Confirm operator-approved scope entries before initiating probes.
- [ ] Query DNS records (`A`, `AAAA`, `SRV`, `TXT`, `CNAME`) for scoped domains using `dig`
      (for example, Active Directory SRV records such as `_ldap._tcp.dc._msdcs.<domain>`).
- [ ] Record discovered in-scope hosts and hostnames via `insert_assets` and `record_fact`.

### 2. Scoped TCP port discovery

- [ ] Verify `command -v nmap` resolves to `/usr/local/bin/nmap` in the worker.
- [ ] Scan one approved target IP at a time with targeted port lists (for example web, SSH,
      SMB, LDAP/LDAPS, Kerberos, RDP, WinRM, database, and management ports) and save XML
      output (`-oX`) for `ingest_scan_output`.
- [ ] Record `inconclusive` results honestly; check whether a host needs `network_access`
      approval before assuming a service is absent.

### 3. Service and banner identification

- [ ] For HTTP/HTTPS ports, use `curl` (proxied automatically via `HTTP_PROXY`/`HTTPS_PROXY`
      and captured by the recording proxy when enabled) to identify status codes, headers,
      virtual hosts, and authentication schemes.
- [ ] For non-HTTP TCP ports (SSH, SMB, LDAP, databases, custom daemons), inspect protocol
      banners or metadata through proxy-aware tools (`python3` with `PySocks`/SOCKS5,
      `socat`, `ssh`, or `openssl` via proxy) rather than raw direct sockets.
- [ ] Separate third-party or indirect hints from directly observed service responses.

### 4. Handoff to next phase

- [ ] Summarize confirmed hosts, open ports, protocols, and authentication surfaces in
      `record_fact` with `source=tool_output` and `confidence=observed`.
- [ ] If a scoped segment or host is unreachable from the worker proxy, record a `blocked`
      fact with a clear `revisit_condition` (such as an approved scope entry or a pivot
      foothold in the target subnet).

## Evidence and reporting rules

- Ingest XML port scans with `ingest_scan_output` so assets are deduplicated in the asset
  graph.
- Quote exact scan lines, DNS answers, or HTTP headers verbatim in `record_fact`
  (`source=tool_output`, `confidence=observed`).
- Recon observations alone are facts, not vulnerabilities. Only call `report_finding` if
  recon reveals a directly reproducible security flaw with proven impact (bound to
  `traffic_refs` for HTTP or verbatim `tool_output` for non-HTTP services).
- Record any newly discovered reachability or surface capabilities with `grants` (such as
  `reach_scoped_service`) only after directly verifying connectivity.

## Tooling availability (worker vs panel)

Verify availability with `command -v <tool>` before use.

| Tool | Worker image (`artex-worker`) | Panel image (`artex`) | Notes |
|---|---|---|---|
| `nmap` | `/usr/local/bin/nmap` SOCKS5 TCP-connect shim | Full `/usr/bin/nmap` | Worker shim: single host, TCP connect only, no `-sV`/`-sC`/`--script`/ranges/UDP |
| `dig` (`dnsutils`) | Installed | Installed | Works for DNS inventory where resolver is configured |
| `curl`, `wget` | Installed | Installed | Routed through task proxy and recording proxy (when capture is on) |
| `ffuf` | Installed (`/opt/wordlists`) | Installed (`/opt/wordlists`) | Web content discovery through HTTP proxy |
| `socat`, `nc` (`netcat-openbsd`), `proxychains4` | Installed | `netcat-openbsd` installed (`socat`/`proxychains4` verify) | `artex-proxy-run <cmd>` sends non-proxy-aware tools through the task SOCKS5/HTTP proxy |
| `python3`, `python3-requests`, `python3-impacket`, `python3-paramiko` | Installed | `python3` has requests; `impacket`/`paramiko` under `/usr/bin/python3` | Useful for protocol-aware banner checks over SOCKS5 |
| `httpx`, `subfinder`, `katana`, `nuclei` | Installed (pinned, same as panel) | Installed | Verify with `command -v`; nuclei templates baked at `/opt/nuclei-templates`; `bbot` remains panel-only |
| `masscan`, `arp-scan`, `fping`, `netdiscover` | Not installed | `arp-scan`, `fping`, `netdiscover` installed (`masscan` not installed) | Raw-socket/L2 tools cannot function in `--cap-drop ALL` workers |

## Completion self-check

- [ ] All scanned targets were in operator-approved scope.
- [ ] Scan XML outputs were loaded via `ingest_scan_output` without relying on stock
      `/usr/bin/nmap` `net-unreach` results.
- [ ] Unreachable hosts or pending scope approvals are recorded as `blocked` facts with
      `revisit_condition`.
- [ ] Discovered services and authentication surfaces are documented cleanly for the next
      kill-chain phase.
