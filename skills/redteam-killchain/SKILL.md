---
name: redteam-killchain
description: "Invoke this skill in task_mode=redteam to orchestrate an authorized end-to-end red-team assessment across kill-chain phases (recon, exploit, foothold, privesc, lateral, persistence, objective): phase ordering, planner todo discipline, capability chaining, blocked facts with revisit_condition, foothold/session ledger tracking, and evidence-backed goal proof."
---

# Red-team kill-chain orchestration

This skill coordinates an authorized red-team engagement in ARTEX `task_mode: "redteam"`.
It connects phase progression, capability tracking, foothold accounting, and evidence-first
verification while keeping every ARTEX safety boundary intact.

## Authorization and boundaries

- Operate strictly on hosts, domains, CIDRs, and objectives explicitly authorized in the
  task scope and rules of engagement (ROE). Never expand testing to unapproved systems.
- In sandbox mode (`ARTEX_SANDBOX=required`), new hosts discovered during testing require
  operator approval via task scope or `network_access` before worker egress is allowed.
- Keep credential testing throttled and bounded so accounts are not locked out; stop at
  the first sign of lockout or rate limiting.
- Avoid destructive actions, service disruption, or irreversible system changes unless the
  task objective and operator explicitly authorize them.
- Never write raw passwords, private keys, session tokens, or hashes into facts, findings,
  notes, or session summaries; record where the material was observed and keep secrets
  masked.
- All examples in notes and templates use documentation ranges (`192.0.2.0/24`,
  `198.51.100.0/24`, `203.0.113.0/24`, `10.0.0.0/8`, `192.168.0.0/16`).

## Kill-chain phase order

Track each planned step with its phase so the planner and workers maintain clear lineage
from discovery to objective proof:

1. **`recon`** — enumerate scoped hosts, reachable TCP services, DNS records, and exposed
   authentication or application surfaces (invoke `redteam-network-recon`).
2. **`exploit`** — validate exploitable weaknesses or authorized credential paths
   against scoped services for initial access (invoke `redteam-credential-attack` or
   `redteam-exploitation`).
3. **`foothold`** — confirm and register working access in the session ledger via
   `redteam_session` and record proven capabilities (`grants` / `record_capability`).
4. **`privesc`** — assess local privilege boundaries on an established foothold without
   disrupting host stability (invoke `redteam-post-exploitation`).
5. **`lateral`** — validate scoped host-to-host reachability and credential reuse
   using already-verified capabilities and footholds (`reach_scoped_service`,
   `access_scoped_service`).
6. **`persistence`** — only when explicitly part of the authorized ROE and task objective,
   verify or document persistence mechanisms and record exact cleanup details.
7. **`objective`** — demonstrate the target objective with verbatim, reproducible proof
   and settle the task via `prove_goal`.

## Planner and todo discipline

- Maintain the task's persistent planner todolist across rounds so multi-step paths do not
  restart from scratch after each worker finishes.
- Tag each `add_intent` call with its kill-chain `phase` and concrete asset IDs so workers
  stay focused on a single phase objective per intent.
- Dispatch dependent phases only after their prerequisites are supported by observed facts,
  verified capabilities, or active entries in `redteam_session`.
- When an approach cannot proceed yet (for example, pending operator scope approval via
  `network_access` or missing credentials for a scoped host), record a `blocked` fact with
  a concrete `revisit_condition` instead of retrying blindly.
- Revisit blocked items only when a new fact or operator action satisfies the recorded
  `revisit_condition`.

## Evidence and ledger rules

- **`record_fact`** — record verified observations, negative results, and blockers with
  `source=tool_output` (or `operator_input` for operator statements), `confidence=observed`,
  and verbatim `evidence` lines. Never use `source=target_response` to prove a goal.
- **`grants` and `record_capability`** — attach proven capabilities (`read_file`,
  `write_file`, `know_credential`, `act_as_user`, `act_as_admin`, `execute_command`,
  `reach_scoped_service`, `access_scoped_service`) to facts or findings only when directly
  observed working.
- **`redteam_session`** — register every established foothold, elevated context, or pivot
  session (`host`, `port`, `protocol`, `kind`, `username`, `privilege`, `pivot_from`,
  `status`, `notes`), updating status (`active` / `closed`) when context changes or closes.
  Save reusable accounts in `save_task_credential`, never in session notes.
- **`report_finding`** — file only reproducible, confirmed security findings with
  `traffic_refs` (for HTTP/HTTPS exchanges) or verbatim `tool_output` evidence (for
  non-HTTP protocols). In `redteam` mode the automatic reporter does not run, so bind
  evidence directly when reporting.

## Tooling availability (worker vs panel)

Verify a binary before running it with `command -v <tool>`. In `ARTEX_SANDBOX=required`,
commands run inside the per-task worker container (`artex-worker`), which has **no default
route**, runs as uid `10001` with `--cap-drop ALL` and a read-only rootfs, and sends all
egress through the task proxy (`HTTP_PROXY`/`HTTPS_PROXY` `:3128`, `ALL_PROXY` SOCKS5
`:1080`).

| Tool / capability | Worker image (`artex-worker`) | Panel image (`artex`) | Sandbox notes |
|---|---|---|---|
| `nmap` | `/usr/local/bin/nmap` ARTEX SOCKS5 TCP-connect shim (single host, no scripts, no ranges, no SYN/UDP) | Full `/usr/bin/nmap` | Stock `/usr/bin/nmap` fails in worker (`net-unreach`); always use PATH `nmap` |
| `curl`, `wget`, `ffuf`, `dig` | Installed | Installed | HTTP(S) goes through task proxy and recording proxy when capture is enabled |
| `hydra`, `ncrack`, `sshpass` | Installed | Installed | No direct route in worker; run via `artex-proxy-run <cmd>` (proxychains4 through the task proxy) |
| `smbclient`, `ldap-utils`, `krb5-user`, `socat`, `proxychains4` | Installed | Not installed by default (verify with `command -v`) | No direct route in worker: use `artex-proxy-run <cmd>` (proxychains4) or an in-scope pivot; raw sockets are unavailable |
| `python3-impacket`, `python3-paramiko`, `python3-scapy` | Installed for system `python3` | Installed for `/usr/bin/python3` only | `scapy` packet crafting works offline, but raw socket send/sniff fails without `CAP_NET_RAW` |
| `nuclei`, `httpx`, `subfinder`, `katana`, `dalfox`, `sqlmap` | Installed (pinned, same as panel) | Installed | `nuclei` templates at `/opt/nuclei-templates`; `bbot` remains panel-only (verify `command -v`) |
| `masscan`, `arp-scan`, `netdiscover` | Not installed (raw sockets blocked) | `arp-scan`, `netdiscover` installed (`masscan` not installed) | Raw-packet and L2 scanners cannot run inside `--cap-drop ALL` workers |

## Completion self-check

- [ ] Every tested host and service remained inside operator-approved task scope.
- [ ] All footholds, escalations, and pivots are reflected accurately in `redteam_session`.
- [ ] Every finding has verbatim `tool_output` or bound `traffic_refs` evidence.
- [ ] No raw credentials, private keys, or tokens appear in facts, notes, or reports.
- [ ] Open goals are settled via `prove_goal` with verified provenance, or remaining blockers
      are documented honestly with `revisit_condition`.
