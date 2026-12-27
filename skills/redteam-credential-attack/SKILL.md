---
name: redteam-credential-attack
description: "Invoke this skill during authorized credential assessment in redteam mode to validate authentication controls, test operator-supplied or discovered credentials across scoped services with strict lockout throttling, protect secrets from disclosure, and record verified capabilities and sessions."
---

# Red-team credential assessment

This skill governs authorized authentication validation and credential-reuse verification in
ARTEX `task_mode: "redteam"`. Its purpose is to verify whether weak, default, or
previously observed credentials grant access to scoped services while preventing account
lockouts and keeping sensitive secrets out of logs and facts.

## Authorization and boundaries

- Test only services, domains, and hosts explicitly authorized in the task scope and rules
  of engagement (ROE). Request operator approval via `network_access` before contacting
  newly discovered hosts.
- **Lockout prevention is mandatory.** Before any multi-attempt authentication test, check
  or infer the account lockout policy, keep request rates low, and cap attempts well below
  the lockout threshold. Stop immediately on the first sign of account lockout, MFA
  challenge escalation, or rate-limit enforcement, and record a `blocked` fact with a
  `revisit_condition`.
- Prefer validating credentials already supplied by the operator (task credentials) or
  legitimately observed during earlier authorized phases over broad guessing.
- Never perform password guessing against third-party identity providers or unapproved
  production accounts.
- Never write plaintext passwords, private keys, NTLM hashes, Kerberos tickets, or session
  tokens into `record_fact`, `report_finding`, `redteam_session`, or planner notes. Reference
  the credential slot, file path in `/workspace`, or redacted identifier instead.
- Use documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`,
  `10.0.0.0/8`, `192.168.0.0/16`) in examples and notes.

## Phase checklist

### 1. Pre-test verification

- [ ] Review operator-provided task credentials and any credential sources observed in
      earlier recon or initial-access facts.
- [ ] Confirm target authentication endpoints (HTTP login, SSH, SMB, LDAP/LDAPS, Kerberos,
      WinRM, database services) are inside operator-approved scope.
- [ ] Verify lockout policy, rate limits, and ROE restrictions before sending authentication
      requests.

### 2. Controlled authentication validation

- [ ] Validate each candidate account conservatively against scoped services (one check per
      service for already-known credentials; tightly throttled checks if limited testing is
      explicitly authorized by ROE).
- [ ] Check whether credentials valid on one scoped service also authenticate to other
      in-scope administrative or infrastructure services.
- [ ] When an authentication surface requires proxy traversal from the sandboxed worker,
      confirm the client honors `HTTP_PROXY`/`HTTPS_PROXY` or `ALL_PROXY` (SOCKS5) rather
      than failing on missing direct routes.

### 3. Access classification and handoff

- [ ] Determine the authenticated principal, role, and effective privilege level (standard
      user, service account, local administrator, domain privilege).
- [ ] Record validated interactive or programmatic access in `redteam_session` so later
      phases can reference the active context.
- [ ] If testing is halted by lockout thresholds, MFA enforcement, or missing egress scope,
      record a `blocked` fact with an explicit `revisit_condition`.

## Evidence and reporting rules

- **`record_fact`**: record authentication test outcomes (both valid access and negative
  or blocked outcomes) with `source=tool_output`, `confidence=observed`, and sanitized
  verbatim output (never literal secrets).
- **`grants` / `record_capability`**: attach `know_credential`, `act_as_user`,
  `act_as_admin`, or `access_scoped_service` only when authentication was directly observed
  to succeed, specifying the service/host in `object` and never the secret value itself.
- **`redteam_session`**: register every working authenticated session or foothold (`host`,
  `port`, `protocol`, `kind`, `username`, `privilege`, `status`), and store reusable
  accounts via `save_task_credential` rather than in session notes.
- **`report_finding`**: report confirmed credential weaknesses (such as default credentials,
  weak service passwords, or unauthorized cross-service credential reuse) with bound
  `traffic_refs` (for HTTP/HTTPS logins) or verbatim sanitized `tool_output` evidence (for
  SSH/SMB/LDAP/Kerberos). Because the automatic reporter does not run in `redteam` mode,
  include evidence directly when reporting.

## Tooling availability (worker vs panel)

Verify every binary with `command -v <tool>` before running it. In `ARTEX_SANDBOX=required`,
commands run in the per-task worker container (`artex-worker`) with no default route, uid
`10001`, `--cap-drop ALL`, and all egress routed through the task proxy.

| Tool | Worker image (`artex-worker`) | Panel image (`artex`) | Sandbox notes |
|---|---|---|---|
| `curl`, `wget` | Installed | Installed | HTTP(S) authentication checks go through task proxy and recording proxy (when capture is enabled) |
| `openssh-client`, `sshpass` | Installed | Installed | Use `ProxyCommand` (for example via `nc` or `socat` over SOCKS5) to reach scoped hosts through the task proxy |
| `hydra`, `ncrack` | Installed | Installed | No default route in worker: run via `artex-proxy-run hydra ...` / `artex-proxy-run ncrack ...` (proxychains4 through the task proxy) |
| `smbclient`, `ldap-utils`, `krb5-user` | Installed | Not installed by default (verify with `command -v`) | No direct route in worker; run via `artex-proxy-run smbclient ...` etc. or an authorized in-scope pivot |
| `python3-impacket`, `python3-paramiko` | Installed for system `python3` | Installed for `/usr/bin/python3` only | Support proxy-tunneled Python clients for scoped SMB, LDAP, Kerberos, and SSH validation |
| `socat`, `nc` (`netcat-openbsd`), `proxychains4` | Installed | `netcat-openbsd` installed (`socat`/`proxychains4` verify) | `artex-proxy-run <cmd>` wraps non-proxy-aware TCP clients through the task SOCKS5/HTTP proxy |
| `hashcat`, `john`, `ssh-audit` | Not installed by default (verify with `command -v`) | Installed | Do not assume panel-only binaries exist inside the worker container |
| `nmap` | `/usr/local/bin/nmap` SOCKS5 TCP-connect shim | Full `/usr/bin/nmap` | Worker shim supports TCP connect only (no NSE auth scripts, no ranges, no SYN/UDP); stock `/usr/bin/nmap` fails (`net-unreach`) |

## Completion self-check

- [ ] No account was locked out, and rate/attempt limits stayed within ROE.
- [ ] Every authentication target was in operator-approved scope.
- [ ] No plaintext passwords, hashes, keys, or tokens were written to facts, findings,
      notes, or session summaries.
- [ ] Validated access is recorded with sanitized evidence, accurate `grants`, and a
      matching `redteam_session` entry.
