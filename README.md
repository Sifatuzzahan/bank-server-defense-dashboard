<div align="center">

<img src="assets/logo.png" alt="ATTO SHOHOJ logo" width="120" />

# Bank Server Defense Dashboard

**Who is attacking your bank server, how, and what do you block first — answered from the logs you already have.**

A professional, dark SOC-style defensive console for banks and financial institutions worldwide.
Import SSH, web, and firewall logs. Identify attacker IPs and attack types.
Contain incidents, generate copy-ready block commands, and export a report — in minutes, not hours.

[![License: Apache-2.0](https://img.shields.io/badge/License-Apache--2.0-blue.svg)](LICENSE)
[![Defensive Only](https://img.shields.io/badge/Use-Defensive%20Only-green.svg)](SECURITY.md)
[![Status](https://img.shields.io/badge/Status-v1.1.0%20draft-orange.svg)](CHANGELOG.md)

[Quick Start](#quick-start--demo-in-2-minutes) ·
[Detections](#what-it-detects) ·
[Log Formats](#supported-log-formats) ·
[Playbook](#response-playbook) ·
[Limitations](#honest-limitations--read-this-first) ·
[Roadmap](#roadmap-20262027)

</div>

---

> **Defensive only.** This project helps you protect systems you own or are authorised to protect.
> It has no offensive capability and must never be used for unauthorised access to any system.
> See [SECURITY.md](SECURITY.md).

> **Honest limit, up front:** The dashboard **does not connect live to your server**.
> You import logs into it, and the block commands it generates must be **run by your team
> on the server or firewall** to take effect. There is no live agent, no automatic blocking
> on a real server, and no guarantee of protection. That design is deliberate for a first
> pilot: visibility without giving an external tool a connection into a bank server.

---

## The problem

Banking infrastructure everywhere — from Dhaka to Dubai, Lagos to London, Jakarta to Johannesburg —
faces the same relentless background attack traffic:

- **SSH brute force and credential stuffing** against exposed management ports, trying
  `root`, `admin`, `deploy`, `postgres`, `oracle`, `backup`, `test` and hundreds more.
- **Web login attacks** — dozens of failed `POST /api/auth/login` attempts in minutes.
- **Web exploitation probing** — requests for `/.env`, `/.git/config`, `/backup.sql`,
  `/phpmyadmin/`, `/wp-login.php`, and path-traversal attempts such as `/../../etc/passwd`.
- **Port scanning** — one source touching SSH, Telnet, databases, RDP, Redis, Elasticsearch
  and more, mapping your attack surface before the real attack.
- **Possible account compromise** — the most dangerous pattern of all: many failures,
  then one success. Buried in a raw log file, that single `Accepted password` line is easy to miss.

When an attack is underway, the first questions are always the same:

1. *Which IP addresses are attacking us?*
2. *What type of attack is it, and which accounts are targeted?*
3. *Has anything actually succeeded?*
4. *What do we block, right now, and in what order?*

Answering those questions by grepping raw log files under pressure is slow and error-prone.
Small and mid-size banks, microfinance institutions, payment processors, and fintechs often
have the logs but not a full-time SOC or an expensive SIEM to make sense of them.
This dashboard closes that gap for the first, most urgent step: **triage and containment**.

## What it does

| Capability | What you get |
|---|---|
| **Log import** | Paste or upload SSH `auth.log`, nginx/Apache access logs, UFW firewall logs, JSON, or CSV |
| **Attacker identification** | Source IP, attack type, targeted account, attempt count, severity, and threat level per incident |
| **Incident console** | A dark SOC-style view of incidents you can triage, prioritise, and mark contained |
| **IP blocklist** | Add an attacker IP to the blocklist with a recorded reason; export the blocklist for your firewall team |
| **Response playbook** | Copy-ready block commands for UFW, iptables, fail2ban, Windows Firewall, and nginx, plus session-kill, account-lock, and credential-rotation checklists |
| **Server register** | Keep a register of the servers you protect, so incidents map to real assets |
| **Incident report** | Downloadable incident report for management, auditors, or regulators |
| **Demo data** | Clearly labelled demo data with safe TEST-NET addresses, so you can evaluate without touching real logs |

## What it detects

| Detection | Signal in the logs | Typical severity |
|---|---|---|
| **Possible Account Compromise** | Many failed logins from one IP, followed by a successful login (e.g. account `deploy`) | Critical |
| **SSH Brute Force / SSH Credential Stuffing** | ≥5 failed SSH attempts from one IP; ≥4 distinct usernames is labelled credential stuffing (e.g. `root`, `admin`, `deploy`) | High – Critical |
| **Web Brute Force / Credential Stuffing** | ≥10 `401`/`403` responses on a login endpoint such as `POST /api/auth/login`. Access logs carry no username, so the two cannot be distinguished from that log alone — hence the combined label | High – Critical |
| **Web Exploitation** | Probing for sensitive paths: `/.env`, `/.git/config`, `/backup.sql`, `/phpmyadmin/`, `/admin`, `/.env.bak`, `/wp-login.php`, `/../../etc/passwd` | Critical |
| **Port Scan** | One source blocked by the firewall across many destination ports | Medium |
| **Suspicious Login Activity** | 3–4 failed SSH logins then a success from the same IP. One typo + normal accepted logins creates **no** incident (threshold + known-admin allowlist) | Low |

Detection logic, thresholds, and tuning guidance are documented in
[docs/detection-rules.md](docs/detection-rules.md).

## How it works

```mermaid
flowchart LR
    A["Your server<br/>SSH · nginx/Apache · UFW"] -->|"You export / copy logs<br/>(no live connection)"| B["Log import<br/>paste or upload"]
    B --> C["Parsers<br/>auth.log · web · UFW · JSON · CSV"]
    C --> D["Detection engine<br/>brute force · stuffing ·<br/>exploitation · scan · compromise"]
    D --> E["SOC console<br/>incidents · severity ·<br/>targeted accounts"]
    E --> F["Containment<br/>IP blocklist + reason"]
    E --> G["Response playbook<br/>UFW · iptables · fail2ban ·<br/>Windows · nginx commands"]
    F --> H["Exports<br/>blocklist · incident report"]
    G -->|"Your team runs the command<br/>on server / firewall"| I["Block enforced<br/>on your infrastructure"]
    E --> J["Server register<br/>assets under protection"]
```

1. **Export** the relevant logs from a server you own or are authorised to protect.
2. **Import** them into the dashboard (paste or upload). Nothing connects back to your server.
3. **Triage** the incidents: attacker IP, attack type, targeted account, attempt count, severity.
4. **Contain**: add the IP to the blocklist with a reason and mark the incident contained.
5. **Enforce**: copy the generated command and run it on your server or firewall.
   *This manual step is what actually blocks the attacker.*
6. **Recover**: follow the playbook — kill sessions, lock accounts, rotate credentials.
7. **Report**: export the blocklist and download the incident report.


## Browser dashboard (added 31 December 2026)

`dashboard.py` is a browser-based dashboard that runs in your web browser
on top of the original open-source core. Run `python dashboard.py`, then
open http://127.0.0.1:8766/ in your browser and press **Load demo logs**,
or paste your own
SSH, nginx/Apache or UFW logs and press **Analyse logs**. Standard library
only, localhost only, no live server connection.

## Quick start — demo in 2 minutes

This repository contains a **clean, standalone open-source core** (Python 3,
standard library only — no `pip install` needed to try it) plus the hosted
dashboard documentation. The open-source core is the reference implementation
of the parsers, detection rules, blocklist/command generation and incident
report; the hosted dashboard adds the dark SOC console UI, incident triage,
server register and exports around the same detection outcomes. Neither
connects live to a server.

```bash
git clone <this-repository-url>
cd bank-server-defense-dashboard

# 1. Run the demo on the safe sample logs (126 lines, TEST-NET only)
python3 analyze.py sample-logs/01-demo-ssh-auth.log \
    sample-logs/02-demo-nginx.log sample-logs/03-demo-ufw.log \
    --server-name demo-bank-core-01

# 2. Run the tests
python3 -m unittest discover -s tests -v

# 3. Optional: JSON output, block commands, and a Markdown incident report
python3 analyze.py sample-logs/*.log --json
python3 analyze.py sample-logs/*.log --commands --report incident-report.md
python3 analyze.py block-commands 203.0.113.201
```

Expected demo output (verified 2026-12-25): **126 total, 126 parsed,
0 unparsed, 5 incidents** — Possible Account Compromise `203.0.113.201`
(40 attempts + 1 success, critical); Web Brute Force / Credential Stuffing
`198.51.100.77` (30, critical); Web Exploitation Attempt `203.0.113.88`
(8, critical); SSH Brute Force `198.51.100.201` (12, high); Port Scan /
Reconnaissance `192.0.2.99` (20 ports, medium). Benign SSH (`ops.lead`,
`192.0.2.15`, 1 typo + 2 accepted) and benign web (`192.0.2.20`) create
**no incident**.

Known-admin allowlist (suppresses only low Suspicious Login, never
compromise/brute force):

```bash
python3 analyze.py sample-logs/*.log \
    --allowlist-ip 192.0.2.15 --allowlist-user ops.lead
# or: python3 analyze.py sample-logs/*.log --config config.example.json
```

Optional install (provides the `bank-defense` command):
`pip install .` then `bank-defense analyze sample-logs/*.log`.
Without installing, `PYTHONPATH=src python3 -m bank_defense analyze sample-logs/*.log`
also works.

If you were given hosted-dashboard access by ATTO SHOHOJ, import the same
[`sample-logs/`](sample-logs/) there and compare against
[`sample-logs/README.md`](sample-logs/README.md), then practise containment
and export. Plan a pilot on one non-critical server's logs using
[docs/deployment-checklist-for-banks.md](docs/deployment-checklist-for-banks.md).

## Open-source core — architecture

```text
analyze.py                  zero-install entry point (adds src/ to path)
src/bank_defense/
  parsers.py                SSH auth.log · nginx/Apache · UFW · JSON · CSV
  detection.py              rules, thresholds, allowlist, incident labels
  commands.py               blocklist + UFW/iptables/fail2ban/nginx/Windows
  report.py                 Markdown/text incident report
  cli.py                    analyze / block-commands commands
tests/test_bank_defense.py  stdlib unittest suite (parsers, every rule,
                            benign-traffic, allowlist, commands, sample logs)
sample-logs/                safe TEST-NET demo logs (126 lines)
config.example.json         thresholds + allowlist example
pyproject.toml              packaging (Apache-2.0, no runtime dependencies)
.github/workflows/test.yml  CI: Python 3.10–3.13, tests + demo run
```

Data flow: log files → parsers → events → detection engine → incidents →
blocklist/commands + report. Everything runs locally on imported files;
there is no network call, agent, or live server connection in the core.

## Supported log formats

### SSH `auth.log` (Linux)

```text
Dec 25 01:10:00 demo-bank-core-01 sshd[3000]: Failed password for invalid user admin from 203.0.113.201 port 52000 ssh2
Dec 25 01:18:00 demo-bank-core-01 sshd[3100]: Accepted password for deploy from 203.0.113.201 port 52100 ssh2
```

### nginx / Apache access log (combined format)

```text
198.51.100.77 - - [25/Dec/2026:02:00:00 +0600] "POST /api/auth/login HTTP/1.1" 401 532 "-" "Mozilla/5.0"
203.0.113.88 - - [25/Dec/2026:02:10:00 +0600] "GET /.env HTTP/1.1" 404 153 "-" "Mozilla/5.0"
```

### UFW firewall log

```text
Dec 25 00:55:00 demo-bank-core-01 kernel: [UFW BLOCK] IN=eth0 OUT= MAC= SRC=192.0.2.99 DST=10.0.0.15 LEN=60 TOS=0x00 PREC=0x00 TTL=64 ID=2000 DF PROTO=TCP SPT=41000 DPT=22 WINDOW=65535 RES=0x00 SYN URGP=0
```

### JSON and CSV

Structured event exports in JSON or CSV can also be imported. Keep field names
consistent (timestamp, source IP, account/username where applicable, result/status,
and message/path where applicable) so events can be grouped into incidents.
If your format differs, note it during a pilot so the parser can be adjusted.

## Response playbook

For each incident, the dashboard generates a response playbook organised as
**Contain → Eradicate → Recover**, including:

- **Block commands** (copy-ready, run by your team on the server/firewall):
  UFW, iptables, fail2ban, Windows Firewall, and nginx `deny` rules.
- **Session kill** — terminate active sessions for a possibly compromised account.
- **Account lock** — disable or lock the targeted account pending investigation.
- **Credential rotation** — force password/key rotation and review who else used the account.

The full written playbook, with the reasoning behind each step and safety warnings
(never lock yourself out of your only admin path), is in
[docs/incident-response-playbook.md](docs/incident-response-playbook.md).

## Test evidence (25 December 2026)

The dashboard was tested against a synthetic demo server log set on 2026-12-25.
These are the exact recorded results — no other numbers are claimed:

- **126 log lines** imported: 56 SSH + 50 nginx + 20 UFW, using TEST-NET addresses,
  with benign traffic deliberately included.
- **All 126 lines parsed; 0 unparsed.**
- Incidents created from the test:
  - **Possible Account Compromise** — `203.0.113.201`, 40 failed attempts + 1 success
    on account `deploy` — **critical**.
  - **Brute Force** — `198.51.100.201`, 12 attempts against `root` — **high**.
  - **Web Brute Force / Credential Stuffing** — `198.51.100.77`, 30 × `401` on the login endpoint — **critical** (combined label: access logs carry no username).
  - **Web Exploitation** — `203.0.113.88`, 8 probing requests (`.env`, `.git`, etc.) — **critical**.
  - **Port Scan** — `192.0.2.99`, 20 destination ports — **medium**.
- **Benign traffic (fixed):** in the first hosted-dashboard test, benign SSH
  activity by `ops.lead` from `192.0.2.15` (1 failed typo + 2 accepted)
  created a low-severity Suspicious Login incident. The fix — a suspicious-login
  threshold (≥3 failures before a success) plus a known-admin allowlist that
  suppresses only that low rule — means one typo + normal accepted logins now
  creates **no incident**, while many failures / many usernames /
  success-after-many-failures still flag Possible Account Compromise.
  Benign web traffic from `192.0.2.20` (10 × `200` on `/dashboard` +
  2 × `200` on login) created **no incident**.
- **Open-source core re-run (2026-12-25):** `python3 analyze.py` on the same
  126 sample lines parsed **126/126** and produced exactly the **5 incidents**
  above with no benign incidents; the stdlib test suite passes
  (`python3 -m unittest discover -s tests -v`). Exact counts are recorded in
  [CHANGELOG.md](CHANGELOG.md).
- **Containment test:** an incident was blocked, its status became **contained**,
  and the blocklist reason was recorded. The playbook returned **11 tasks**
  across Contain / Eradicate / Recover.
- After testing, the dashboard was restored to its clean demo state
  (**161 events / 7 incidents**, clearly labelled demo data).

You can reproduce the log side of this test yourself with the files in
[`sample-logs/`](sample-logs/). See [`sample-logs/README.md`](sample-logs/README.md)
for the expected detections.

## Honest limitations — read this first

- **No live connection.** The dashboard does not connect to your server, agent,
  or syslog stream. Logs must be imported by your team.
- **No automatic blocking.** Adding an IP to the dashboard blocklist does not block
  anything on a real server. A block is enforced only when your team runs the
  generated command on the server or firewall.
- **Not a SIEM, EDR, WAF, or IDS replacement.** It is a focused triage and
  containment console for imported logs. It does not inspect encrypted traffic,
  malware, endpoints, or application internals.
- **Detection depends on log quality.** If logging is disabled, rotated away, or
  incomplete, detections will be incomplete. Clock skew and NAT/shared IPs can
  also affect interpretation — always verify before blocking a shared address.
- **False positives happen.** A single typo + normal logins no longer opens
  an incident, and known admins can be allowlisted for the low rule — but no
  tool has zero false positives. Human review stays essential, especially
  before blocking shared/NAT/VPN addresses.
- **No guarantee.** No tool can guarantee protection against all attacks.
  This dashboard improves visibility and response speed; defence in depth
  (patching, MFA, key-only SSH, network segmentation, backups) remains your responsibility.
- **Compliance mapping is guidance only.** [docs/compliance-mapping.md](docs/compliance-mapping.md)
  maps features to frameworks such as NIST CSF and ISO/IEC 27001 for planning purposes.
  It is **not** a certification, audit result, or regulatory approval.

## Security & privacy

- **Defensive use only**, on systems you own or are authorised to protect.
- **No live connection** means the dashboard never needs credentials or network
  access into your production server for the import-based workflow.
- **Logs stay where you deploy and use the tool.** Before any pilot, agree in
  writing where logs will be processed and stored, who can access them, how long
  they are retained, and how they are deleted. Treat imported logs as sensitive:
  they contain IP addresses, usernames, and timestamps.
- **Never import real customer data** (account numbers, card data, passwords)
  into a demo. Use the TEST-NET sample logs for evaluation.
- Report vulnerabilities responsibly — see [SECURITY.md](SECURITY.md).

## Pilot

For banks and financial institutions, the recommended path is a **pilot on one
non-critical server's logs**, so your team can judge detection quality on your own
data before any wider rollout. Commercial terms (pilot scope, per-server licensing,
setup and training, and any future live-agent phase) are agreed separately with
ATTO SHOHOJ and are intentionally not listed as prices in this README.
See [docs/deployment-checklist-for-banks.md](docs/deployment-checklist-for-banks.md).

## Roadmap 2026–2027

Roadmap items are intentions, not commitments or guarantees. Dates may change.

- **2026 — v1.0.0 (draft):** import-based SOC console, five core detections,
  blocklist + playbook + reporting, sample logs, and bank deployment guidance.
- **2026 — v1.1.0 (draft):** standalone open-source core in this repo
  (parsers, detection, commands, report, CLI, tests, CI), benign-SSH
  threshold + known-admin allowlist fix, and the
  "Web Brute Force / Credential Stuffing" label.
- **2026 — hardening:** additional log-format parsers from pilot feedback.
- **2027 — Phase 2 (separate scope):** optional live agent / syslog streaming
  with alerting, quoted and deployed separately with explicit bank approval.
  The import-based workflow will remain available for institutions that prefer
  no inbound connection.
- **2027 — ecosystem:** more detection-rule contributions, translations of
  operator guidance, and integrations requested by pilot institutions.

## Documentation

- [Deployment checklist for banks](docs/deployment-checklist-for-banks.md)
- [Detection rules](docs/detection-rules.md)
- [Incident response playbook](docs/incident-response-playbook.md)
- [Compliance mapping (guidance only, no certification claim)](docs/compliance-mapping.md)
- [Sample logs and expected detections](sample-logs/README.md)
- Open-source core: [`src/bank_defense/`](src/bank_defense/) · tests: [`tests/`](tests/) · config example: [`config.example.json`](config.example.json)
- [Security policy](SECURITY.md) · [Contributing](CONTRIBUTING.md) ·
  [Code of conduct](CODE_OF_CONDUCT.md) · [Changelog](CHANGELOG.md)

## Contributing

Contributions are welcome — especially new log-format examples (sanitised,
TEST-NET only), detection-rule improvements, documentation, and translations.
Please read [CONTRIBUTING.md](CONTRIBUTING.md) first. Never submit real bank logs,
real customer data, credentials, or real attacker infrastructure details that
identify a victim institution.

## License

Licensed under the **Apache License, Version 2.0**. See [LICENSE](LICENSE).
Copyright © 2026 Sifatuzzahan / ATTO SHOHOJ.

## Author

**Sifatuzzahan** — Cyber Security Specialist & CEO, **ATTO SHOHOJ**.

- Website: [www.attoshohoj.com](https://www.attoshohoj.com)
- Focus: practical cyber-security defence and awareness for banks, institutions,
  and everyday users.

## Acknowledgements

- The operators and SOC analysts whose first three questions — *who, how, what do
  we block first* — shaped this tool.
- RFC 5737 TEST-NET address ranges, which make safe, shareable security examples possible.
- The open-source log, firewall, and incident-response communities
  (OpenSSH, nginx, Apache, UFW, fail2ban) whose formats this project builds on.

---

<div align="center">

**ATTO SHOHOJ** · Defensive security, made practical.
*Import the logs. See the attacker. Block with confidence — after human review.*

</div>
