# Sample Logs — Safe Demo Data

Three synthetic log files for evaluating the Bank Server Defense Dashboard.
Analyse them with the open-source core (`python3 analyze.py sample-logs/*.log`
from the repo root) or import them into the hosted dashboard to reproduce
the log side of the 2026-12-25 demo-server test.

## Safety: TEST-NET only

- All addresses come from the RFC 5737 documentation ranges:
  `192.0.2.0/24` (TEST-NET-1), `198.51.100.0/24` (TEST-NET-2), and
  `203.0.113.0/24` (TEST-NET-3). They are reserved for documentation and
  examples and do not identify real attackers, banks, or customers.
- Hostname `demo-bank-core-01` is invented. Account names (`root`, `deploy`,
  `ops.lead`, …) are generic examples.
- These files contain **no real bank data**. Never replace them with real
  production logs in a public repository, issue, or demo.

## Files

| File | Lines | Contents |
|---|---:|---|
| `01-demo-ssh-auth.log` | 56 | SSH `auth.log`: brute force, possible compromise, benign logins |
| `02-demo-nginx.log` | 50 | nginx access log: web-login brute force, exploitation probing, benign web traffic |
| `03-demo-ufw.log` | 20 | UFW `[UFW BLOCK]` lines: port scan across 20 destination ports |
| **Total** | **126** | Benign traffic deliberately included |

## How to use

1. Run `python3 analyze.py sample-logs/01-demo-ssh-auth.log sample-logs/02-demo-nginx.log sample-logs/03-demo-ufw.log`, or open the hosted dashboard and import/paste each file (SSH, nginx, UFW).
2. Confirm parsing: in the recorded test, **all 126 lines parsed, 0 unparsed**.
3. Compare incidents against the expected detections below.
4. Practise containment on one incident: block the IP, confirm status
   **contained** with the blocklist reason recorded, and open the playbook
   (11 tasks across Contain / Eradicate / Recover in the recorded test).
   Remember: the dashboard does not connect live to a server, and a block is
   enforced only when your team runs the generated command on a real
   server/firewall. Do not run demo block commands against production for
   TEST-NET addresses as a “test” of production blocking.

## Expected detections

| Incident | Source IP | Evidence in sample logs | Severity |
|---|---|---|---|
| Possible Account Compromise | `203.0.113.201` | 40 failed SSH attempts + 1 success on account `deploy` | Critical |
| SSH Brute Force | `198.51.100.201` | 12 failed SSH attempts against `root` | High |
| Web Brute Force / Credential Stuffing | `198.51.100.77` | 30 × `401` on `POST /api/auth/login` | Critical |
| Web Exploitation | `203.0.113.88` | 8 probing requests (`.env`, `.git/config`, `backup.sql`, `phpmyadmin/`, `admin`, `.env.bak`, `wp-login.php`, `/../../etc/passwd`) | Critical |
| Port Scan | `192.0.2.99` | UFW blocks across 20 destination ports | Medium |

## Benign traffic — expected behaviour and caveat

Benign activity was included on purpose. Honest results matter more than a
perfect-looking demo:

- **SSH, `ops.lead` from `192.0.2.15`:** 1 failed attempt (a typo) + 2 accepted
  logins. This created a low Suspicious Login incident in the first hosted
  test; with the fixed threshold (≥3 failures before a success) plus the
  known-admin allowlist, it now creates **no incident**. Do not auto-block
  on a single typo.
- **Web, `192.0.2.20`:** 10 × `200` on `GET /dashboard` + 2 × `200` on
  `POST /api/auth/login`. This correctly creates **no incident**.

If your run produces exactly the five incidents above and no benign
incidents (126 parsed, 0 unparsed), your results match the verified
2026-12-25 open-source core run. After that test, the
dashboard was restored to its clean demo state (161 events / 7 incidents,
clearly labelled demo data) — that demo state is separate from these
126 sample-log lines.

## Reporting a mismatch

Open a bug report with the file name, line numbers, expected vs actual
incident, and dashboard version. Sanitise any additional examples to
TEST-NET addresses. Never attach real production logs.
