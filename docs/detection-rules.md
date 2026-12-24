# Detection Rules

How imported log events become incidents, what each severity means, and where
false positives come from. The thresholds below are the exact defaults in the
open-source core (`src/bank_defense/detection.py`); the hosted dashboard
implements the same outcomes. Always apply human review before blocking,
especially shared/NAT IPs.

> Reminder: detections run on **imported** logs. The dashboard and the
> open-source core do not connect live to a server, and a blocklist entry
> does not block anything until your team runs the generated command on
> the server/firewall.

## Event sources

| Source | Key fields used |
|---|---|
| SSH `auth.log` | Timestamp, hostname, failed/accepted, account (incl. `invalid user`), source IP, port |
| nginx / Apache access log | Timestamp, source IP, method, path, status code |
| UFW log | Timestamp, `[UFW BLOCK]`, source IP (`SRC`), destination port (`DPT`), protocol |
| JSON / CSV | Timestamp, source IP, account where present, result/status, message/path (field aliases in `parsers.py`) |

## Default thresholds (exact)

| Setting | Default | Meaning |
|---|---:|---|
| `ssh_bruteforce_threshold` | 5 | Failed SSH logins from one IP → SSH Brute Force |
| `ssh_compromise_failed_threshold` | 5 | Failed SSH logins + ≥1 success → Possible Account Compromise |
| `ssh_suspicious_failed_threshold` | 3 | 3–4 failures + success → Suspicious Login (low). Below 3: no incident |
| `ssh_stuffing_username_threshold` | 4 | ≥4 distinct usernames (no success) → SSH Credential Stuffing label |
| `web_bruteforce_threshold` | 10 | 401/403 on a login endpoint → Web Brute Force / Credential Stuffing |
| `web_compromise_failed_threshold` | 10 | Failed web logins + ≥1 web-login success → Possible Account Compromise |
| `web_exploitation_threshold` | 3 | Probing requests → Web Exploitation Attempt |
| `port_scan_port_threshold` | 8 | Distinct UFW-blocked destination ports → Port Scan |

Severity escalations in code: SSH brute force/stuffing and web login floods
are **high**, becoming **critical** at ≥20 attempts. Web exploitation is
**high**, becoming **critical** at ≥5 probes. Port scan is **medium**.
Possible compromise is always **critical**; suspicious login is **low**.

## Known-admin allowlist

`allowlist_ips` and `allowlist_users` name known admin office/VPN addresses
and accounts. They suppress **only** the low Suspicious Login rule. They
never suppress Possible Account Compromise, SSH/web brute force, web
exploitation, or port scan — a compromised allowlisted account must still
be visible.

```bash
python3 analyze.py sample-logs/*.log \
    --allowlist-ip 192.0.2.15 --allowlist-user ops.lead
# or with a config file (see config.example.json):
python3 analyze.py sample-logs/*.log --config config.example.json
```

```json
{
  "allowlist_ips": ["192.0.2.15"],
  "allowlist_users": ["ops.lead"],
  "ssh_suspicious_failed_threshold": 3
}
```

## Rules

### 1. Possible Account Compromise — Critical

- **Signal:** ≥5 failed logins from one source IP followed by ≥1 successful
  login from the same IP (SSH `Accepted`, structured auth log, or web login
  success after ≥10 failed web logins).
- **Why critical:** The attacker may now hold valid credentials. Treat the
  account as compromised until proven otherwise. The allowlist never
  suppresses this rule.
- **Test evidence (2026-12-25):** `203.0.113.201` — 40 failed across
  8 usernames + 1 success on account `deploy` → critical incident.
- **Operator action:** Contain first (block IP, kill sessions, lock/rotate
  the account), then investigate what the session did. See the
  [playbook](incident-response-playbook.md).
- **False positives:** Rare at high failure counts. A legitimate user on a
  shared IP after an attack can look similar — verify with the account owner
  through an independent channel, but do not delay containment.

### 2. SSH Brute Force / SSH Credential Stuffing — High to Critical

- **Signal:** ≥5 `Failed password` events from one IP with no success.
  One targeted account (e.g. `root`) is labelled **SSH Brute Force**;
  ≥4 distinct usernames is labelled **SSH Credential Stuffing**.
  Critical at ≥20 failures.
- **Test evidence:** `198.51.100.201` — 12 attempts against `root` → high.
- **Operator action:** Block the IP, confirm root password login is disabled,
  prefer key-only SSH + MFA, restrict SSH by source where possible.
- **False positives:** A misconfigured automation job with a stale credential
  can resemble brute force. Check whether the source is a known internal system.

### 3. Web Brute Force / Credential Stuffing — High to Critical

- **Signal:** ≥10 authentication failures (`401`/`403`) on a login endpoint
  (path containing `login`, `signin`, `sign-in`, `/auth`, or `token`) from
  one IP. Critical at ≥20.
- **Label precision:** an nginx/Apache access log carries no username, so
  brute force (one account) cannot be distinguished from credential stuffing
  (many accounts) from that log alone. The combined label
  **"Web Brute Force / Credential Stuffing"** states that honestly; app auth
  logs are needed to distinguish. SSH brute force is a separate label.
- **Test evidence:** `198.51.100.77` — 30 × `401` on `POST /api/auth/login`
  → critical.
- **Operator action:** Block/rate-limit the IP at nginx/WAF/firewall, force
  password resets if any success followed, review MFA coverage.
- **False positives:** A broken client retrying with an expired token.
  Check user-agent, path, and whether any `200` followed.

### 4. Web Exploitation Attempt — High to Critical

- **Signal:** ≥3 probing requests from one IP for sensitive paths, including
  `/.env`, `/.env.bak`, `/.git/config`, `/backup.sql`, `/phpmyadmin/`,
  `/admin`, `/wp-login.php`, `/wp-admin`, `/.aws`, `/config.php`,
  `/.htpasswd`, and traversal such as `/../../etc/passwd`.
  Critical at ≥5 probes. Typically `404` responses — the probe failed
  *this time*.
- **Test evidence:** `203.0.113.88` — 8 probing requests → critical.
- **Operator action:** Block the IP, verify none of the probed files are
  actually exposed, patch the web stack, review WAF rules.
- **False positives:** Your own authorised vulnerability scanner. Correlate
  with scanner addresses and scan windows.

### 5. Port Scan / Reconnaissance — Medium

- **Signal:** One source IP blocked by UFW across ≥8 distinct destination
  ports (e.g. 22, 23, 80, 443, 3306, 3389, 5432, 6379, 8080, 27017, …),
  indicating reconnaissance / attack-surface mapping. Attempts = number of
  UFW block events from that IP.
- **Test evidence:** `192.0.2.99` — 20 events across 20 ports → medium.
- **Operator action:** Block the IP if policy allows, confirm only intended
  ports are open, watch for follow-on brute force from related addresses.
- **False positives:** Authorised asset-discovery scans. Correlate with your
  scanning schedule.

### 6. Suspicious Login Activity — Low (benign-SSH fix)

- **Signal:** 3–4 failed SSH logins then a success from the same IP
  (below the ≥5 compromise threshold), and the IP/user is not allowlisted.
- **Fixed caveat:** benign activity by `ops.lead` from `192.0.2.15`
  (1 failed typo + 2 accepted) created a low incident in the first
  2026-12-25 hosted-dashboard test. With the ≥3 threshold (plus the
  known-admin allowlist), one typo + normal accepted logins now creates
  **no incident**. Many failures, many usernames, or
  success-after-many-failures still flag Possible Account Compromise.
  This is not a "zero false positives" claim — it is a tuned threshold.
- **Contrast:** Benign web traffic from `192.0.2.20`
  (10 × `200` on `/dashboard` + 2 × `200` on login) creates no incident.
- **Operator action:** Verify with the user, check source IP familiarity,
  close as benign with a note if confirmed. Escalate only with corroborating
  signals (unusual IP, unusual hour, privilege change).

## Severity guidance

| Severity | Meaning | Response target (adapt to your SLA) |
|---|---|---|
| Critical | Possible compromise or active exploitation probing | Immediate containment + investigation |
| High | Sustained brute force / stuffing | Block promptly, harden targeted service |
| Medium | Reconnaissance (port scan) | Block/monitor, verify exposed ports |
| Low | Weak signal, often benign | Human verification, document outcome |

## Tuning guidance

- **Allowlist:** Record office/VPN egress and known admin accounts in
  `allowlist_ips` / `allowlist_users` (see above). Remember the scope:
  low Suspicious Login only.
- **Shared IPs:** NAT, carrier-grade NAT, and VPN exits aggregate many users.
  Prefer rate-limiting/account protections over long blocks where impact is unclear.
- **Log quality:** Missing, rotated, or clock-skewed logs weaken every rule.
  Keep NTP synchronised and retention longer than your review cadence.
- **Correlate:** A port scan followed by SSH brute force followed by a success
  is one campaign — link incidents in your report even if raised separately.
- **Feedback loop:** Record benign outcomes and use them to tune thresholds
  during a pilot. Fewer, clearer incidents beat noise.

## Proposing a new rule

Use the Detection Rule issue template. Include the log signal, threshold
reasoning, severity, TEST-NET attack examples, TEST-NET benign examples,
and false-positive risks. Never include real bank logs or customer data.
