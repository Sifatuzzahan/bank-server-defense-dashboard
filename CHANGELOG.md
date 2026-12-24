# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

> **Draft status:** v1.0.0 below is a **draft / unreleased** set of release notes.
> It becomes a release only when the maintainer, Sifatuzzahan (Sifatuz),
> publishes the repository and tags the release. Do not treat this draft as a
> published release announcement.

## [Unreleased]

## [1.1.0] — Draft, unreleased

### Added

- Standalone open-source core (Python 3, standard library only, no runtime
  dependencies): `src/bank_defense/` parsers (SSH, nginx/Apache, UFW, JSON,
  CSV), detection engine, blocklist + firewall command generation
  (UFW/iptables/fail2ban/nginx/Windows), Markdown/text incident report, and
  CLI (`python3 analyze.py sample-logs/*.log`, `python3 -m bank_defense`,
  or `bank-defense` after `pip install .`).
- `tests/` stdlib unittest suite, `.github/workflows/test.yml` CI
  (Python 3.10–3.13), `pyproject.toml`, and `config.example.json`.
  The hosted dashboard remains the SOC console UI around the same
  detection outcomes; neither connects live to a server.

### Fixed

- Benign SSH noise: a suspicious-login threshold (≥3 failures before a
  success) plus a known-admin allowlist (`allowlist_ips`/`allowlist_users`,
  suppressing only the low rule) means one typo + normal accepted logins
  creates no incident, while success-after-many-failures still flags
  Possible Account Compromise.
- Web login flood label is now "Web Brute Force / Credential Stuffing"
  (access logs carry no username); SSH brute force stays distinct.

### Tested

- Open-source core on the 126 sample lines (2026-12-25): 126 parsed,
  0 unparsed, exactly 5 incidents — Possible Account Compromise
  `203.0.113.201` (40 + 1 success, critical), Web Brute Force / Credential
  Stuffing `198.51.100.77` (30, critical), Web Exploitation Attempt
  `203.0.113.88` (8, critical), SSH Brute Force `198.51.100.201`
  (12, high), Port Scan / Reconnaissance `192.0.2.99` (20 ports, medium).
  Benign SSH `192.0.2.15` and benign web `192.0.2.20`: no incident.
- Unit tests: `python3 -m unittest discover -s tests -v` — 24 tests, OK
  (recorded 2026-12-25, Python 3.12).


### Added

- Repository documentation set: README, SECURITY, CONTRIBUTING,
  CODE_OF_CONDUCT, issue and pull-request templates.
- Bank deployment checklist, detection-rules reference, incident-response
  playbook, compliance-mapping guidance (no certification claim), and a
  GitHub publish checklist for the maintainer.
- Safe sample logs (SSH, nginx, UFW) using TEST-NET addresses only.

## [1.0.0] — Draft, unreleased

### Added

- **Bank Server Defense Dashboard** — professional dark SOC-style defensive
  console for banks and financial institutions worldwide.
- Log import for SSH `auth.log`, nginx/Apache access logs, UFW firewall logs,
  JSON, and CSV.
- Detections: Possible Account Compromise, Brute Force (SSH), Brute Force
  (web login) / Credential Stuffing, Web Exploitation, Port Scan, and
  Suspicious Login.
- Incident triage with attacker IP, attack type, targeted account, attempt
  count, severity, and threat level.
- IP blocklist with recorded reason, incident containment status, and
  blocklist export.
- Response playbook (Contain / Eradicate / Recover) with copy-ready block
  commands for UFW, iptables, fail2ban, Windows Firewall, and nginx, plus
  session-kill, account-lock, and credential-rotation checklists.
- Protected-server register and downloadable incident report.
- Clearly labelled demo data (clean demo state: 161 events / 7 incidents).

### Tested

- Demo-server test on 2026-12-25: 126 log lines (56 SSH + 50 nginx + 20 UFW,
  TEST-NET addresses, benign traffic included); all 126 parsed, 0 unparsed.
- Incidents created: Possible Account Compromise `203.0.113.201`
  (40 failed + 1 success, account `deploy`, critical); Brute Force
  `198.51.100.201` (12 attempts against `root`, high); Brute Force (web login)
  `198.51.100.77` (30 × `401`, critical); Web Exploitation `203.0.113.88`
  (8 probing requests, critical); Port Scan `192.0.2.99` (20 ports, medium).
- Known caveat at the time (fixed in 1.1.0 above): benign `ops.lead` activity from `192.0.2.15`
  (1 failed typo + 2 accepted) created a low Suspicious Login incident
  (noise requiring human review). Benign web traffic from `192.0.2.20`
  (10 × `200` dashboard + 2 × `200` login) created no incident.
- Containment test: incident blocked, status contained, blocklist reason
  recorded; playbook returned 11 tasks across Contain / Eradicate / Recover.

### Known limitations

- **No live server connection.** Logs must be imported by the operator.
- **No automatic blocking.** Generated block commands must be run by the
  operator on the server or firewall to take effect.
- Not a SIEM/EDR/WAF/IDS replacement; no guarantee of protection.
- Compliance mapping is planning guidance only, not certification.

[Unreleased]: ../../compare/v1.0.0...HEAD
[1.0.0]: ../../releases/tag/v1.0.0
