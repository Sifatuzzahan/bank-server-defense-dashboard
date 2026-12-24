# Deployment Checklist for Banks

A practical, low-risk path from first demo to a controlled pilot.
Written for banks, microfinance institutions, payment processors, and fintechs
in any country. Adapt approvals to your institution's change-management policy.

> **Design reminder:** The dashboard **does not connect live to your server**.
> Your team imports logs, and your team runs any block command on the
> server/firewall. No inbound connection or server credential is needed for
> the import-based workflow. There is no automatic blocking and no guarantee
> of protection.

## Phase 0 — Evaluate safely (no real data)

- [ ] Load the clearly labelled **DEMO** data and walk the incident console.
- [ ] Import the three files in [`../sample-logs/`](../sample-logs/)
      (SSH, nginx, UFW; TEST-NET addresses only).
- [ ] Confirm the expected detections in
      [`../sample-logs/README.md`](../sample-logs/README.md), including the
      benign low-severity caveat (`ops.lead`, `192.0.2.15`).
- [ ] Practise: block an incident IP, verify status **contained** and the
      blocklist reason, open the playbook, export the blocklist, download
      the incident report.
- [ ] Confirm no real customer data, credentials, or production logs were
      used in evaluation.

## Phase 1 — Pilot approval

- [ ] Name a pilot owner (SOC / IT security) and a server owner.
- [ ] Choose **one non-critical server** for the pilot. Record it in the
      dashboard server register.
- [ ] Agree pilot scope in writing: server(s), duration, log sources,
      deliverables, who supplies logs, who receives reports, success criteria.
- [ ] Agree in writing where logs will be processed and stored, who can
      access them, retention period, and deletion method. Treat logs as
      sensitive (IPs, usernames, timestamps).
- [ ] Confirm authorisation: only logs from systems your institution owns or
      is authorised to protect will be imported.
- [ ] Agree commercial terms separately with ATTO SHOHOJ (pilot scope,
      per-server licensing after pilot, setup + training; any future live
      agent/syslog phase is a separate quotation). Prices are not in this repo.

## Phase 2 — Prepare the server (defence in depth)

The dashboard improves visibility; it does not replace hardening.

- [ ] Ensure logging is enabled and retained: SSH `auth.log` (or journal),
      nginx/Apache access logs, UFW/firewall logs. Check rotation does not
      delete evidence before review.
- [ ] Synchronise clocks (NTP) so SSH, web, and firewall events line up.
- [ ] Prefer key-only SSH, disable direct root password login, and require
      MFA where supported. Restrict management ports by source IP/VPN.
- [ ] Keep a **second admin access path** (console, bastion, or break-glass
      account) so a block or account lock cannot lock you out.
- [ ] List known office, VPN, and NAT egress addresses. Verify any IP against
      this list before blocking — shared addresses need extra care.
- [ ] Confirm backups exist and have been restore-tested.

## Phase 3 — Pilot operation

- [ ] Export logs on an agreed cadence (e.g. daily, and immediately during an
      incident). Transfer them through your approved secure channel.
- [ ] Import, triage by severity: Possible Account Compromise first, then
      Critical/High brute force and web exploitation, then scans and low noise.
- [ ] For each incident, record: attacker IP, attack type, targeted account,
      attempt count, decision (block / monitor / benign), and reason.
- [ ] Enforce blocks by running the generated command (UFW / iptables /
      fail2ban / Windows / nginx) through your normal change process.
      **The dashboard blocklist alone does not block anything.**
- [ ] Follow the [incident response playbook](incident-response-playbook.md)
      for session kill, account lock, and credential rotation when compromise
      is possible.
- [ ] Export the blocklist and incident report for management/audit records.
- [ ] Track false positives (e.g. typo-then-success low Suspicious Login)
      and tune thresholds/allowlist expectations with the provider.

## Phase 4 — Review and decide

- [ ] Compare pilot detections against your existing controls. Did triage get
      faster? Were targeted accounts and possible compromises clearer?
- [ ] Review every block enforced: correct IP, correct duration, no business impact.
- [ ] Decide: stop, extend pilot, roll out per-server, or scope Phase 2
      (optional live agent/syslog + alerting, separately quoted and approved).
- [ ] Delete or archive pilot logs per the retention agreement.
- [ ] Record lessons learned and update your internal runbook.

## Roles at a glance

| Role | Responsibility |
|---|---|
| SOC / security analyst | Import, triage, recommend blocks, run playbook |
| Server / network owner | Approve and run block commands, account actions |
| IT management | Pilot approval, risk acceptance, reporting |
| ATTO SHOHOJ | Dashboard, training, detection tuning support per agreement |

## Red lines

- Never import logs you are not authorised to use.
- Never paste credentials, tokens, or private keys into the dashboard,
  tickets, or chat.
- Never block a shared/NAT address without verifying impact.
- Never describe demo data as real bank data, or import-based triage as
  live monitoring / automatic blocking.
