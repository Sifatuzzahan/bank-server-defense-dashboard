# Compliance Mapping (Guidance Only)

How the Bank Server Defense Dashboard's capabilities can *support* common
security-framework activities, to help banks plan a pilot and prepare audit
conversations.

> **No certification claim.** This mapping is general planning guidance only.
> It does **not** certify the dashboard, your institution, or any deployment
> against NIST, ISO/IEC, Bangladesh Bank, or any other framework or regulation.
> It is not an audit result, legal advice, or regulatory approval. Your
> institution remains responsible for interpreting obligations that apply in
> your jurisdiction and for evidencing controls to your auditors/regulators.

> Scope reminder: the dashboard works on **imported** logs and does not
> connect live to a server. Blocks are enforced only when your team runs the
> generated commands. Map it as a detective/triage and response-support
> capability, not as a preventive control that operates by itself.

## NIST Cybersecurity Framework (CSF) — illustrative mapping

| CSF function / category (illustrative) | How the dashboard can support it |
|---|---|
| **Identify** — Asset Management | Protected-server register links incidents to known assets |
| **Protect** — Access Control / Awareness | Playbook prompts account lock, credential rotation, MFA and key-only SSH hardening (implemented by your team) |
| **Detect** — Continuous Monitoring / Adverse Event Analysis | Imported-log detection of brute force, credential stuffing, web exploitation, port scans, possible compromise; severity triage |
| **Respond** — Incident Management / Analysis / Mitigation | Containment workflow, blocklist with reason, Contain/Eradicate/Recover playbook, copy-ready block commands |
| **Recover** — Incident Recovery / Communication | Recovery checklist, incident report export for management and post-incident review |

Note: “Continuous Monitoring” support is limited by your log-import cadence.
Do not represent import-based review as real-time monitoring. A future live
agent/syslog phase, if separately approved and deployed, would need its own
assessment.

## ISO/IEC 27001 — illustrative mapping

| Annex A theme (illustrative) | How the dashboard can support it |
|---|---|
| Logging and monitoring | Structured review of SSH, web, and firewall logs; incident records with attacker IP, type, account, severity |
| Access control | Identification of targeted accounts; prompts to lock accounts and rotate credentials |
| Incident management | Triage, containment status, playbook tasks, downloadable incident report |
| Supplier / cloud considerations | Pilot agreement should record where logs are processed/stored, access, retention, deletion |
| Continual improvement | False-positive tracking (e.g. low Suspicious Login noise) feeding tuning decisions |

Using this tool does not by itself satisfy any ISO/IEC 27001 requirement.
Your ISMS scope, risk assessment, Statement of Applicability, and audit
evidence remain your institution's responsibility.

## Bangladesh Bank ICT security guidance — illustrative mapping

For Bangladeshi banks and financial institutions, Bangladesh Bank ICT security
guidance and related circulars emphasise, in general terms, areas such as
access control, logging/monitoring, incident response, and reporting. The
dashboard can support those activities by:

- making SSH/web/firewall attack patterns visible from imported logs;
- prioritising possible account compromise for immediate containment;
- providing a documented response playbook and blocklist/report exports that
  can be attached to internal incident records;
- supporting a controlled, one-server pilot before wider rollout.

This is a general alignment aid for discussion with your compliance team.
It is **not** a statement of compliance with any Bangladesh Bank circular,
guideline, or audit requirement, and it does not replace advice from your
compliance, legal, or audit functions. Institutions outside Bangladesh should
map to their own central-bank / regulator requirements similarly.

## Evidence tips for auditors

- Keep the pilot scope, log-handling agreement, and server register current.
- Retain incident reports with timeline, decisions, commands run, operator,
  and outcome — including benign/false-positive closures with reasons.
- Record block durations and unblock reviews.
- Show the full control chain honestly: detection in the dashboard,
  human approval, enforcement on server/firewall, verification in fresh logs.
- Never present demo data (TEST-NET sample logs, 161 events / 7 incidents
  clean demo state) as production evidence.

## Related documents

- [Deployment checklist for banks](deployment-checklist-for-banks.md)
- [Detection rules](detection-rules.md)
- [Incident response playbook](incident-response-playbook.md)
