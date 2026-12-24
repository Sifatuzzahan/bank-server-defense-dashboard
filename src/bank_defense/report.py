"""Incident report generation (Markdown / plain text)."""
from __future__ import annotations

from .commands import build_blocklist
from .detection import Incident
from .parsers import ParseResult

HONEST_LIMIT = (
    "This report was generated from imported log files. The tool does not "
    "connect live to any server, and no address is blocked until your team "
    "runs a generated command on the server/firewall. Verify shared/NAT/VPN "
    "addresses before blocking. No tool can guarantee protection."
)


def _incident_lines(incident: Incident) -> list[str]:
    lines = [
        f"- **{incident.type}** — `{incident.ip}` — severity: "
        f"**{incident.severity}** — attempts: {incident.attempts} — "
        f"successes: {incident.successes}"
    ]
    if incident.usernames:
        lines.append(f"  - Targeted username(s): {', '.join(incident.usernames)}")
    if incident.ports:
        lines.append(f"  - Destination ports: {', '.join(str(p) for p in incident.ports)}")
    if incident.paths:
        lines.append(f"  - Path(s): {', '.join(incident.paths)}")
    if incident.detail:
        lines.append(f"  - {incident.detail}")
    return lines


def render_markdown(result: ParseResult, incidents: list[Incident],
                    server_name: str = "") -> str:
    out = ["# Bank Server Defense — Incident Report", ""]
    if server_name:
        out.append(f"**Server:** {server_name}  ")
    out += [
        f"**Log lines:** {result.total_lines} total, {result.parsed} parsed, "
        f"{result.unparsed} unparsed  ",
        f"**Incidents:** {len(incidents)}",
        "",
        f"> {HONEST_LIMIT}",
        "",
        "## Incidents",
        "",
    ]
    if incidents:
        for incident in incidents:
            out.extend(_incident_lines(incident))
    else:
        out.append("No incidents detected at the configured thresholds. "
                   "That is not a guarantee the server is safe — check log "
                   "completeness and keep defence in depth in place.")
    out += ["", "## Blocklist (review, then run on server/firewall)", ""]
    blocklist = build_blocklist(incidents)
    if blocklist:
        for entry in blocklist:
            out.append(f"### {entry['ip']} — {entry['reason']} ({entry['severity']})")
            out.append("")
            for platform, command in entry["commands"].items():
                out.append(f"- {platform}: `{command}`")
            out.append("")
    else:
        out.append("Empty — no incident IPs to block.")
        out.append("")
    out += [
        "## Response checklist (Contain → Eradicate → Recover)",
        "",
        "1. Contain: run the block command above on the server/firewall; "
        "kill active sessions for any possibly compromised account; "
        "lock/disable targeted accounts; preserve log evidence.",
        "2. Eradicate: rotate passwords, SSH keys and API tokens; check "
        "cron, new users and startup persistence; patch and close ports.",
        "3. Recover: enforce MFA and key-only SSH; verify backups; "
        "monitor for 24 hours; file an incident report with your "
        "regulator/CIRT if required.",
        "",
        "---",
        "ATTO SHOHOJ · Bank Server Defense (open-source core, Apache-2.0) · "
        "Defensive use only, on systems you own or are authorised to protect.",
        "",
    ]
    return "\n".join(out)


def render_text(result: ParseResult, incidents: list[Incident],
                server_name: str = "") -> str:
    lines = ["Bank Server Defense — analysis"]
    if server_name:
        lines.append(f"Server: {server_name}")
    lines.append(f"Log lines: {result.total_lines} total, {result.parsed} parsed, "
                 f"{result.unparsed} unparsed")
    lines.append(f"Incidents: {len(incidents)}")
    for incident in incidents:
        extra = ""
        if incident.usernames:
            extra += f" users={','.join(incident.usernames)}"
        if incident.ports:
            extra += f" ports={len(incident.ports)}"
        lines.append(
            f"[{incident.severity.upper()}] {incident.type} ip={incident.ip} "
            f"attempts={incident.attempts} successes={incident.successes}{extra}")
    lines.append("")
    lines.append(HONEST_LIMIT)
    return "\n".join(lines) + "\n"
