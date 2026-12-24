"""Blocklist + copy-ready firewall command generation.

These commands are *generated text only*. Nothing here connects to a
server or blocks anything: your team must review each command and run
it on the server/firewall to enforce a block. Always verify an address
is not a shared/NAT/VPN egress before blocking it.
"""
from __future__ import annotations

import ipaddress

from .detection import Incident

SUPPORTED = ("ufw", "iptables", "fail2ban", "nginx", "windows")


def validate_ip(ip: str) -> str:
    """Return the normalised IP or raise ValueError. Prevents command
    injection through a crafted 'IP' string in a log file."""
    return str(ipaddress.ip_address(str(ip).strip()))


def block_commands(ip: str, reason: str = "") -> dict[str, str]:
    """Copy-ready block commands for one IP, keyed by platform."""
    ip = validate_ip(ip)
    comment = (reason or "Bank Server Defense blocklist")[:80].replace('"', "'")
    return {
        "ufw": f"sudo ufw deny from {ip} comment \"{comment}\"",
        "iptables": f"sudo iptables -I INPUT -s {ip} -j DROP",
        "fail2ban": f"sudo fail2ban-client set sshd banip {ip}",
        "nginx": f"deny {ip};  # add inside server {{ }} or location {{ }}, then: sudo nginx -t && sudo systemctl reload nginx",
        "windows": (
            f'New-NetFirewallRule -DisplayName "Block {ip}" '
            f"-Direction Inbound -RemoteAddress {ip} -Action Block"
        ),
    }


def build_blocklist(incidents: list[Incident]) -> list[dict]:
    """One blocklist entry per incident IP (highest severity first)."""
    seen: dict[str, dict] = {}
    for incident in incidents:  # already sorted by severity
        if incident.ip not in seen:
            seen[incident.ip] = {
                "ip": incident.ip,
                "reason": f"{incident.type} — {incident.attempts} attempts",
                "severity": incident.severity,
                "commands": block_commands(
                    incident.ip,
                    f"{incident.type} - {incident.attempts} attempts"),
            }
    return list(seen.values())
