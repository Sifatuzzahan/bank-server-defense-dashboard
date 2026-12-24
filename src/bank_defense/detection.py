"""Detection engine: imported events -> incidents.

Rules and default thresholds (kept in sync with docs/detection-rules.md):

- Possible Account Compromise (critical): >= 5 failed logins from one IP
  followed by >= 1 successful login from the same IP (SSH, or web login).
- SSH Brute Force (high, critical at >= 20 failures): >= 5 failed SSH
  logins from one IP with no success. >= 4 distinct usernames with no
  success is labelled SSH Credential Stuffing instead.
- Web Brute Force / Credential Stuffing (high, critical at >= 20):
  >= 10 authentication failures (401/403) on a login endpoint from one
  IP. An nginx/Apache access log carries no username, so brute force
  (one account) cannot be distinguished from credential stuffing (many
  accounts) from that log alone — hence the combined label.
- Web Exploitation Attempt (high, critical at >= 5 probes): >= 3 requests
  for sensitive/probing paths from one IP.
- Port Scan / Reconnaissance (medium): one IP blocked by UFW across
  >= 8 distinct destination ports.
- Suspicious Login Activity (low): 3-4 failed SSH logins then a success
  from the same IP. Below 3 failures (e.g. one typo then normal accepted
  logins) NO incident is created. This threshold, plus the known-admin
  allowlist, is the fix for benign-SSH noise: a single typo plus normal
  accepted logins must not open an incident, while many failures, many
  usernames, or success-after-many-failures still flag.

Allowlist: ``allowlist_ips`` / ``allowlist_users`` (known admin office/VPN
addresses and accounts) suppress only the low Suspicious Login rule.
They never suppress Possible Account Compromise, brute force, web
exploitation, or port scan — a compromised allowlisted account must
still be visible.
"""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .parsers import Event

# Exact incident type labels (used in reports, tests and docs).
POSSIBLE_COMPROMISE = "Possible Account Compromise"
SSH_BRUTE_FORCE = "SSH Brute Force"
SSH_CREDENTIAL_STUFFING = "SSH Credential Stuffing"
WEB_BRUTE_FORCE = "Web Brute Force / Credential Stuffing"
WEB_EXPLOITATION = "Web Exploitation Attempt"
PORT_SCAN = "Port Scan / Reconnaissance"
SUSPICIOUS_LOGIN = "Suspicious Login Activity"

LOGIN_PATH_MARKERS = ("login", "signin", "sign-in", "/auth", "token")
EXPLOIT_PATH_MARKERS = (
    "/.env", "/.git", "backup.sql", "/phpmyadmin", "/wp-login.php",
    "/wp-admin", "/etc/passwd", "../", "..%2f", "/.aws", "/config.php",
    "/admin", "/.svn", "/dump.sql", "/.htpasswd",
)


@dataclass
class DetectionConfig:
    ssh_bruteforce_threshold: int = 5
    ssh_compromise_failed_threshold: int = 5
    ssh_suspicious_failed_threshold: int = 3
    ssh_stuffing_username_threshold: int = 4
    web_bruteforce_threshold: int = 10
    web_compromise_failed_threshold: int = 10
    web_exploitation_threshold: int = 3
    port_scan_port_threshold: int = 8
    allowlist_ips: frozenset = frozenset()
    allowlist_users: frozenset = frozenset()

    @classmethod
    def from_dict(cls, data: dict) -> "DetectionConfig":
        cfg = cls()
        for key, value in (data or {}).items():
            if key in ("allowlist_ips", "allowlist_users"):
                setattr(cfg, key, frozenset(value or []))
            elif hasattr(cfg, key):
                setattr(cfg, key, value)
        return cfg


@dataclass
class Incident:
    type: str
    ip: str
    severity: str  # critical | high | medium | low
    attempts: int
    successes: int = 0
    usernames: list = field(default_factory=list)
    ports: list = field(default_factory=list)
    paths: list = field(default_factory=list)
    detail: str = ""

    def to_dict(self) -> dict:
        return {
            "type": self.type, "ip": self.ip, "severity": self.severity,
            "attempts": self.attempts, "successes": self.successes,
            "usernames": self.usernames, "ports": self.ports,
            "paths": self.paths, "detail": self.detail,
        }


_SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3}


def _is_login_path(path: str | None) -> bool:
    p = (path or "").lower()
    return any(marker in p for marker in LOGIN_PATH_MARKERS)


def _is_exploit_path(path: str | None) -> bool:
    p = (path or "").lower()
    return any(marker in p for marker in EXPLOIT_PATH_MARKERS)


def _allowlisted(ip: str, usernames, cfg: DetectionConfig) -> bool:
    return ip in cfg.allowlist_ips or bool(set(usernames) & set(cfg.allowlist_users))


def detect(events: list[Event],
           config: DetectionConfig | None = None) -> list[Incident]:
    cfg = config or DetectionConfig()
    incidents: list[Incident] = []

    by_ip: dict[str, list[Event]] = defaultdict(list)
    for event in events:
        by_ip[event.ip].append(event)

    for ip, ip_events in by_ip.items():
        # ---- SSH (native ssh, or json/csv records declared as ssh) ----
        ssh = [e for e in ip_events if e.source == "ssh"]
        ssh_failed = [e for e in ssh if e.result == "failed"]
        ssh_ok = [e for e in ssh if e.result == "accepted"]
        ssh_users = sorted({e.username for e in ssh_failed if e.username})
        ok_users = sorted({e.username for e in ssh_ok if e.username})

        # ---- Web ----
        web = [e for e in ip_events if e.source == "web"]
        web_login_failed = [e for e in web
                            if _is_login_path(e.path) and e.status in (401, 403)]
        web_login_ok = [e for e in web
                        if _is_login_path(e.path) and e.status is not None
                        and 200 <= e.status < 300]
        # Structured (json/csv) auth records without an HTTP path.
        structured_failed = [e for e in ip_events
                             if e.source in ("json", "csv") and e.result == "failed"]
        structured_ok = [e for e in ip_events
                         if e.source in ("json", "csv") and e.result == "accepted"]
        exploit = [e for e in web if _is_exploit_path(e.path)]

        # ---- UFW ----
        ufw_ports = sorted({e.dst_port for e in ip_events
                            if e.source == "ufw" and e.dst_port is not None})
        ufw_events = [e for e in ip_events if e.source == "ufw"]

        compromise_done = False

        # 1. Possible Account Compromise — SSH success after many failures.
        if (len(ssh_failed) >= cfg.ssh_compromise_failed_threshold and ssh_ok):
            incidents.append(Incident(
                type=POSSIBLE_COMPROMISE, ip=ip, severity="critical",
                attempts=len(ssh_failed), successes=len(ssh_ok),
                usernames=ssh_users,
                detail=(f"{len(ssh_failed)} failed SSH logins across "
                        f"{len(ssh_users)} username(s), then successful "
                        f"login as {', '.join(ok_users) or 'unknown'}. "
                        "Treat the account as compromised until proven otherwise."),
            ))
            compromise_done = True
        # 1b. Possible compromise via structured auth records.
        elif (len(structured_failed) >= cfg.ssh_compromise_failed_threshold
              and structured_ok):
            users = sorted({e.username for e in structured_failed if e.username})
            incidents.append(Incident(
                type=POSSIBLE_COMPROMISE, ip=ip, severity="critical",
                attempts=len(structured_failed), successes=len(structured_ok),
                usernames=users,
                detail="Many failed logins then a successful login (structured log).",
            ))
            compromise_done = True
        # 1c. Possible compromise via web login success after many failures.
        elif (len(web_login_failed) >= cfg.web_compromise_failed_threshold
              and web_login_ok):
            incidents.append(Incident(
                type=POSSIBLE_COMPROMISE, ip=ip, severity="critical",
                attempts=len(web_login_failed), successes=len(web_login_ok),
                detail=("Many failed web logins then a successful web login. "
                        "Treat the account as compromised until proven otherwise."),
            ))
            compromise_done = True

        if not compromise_done:
            # 2. SSH brute force / credential stuffing (no success).
            if len(ssh_failed) >= cfg.ssh_bruteforce_threshold:
                stuffing = len(ssh_users) >= cfg.ssh_stuffing_username_threshold
                incidents.append(Incident(
                    type=SSH_CREDENTIAL_STUFFING if stuffing else SSH_BRUTE_FORCE,
                    ip=ip,
                    severity="critical" if len(ssh_failed) >= 20 else "high",
                    attempts=len(ssh_failed), successes=len(ssh_ok),
                    usernames=ssh_users,
                    detail=(f"{len(ssh_failed)} failed SSH logins against "
                            f"{', '.join(ssh_users) or 'unknown account(s)'}."),
                ))
            elif structured_failed and len(structured_failed) >= cfg.ssh_bruteforce_threshold:
                users = sorted({e.username for e in structured_failed if e.username})
                incidents.append(Incident(
                    type=SSH_BRUTE_FORCE, ip=ip,
                    severity="critical" if len(structured_failed) >= 20 else "high",
                    attempts=len(structured_failed), usernames=users,
                    detail=f"{len(structured_failed)} failed logins (structured log).",
                ))
            # 6. Suspicious login (low): some failures then success, but
            #    below the compromise threshold. One typo + normal logins
            #    (failed < threshold) creates NO incident; allowlisted
            #    known admins are suppressed at this level only.
            elif (ssh_ok and len(ssh_failed) >= cfg.ssh_suspicious_failed_threshold
                  and not _allowlisted(ip, ok_users + ssh_users, cfg)):
                incidents.append(Incident(
                    type=SUSPICIOUS_LOGIN, ip=ip, severity="low",
                    attempts=len(ssh_failed), successes=len(ssh_ok),
                    usernames=ssh_users,
                    detail=(f"{len(ssh_failed)} failed SSH login(s) then success "
                            f"as {', '.join(ok_users) or 'unknown'} — verify with the user."),
                ))

            # 3. Web brute force / credential stuffing.
            if len(web_login_failed) >= cfg.web_bruteforce_threshold:
                incidents.append(Incident(
                    type=WEB_BRUTE_FORCE, ip=ip,
                    severity="critical" if len(web_login_failed) >= 20 else "high",
                    attempts=len(web_login_failed),
                    successes=len(web_login_ok),
                    paths=sorted({e.path for e in web_login_failed if e.path}),
                    detail=(f"{len(web_login_failed)} failed web login attempts "
                            "(401/403 on a login endpoint). Access logs carry no "
                            "username, so brute force vs credential stuffing "
                            "cannot be distinguished from this log alone."),
                ))

        # 4. Web exploitation probing (independent of login rules).
        if len(exploit) >= cfg.web_exploitation_threshold:
            incidents.append(Incident(
                type=WEB_EXPLOITATION, ip=ip,
                severity="critical" if len(exploit) >= 5 else "high",
                attempts=len(exploit),
                paths=[e.path for e in exploit if e.path],
                detail=f"{len(exploit)} probing requests for sensitive paths.",
            ))

        # 5. Port scan.
        if len(ufw_ports) >= cfg.port_scan_port_threshold:
            incidents.append(Incident(
                type=PORT_SCAN, ip=ip, severity="medium",
                attempts=len(ufw_events), ports=ufw_ports,
                detail=(f"Blocked across {len(ufw_ports)} distinct destination "
                        f"ports: {', '.join(str(p) for p in ufw_ports)}."),
            ))

    incidents.sort(key=lambda i: (_SEVERITY_ORDER.get(i.severity, 9),
                                  -i.attempts, i.ip))
    return incidents
