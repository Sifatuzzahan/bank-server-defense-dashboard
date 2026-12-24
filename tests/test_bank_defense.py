"""Tests for the Bank Server Defense open-source core (stdlib unittest).

Run from the repository root:
    python3 -m unittest discover -s tests -v
All addresses are RFC 5737 TEST-NET documentation addresses.
"""
import json
import sys
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from bank_defense.commands import block_commands, build_blocklist, validate_ip
from bank_defense.detection import (
    PORT_SCAN, POSSIBLE_COMPROMISE, SSH_BRUTE_FORCE, SSH_CREDENTIAL_STUFFING,
    SUSPICIOUS_LOGIN, WEB_BRUTE_FORCE, WEB_EXPLOITATION,
    DetectionConfig, detect,
)
from bank_defense.parsers import parse_files, parse_line, parse_text
from bank_defense.report import render_markdown, render_text

REPO = Path(__file__).resolve().parents[1]
SAMPLES = [REPO / "sample-logs" / name for name in (
    "01-demo-ssh-auth.log", "02-demo-nginx.log", "03-demo-ufw.log")]


def ssh(ip, user, result, n=1, start=0):
    verb = "Failed" if result == "failed" else "Accepted"
    return "\n".join(
        f"Dec 25 01:{10 + (start + i) // 60:02d}:{(start + i) % 60:02d} "
        f"demo-bank-core-01 sshd[{3000 + start + i}]: {verb} password for "
        f"{user} from {ip} port {52000 + start + i} ssh2"
        for i in range(n))


def web(ip, method, path, status, n=1):
    return "\n".join(
        f'{ip} - - [25/Dec/2026:02:00:{i:02d} +0600] '
        f'"{method} {path} HTTP/1.1" {status} 532 "-" "Mozilla/5.0"'
        for i in range(n))


def ufw(ip, ports):
    return "\n".join(
        f"Dec 25 00:55:{i:02d} demo-bank-core-01 kernel: [UFW BLOCK] "
        f"IN=eth0 OUT= MAC= SRC={ip} DST=10.0.0.15 LEN=60 PROTO=TCP "
        f"SPT={41000 + i} DPT={port} WINDOW=65535 SYN URGP=0"
        for i, port in enumerate(ports))


def incidents_for(text, config=None, filename="test.log"):
    return detect(parse_text(text, filename=filename).events, config)


class TestParsers(unittest.TestCase):
    def test_ssh_failed_invalid_user(self):
        e = parse_line("Dec 25 01:10:00 demo-bank-core-01 sshd[3000]: Failed "
                       "password for invalid user admin from 203.0.113.201 "
                       "port 52000 ssh2")
        self.assertEqual((e.source, e.result, e.username, e.ip),
                         ("ssh", "failed", "admin", "203.0.113.201"))

    def test_ssh_accepted(self):
        e = parse_line(ssh("192.0.2.15", "ops.lead", "accepted"))
        self.assertEqual((e.result, e.username), ("accepted", "ops.lead"))

    def test_web_line(self):
        e = parse_line(web("198.51.100.77", "POST", "/api/auth/login", 401))
        self.assertEqual((e.source, e.method, e.path, e.status),
                         ("web", "POST", "/api/auth/login", 401))

    def test_ufw_line(self):
        e = parse_line(ufw("192.0.2.99", [22]))
        self.assertEqual((e.source, e.result, e.dst_port), ("ufw", "blocked", 22))

    def test_unparsed_line(self):
        result = parse_text("this is not a log line\n" + ssh("192.0.2.15", "ops.lead", "accepted"))
        self.assertEqual((result.total_lines, result.parsed, result.unparsed), (2, 1, 1))

    def test_json_lines(self):
        text = "\n".join(json.dumps(
            {"timestamp": "2026-12-25T01:00:00Z", "source": "ssh",
             "ip": "198.51.100.201", "username": "root", "result": "failed"})
            for _ in range(6))
        result = parse_text(text, filename="events.json")
        self.assertEqual(result.parsed, 6)
        found = detect(result.events)
        self.assertEqual([(i.type, i.attempts) for i in found],
                         [(SSH_BRUTE_FORCE, 6)])

    def test_json_array_and_csv(self):
        array = json.dumps([{"ip": "192.0.2.20", "method": "GET",
                             "path": "/dashboard", "status": 200}])
        self.assertEqual(parse_text(array, filename="e.json").parsed, 1)
        csv_text = ("timestamp,ip,username,result\n"
                    "2026-12-25T01:00:00Z,198.51.100.201,root,failed\n" * 1)
        result = parse_text(csv_text, filename="e.csv")
        self.assertEqual(result.parsed, 1)
        self.assertEqual(result.events[0].username, "root")


class TestDetection(unittest.TestCase):
    def test_possible_compromise(self):
        text = ssh("203.0.113.201", "deploy", "failed", 40) + "\n" + \
            ssh("203.0.113.201", "deploy", "accepted", 1, start=100)
        found = incidents_for(text)
        self.assertEqual(len(found), 1)
        self.assertEqual((found[0].type, found[0].severity,
                          found[0].attempts, found[0].successes),
                         (POSSIBLE_COMPROMISE, "critical", 40, 1))

    def test_ssh_brute_force_single_user(self):
        found = incidents_for(ssh("198.51.100.201", "root", "failed", 12))
        self.assertEqual([(i.type, i.severity, i.attempts, i.usernames)
                          for i in found],
                         [(SSH_BRUTE_FORCE, "high", 12, ["root"])])

    def test_ssh_credential_stuffing_many_usernames(self):
        text = "\n".join(ssh("203.0.113.50", user, "failed", 2, start=i * 10)
                         for i, user in enumerate(
                             ["admin", "root", "oracle", "postgres"]))
        found = incidents_for(text)
        self.assertEqual([i.type for i in found], [SSH_CREDENTIAL_STUFFING])
        self.assertEqual(len(found[0].usernames), 4)

    def test_web_label_is_brute_force_credential_stuffing(self):
        found = incidents_for(web("198.51.100.77", "POST", "/api/auth/login", 401, 30))
        self.assertEqual([(i.type, i.severity, i.attempts) for i in found],
                         [(WEB_BRUTE_FORCE, "critical", 30)])
        self.assertEqual(WEB_BRUTE_FORCE, "Web Brute Force / Credential Stuffing")

    def test_web_exploitation(self):
        paths = ["/.env", "/.git/config", "/backup.sql", "/phpmyadmin/",
                 "/admin", "/.env.bak", "/wp-login.php", "/../../etc/passwd"]
        text = "\n".join(web("203.0.113.88", "GET", p, 404) for p in paths)
        found = incidents_for(text)
        self.assertEqual([(i.type, i.severity, i.attempts) for i in found],
                         [(WEB_EXPLOITATION, "critical", 8)])

    def test_port_scan(self):
        ports = [22, 23, 80, 443, 3306, 3389, 5432, 6379, 8080, 27017,
                 21, 25, 53, 110, 143, 445, 5900, 8443, 9200, 11211]
        found = incidents_for(ufw("192.0.2.99", ports))
        self.assertEqual([(i.type, i.severity, i.attempts, len(i.ports))
                          for i in found],
                         [(PORT_SCAN, "medium", 20, 20)])

    def test_benign_ssh_typo_no_incident(self):
        # The fixed caveat: 1 typo + 2 normal accepted logins = no incident.
        text = ssh("192.0.2.15", "ops.lead", "failed", 1) + "\n" + \
            ssh("192.0.2.15", "ops.lead", "accepted", 2, start=10)
        self.assertEqual(incidents_for(text), [])

    def test_benign_web_no_incident(self):
        text = web("192.0.2.20", "GET", "/dashboard", 200, 10) + "\n" + \
            web("192.0.2.20", "POST", "/api/auth/login", 200, 2)
        self.assertEqual(incidents_for(text), [])

    def test_suspicious_login_threshold(self):
        text = ssh("192.0.2.30", "ops.lead", "failed", 3) + "\n" + \
            ssh("192.0.2.30", "ops.lead", "accepted", 1, start=10)
        found = incidents_for(text)
        self.assertEqual([(i.type, i.severity) for i in found],
                         [(SUSPICIOUS_LOGIN, "low")])

    def test_allowlist_suppresses_suspicious_only(self):
        text = ssh("192.0.2.15", "ops.lead", "failed", 3) + "\n" + \
            ssh("192.0.2.15", "ops.lead", "accepted", 1, start=10)
        by_ip = DetectionConfig(allowlist_ips=frozenset({"192.0.2.15"}))
        by_user = DetectionConfig(allowlist_users=frozenset({"ops.lead"}))
        self.assertEqual(incidents_for(text, by_ip), [])
        self.assertEqual(incidents_for(text, by_user), [])

    def test_allowlist_never_suppresses_compromise(self):
        text = ssh("192.0.2.15", "ops.lead", "failed", 40) + "\n" + \
            ssh("192.0.2.15", "ops.lead", "accepted", 1, start=100)
        cfg = DetectionConfig(allowlist_ips=frozenset({"192.0.2.15"}),
                              allowlist_users=frozenset({"ops.lead"}))
        found = incidents_for(text, cfg)
        self.assertEqual([i.type for i in found], [POSSIBLE_COMPROMISE])

    def test_below_thresholds_no_incident(self):
        self.assertEqual(incidents_for(ssh("198.51.100.9", "root", "failed", 4)), [])
        self.assertEqual(
            incidents_for(web("198.51.100.9", "POST", "/login", 401, 9)), [])
        self.assertEqual(incidents_for(ufw("192.0.2.9", [22, 80, 443])), [])


class TestCommandsAndReport(unittest.TestCase):
    def test_block_commands_all_platforms(self):
        commands = block_commands("203.0.113.201", "Possible Account Compromise")
        self.assertEqual(set(commands),
                         {"ufw", "iptables", "fail2ban", "nginx", "windows"})
        self.assertIn("ufw deny from 203.0.113.201", commands["ufw"])
        self.assertIn("-s 203.0.113.201 -j DROP", commands["iptables"])
        self.assertIn("banip 203.0.113.201", commands["fail2ban"])
        self.assertIn("deny 203.0.113.201;", commands["nginx"])
        self.assertIn("-RemoteAddress 203.0.113.201", commands["windows"])

    def test_invalid_ip_rejected(self):
        with self.assertRaises(ValueError):
            validate_ip("203.0.113.201; rm -rf /")
        with self.assertRaises(ValueError):
            block_commands("not-an-ip")

    def test_blocklist_dedupes_by_ip(self):
        found = incidents_for(
            web("203.0.113.88", "GET", "/.env", 404, 3) + "\n" +
            web("203.0.113.88", "POST", "/api/auth/login", 401, 12))
        blocklist = build_blocklist(found)
        self.assertEqual(len(blocklist), 1)
        self.assertEqual(blocklist[0]["ip"], "203.0.113.88")

    def test_report_contains_honest_limit(self):
        result = parse_files(SAMPLES)
        incidents = detect(result.events)
        md = render_markdown(result, incidents, "demo-bank-core-01")
        self.assertIn("does not connect live", md)
        self.assertIn("Possible Account Compromise", md)
        self.assertIn("Web Brute Force / Credential Stuffing", md)
        self.assertIn("126 parsed", render_text(result, incidents))


class TestSampleLogsEndToEnd(unittest.TestCase):
    """The published demo: exactly the 5 real incidents, no benign noise."""

    def test_sample_logs(self):
        result = parse_files(SAMPLES)
        self.assertEqual((result.total_lines, result.parsed, result.unparsed),
                         (126, 126, 0))
        found = detect(result.events)
        got = {(i.ip, i.type, i.attempts, i.severity) for i in found}
        self.assertEqual(got, {
            ("203.0.113.201", POSSIBLE_COMPROMISE, 40, "critical"),
            ("198.51.100.201", SSH_BRUTE_FORCE, 12, "high"),
            ("198.51.100.77", WEB_BRUTE_FORCE, 30, "critical"),
            ("203.0.113.88", WEB_EXPLOITATION, 8, "critical"),
            ("192.0.2.99", PORT_SCAN, 20, "medium"),
        })
        self.assertEqual(len(found), 5)
        ips = {i.ip for i in found}
        self.assertNotIn("192.0.2.15", ips)  # benign SSH: no incident
        self.assertNotIn("192.0.2.20", ips)  # benign web: no incident
        compromise = next(i for i in found if i.type == POSSIBLE_COMPROMISE)
        self.assertEqual(compromise.successes, 1)
        self.assertEqual(len(compromise.usernames), 8)


if __name__ == "__main__":
    unittest.main()
