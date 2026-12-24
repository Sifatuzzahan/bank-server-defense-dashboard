"""Log parsers: SSH auth.log, nginx/Apache, UFW, JSON and CSV.

Standard library only. Every parser returns :class:`Event` objects so the
detection engine works the same way regardless of the source format.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Iterable, Optional


@dataclass
class Event:
    """One parsed log event."""

    source: str  # "ssh" | "web" | "ufw" | "json" | "csv"
    ip: str
    result: str = ""  # "failed" | "accepted" | "blocked" | "http" | ""
    username: Optional[str] = None
    method: Optional[str] = None
    path: Optional[str] = None
    status: Optional[int] = None
    dst_port: Optional[int] = None
    timestamp: str = ""
    raw: str = ""
    extra: dict = field(default_factory=dict)


# ---------------------------------------------------------------- SSH
_SSH_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+"
    r"(?P<result>Failed|Accepted)\s+(?:password|publickey)\s+for\s+"
    r"(?:invalid user\s+)?(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)\s+port\s+\d+"
)
_SSH_INVALID_RE = re.compile(
    r"^(?P<ts>\w{3}\s+\d+\s+[\d:]+)\s+\S+\s+sshd\[\d+\]:\s+"
    r"Invalid user\s+(?P<user>\S+)\s+from\s+(?P<ip>[0-9a-fA-F.:]+)"
)


def parse_ssh_line(line: str) -> Optional[Event]:
    m = _SSH_RE.match(line)
    if m:
        return Event(
            source="ssh",
            ip=m.group("ip"),
            result="failed" if m.group("result") == "Failed" else "accepted",
            username=m.group("user"),
            timestamp=m.group("ts"),
            raw=line,
        )
    m = _SSH_INVALID_RE.match(line)
    if m:
        return Event(
            source="ssh", ip=m.group("ip"), result="failed",
            username=m.group("user"), timestamp=m.group("ts"), raw=line,
        )
    return None


# ---------------------------------------------------------------- web
_WEB_RE = re.compile(
    r'^(?P<ip>[0-9a-fA-F.:]+)\s+\S+\s+(?P<user>\S+)\s+\[(?P<ts>[^\]]+)\]\s+'
    r'"(?P<method>[A-Z]+)\s+(?P<path>\S+)(?:\s+HTTP/[\d.]+)?"\s+(?P<status>\d{3})\b'
)


def parse_web_line(line: str) -> Optional[Event]:
    m = _WEB_RE.match(line)
    if not m:
        return None
    user = m.group("user")
    return Event(
        source="web",
        ip=m.group("ip"),
        result="http",
        username=None if user == "-" else user,
        method=m.group("method"),
        path=m.group("path"),
        status=int(m.group("status")),
        timestamp=m.group("ts"),
        raw=line,
    )


# ---------------------------------------------------------------- UFW
_UFW_RE = re.compile(r"\[UFW BLOCK\].*?\bSRC=(?P<ip>[0-9a-fA-F.:]+)\b.*?\bDPT=(?P<dpt>\d+)\b")
_TS_RE = re.compile(r"^(\w{3}\s+\d+\s+[\d:]+)")


def parse_ufw_line(line: str) -> Optional[Event]:
    m = _UFW_RE.search(line)
    if not m:
        return None
    ts = _TS_RE.match(line)
    return Event(
        source="ufw", ip=m.group("ip"), result="blocked",
        dst_port=int(m.group("dpt")),
        timestamp=ts.group(1) if ts else "", raw=line,
    )


def parse_line(line: str) -> Optional[Event]:
    """Auto-detect SSH / web / UFW for a single line."""
    line = line.rstrip("\n")
    if not line.strip():
        return None
    if "[UFW BLOCK]" in line:
        return parse_ufw_line(line)
    if "sshd" in line:
        return parse_ssh_line(line)
    return parse_web_line(line)


# ---------------------------------------------------------------- JSON / CSV
_IP_KEYS = ("ip", "source_ip", "src_ip", "src", "remote_addr", "client_ip")
_USER_KEYS = ("username", "user", "account", "login")
_RESULT_KEYS = ("result", "status_text", "action", "outcome", "event")
_PATH_KEYS = ("path", "url", "uri", "request_path")
_METHOD_KEYS = ("method", "http_method")
_STATUS_KEYS = ("status", "status_code", "http_status", "code")
_PORT_KEYS = ("dst_port", "dpt", "destination_port", "port")
_TS_KEYS = ("timestamp", "time", "ts", "date", "@timestamp")
_SOURCE_KEYS = ("source", "service", "type")


def _first(record: dict, keys: Iterable[str]):
    lower = {str(k).lower(): v for k, v in record.items()}
    for key in keys:
        if key in lower and lower[key] not in (None, ""):
            return lower[key]
    return None


def _normalise_result(value) -> str:
    text = str(value or "").strip().lower()
    if text in ("failed", "failure", "fail", "denied", "invalid", "401", "403"):
        return "failed"
    if text in ("accepted", "success", "successful", "ok", "200", "allowed"):
        return "accepted"
    if text in ("blocked", "block", "drop", "dropped"):
        return "blocked"
    return text


def event_from_record(record: dict, source: str) -> Optional[Event]:
    ip = _first(record, _IP_KEYS)
    if not ip:
        return None
    status_raw = _first(record, _STATUS_KEYS)
    try:
        status = int(status_raw) if status_raw is not None else None
    except (TypeError, ValueError):
        status = None
    port_raw = _first(record, _PORT_KEYS)
    try:
        dst_port = int(port_raw) if port_raw is not None else None
    except (TypeError, ValueError):
        dst_port = None
    declared = str(_first(record, _SOURCE_KEYS) or "").lower()
    # Keep a declared ssh/web/ufw source so detection grouping matches
    # native logs; otherwise keep the container format as the source.
    effective = declared if declared in ("ssh", "web", "ufw") else source
    result = _normalise_result(_first(record, _RESULT_KEYS))
    if effective == "web" and status is not None and not result:
        result = "http"
    path = _first(record, _PATH_KEYS)
    if path and effective == source and source in ("json", "csv"):
        # A record with an HTTP path is a web event for detection purposes.
        effective = "web"
        if status is not None and result in ("", "accepted", "failed"):
            result = "http"
    return Event(
        source=effective,
        ip=str(ip).strip(),
        result=result,
        username=(str(_first(record, _USER_KEYS)).strip()
                  if _first(record, _USER_KEYS) else None),
        method=(str(_first(record, _METHOD_KEYS)).upper()
                if _first(record, _METHOD_KEYS) else None),
        path=str(path) if path else None,
        status=status,
        dst_port=dst_port,
        timestamp=str(_first(record, _TS_KEYS) or ""),
        raw=json.dumps(record, default=str),
        extra={"container": source},
    )


def parse_json_text(text: str) -> tuple[list[Event], int]:
    """Parse a JSON array, or newline-delimited JSON objects.

    Returns (events, total_records_seen).
    """
    text = text.strip()
    if not text:
        return [], 0
    records: list = []
    if text.startswith("["):
        data = json.loads(text)
        records = data if isinstance(data, list) else [data]
    else:
        for line in text.splitlines():
            line = line.strip()
            if line:
                records.append(json.loads(line))
    events = [e for r in records if isinstance(r, dict)
              for e in [event_from_record(r, "json")] if e is not None]
    return events, len(records)


def parse_csv_text(text: str) -> tuple[list[Event], int]:
    reader = csv.DictReader(io.StringIO(text))
    rows = list(reader)
    events = [e for r in rows
              for e in [event_from_record(r, "csv")] if e is not None]
    return events, len(rows)


# ---------------------------------------------------------------- files
@dataclass
class ParseResult:
    events: list[Event]
    total_lines: int

    @property
    def parsed(self) -> int:
        return len(self.events)

    @property
    def unparsed(self) -> int:
        return self.total_lines - self.parsed


def parse_text(text: str, filename: str = "") -> ParseResult:
    suffix = Path(filename).suffix.lower()
    if suffix == ".json":
        events, total = parse_json_text(text)
        return ParseResult(events, total)
    if suffix == ".csv":
        events, total = parse_csv_text(text)
        return ParseResult(events, total)
    lines = [ln for ln in text.splitlines() if ln.strip()]
    events = [e for ln in lines for e in [parse_line(ln)] if e is not None]
    return ParseResult(events, len(lines))


def parse_files(paths: Iterable[str | Path]) -> ParseResult:
    all_events: list[Event] = []
    total = 0
    for path in paths:
        result = parse_text(Path(path).read_text(encoding="utf-8", errors="replace"),
                            filename=str(path))
        all_events.extend(result.events)
        total += result.total_lines
    return ParseResult(all_events, total)
