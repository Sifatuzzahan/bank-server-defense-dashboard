"""Command-line interface.

Examples (from the repository root, no installation needed):

    python3 analyze.py sample-logs/01-demo-ssh-auth.log \\
        sample-logs/02-demo-nginx.log sample-logs/03-demo-ufw.log
    python3 analyze.py sample-logs/*.log --json
    python3 analyze.py sample-logs/*.log --report incident-report.md
    python3 analyze.py sample-logs/*.log --allowlist-ip 192.0.2.15 \\
        --allowlist-user ops.lead
    python3 analyze.py block-commands 203.0.113.201

Or, after ``pip install .`` / with ``PYTHONPATH=src``:

    python3 -m bank_defense analyze sample-logs/*.log
    bank-defense analyze sample-logs/*.log
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .commands import block_commands, build_blocklist
from .detection import DetectionConfig, detect
from .parsers import parse_files
from .report import render_markdown, render_text


def _load_config(args) -> DetectionConfig:
    data: dict = {}
    if getattr(args, "config", None):
        data = json.loads(Path(args.config).read_text(encoding="utf-8"))
    cfg = DetectionConfig.from_dict(data)
    if getattr(args, "allowlist_ip", None):
        cfg.allowlist_ips = frozenset(set(cfg.allowlist_ips) | set(args.allowlist_ip))
    if getattr(args, "allowlist_user", None):
        cfg.allowlist_users = frozenset(
            set(cfg.allowlist_users) | set(args.allowlist_user))
    return cfg


def _cmd_analyze(args) -> int:
    result = parse_files(args.files)
    incidents = detect(result.events, _load_config(args))
    if args.report:
        Path(args.report).write_text(
            render_markdown(result, incidents, args.server_name),
            encoding="utf-8")
        print(f"Report written to {args.report}")
    if args.json:
        print(json.dumps({
            "server": args.server_name,
            "total_lines": result.total_lines,
            "parsed": result.parsed,
            "unparsed": result.unparsed,
            "incidents": [i.to_dict() for i in incidents],
            "blocklist": build_blocklist(incidents),
            "honest_limit": ("Imported logs only; no live server connection; "
                             "block commands must be run on the "
                             "server/firewall to take effect."),
        }, indent=2))
    else:
        print(render_text(result, incidents, args.server_name), end="")
        if args.commands and incidents:
            print("\nBlock commands (review, then run on server/firewall):")
            for entry in build_blocklist(incidents):
                print(f"\n{entry['ip']} — {entry['reason']}")
                for platform, command in entry["commands"].items():
                    print(f"  {platform}: {command}")
    return 0


def _cmd_block_commands(args) -> int:
    try:
        commands = block_commands(args.ip, args.reason)
    except ValueError:
        print(f"error: not a valid IP address: {args.ip}", file=sys.stderr)
        return 2
    print("Review, then run on your server/firewall — nothing is blocked yet:")
    for platform, command in commands.items():
        print(f"{platform}: {command}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="bank-defense",
        description=("Bank Server Defense (open-source core): analyse "
                     "imported SSH/web/UFW/JSON/CSV logs, identify attacker "
                     "IPs and attack types, and generate block commands. "
                     "Defensive only; no live server connection."))
    parser.add_argument("--version", action="version",
                        version=f"bank-defense {__version__}")
    sub = parser.add_subparsers(dest="command")

    analyze = sub.add_parser("analyze", help="analyse log file(s)")
    analyze.add_argument("files", nargs="+", help="log files to import")
    analyze.add_argument("--server-name", default="",
                         help="label for the server these logs came from")
    analyze.add_argument("--json", action="store_true",
                         help="output JSON instead of text")
    analyze.add_argument("--report", metavar="PATH",
                         help="also write a Markdown incident report to PATH")
    analyze.add_argument("--commands", action="store_true",
                         help="also print block commands per incident IP")
    analyze.add_argument("--allowlist-ip", action="append", default=[],
                         metavar="IP",
                         help="known-admin IP; suppresses low Suspicious "
                              "Login only, never compromise/brute force")
    analyze.add_argument("--allowlist-user", action="append", default=[],
                         metavar="USER",
                         help="known-admin username; same scope as --allowlist-ip")
    analyze.add_argument("--config", metavar="PATH",
                         help="JSON config: thresholds and allowlists "
                              "(see docs/detection-rules.md)")
    analyze.set_defaults(func=_cmd_analyze)

    block = sub.add_parser("block-commands",
                           help="print block commands for one IP")
    block.add_argument("ip")
    block.add_argument("--reason", default="")
    block.set_defaults(func=_cmd_block_commands)
    return parser


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Convenience: `analyze.py sample-logs/*.log` without the subcommand.
    if argv and argv[0] not in ("analyze", "block-commands", "-h", "--help",
                                "--version"):
        argv = ["analyze"] + argv
    parser = build_parser()
    args = parser.parse_args(argv)
    if not hasattr(args, "func"):
        parser.print_help()
        return 2
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
