#!/usr/bin/env python3
"""Run the Bank Server Defense open-source core without installing.

    python3 analyze.py sample-logs/01-demo-ssh-auth.log \\
        sample-logs/02-demo-nginx.log sample-logs/03-demo-ufw.log

Defensive only. Analyses imported logs; does not connect live to any
server. Block commands must be run on the server/firewall to take effect.
"""
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))

from bank_defense.cli import main  # noqa: E402

if __name__ == "__main__":
    raise SystemExit(main())
