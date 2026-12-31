#!/usr/bin/env python3
"""Bank Server Defense Dashboard - local web UI (stdlib only).
Browser dashboard added 31 December 2026 on top of the original open-source core.
Run: python dashboard.py  then open http://127.0.0.1:8766/
Defensive only. Analyses imported logs; never connects live to a server.
"""
import html, json, sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import parse_qs
sys.path.insert(0, str(Path(__file__).resolve().parent / "src"))
from bank_defense.parsers import parse_text
from bank_defense.detection import detect
from bank_defense.commands import block_commands

ROOT = Path(__file__).resolve().parent
SEV = {"critical":"#ff4d5e","high":"#ff8a3d","medium":"#ffc53d","low":"#3ddc97"}

def analyse(text, server):
    result = parse_text(text)
    incidents = detect(result.events)
    return result, incidents

def render(text="", server="demo-bank-core-01", result=None, incidents=None):
    crit = sum(1 for i in incidents if i.severity == "critical") if incidents else 0
    attempts = sum(i.attempts for i in incidents) if incidents else 0
    threat = "CRITICAL" if crit else ("ELEVATED" if incidents else "STANDBY")
    tcol = "#ff4d5e" if crit else ("#ffc53d" if incidents else "#3ddc97")
    rows = ""
    if incidents:
        for i in incidents:
            cmds = block_commands(i.ip, f"{i.type} - {i.attempts} attempts")
            cmd_html = "".join(
                f"<div class=cmd><span>{html.escape(k)}</span><code>{html.escape(v)}</code></div>"
                for k, v in cmds.items())
            users = ", ".join(sorted(i.usernames)) if getattr(i, "usernames", None) else "-"
            pct = min(100, i.attempts * 2)
            color = SEV.get(i.severity, "#888")
            rows += f'''<article class=incident><div class=ibar style="background:{color}"></div>
            <header><span class=sev style="background:{color}">{html.escape(i.severity.upper())}</span>
            <h3>{html.escape(i.type)}</h3><span class=ip>{html.escape(i.ip)}</span></header>
            <div class=meta><span>Attempts <b>{i.attempts}</b></span><span>Successes <b>{getattr(i, 'successes', 0)}</b></span><span>Users <b>{html.escape(users)}</b></span></div>
            <div class=track><div class=fill style="width:{pct}%;background:{color}"></div></div>
            <details><summary>Block commands (review, then run on server/firewall)</summary>{cmd_html}</details></article>'''
    elif incidents is not None:
        rows = '<p class=ok>No incidents detected in these logs.</p>'
    stats = ""
    if result is not None:
        stats = f'''<section class=stats>
        <div class=stat><span>INCIDENTS</span><b>{len(incidents)}</b><small>detected attacks</small></div>
        <div class=stat red><span>CRITICAL</span><b>{crit}</b><small>act first</small></div>
        <div class=stat gold><span>ATTEMPTS</span><b>{attempts}</b><small>total tries</small></div>
        <div class=stat cyan><span>LOG LINES</span><b>{result.total_lines}</b><small>{result.parsed} parsed</small></div></section>'''
    return f'''<!doctype html><html lang=en><head><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">
<title>Bank Server Defense Dashboard</title><style>
*{{box-sizing:border-box}}body{{margin:0;background:radial-gradient(1000px 500px at 80% -10%,#1b2a5e 0,#0b1020 55%);color:#e8ecf8;font-family:Segoe UI,Arial,sans-serif}}
.wrap{{max-width:1180px;margin:auto;padding:26px 22px 40px}}
.top{{display:flex;justify-content:space-between;align-items:center;gap:16px;flex-wrap:wrap}}
.brand{{display:flex;gap:14px;align-items:center}}.shield{{width:52px;height:52px;border-radius:14px;background:linear-gradient(145deg,#f5c542,#b8860b);display:grid;place-items:center;font-size:26px;color:#0b1020;font-weight:900;box-shadow:0 8px 24px #f5c54244}}
h1{{margin:0;font-size:27px}}.sub{{color:#9aa7c7;margin-top:3px;font-size:14px}}
.threat{{border:1px solid {tcol};color:{tcol};border-radius:999px;padding:9px 18px;font-weight:800;letter-spacing:1px}}
.threat i{{display:inline-block;width:9px;height:9px;border-radius:50%;background:{tcol};margin-right:8px;box-shadow:0 0 12px {tcol}}}
.stats{{display:grid;grid-template-columns:repeat(auto-fit,minmax(200px,1fr));gap:14px;margin:24px 0}}
.stat{{background:linear-gradient(160deg,#16204a,#101735);border:1px solid #2a3a75;border-top:3px solid #7dd3fc;border-radius:16px;padding:18px;box-shadow:0 10px 30px #0006}}
.stat.red{{border-top-color:#ff4d5e}}.stat.gold{{border-top-color:#f5c542}}.stat.cyan{{border-top-color:#3ddc97}}
.stat span{{color:#9aa7c7;font-size:12px;letter-spacing:2px}}.stat b{{display:block;font-size:40px;margin:6px 0 2px}}.stat small{{color:#9aa7c7}}
.incident{{position:relative;background:linear-gradient(160deg,#131c40,#0f1730);border:1px solid #26315c;border-radius:16px;padding:18px 20px 18px 26px;margin:14px 0;overflow:hidden;box-shadow:0 10px 30px #0005}}
.ibar{{position:absolute;left:0;top:0;bottom:0;width:6px}}
.incident header{{display:flex;gap:12px;align-items:center;flex-wrap:wrap}}.incident h3{{margin:0;font-size:19px}}
.sev{{color:#0b1020;font-weight:800;border-radius:6px;padding:3px 10px;font-size:12px;letter-spacing:1px}}
.ip{{color:#7dd3fc;font-family:Consolas,monospace;background:#0b1020;padding:4px 10px;border-radius:8px}}
.meta{{display:flex;gap:26px;flex-wrap:wrap;color:#9aa7c7;margin:12px 0}}.meta b{{color:#fff}}
.track{{height:8px;background:#0b1020;border-radius:99px;overflow:hidden;margin-bottom:12px}}.fill{{height:100%;border-radius:99px}}
details summary{{cursor:pointer;color:#f5c542;font-weight:700}}.cmd span{{color:#9aa7c7;font-size:12px;letter-spacing:1px;text-transform:uppercase}}
code{{display:block;background:#070c1c;border:1px solid #26315c;padding:9px 11px;border-radius:8px;margin:4px 0 10px;overflow-x:auto;color:#a5f3c5}}
.panel{{background:#101735cc;border:1px solid #26315c;border-radius:16px;padding:20px;margin-top:24px}}
textarea{{width:100%;height:170px;background:#0a1128;color:#e8ecf8;border:1px solid #2a3a75;border-radius:12px;padding:13px;font-family:Consolas,monospace;font-size:13px}}
input[type=text]{{background:#0a1128;color:#e8ecf8;border:1px solid #2a3a75;border-radius:9px;padding:10px 12px}}
button{{background:linear-gradient(145deg,#ffd95e,#f5c542);color:#0b1020;border:0;border-radius:10px;padding:12px 24px;font-weight:800;cursor:pointer;margin-right:10px}}
button.ghost{{background:#26315c;color:#e8ecf8}}footer{{color:#8b98bd;margin-top:26px;font-size:13px;line-height:1.6}}
.ok{{color:#9aa7c7}}</style></head><body><div class=wrap>
<div class=top><div class=brand><div class=shield>&#128737;</div><div><h1>Bank Server Defense Dashboard</h1>
<div class=sub>Defensive SOC console by Sifatuzzahan, Atto Shohoj. Browser-based dashboard: runs in your web browser.</div></div></div>
<div class=threat><i></i>THREAT LEVEL: {threat}</div></div>
{stats}{rows}
<section class=panel><h3 style="margin-top:0">Analyse server logs</h3>
<form method=post action=/analyse><p><label>Server name <input type=text name=server value="{html.escape(server)}"></label></p>
<textarea name=logs placeholder="Paste SSH auth.log, nginx access log or UFW log lines here">{html.escape(text)}</textarea>
<p><button type=submit>Analyse logs</button><button class=ghost type=submit formaction=/demo>Load demo logs</button></p></form></section>
<footer>Imported logs only, no live server connection. No address is blocked until your team runs a generated command on the server/firewall. Verify shared/NAT/VPN addresses before blocking. No tool can guarantee protection.</footer>
</div></body></html>'''

class H(BaseHTTPRequestHandler):
    def log_message(self, *a): pass
    def send_html(self, page):
        data = page.encode()
        self.send_response(200); self.send_header("Content-Type","text/html; charset=utf-8")
        self.send_header("Content-Length",str(len(data))); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        self.send_html(render())
    def do_POST(self):
        length = int(self.headers.get("Content-Length",0))
        form = parse_qs(self.rfile.read(length).decode("utf-8","replace"))
        server = form.get("server",["demo-bank-core-01"])[0][:80] or "demo-bank-core-01"
        if self.path == "/demo":
            text = "\n".join((ROOT/"sample-logs"/f).read_text() for f in
                ["01-demo-ssh-auth.log","02-demo-nginx.log","03-demo-ufw.log"])
        else:
            text = form.get("logs",[""])[0]
        result, incidents = analyse(text, server)
        self.send_html(render(text, server, result, incidents))

if __name__ == "__main__":
    print("Bank Server Defense Dashboard: http://127.0.0.1:8766/")
    ThreadingHTTPServer(("127.0.0.1",8766), H).serve_forever()
