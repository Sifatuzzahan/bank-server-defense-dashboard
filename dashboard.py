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
    rows = ""
    if incidents is not None:
        cards = "".join(
            f'<div class="card"><b>{len(incidents)}</b><span>Incidents</span></div>'
            f'<div class="card"><b>{result.total_lines}</b><span>Log lines</span></div>'
            f'<div class="card"><b>{result.parsed}</b><span>Parsed</span></div>'
            f'<div class="card"><b>{sum(1 for i in incidents if i.severity=="critical")}</b><span>Critical</span></div>')
        for i in incidents:
            cmds = block_commands(i.ip, f"{i.type} - {i.attempts} attempts")
            cmd_html = "".join(f"<div><span>{html.escape(k)}</span><code>{html.escape(v)}</code></div>" for k,v in cmds.items())
            users = ", ".join(sorted(i.usernames)) if getattr(i,"usernames",None) else "-"
            rows += f'''<section class="incident"><header><span class="sev" style="background:{SEV.get(i.severity,'#888')}">{html.escape(i.severity.upper())}</span>
            <h3>{html.escape(i.type)}</h3><span class="ip">{html.escape(i.ip)}</span></header>
            <p>Attempts: <b>{i.attempts}</b> &nbsp; Successes: <b>{getattr(i,'successes',0)}</b> &nbsp; Users: {html.escape(users)}</p>
            <details><summary>Block commands (review, then run on server/firewall)</summary>{cmd_html}</details></section>'''
        if not incidents:
            rows = '<p class="ok">No incidents detected in these logs.</p>'
        body = f'<div class="cards">{cards}</div>{rows}'
    else:
        body = '<p class="hint">Paste SSH, nginx/Apache or UFW logs below, or load the safe demo logs, then press Analyse.</p>'
    return f'''<!doctype html><html lang="en"><head><meta charset="utf-8"><title>Bank Server Defense Dashboard</title>
<style>body{{background:#0b1020;color:#e8ecf8;font-family:Segoe UI,Arial,sans-serif;margin:0;padding:28px}}
h1{{margin:0 0 4px}} .sub{{color:#9aa7c7;margin-bottom:20px}} .cards{{display:flex;gap:14px;flex-wrap:wrap;margin:18px 0}}
.card{{background:#151c36;border:1px solid #26315c;border-radius:12px;padding:16px 22px;min-width:120px}}
.card b{{font-size:30px;display:block}} .card span{{color:#9aa7c7}}
.incident{{background:#121a33;border:1px solid #26315c;border-radius:12px;padding:16px 20px;margin:14px 0}}
.incident header{{display:flex;gap:12px;align-items:center}} .incident h3{{margin:0}}
.sev{{color:#0b1020;font-weight:700;border-radius:6px;padding:2px 10px;font-size:12px}}
.ip{{color:#7dd3fc;font-family:Consolas,monospace}} code{{display:block;background:#0b1020;padding:8px 10px;border-radius:8px;margin:4px 0 10px;overflow-x:auto}}
textarea{{width:100%;height:180px;background:#0f1730;color:#e8ecf8;border:1px solid #26315c;border-radius:10px;padding:12px;box-sizing:border-box}}
input[type=text]{{background:#0f1730;color:#e8ecf8;border:1px solid #26315c;border-radius:8px;padding:9px 12px}}
button{{background:#f5c542;color:#0b1020;border:0;border-radius:8px;padding:10px 20px;font-weight:700;cursor:pointer;margin-right:10px}}
button.ghost{{background:#26315c;color:#e8ecf8}} .hint,.ok{{color:#9aa7c7}} footer{{color:#9aa7c7;margin-top:26px;font-size:13px}}</style></head>
<body><h1>Bank Server Defense Dashboard</h1><div class="sub">Defensive SOC console by Sifatuzzahan, Atto Shohoj. Browser-based dashboard: runs in your web browser. Imported logs only, no live server connection.</div>
{body}
<form method="post" action="/analyse">
<p><label>Server name <input type="text" name="server" value="{html.escape(server)}"></label></p>
<textarea name="logs" placeholder="Paste SSH auth.log, nginx access log or UFW log lines here">{html.escape(text)}</textarea>
<p><button type="submit">Analyse logs</button><button class="ghost" type="submit" formaction="/demo">Load demo logs</button></p></form>
<footer>No address is blocked until your team runs a generated command on the server/firewall. Verify shared/NAT/VPN addresses before blocking. No tool can guarantee protection.</footer>
</body></html>'''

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
