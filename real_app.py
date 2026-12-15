"""
Author: Asad Javed  |  Registration No: CSEC231102065  |  Course: BS Cyber Security  |  Semester: 7th Semester  |  Khwaja Fareed University of Engineering & Information Technology, Rahim Yar Khan
REAL DoS-rate detector (single file, no installs).
Run:  python real_app.py
Dashboard (this laptop):  http://127.0.0.1:8080/dashboard
Visitor page (phones / other laptops on same WiFi):  http://<LAPTOP-IP>:8080/visit
Every request is a real HTTP request; the source IP is the real device IP.
"""
import json
import os
import socket
import sys
import threading
import time
from collections import deque, defaultdict
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

PORT = 8080
cfg = {"window": 5, "threshold": 30, "block": 20}
lock = threading.Lock()
history = defaultdict(deque)
blocked_until = {}
secs = {}
alerts = []
feed = deque(maxlen=12)
stats = {"total": 0, "allowed": 0, "blocked": 0, "alerts": 0}
HERE = os.path.dirname(os.path.abspath(__file__))


def lan_ips():
    ips = []
    try:
        t = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        t.connect(("8.8.8.8", 80))   # no packet is sent; just picks the WiFi interface
        ips.append(t.getsockname()[0])
        t.close()
    except Exception:
        pass
    try:
        for i in socket.getaddrinfo(socket.gethostname(), None, socket.AF_INET):
            ips.append(i[4][0])
    except Exception:
        pass
    out = []
    for ip in ips:
        if ip not in out and not ip.startswith("127.") and not ip.startswith("169.254."):
            out.append(ip)
    return out or ["127.0.0.1"]


def bucket(now, i):
    s = int(now)
    secs.setdefault(s, [0, 0])[i] += 1
    for old in [k for k in secs if k < s - 70]:
        del secs[old]


def check(ip, real):
    now = time.time()
    with lock:
        stats["total"] += 1
        d = None
        if ip in blocked_until:
            if now < blocked_until[ip]:
                d = "BLOCKED"
            else:
                del blocked_until[ip]
                history[ip].clear()
        if d is None:
            q = history[ip]
            q.append(now)
            while q and q[0] < now - cfg["window"]:
                q.popleft()
            if len(q) > cfg["threshold"]:
                blocked_until[ip] = now + cfg["block"]
                d = "ALERT"
                stats["alerts"] += 1
                msg = (f"{time.strftime('%H:%M:%S')}  ALERT: {ip} sent > {cfg['threshold']} "
                       f"requests in {cfg['window']}s. BLOCKED for {cfg['block']}s")
                alerts.append(msg)
                print(msg)
                with open(os.path.join(HERE, "alerts.log"), "a") as f:
                    f.write(msg + "\n")
            else:
                d = "ALLOWED"
        if d == "ALLOWED":
            stats["allowed"] += 1
            bucket(now, 0)
        else:
            stats["blocked"] += 1
            bucket(now, 1)
        feed.appendleft({"t": time.strftime("%H:%M:%S"), "ip": ip, "r": d, "real": real})
        return d


def snapshot():
    now = time.time()
    with lock:
        src = []
        for ip, q in history.items():
            c = sum(1 for t in q if t > now - cfg["window"])
            bl = max(0, round(blocked_until.get(ip, 0) - now))
            if c or bl:
                src.append({"ip": ip, "count": c, "blocked": bl})
        src.sort(key=lambda s: (-s["count"], -s["blocked"]))
        s0 = int(now)
        return {"v": "v3", "lan": LAN, "lans": LANS, "port": PORT, "stats": dict(stats), "cfg": dict(cfg),
                "sources": src[:8], "alerts": alerts[-8:], "feed": list(feed),
                "series": [secs.get(s, [0, 0]) for s in range(s0 - 59, s0 + 1)]}


def reset():
    with lock:
        history.clear(); blocked_until.clear(); secs.clear(); alerts.clear(); feed.clear()
        for k in stats:
            stats[k] = 0


DASHBOARD = r'''<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Live DoS Rate Detector</title>
<style>
:root{--bg:#0b1220;--card:#131c2e;--tx:#e6edf7;--mut:#8aa0bd;--ok:#2ecc71;--bad:#ff4d4f;--warn:#f5a623;--ac:#4da3ff}
*{box-sizing:border-box}body{margin:0;font-family:system-ui,Segoe UI,Arial,sans-serif;background:var(--bg);color:var(--tx);padding:16px}
h1{font-size:22px;margin:0 0 4px}.sub{color:var(--mut);font-size:13px;margin-bottom:14px}
.grid{display:grid;gap:12px}.stats{grid-template-columns:repeat(4,1fr)}.main{grid-template-columns:2fr 1fr;margin-top:12px}
.card{background:var(--card);border-radius:10px;padding:14px;border:1px solid #1f2c45}
.stat b{display:block;font-size:30px}.stat span{color:var(--mut);font-size:12px;text-transform:uppercase;letter-spacing:.05em}
canvas{width:100%;height:auto;display:block}
table{width:100%;border-collapse:collapse;font-size:13px}td,th{padding:5px 4px;text-align:left}th{color:var(--mut);font-weight:500}
.bar{height:8px;background:#22314d;border-radius:4px;overflow:hidden;min-width:70px}.bar i{display:block;height:100%}
.tag{padding:2px 8px;border-radius:10px;font-size:11px;font-weight:600}
.ok{background:#12351f;color:var(--ok)}.bl{background:#4a1618;color:var(--bad)}.rl{background:#14243d;color:var(--ac)}
button{background:var(--ac);color:#04101f;border:0;padding:9px 14px;border-radius:8px;font-weight:700;cursor:pointer;margin-right:6px}
button.red{background:var(--bad);color:#fff}button.gr{background:#2a3a58;color:var(--tx)}
.ctl{display:flex;flex-wrap:wrap;gap:16px;align-items:center;margin-top:12px}
.ctl label{font-size:13px;color:var(--mut)}.ctl input{vertical-align:middle}
#log div{font-size:12px;padding:6px 8px;margin-bottom:5px;border-left:3px solid var(--bad);background:#2a1519;border-radius:4px}
h3{margin:0 0 8px;font-size:14px;color:var(--mut);font-weight:600}
.flash{animation:f .6s}@keyframes f{50%{background:#5a1a1d}}
.big{font-size:20px;color:var(--ac);font-weight:700;word-break:break-all}
@media(max-width:800px){.stats{grid-template-columns:1fr 1fr}.main{grid-template-columns:1fr}}
</style></head><body>
<h1>Live Network Request Monitor (REAL v3) <span id="st" style="font-size:13px;margin-left:10px;color:var(--mut)">connecting...</span></h1>
<div class="sub">Real HTTP server &middot; sliding window per source IP &rarr; Alert &rarr; Auto-block (HTTP 429)</div>
<div class="grid stats">
<div class="card stat"><span>Total requests</span><b id="t">0</b></div>
<div class="card stat"><span>Allowed</span><b id="a" style="color:var(--ok)">0</b></div>
<div class="card stat"><span>Blocked</span><b id="b" style="color:var(--bad)">0</b></div>
<div class="card stat" id="alc"><span>Alerts</span><b id="al" style="color:var(--warn)">0</b></div>
</div>
<div class="grid main">
<div class="card"><h3>Requests per second (last 60 s)</h3><canvas id="ch" width="900" height="260"></canvas>
<div style="font-size:12px;color:var(--mut)"><span style="color:var(--ok)">&#9632;</span> Allowed &nbsp; <span style="color:var(--bad)">&#9632;</span> Blocked</div></div>
<div class="card"><h3>Alerts (from server)</h3><div id="log"></div></div>
</div>
<div class="grid main">
<div class="card"><h3>Top sources (requests in current window)</h3>
<table><thead><tr><th>Source IP</th><th>In window</th><th style="width:35%">Load vs threshold</th><th>Status</th></tr></thead><tbody id="tb"></tbody></table></div>
<div class="card"><h3>Join the demo from your phone / laptop (same WiFi)</h3>
<div class="big" id="url">...</div><div id="url2" style="font-size:12px;color:var(--warn);margin-top:6px"></div><div style="font-size:12px;color:var(--mut);margin-top:6px">Open this link, press FLOOD, and watch your own device get blocked here.</div></div>
</div>
<div class="card" style="margin-top:12px"><h3>Live request feed (every real request received by the server)</h3>
<table><thead><tr><th>Time</th><th>Source IP</th><th>Device</th><th>Server reply</th></tr></thead><tbody id="fd"></tbody></table></div>
<div class="card" style="margin-top:12px">
<button class="red" onclick="attack()">&#9889; Demo attack (from this browser)</button><button class="gr" onclick="resetAll()">Reset</button>
<label style="font-size:13px;color:var(--mut)"><input type="checkbox" id="nt"> Add 8 demo normal users</label>
<span id="msg" style="margin-left:10px;color:var(--warn);font-size:13px"></span>
<div class="ctl">
<label>Threshold: <b id="thv">30</b> req <input id="th" type="range" min="5" max="150" value="30" oninput="thv.textContent=this.value" onchange="cfg()"></label>
<label>Window: <b id="wv">5</b> s <input id="w" type="range" min="1" max="15" value="5" oninput="wv.textContent=this.value" onchange="cfg()"></label>
<label>Block time: <b id="bv">20</b> s <input id="bt" type="range" min="5" max="60" value="20" oninput="bv.textContent=this.value" onchange="cfg()"></label>
</div></div>
<script>
const $=id=>document.getElementById(id);let first=true,an=1,lastAl=0,TH=30;
function cfg(){fetch(`/config?threshold=${th.value}&window=${w.value}&block=${bt.value}`)}
function resetAll(){fetch('/reset');lastAl=0}
function beep(){try{const a=new(window.AudioContext||webkitAudioContext)(),o=a.createOscillator(),g=a.createGain();
o.connect(g);g.connect(a.destination);o.frequency.value=880;g.gain.value=.05;o.start();o.stop(a.currentTime+.25)}catch(e){}}
function attack(){const ip='10.0.0.'+(an++),end=Date.now()+10000;$('msg').textContent='Demo attack from '+ip+' ...';
const h=setInterval(()=>{if(Date.now()>end){clearInterval(h);$('msg').textContent='';return}
for(let i=0;i<3;i++)fetch('/',{headers:{'X-Test-IP':ip}}).catch(()=>{})},50)}
const normals=[];for(let i=0;i<8;i++)normals.push(['192.168.1.'+(10+i),.3+Math.random()*.9]);
setInterval(()=>{if(!$('nt').checked)return;normals.forEach(([ip,r])=>{if(Math.random()<r*.2)fetch('/',{headers:{'X-Test-IP':ip}}).catch(()=>{})})},200);
async function poll(){let d;try{d=await(await fetch('/stats')).json()}catch(e){$('st').textContent='\u25CF Server disconnected';$('st').style.color='var(--bad)';return}
if(!d.stats){$('st').textContent='\u25CF OLD server is running! Close all black windows, run real_app.py again';$('st').style.color='var(--bad)';return}
$('st').textContent='\u25CF LIVE: server connected';$('st').style.color='var(--ok)';render(d)}
function render(d){const s=d.stats;TH=d.cfg.threshold;$('url').textContent='http://'+d.lan+':'+d.port+'/visit';$('url2').textContent=d.lans.length>1?'If the link above does not open, try IP: '+d.lans.slice(1).join('  or  '):'';
if(first){first=false;th.value=d.cfg.threshold;w.value=d.cfg.window;bt.value=d.cfg.block;thv.textContent=th.value;wv.textContent=w.value;bv.textContent=bt.value}
$('t').textContent=s.total;$('a').textContent=s.allowed;$('b').textContent=s.blocked;$('al').textContent=s.alerts;
if(s.alerts>lastAl){beep();const c=$('alc');c.classList.remove('flash');void c.offsetWidth;c.classList.add('flash')}lastAl=s.alerts;
$('log').innerHTML=d.alerts.slice().reverse().map(m=>`<div>${m}</div>`).join('');
$('tb').innerHTML=d.sources.map(r=>{const p=Math.min(100,r.count/TH*100),col=r.blocked?'var(--bad)':p>70?'var(--warn)':'var(--ok)';
return `<tr><td>${r.ip}</td><td>${r.count}</td><td><div class="bar"><i style="width:${p}%;background:${col}"></i></div></td><td>${r.blocked?`<span class="tag bl">BLOCKED ${r.blocked}s</span>`:'<span class="tag ok">OK</span>'}</td></tr>`}).join('');
$('fd').innerHTML=d.feed.map(f=>`<tr><td>${f.t}</td><td>${f.ip}</td><td><span class="tag rl">${f.real?'REAL DEVICE':'demo IP'}</span></td><td>${f.r=='ALLOWED'?'<span class="tag ok">200 OK</span>':f.r=='ALERT'?'<span class="tag bl">ALERT &rarr; 429</span>':'<span class="tag bl">429 BLOCKED</span>'}</td></tr>`).join('');
draw(d.series)}
function draw(sr){const c=$('ch'),x=c.getContext('2d'),w=c.width,h=c.height;x.clearRect(0,0,w,h);
const mx=Math.max(20,...sr.map(b=>b[0]+b[1])),st=w/59;
x.strokeStyle='#22314d';x.fillStyle='#8aa0bd';x.font='12px sans-serif';
for(let i=0;i<=4;i++){const y=h-20-(h-30)*i/4;x.beginPath();x.moveTo(30,y);x.lineTo(w,y);x.stroke();x.fillText(Math.round(mx*i/4),0,y+4)}
[[0,'#2ecc71'],[1,'#ff4d4f']].forEach(([k,col])=>{x.strokeStyle=col;x.lineWidth=2.5;x.beginPath();
sr.forEach((b,i)=>{const px=i*st,py=h-20-(h-30)*b[k]/mx;i?x.lineTo(px,py):x.moveTo(px,py)});x.stroke()})}
poll();setInterval(poll,500);
</script></body></html>'''

VISIT = r'''<!DOCTYPE html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>Server Test</title>
<style>
body{margin:0;font-family:system-ui,Arial;background:#0b1220;color:#e6edf7;text-align:center;padding:24px;transition:background .3s}
body.bad{background:#5a1216}
button{font-size:20px;padding:16px 22px;margin:8px;border:0;border-radius:12px;font-weight:700;cursor:pointer;width:85%;max-width:360px}
h1{font-size:34px;margin:16px 0}#st{font-size:26px;font-weight:800;margin:12px 0}
</style></head><body>
<h2>Server Test Page</h2><p>Your device IP: <b id="ip">...</b></p>
<div id="st" style="color:#2ecc71">&#10003; Connected</div>
<button style="background:#2ecc71;color:#04101f" onclick="normal()">Behave normally (1 request/sec)</button>
<button style="background:#ff4d4f;color:#fff" onclick="flood()">&#9889; ATTACK: FLOOD for 5 seconds</button>
<h1><span style="color:#2ecc71">OK: <span id="ok">0</span></span> &nbsp; <span style="color:#ff4d4f">Blocked: <span id="bl">0</span></span></h1>
<script>
const $=id=>document.getElementById(id);let ok=0,bl=0,until=0;
fetch('/whoami').then(r=>r.text()).then(t=>$('ip').textContent=t);
function upd(){$('ok').textContent=ok;$('bl').textContent=bl}
function send(){fetch('/').then(r=>{if(r.status==200)ok++;else{bl++;if(until<Date.now())until=Date.now()+(parseInt(r.headers.get('Retry-After'))||20)*1000}upd()}).catch(()=>{})}
setInterval(()=>{const left=Math.ceil((until-Date.now())/1000);
if(left>0){document.body.className='bad';$('st').style.color='#fff';$('st').textContent='\uD83D\uDEAB BLOCKED by server ('+left+'s)'}
else{document.body.className='';$('st').style.color='#2ecc71';$('st').textContent=until?'\u2713 Unblocked - you can send again':'\u2713 Connected'}},250);
function flood(){const end=Date.now()+5000,h=setInterval(()=>{if(Date.now()>end)return clearInterval(h);for(let i=0;i<3;i++)send()},30)}
function normal(){let n=0;const h=setInterval(()=>{send();if(++n>=10)clearInterval(h)},1000)}
</script></body></html>'''


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def reply(self, code, body, ctype="text/plain", extra=None):
        data = body.encode("utf-8") if isinstance(body, str) else body
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Cache-Control", "no-store")
        for k, v in (extra or {}).items():
            self.send_header(k, v)
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        u = urlparse(self.path)
        if u.path == "/dashboard":
            return self.reply(200, DASHBOARD, "text/html; charset=utf-8")
        if u.path == "/visit":
            return self.reply(200, VISIT, "text/html; charset=utf-8")
        if u.path == "/whoami":
            return self.reply(200, self.client_address[0])
        if u.path == "/stats":
            return self.reply(200, json.dumps(snapshot()), "application/json")
        if u.path == "/config":
            q = parse_qs(u.query)
            for k in cfg:
                if k in q:
                    cfg[k] = max(1, int(q[k][0]))
            return self.reply(200, "ok")
        if u.path == "/reset":
            reset()
            return self.reply(200, "ok")

        # Everything else = the protected website, rate limited per source IP.
        # Real devices are identified by their real socket address.
        # X-Test-IP is only for the one-laptop demo button (never trust it in production).
        fake = self.headers.get("X-Test-IP")
        ip = fake or self.client_address[0]
        if check(ip, real=not fake) in ("ALERT", "BLOCKED"):
            return self.reply(429, "Too Many Requests", extra={"Retry-After": str(cfg["block"])})
        self.reply(200, "Hello! Request accepted.")


if __name__ == "__main__":
    LANS = lan_ips()
    LAN = LANS[0]
    try:
        srv = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    except OSError:
        print(f"\nERROR: port {PORT} is already used by an OLD server.")
        print("Close every black server window (or press Ctrl+C in them), then run again.")
        sys.exit(1)
    print("=" * 62)
    print(" REAL v3 server running")
    print(f" Dashboard (this laptop): http://127.0.0.1:{PORT}/dashboard")
    print(" PHONE / VISITOR link (open this on the phone):")
    for ip in LANS:
        print(f"      http://{ip}:{PORT}/visit")
    print("=" * 62)
    srv.serve_forever()
