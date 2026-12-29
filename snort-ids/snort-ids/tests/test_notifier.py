import json, os, sys, threading
from http.server import BaseHTTPRequestHandler, HTTPServer
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard"))
from notifier import Notifier

GOT = []
class H(BaseHTTPRequestHandler):
    def do_POST(self):
        GOT.append((self.path, self.rfile.read(int(self.headers["Content-Length"])).decode()))
        self.send_response(200); self.end_headers(); self.wfile.write(b"{}")
    def log_message(self, *a): pass

def server():
    s = HTTPServer(("127.0.0.1", 0), H); threading.Thread(target=s.serve_forever, daemon=True).start(); return s

A = dict(sid=1000030, msg="IDS WEB SQL injection", severity="high", priority=1, proto="TCP",
         src="1.2.3.4", sport=5, dst="5.6.7.8", dport=80, time="t")

def test_no_channels_is_noop():
    assert Notifier({}).notify(A) == []

def test_webhook_cooldown_and_priority():
    s = server(); GOT.clear()
    n = Notifier({"WEBHOOK_URL": f"http://127.0.0.1:{s.server_port}/hook", "NOTIFY_COOLDOWN": "60"})
    assert n.notify(A, now=100) == ["webhook"]
    assert n.notify(A, now=110) == []                       # cooldown
    assert n.notify(A, now=200) == ["webhook"]              # cooldown over
    assert n.notify(dict(A, priority=2, severity="medium"), now=300) == []   # below threshold
    body = json.loads(GOT[0][1]); assert "SQL injection" in body["text"] and body["alert"]["sid"] == 1000030

def test_telegram_request_shape():
    s = server(); GOT.clear()
    n = Notifier({"TELEGRAM_BOT_TOKEN": "TOK", "TELEGRAM_CHAT_ID": "42", "TELEGRAM_API": f"http://127.0.0.1:{s.server_port}"})
    assert n.notify(A) == ["telegram"]
    assert GOT[0][0] == "/botTOK/sendMessage" and "chat_id=42" in GOT[0][1]

def test_channel_failure_is_contained():
    n = Notifier({"WEBHOOK_URL": "http://127.0.0.1:9/none"})
    assert n.notify(A) == [] and n.errors
