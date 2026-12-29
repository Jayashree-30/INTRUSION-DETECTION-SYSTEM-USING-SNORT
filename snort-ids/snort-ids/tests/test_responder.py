import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard"))
from responder import Responder

def alert(ip="203.0.113.9", sev="high"):
    return dict(src=ip, severity=sev, msg="x", sid=1)

def make(mode, cmds, threshold=10):
    def runner(c):
        cmds.append(c); return (1 if "-C" in c else 0), ""
    f = tempfile.mktemp(suffix=".json")
    return Responder({"AUTOBLOCK": mode, "BLOCK_SCORE": str(threshold), "BLOCKLIST_FILE": f}, runner=runner), f

def test_blocks_after_threshold_with_iptables():
    cmds = []; r, _ = make("on", cmds)
    assert r.handle(alert(), now=100) is None          # 5 pts
    ent = r.handle(alert(), now=101)                   # 10 pts -> block
    assert ent and ent["status"] == "blocked"
    assert ["iptables", "-I", "INPUT", "-s", "203.0.113.9", "-j", "DROP"] in cmds

def test_window_expires_points():
    r, _ = make("on", [], threshold=10)
    r.handle(alert(), now=0)
    assert r.handle(alert(), now=1000) is None

def test_dry_mode_never_touches_firewall():
    cmds = []; r, _ = make("dry", cmds)
    r.handle(alert(), now=1); ent = r.handle(alert(), now=2)
    assert ent["status"] == "simulated" and cmds == []

def test_whitelist_and_off():
    cmds = []; r, _ = make("on", cmds)
    for t in range(5): assert r.handle(alert("127.0.0.1"), now=t) is None
    r2, _ = make("off", cmds)
    for t in range(5): assert r2.handle(alert(), now=t) is None

def test_low_severity_scores_zero():
    r, _ = make("on", [])
    for t in range(50): assert r.handle(alert(sev="low"), now=t) is None

def test_unblock_and_persistence():
    cmds = []; r, f = make("on", cmds)
    r.block("198.51.100.7", "manual")
    r2 = Responder({"AUTOBLOCK": "on", "BLOCKLIST_FILE": f}, runner=lambda c: (0, ""))
    assert "198.51.100.7" in r2.blocked
    assert r.unblock("198.51.100.7") and not r.unblock("198.51.100.7")
    assert any("-D" in c for c in cmds)
