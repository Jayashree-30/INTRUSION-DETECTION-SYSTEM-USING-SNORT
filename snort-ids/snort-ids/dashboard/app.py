"""Snort IDS console: live alerts, MITRE ATT&CK context, notifications and auto-response.

    ALERT_FILE=/var/log/snort/alert AUTOBLOCK=dry python app.py
    python app.py --demo          # synthetic alerts, no Snort needed
"""
import csv, io, os, sys, threading, time
from flask import Flask, jsonify, request, send_from_directory, Response
from alert_parser import AlertStore, stats
from notifier import Notifier
from responder import Responder
from rules_meta import RULES, lookup, attack_url

ALERT_FILE = os.environ.get("ALERT_FILE", "/var/log/snort/alert")
app = Flask(__name__, static_folder="static")
store = AlertStore(ALERT_FILE)
notifier = Notifier()
responder = Responder()
STARTED = time.time()


def decorate(a):
    m = lookup(a["sid"]) or {}
    b = dict(a)
    b.update(tactic=m.get("tactic"), tid=m.get("tid"), technique=m.get("technique"),
             what=m.get("what"), why=m.get("why"), action=m.get("action"),
             url=attack_url(m["tid"]) if m.get("tid") else None,
             blocked=a["src"] in responder.blocked)
    return b


def worker():
    """Runs in the background so notifications/blocking work even if nobody has the page open."""
    while True:
        try:
            store.refresh()
            for a in store.drain_new():
                notifier.notify(a)
                responder.handle(a)
        except Exception as ex:                 # keep the worker alive no matter what
            print("worker error:", ex, file=sys.stderr)
        time.sleep(1)


def _json_only():
    return request.is_json                     # blocks cross-site form posts (basic CSRF guard)


@app.route("/")
def index():
    return send_from_directory(app.static_folder, "index.html")


@app.route("/api/alerts")
def api_alerts():
    store.refresh()
    limit = min(int(request.args.get("limit", 100)), 1000)
    sev, q = request.args.get("severity"), (request.args.get("q") or "").lower()
    rows = store.alerts
    if sev:
        rows = [a for a in rows if a["severity"] == sev]
    if q:
        rows = [a for a in rows if q in (a["msg"] + a["src"] + a["dst"]).lower()]
    return jsonify(alerts=[decorate(a) for a in rows[-limit:][::-1]], total=store.total)


@app.route("/api/stats")
def api_stats():
    store.refresh()
    return jsonify(stats(store.alerts))


@app.route("/api/status")
def api_status():
    return jsonify(mode=responder.mode, threshold=responder.threshold, window=responder.window,
                   channels=notifier.channels(), notified=notifier.sent, notify_errors=notifier.errors,
                   blocked=len(responder.blocked), uptime=int(time.time() - STARTED), rules=len(RULES))


@app.route("/api/rules")
def api_rules():
    return jsonify([dict(sid=s, url=attack_url(m["tid"]), **m) for s, m in sorted(RULES.items())])


@app.route("/api/blocklist")
def api_blocklist():
    return jsonify(responder.listing())


@app.route("/api/block", methods=["POST"])
def api_block():
    if not _json_only():
        return jsonify(error="JSON body required"), 415
    try:
        return jsonify(responder.block((request.json or {}).get("ip", ""), "blocked manually from dashboard"))
    except ValueError as ex:
        return jsonify(error=str(ex)), 400


@app.route("/api/unblock", methods=["POST"])
def api_unblock():
    if not _json_only():
        return jsonify(error="JSON body required"), 415
    return jsonify(ok=responder.unblock((request.json or {}).get("ip", "")))


@app.route("/api/notify/test", methods=["POST"])
def api_notify_test():
    if not _json_only():
        return jsonify(error="JSON body required"), 415
    fake = dict(sid=0, msg="Test notification from the Snort IDS console", severity="high", priority=1,
                proto="TCP", src="192.0.2.1", sport=1234, dst="192.0.2.2", dport=80, time="now")
    return jsonify(sent=notifier.notify(fake, force=True), channels=notifier.channels(), errors=notifier.errors)


@app.route("/api/export.csv")
def api_export():
    store.refresh()
    buf = io.StringIO()
    cols = ["time", "sid", "msg", "classification", "priority", "proto", "src", "sport", "dst", "dport"]
    w = csv.DictWriter(buf, fieldnames=cols, extrasaction="ignore")
    w.writeheader(); w.writerows(store.alerts)
    return Response(buf.getvalue(), mimetype="text/csv",
                    headers={"Content-Disposition": "attachment; filename=snort_alerts.csv"})


@app.route("/api/clear", methods=["POST"])
def api_clear():
    if not _json_only():
        return jsonify(error="JSON body required"), 415
    store.clear()
    return jsonify(ok=True)


if __name__ == "__main__":
    if "--demo" in sys.argv:
        from demo_data import write_demo
        ALERT_FILE = os.environ.get("ALERT_FILE", "demo_alerts.log")
        write_demo(ALERT_FILE)
        store.path = ALERT_FILE
    store.prime()                               # existing lines are history, not new events
    threading.Thread(target=worker, daemon=True).start()
    app.run(host=os.environ.get("HOST", "0.0.0.0"), port=int(os.environ.get("PORT", 5000)), threaded=True)
