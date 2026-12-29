"""Parser + incremental tailer for Snort 'fast' alert format.

12/15-10:21:03.123456  [**] [1:1000010:1] IDS TCP SYN port scan [**] \
[Classification: Attempted Information Leak] [Priority: 2] {TCP} 172.18.0.3:44321 -> 172.18.0.2:80
"""
import os
import re
import threading
from collections import Counter

ALERT_RE = re.compile(
    r"^(?P<ts>\d{2}/\d{2}(?:/\d{2})?-\d{2}:\d{2}:\d{2}\.\d+)\s+"
    r"\[\*\*\]\s+\[(?P<gid>\d+):(?P<sid>\d+):(?P<rev>\d+)\]\s+(?P<msg>.*?)\s+\[\*\*\]\s+"
    r"(?:\[Classification:\s*(?P<cls>[^\]]+)\]\s+)?"
    r"\[Priority:\s*(?P<pri>\d+)\]\s+\{(?P<proto>[A-Za-z0-9\-]+)\}\s+"
    r"(?P<src>[0-9a-fA-F\.:]+?)(?::(?P<sport>\d+))?\s+->\s+"
    r"(?P<dst>[0-9a-fA-F\.:]+?)(?::(?P<dport>\d+))?\s*$"
)
SEVERITY = {1: "high", 2: "medium", 3: "low"}


def parse_line(line):
    m = ALERT_RE.match(line.strip())
    if not m:
        return None
    d = m.groupdict()
    pri = int(d["pri"])
    return {
        "time": d["ts"], "sid": int(d["sid"]), "msg": d["msg"],
        "classification": d["cls"] or "Unclassified",
        "priority": pri, "severity": SEVERITY.get(pri, "low"), "proto": d["proto"],
        "src": d["src"], "sport": int(d["sport"]) if d["sport"] else None,
        "dst": d["dst"], "dport": int(d["dport"]) if d["dport"] else None,
    }


class AlertStore:
    """Tails an alert file. New alerts are kept in memory and queued for the worker."""

    def __init__(self, path, max_alerts=5000):
        self.path, self.max_alerts = path, max_alerts
        self.alerts, self.total, self._offset = [], 0, 0
        self._fresh = []
        self._lock = threading.Lock()

    def refresh(self):
        with self._lock:
            try:
                size = os.path.getsize(self.path)
            except OSError:
                return
            if size < self._offset:                      # truncated / rotated
                self._offset, self.alerts, self.total, self._fresh = 0, [], 0, []
            if size == self._offset:
                return
            with open(self.path, "r", errors="replace") as f:
                f.seek(self._offset)
                chunk = f.read()
            end = chunk.rfind("\n")
            if end == -1:
                return
            self._offset += len(chunk[: end + 1].encode("utf-8", "replace"))
            for line in chunk[: end + 1].splitlines():
                a = parse_line(line)
                if a:
                    self.total += 1
                    a["id"] = self.total
                    self.alerts.append(a)
                    self._fresh.append(a)
            if len(self.alerts) > self.max_alerts:
                self.alerts = self.alerts[-self.max_alerts:]

    def drain_new(self):
        """Alerts not yet handed to the notifier / responder."""
        with self._lock:
            out, self._fresh = self._fresh, []
        return out

    def prime(self):
        """Read what is already in the file without treating it as new."""
        self.refresh()
        self.drain_new()

    def clear(self):
        with self._lock:
            self.alerts, self.total, self._fresh = [], 0, []


def stats(alerts):
    from rules_meta import lookup
    by_msg = Counter(a["msg"] for a in alerts)
    by_src = Counter(a["src"] for a in alerts)
    by_sev = Counter(a["severity"] for a in alerts)
    by_min = Counter(a["time"][:11] for a in alerts)
    by_tactic = Counter((lookup(a["sid"]) or {}).get("tactic", "Other") for a in alerts)
    return {
        "total": len(alerts),
        "severity": {k: by_sev.get(k, 0) for k in ("high", "medium", "low")},
        "top_signatures": by_msg.most_common(8),
        "top_sources": by_src.most_common(8),
        "tactics": by_tactic.most_common(8),
        "timeline": sorted(by_min.items())[-30:],
    }
