"""Automatic response ("IPS-lite"): block sources that accumulate too many threat points.

AUTOBLOCK=off   do nothing
AUTOBLOCK=dry   decide and record, but do not touch the firewall (default, safe)
AUTOBLOCK=on    insert an iptables DROP rule for the offending source
"""
import ipaddress
import json
import os
import socket
import subprocess
import threading
import time

POINTS = {"high": 5, "medium": 2, "low": 0}


class Responder:
    def __init__(self, env=None, runner=None):
        e = os.environ if env is None else env
        self.mode = e.get("AUTOBLOCK", "dry").lower()
        if self.mode not in ("off", "dry", "on"):
            self.mode = "dry"
        self.threshold = int(e.get("BLOCK_SCORE", "80"))
        self.window = int(e.get("BLOCK_WINDOW", "120"))
        self.state_file = e.get("BLOCKLIST_FILE", "blocklist.json")
        self.whitelist = self._whitelist(e.get("WHITELIST", ""))
        self.runner = runner or self._run
        self._events, self._lock = {}, threading.Lock()
        self.blocked = self._load()
        if self.mode == "on":                              # re-apply after a container restart
            for ip, ent in self.blocked.items():
                if ent["status"] == "blocked":
                    self._apply(ip)

    # ---- helpers -------------------------------------------------------
    @staticmethod
    def _whitelist(extra):
        wl = {"127.0.0.1", "::1"}
        wl.update(x.strip() for x in extra.split(",") if x.strip())
        try:                                               # never block ourselves
            wl.update(socket.gethostbyname_ex(socket.gethostname())[2])
        except OSError:
            pass
        return wl

    @staticmethod
    def _run(cmd):
        try:
            r = subprocess.run(cmd, capture_output=True, text=True, timeout=10)
            return r.returncode, r.stderr
        except FileNotFoundError:
            return 127, f"{cmd[0]} is not installed"
        except Exception as ex:
            return 1, str(ex)

    def _load(self):
        try:
            with open(self.state_file) as f:
                return json.load(f)
        except (OSError, ValueError):
            return {}

    def _save(self):
        try:
            with open(self.state_file, "w") as f:
                json.dump(self.blocked, f, indent=1)
        except OSError:
            pass

    def _apply(self, ip):
        tool = "ip6tables" if ":" in ip else "iptables"
        rc, _ = self.runner([tool, "-C", "INPUT", "-s", ip, "-j", "DROP"])
        if rc == 0:
            return True, ""
        rc, err = self.runner([tool, "-I", "INPUT", "-s", ip, "-j", "DROP"])
        return rc == 0, (err or "").strip()

    # ---- public API ----------------------------------------------------
    def handle(self, a, now=None):
        """Feed one alert; returns the block entry if this alert caused a block."""
        if self.mode == "off":
            return None
        ip = a["src"]
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            return None
        pts = POINTS.get(a["severity"], 0)
        if pts == 0 or ip in self.whitelist or ip in self.blocked:
            return None
        now = time.time() if now is None else now
        with self._lock:
            ev = [(t, p) for t, p in self._events.get(ip, []) if now - t <= self.window] + [(now, pts)]
            self._events[ip] = ev
            score = sum(p for _, p in ev)
        if score >= self.threshold:
            return self.block(ip, f"{score} threat points in {self.window}s (last: {a['msg']})", auto=True)
        return None

    def block(self, ip, reason="manual", auto=False):
        ipaddress.ip_address(ip)
        if ip in self.whitelist:
            raise ValueError("address is whitelisted")
        if self.mode == "on":
            ok, err = self._apply(ip)
            status = "blocked" if ok else f"failed: {err or 'firewall error'}"
        else:
            status = "simulated"
        ent = {"ip": ip, "time": time.strftime("%Y-%m-%d %H:%M:%S"), "reason": reason, "auto": auto, "status": status}
        self.blocked[ip] = ent
        self._save()
        return ent

    def unblock(self, ip):
        ent = self.blocked.pop(ip, None)
        if not ent:
            return False
        if self.mode == "on" and ent["status"] == "blocked":
            tool = "ip6tables" if ":" in ip else "iptables"
            self.runner([tool, "-D", "INPUT", "-s", ip, "-j", "DROP"])
        with self._lock:
            self._events.pop(ip, None)
        self._save()
        return True

    def listing(self):
        return sorted(self.blocked.values(), key=lambda x: x["time"], reverse=True)
