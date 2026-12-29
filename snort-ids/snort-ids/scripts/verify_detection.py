#!/usr/bin/env python3
"""Checks that every custom rule fired at least once. Usage: verify_detection.py <alert file>"""
import os, re, sys
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard"))
from alert_parser import parse_line
from rules_meta import RULES

path = sys.argv[1] if len(sys.argv) > 1 else "/var/log/snort/alert"
seen = {}
for line in open(path, errors="replace"):
    a = parse_line(line)
    if a:
        seen[a["sid"]] = seen.get(a["sid"], 0) + 1
print(f"{'SID':<9}{'RESULT':<8}{'HITS':<6}RULE")
bad = 0
for sid, m in sorted(RULES.items()):
    ok = sid in seen
    bad += not ok
    print(f"{sid:<9}{'PASS' if ok else 'FAIL':<8}{seen.get(sid, 0):<6}{m['name']}")
print(f"\n{len(RULES) - bad}/{len(RULES)} rules detected an attack.")
sys.exit(1 if bad else 0)
