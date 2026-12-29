import os, re, sys
ROOT = os.path.join(os.path.dirname(__file__), "..")
sys.path.insert(0, os.path.join(ROOT, "dashboard"))
from rules_meta import RULES

def test_every_rule_is_documented_and_vice_versa():
    sids = {int(x) for x in re.findall(r"sid:(\d+);", open(os.path.join(ROOT, "rules", "local.rules")).read())}
    assert sids == set(RULES), (sids ^ set(RULES))

def test_each_entry_complete():
    for sid, m in RULES.items():
        for k in ("name", "tactic", "tid", "technique", "what", "why", "action"):
            assert m.get(k), (sid, k)
