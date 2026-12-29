import os, sys, tempfile
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "dashboard"))
from alert_parser import parse_line, AlertStore, stats

TCP = ("12/15-10:21:03.123456  [**] [1:1000010:1] IDS TCP SYN port scan [**] "
       "[Classification: Attempted Information Leak] [Priority: 2] {TCP} 172.18.0.3:44321 -> 172.18.0.2:80")
ICMP = ("12/15-10:21:04.000001  [**] [1:1000001:1] IDS ICMP ping detected [**] "
        "[Classification: Misc activity] [Priority: 3] {ICMP} 172.18.0.3 -> 172.18.0.2")


def test_parse_tcp():
    a = parse_line(TCP)
    assert a["sid"] == 1000010 and a["src"] == "172.18.0.3" and a["sport"] == 44321
    assert a["dport"] == 80 and a["severity"] == "medium"


def test_parse_icmp_without_ports():
    a = parse_line(ICMP)
    assert a["sport"] is None and a["proto"] == "ICMP" and a["severity"] == "low"


def test_garbage_ignored():
    assert parse_line("not an alert") is None


def test_store_tails_incrementally_and_stats():
    with tempfile.NamedTemporaryFile("w", delete=False, suffix=".log") as f:
        f.write(TCP + "\n")
        path = f.name
    s = AlertStore(path)
    s.refresh(); assert s.total == 1
    with open(path, "a") as f:
        f.write(ICMP + "\n")
    s.refresh(); assert s.total == 2
    st = stats(s.alerts)
    assert st["total"] == 2 and st["severity"]["medium"] == 1
    os.unlink(path)
