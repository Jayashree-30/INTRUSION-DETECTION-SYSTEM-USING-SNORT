"""Generate a realistic sample alert file so the dashboard can be shown without Snort."""
import random
from datetime import datetime, timedelta

SIGS = [
    (1000001, "IDS ICMP ping detected", "Misc activity", 3, "ICMP", False),
    (1000010, "IDS TCP SYN port scan", "Attempted Information Leak", 2, "TCP", True),
    (1000011, "IDS TCP NULL scan", "Attempted Information Leak", 2, "TCP", True),
    (1000013, "IDS TCP XMAS scan", "Attempted Information Leak", 2, "TCP", True),
    (1000020, "IDS SSH brute-force attempt", "Attempted Administrator Privilege Gain", 1, "TCP", True),
    (1000030, "IDS WEB SQL injection - UNION SELECT", "Web Application Attack", 1, "TCP", True),
    (1000032, "IDS WEB cross-site scripting (script tag)", "Web Application Attack", 1, "TCP", True),
    (1000033, "IDS WEB directory traversal", "Web Application Attack", 1, "TCP", True),
    (1000040, "IDS TOOL Nikto web scanner", "access to a potentially vulnerable web application", 2, "TCP", True),
]
ATTACKERS = ["203.0.113.45", "198.51.100.23", "192.0.2.77", "10.0.0.66"]
VICTIM = "10.0.0.5"


def write_demo(path, n=160):
    now = datetime.now() - timedelta(minutes=25)
    lines = []
    for _ in range(n):
        now += timedelta(seconds=random.uniform(2, 15))
        sid, msg, cls, pri, proto, ports = random.choice(SIGS)
        src = random.choice(ATTACKERS)
        sp = f":{random.randint(30000, 60000)}" if proto == "TCP" else ""
        dp = f":{random.choice([22, 80, 8080, 443])}" if proto == "TCP" else ""
        ts = now.strftime("%m/%d-%H:%M:%S.") + f"{random.randint(0, 999999):06d}"
        lines.append(f"{ts}  [**] [1:{sid}:1] {msg} [**] [Classification: {cls}] "
                     f"[Priority: {pri}] {{{proto}}} {src}{sp} -> {VICTIM}{dp}")
    with open(path, "w") as f:
        f.write("\n".join(lines) + "\n")
