#!/usr/bin/env bash
# Attack simulator - generates traffic that the custom Snort rules should detect.
# ONLY run this against machines you own / the lab containers.
TARGET="${1:-${TARGET:-victim}}"
HTTP_PORT="${HTTP_PORT:-80}"
BASE="http://${TARGET}:${HTTP_PORT}"
C="curl -s -o /dev/null --max-time 4"
step(){ echo; echo "[*] $*"; }
tcp_touch(){ timeout 1 bash -c "exec 3<>/dev/tcp/${TARGET}/$1" 2>/dev/null || true; }

step "1/11  ICMP ping";                     ping -c 3 "$TARGET" >/dev/null
step "2/11  ICMP burst (flood rule)";       ping -c 40 -i 0.1 -q "$TARGET" >/dev/null 2>&1 || ping -c 40 -i 0.2 -q "$TARGET" >/dev/null 2>&1
step "3/11  Oversized ICMP (1000 bytes)";   ping -c 2 -s 1000 "$TARGET" >/dev/null 2>&1
step "4/11  TCP SYN scan (ports 1-200)";    nmap -sS -p 1-200 -T4 -n "$TARGET" >/dev/null
step "5/11  NULL / FIN / XMAS scans";       for f in -sN -sF -sX; do nmap $f -p 20-40 -n "$TARGET" >/dev/null; done
step "6/11  SSH brute-force (12 connects)"; for _ in $(seq 12); do tcp_touch 22; done
step "7/11  Telnet and RDP probes";         tcp_touch 23; for _ in 1 2 3 4; do tcp_touch 3389; done
step "8/11  Web attacks"
$C "${BASE}/?id=1%20UNION%20SELECT%20username,password%20FROM%20users"
$C "${BASE}/?user=admin'%20OR%20'1'='1"
$C -g "${BASE}/?q=<script>alert(1)</script>"
$C --path-as-is "${BASE}/../../../../etc/passwd"
$C -A "() { :; }; echo vulnerable" "${BASE}/"
step "9/11  Scanner fingerprints"
$C -A "Mozilla/5.00 (Nikto/2.1.6)" "${BASE}/"
$C -A "sqlmap/1.7#stable (https://sqlmap.org)" "${BASE}/"
$C -A "Mozilla/5.0 (compatible; Nmap Scripting Engine; https://nmap.org/book/nse.html)" "${BASE}/"
step "10/11 Persistent attacker (repeating web attacks)"
for _ in $(seq 8); do
  $C "${BASE}/?id=1%20UNION%20SELECT%20password%20FROM%20users"
  $C "${BASE}/?user=admin'%20OR%20'1'='1"
  $C -g "${BASE}/?q=<script>alert(1)</script>"
done
step "11/11 Is the target still reachable?"
sleep 3
if curl -s -o /dev/null --max-time 4 "${BASE}/"; then
  echo "    Target still answers: auto-block is off, in dry-run mode, or this address is whitelisted."
else
  echo "    No answer: the IDS dashboard has blocked this attacker (IPS response)."
fi
echo; echo "[+] Simulation finished - check the dashboard / alert file."
