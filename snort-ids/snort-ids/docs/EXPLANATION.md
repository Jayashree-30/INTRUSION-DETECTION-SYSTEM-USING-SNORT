# Understanding this project - complete explanation

This document explains the project from first principles, so you can present it, answer questions about it,
and extend it. Read it top to bottom once; then use the viva questions and demo script at the end.

---
## 1. What is an Intrusion Detection System?
A security guard for a network. It watches traffic, compares it with knowledge of how attacks look, and raises an alert when something matches.

| Term | Meaning |
|---|---|
| **IDS** | Detects and reports attacks. It does not stop them. |
| **IPS** | Detects *and* stops attacks (drops packets, blocks sources). |
| **NIDS** | Network IDS: watches packets on the wire (this project, using Snort). |
| **HIDS** | Host IDS: watches logs/files on one machine (e.g. OSSEC, Wazuh). |
| **Signature-based** | Matches known attack patterns (Snort rules). Precise, but blind to unknown attacks. |
| **Anomaly-based** | Learns "normal" and flags deviations. Finds new attacks, but more false positives. |

This project is a **signature-based NIDS** with a small **IPS-style response** (automatic blocking).

---
## 2. How the whole system works
```
 attacker --traffic--> victim  <-- Snort copies every packet it sees
                                      |  (decode -> reassemble -> match rules)
                                      v
                               alert log (text, one line per alert)
                                      |
                       Flask console tails the log every second
                         |            |               |
                   dashboard     MITRE ATT&CK     notifier (Telegram / webhook / e-mail)
                                  mapping          responder (score -> iptables DROP)
```
1. **Capture.** Snort listens on the network interface (it shares the victim's network namespace in Docker, so it sees exactly what the victim sees).
2. **Inspect.** Each packet passes the decoder, the preprocessors and the rule engine.
3. **Alert.** A matching rule writes one line to `/var/log/snort/alert` (the "fast" format).
4. **Collect.** `dashboard/alert_parser.py` reads new lines (it remembers its position in the file) and turns them into structured records.
5. **Enrich.** `rules_meta.py` adds what the attack means, why it matters, what to do, and the MITRE ATT&CK technique.
6. **React.** The background worker sends notifications for serious alerts and scores each source; sources that cross the threshold are blocked with `iptables`.
7. **Display.** The browser polls the API every 2 seconds.

---
## 3. Inside Snort (what happens to one packet)
1. **Packet decoder** - understands Ethernet, IP, TCP, UDP, ICMP headers.
2. **Preprocessors** - fix the traffic *before* rules see it:
   - **frag3** reassembles fragmented IP packets (attackers split payloads to hide them).
   - **stream5** tracks TCP connections and reassembles the byte stream. Without it, `flow:established` would never match and a payload split across two packets would slip through.
3. **Detection engine** - compares the packet with every rule: first the cheap header test (protocol, ports, flags), then the options (content, pcre, thresholds).
4. **Output** - writes the alert (`-A fast`).

Config file `config/snort.conf` sets: `HOME_NET` (what we protect), `HTTP_PORTS`, the preprocessors, and includes `rules/local.rules`.

---
## 4. Anatomy of a rule
```
alert tcp any any -> $HOME_NET $HTTP_PORTS (msg:"IDS WEB directory traversal"; flow:to_server,established;
      pcre:"/(\.\.\/|\.\.%2f)/i"; classtype:web-application-attack; sid:1000033; rev:1;)
 |     |   |   |    |           |            |
 |     |   |   |    |           |            +- rule options, in parentheses
 |     |   |   |    +-----------+- destination: our network, web ports
 |     |   +---+- source address and port (any)
 |     +- protocol
 +- action (alert = log it)
```
| Option | Meaning |
|---|---|
| `msg` | Text shown in the alert |
| `flow:to_server,established` | Only client-to-server packets on an already-established TCP connection |
| `content:"abc"; nocase` | Look for the bytes `abc`, ignoring case |
| `pcre:"/regex/i"` | Regular-expression match (used to catch encodings like `%20`, `%3c`) |
| `flags:S` | TCP flag test (S=SYN, F=FIN, P=PSH, U=URG, 0=none) |
| `itype:8` | ICMP type 8 = echo request (ping) |
| `dsize:>800` | Payload larger than 800 bytes |
| `threshold` | Alert based on how often it happens (see section 5) |
| `classtype` | Category; decides the priority (1 high, 2 medium, 3 low) |
| `sid` / `rev` | Unique rule number / revision. 1,000,000+ is reserved for local rules |

---
## 5. Thresholds - how we cut alerts from 351 to 17
A port scan sends hundreds of SYN packets. Alerting on each one would bury the analyst. Before tuning, the SYN-scan rule alone produced **204 alerts** in one test.

| Setting | Behaviour | Used for |
|---|---|---|
| `type limit, count 1, seconds 10` | Alert on the first match, then stay quiet for 10 s | NULL/FIN/XMAS, ping |
| `type both, count 15, seconds 5` | Stay silent until 15 events in 5 s, then alert **once** | SYN scan, flood, SSH brute force |
| `type threshold` | Alert every N-th event | not used |

`track by_src` means the counter is kept per attacking address, so one noisy host cannot hide another.

---
## 6. Rule by rule
Each row says how to trigger the rule yourself (from the attacker).

| SID | Attack | What the rule looks for | Trigger it with |
|---|---|---|---|
| 1000001 | Ping sweep | ICMP type 8 | `ping victim` |
| 1000002 | Ping of death / ICMP tunnel | ICMP payload > 800 bytes | `ping -s 1000 victim` |
| 1000003 | ICMP flood | 20 pings in 5 s | `ping -i 0.1 -c 40 victim` |
| 1000010 | SYN scan | 15 SYNs in 5 s from one source | `nmap -sS victim` |
| 1000011 | NULL scan | TCP packet with no flags | `nmap -sN victim` |
| 1000012 | FIN scan | Lone FIN | `nmap -sF victim` |
| 1000013 | XMAS scan | FIN+PSH+URG | `nmap -sX victim` |
| 1000020 | SSH brute force | 5 connections to :22 in 30 s | repeated `ssh victim` |
| 1000021 | Telnet | any SYN to :23 | `nc victim 23` |
| 1000022 | RDP | 3 SYNs to :3389 in 30 s | repeated connects |
| 1000030 | SQLi UNION | `union ... select`, any encoding | `curl "http://victim/?id=1%20UNION%20SELECT%201"` |
| 1000031 | SQLi tautology | `' OR '1'='1` | `curl "http://victim/?u=a'%20OR%20'1'='1"` |
| 1000032 | XSS | `<script` or `%3cscript` | `curl -g "http://victim/?q=<script>"` |
| 1000033 | Directory traversal | `../`, `..%2f` | `curl --path-as-is http://victim/../../etc/passwd` |
| 1000034 | File disclosure | `/etc/passwd` | same as above |
| 1000035 | Shellshock | `() {` | `curl -A "() { :; };" http://victim/` |
| 1000040-42 | Scanner tools | tool names in User-Agent | `curl -A "Nikto" http://victim/` |

Why `pcre` instead of `content` for web attacks? Attackers write `UNION%20SELECT`, `union+select` or `UNION/**/SELECT`. One regex covers every spelling; a `content` match would need a rule per spelling.

---
## 7. The response layer (IPS-lite)
`dashboard/responder.py` gives every source a **threat score**: high alert = 5 points, medium = 2, low = 0. When a source reaches **80 points within 120 seconds** it is blocked with `iptables -I INPUT -s <ip> -j DROP`.

Why score instead of "block on first alert"? A single alert can be a false positive; blocking legitimate users is worse than a missed ping. Scoring needs sustained hostile behaviour.

Safety features: whitelist (loopback, the host's own addresses, `WHITELIST=`), three modes (`off` / `dry` / `on`), block list saved to disk and re-applied after restart, a one-click **Unblock** button, and every decision recorded with its reason.

Notifications (`notifier.py`) go to Telegram, Slack/Discord webhooks or e-mail, only for high alerts by default, with a 60-second cooldown per (rule, source) so a flood does not become a message flood.

---
## 8. MITRE ATT&CK mapping
Every rule carries a MITRE ATT&CK technique (e.g. SQL injection = **T1190** Exploit Public-Facing Application, tactic *Initial Access*). The dashboard shows the technique, links to the MITRE page and counts alerts per tactic, so alerts are described in the vocabulary real security teams use.

---
## 9. Testing and results
| Check | Result |
|---|---|
| `snort -T` configuration test | 19 rules loaded, config valid |
| Live attack simulation (stages 1-10) | **19 / 19 rules detected an attack** (`scripts/verify_detection.py`) |
| Unit tests (parser, MITRE table, notifier, responder) | 16 passed |
| Alert noise after thresholds | 351 -> 17 alerts for the same attack run |
| Rules <-> documentation | A test fails if a rule has no explanation (or vice versa) |
| Dashboard | Exercised in a headless browser with demo data; dry-run auto-block fired at exactly 80 points |

Not verified in the build environment: the Docker images themselves and the real `iptables` call (the sandbox has no container runtime or netfilter). The firewall logic is tested with a recording stand-in for `iptables`; try it on your machine with `AUTOBLOCK=on` and confirm the final simulator step reports the target is cut off.

---
## 10. Limits and evasion (be honest about these in a viva)
| Weakness | Why | Mitigation |
|---|---|---|
| Unknown (zero-day) attacks | Signatures only know old patterns | Add anomaly detection / ML |
| HTTPS | Payload is encrypted; Snort sees only the handshake | TLS inspection at a proxy, or a host-based sensor |
| Slow scans (1 port per minute) | Stay under the threshold | Longer windows, correlation in a SIEM |
| Payload obfuscation (double encoding, case tricks) | Regex may not cover every variant | Add `http_inspect` normalisation, keep rules updated |
| IP spoofing | Blocking a spoofed address hurts an innocent host | Never auto-block internal ranges; whitelist critical IPs |
| False positives | Admins run scanners too | Whitelist, tune thresholds, review alerts |
| Dashboard has no login | Lab tool | Keep it on localhost / behind a VPN; add authentication before real use |

---
## 11. Viva questions with short answers
1. **What is the difference between IDS and IPS?** IDS only alerts; IPS also blocks.
2. **Why Snort?** Open source, de facto standard rule language, large community rule sets.
3. **Signature vs anomaly detection?** Signature = known patterns, few false positives; anomaly = deviation from normal, can catch new attacks.
4. **What does `HOME_NET` do?** Defines the protected network; rules use `$HOME_NET` as the destination.
5. **Why do you need stream5?** To track TCP connections and reassemble streams so `flow:established` and split payloads work.
6. **What is a false positive / false negative?** Alert without attack / attack without alert.
7. **How does your SYN-scan rule work?** Counts SYN-only packets per source: 15 in 5 s fires once (`threshold: both`).
8. **How do NULL/FIN/XMAS scans work?** They send abnormal flag combinations; closed ports reply RST, open ports stay silent.
9. **How did you reduce alert noise?** Per-source thresholds (351 -> 17 alerts).
10. **How is a SQL injection detected over HTTP?** `pcre` on the reassembled stream for `union select` / `' or 1=1` in all common encodings.
11. **Can Snort read HTTPS?** No, it is encrypted. Use TLS termination or a host agent.
12. **What is MITRE ATT&CK?** A public knowledge base of attacker tactics and techniques; used to label alerts consistently.
13. **How does the auto-block decide?** Threat score per source (5/2/0 points) within a time window, with whitelist and dry-run mode.
14. **How would you scale this?** Run Snort on a SPAN/mirror port, ship alerts to ELK/Splunk, use community rules, add IPS inline mode.
15. **What are the weaknesses of your project?** See section 10.

---
## 12. Five-minute demo script
1. `docker compose up --build -d` and open `http://localhost:5000` - empty, "Monitoring".
2. Show `rules/local.rules` - explain one rule line (section 4).
3. `docker compose exec attacker /simulate.sh victim` - watch the counters and timeline climb.
4. Click an alert - show what it means, the MITRE technique and the suggested action.
5. Point at the Automatic response panel - the attacker appears as **blocked** after the persistence stage; show the simulator's last line ("No answer: the IDS dashboard has blocked this attacker").
6. Click **Unblock**; run `python3 scripts/verify_detection.py /path/to/alert` to show 19/19.
7. Close with the limits (section 10) and roadmap.

---
## 13. Glossary
**Alert** - a rule matched. **Packet** - a unit of network data. **SYN/ACK/RST/FIN** - TCP control flags. **SPAN port** - switch port that mirrors traffic to a sensor. **SIEM** - system that collects and correlates logs. **SID** - Snort rule ID. **Reconnaissance** - the attacker mapping a target before the attack. **Brute force** - trying many passwords. **WAF** - web application firewall.
