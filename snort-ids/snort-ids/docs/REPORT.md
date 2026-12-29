# Network Intrusion Detection and Response System using Snort - Project Report

## 1. Abstract
This project implements a signature-based Network Intrusion Detection System (NIDS) with Snort 2.9 and an
automatic response layer. Nineteen custom rules detect reconnaissance (ICMP sweeps, TCP SYN/NULL/FIN/XMAS scans),
remote-access brute forcing (SSH, Telnet, RDP) and web attacks (SQL injection, XSS, directory traversal, Shellshock,
scanner fingerprints). Alerts are parsed in real time, enriched with MITRE ATT&CK techniques, displayed on a web
console, pushed to Telegram / webhook / e-mail, and used to block persistent attackers through the firewall.
The system is validated in an isolated lab with an attack simulator and an automatic PASS/FAIL checker.

## 2. Objectives
- Detect malicious traffic in real time with custom, tunable Snort rules.
- Reduce alert noise with per-source thresholds.
- Give analysts context (meaning, risk, action, MITRE technique) rather than raw log lines.
- Respond automatically, safely (scoring, whitelist, dry-run) and visibly.
- Prove detection with repeatable attack simulation.

## 3. Architecture
![architecture](architecture.svg)

| Component | Technology | Role |
|---|---|---|
| Sensor | Snort 2.9.20 (frag3, stream5) | Capture, reassembly, rule matching, alerts |
| Rules | `rules/local.rules` | 19 signatures |
| Collector | `alert_parser.py` | Tails the alert file, structures each alert |
| Knowledge base | `rules_meta.py` | Explanation + MITRE ATT&CK technique per rule |
| Notifier | `notifier.py` | Telegram, webhook, SMTP; cooldown per (rule, source) |
| Responder | `responder.py` | Threat scoring, iptables DROP, whitelist, dry-run, persistence |
| Console | Flask + HTML/JS | Live dashboard, rule catalogue, CSV export |
| Lab | Docker Compose | attacker, victim, IDS, dashboard |

## 4. Detection rules
| SID | Detects | MITRE | Technique |
|---|---|---|---|
| 1000001-3 | ICMP ping, oversized ICMP, ICMP flood | T1595.001 / T1095 / T1498 | itype, dsize, rate threshold |
| 1000010-13 | SYN scan; NULL, FIN, XMAS scans | T1046 | flags, per-source threshold |
| 1000020-22 | SSH brute force; Telnet; RDP | T1110 / T1133 / T1021.001 | port + rate threshold |
| 1000030-35 | UNION and tautology SQLi, XSS, traversal, /etc/passwd, Shellshock | T1190 | pcre on reassembled stream |
| 1000040-42 | Nikto, sqlmap, Nmap NSE | T1595.002 | User-Agent fingerprints |

## 5. Automatic response
Each source accumulates threat points (high alert 5, medium 2). At 80 points within 120 s the responder inserts an
`iptables` DROP rule. Loopback and the host's own addresses are never blocked; a dry-run mode records decisions
without touching the firewall; blocks persist across restarts and can be removed from the dashboard.

## 6. Testing and results
| Test | Result |
|---|---|
| Snort configuration test (`snort -T`) | Valid, 19 rules loaded |
| Attack simulation, stages 1-10 | **19 / 19 rules detected** (`scripts/verify_detection.py`) |
| Alert noise | 351 alerts before threshold tuning, 17 after (SYN-scan rule alone: 204 -> 1) |
| Unit tests | 16 passed: parser, MITRE table consistency, notifier (webhook, Telegram format, cooldown, failure containment), responder (threshold, window, whitelist, dry-run, persistence, unblock) |
| Dashboard | Verified in a headless browser; dry-run block fired at exactly 80 points |
Limitation of the test environment: the Docker images and the real iptables call were not executed (no container runtime / netfilter in the build sandbox); the firewall logic was tested with a recording stand-in.

## 7. Limitations
Signature-based (no zero-day detection); encrypted HTTPS payloads are not inspected; slow scans can stay under thresholds;
spoofed sources can cause wrongful blocks; the dashboard has no authentication. See `EXPLANATION.md` section 10.

## 8. Future work
Inline IPS mode, Snort 3 migration, community rule sets, SIEM integration (ELK / Grafana), authentication and HTTPS for
the console, anomaly-based detection with machine learning. See `ADVANCED.md`.
