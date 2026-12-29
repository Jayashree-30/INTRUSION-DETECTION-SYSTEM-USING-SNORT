# Snort Intrusion Detection & Response System

A complete, tested network security project: **Snort sensor · 19 custom detection rules · MITRE ATT&CK mapping ·
live dashboard · Telegram / e-mail / webhook alerts · automatic IP blocking · attack simulator · full documentation.**

![architecture](docs/architecture.svg)

## Features
| | |
|---|---|
| **Detection** | Ping sweeps and floods, SYN / NULL / FIN / XMAS scans, SSH brute force, Telnet / RDP probes, SQL injection, XSS, directory traversal, Shellshock, Nikto / sqlmap / Nmap NSE |
| **Noise control** | Per-source thresholds: 351 alerts reduced to 17 for the same attack run |
| **Context** | Every alert explained (what, why it matters, suggested action) and mapped to a MITRE ATT&CK technique |
| **Dashboard** | Live counters, alerts-per-minute chart, top signatures and sources, tactics, searchable rule catalogue, CSV export |
| **Response** | Threat scoring per source, automatic `iptables` block, whitelist, dry-run mode, one-click unblock |
| **Notifications** | Telegram, Slack / Discord webhook, SMTP e-mail, with per-attacker cooldown |
| **Proof** | `scripts/verify_detection.py` prints PASS / FAIL for all 19 rules; 16 unit tests |

## Quick start (Docker)
```bash
cp .env.example .env            # optional: add Telegram / e-mail settings
docker compose up --build -d
# dashboard -> http://localhost:5000
docker compose exec attacker /simulate.sh victim
```
Watch the dashboard fill up. After the "persistent attacker" stage the attacker is blocked and the last simulator step reports **No answer**. Click **Unblock** to restore access. Stop with `docker compose down -v`.
Set `AUTOBLOCK=dry` in `.env` to record blocking decisions without touching the firewall.

## Quick start (no Docker, Ubuntu / Kali)
```bash
sudo ./scripts/install_native.sh      # installs Snort and deploys config + rules
sudo ./scripts/local_test.sh          # runs attacks on loopback and prints the 19-rule PASS/FAIL table
ALERT_FILE=/tmp/snort_lab/alert AUTOBLOCK=dry python3 dashboard/app.py   # http://localhost:5000
```
No Snort at all? `cd dashboard && python3 app.py --demo` shows the dashboard with synthetic alerts.
To watch a real network, set `HOME_NET` in `config/snort.conf` and run
`sudo snort -c config/snort.conf -i eth0 -A fast -l /var/log/snort -k none`.

## Configuration (environment variables)
| Variable | Default | Meaning |
|---|---|---|
| `AUTOBLOCK` | `on` (Docker) / `dry` (native) | `on` = iptables DROP, `dry` = record only, `off` |
| `BLOCK_SCORE` / `BLOCK_WINDOW` | 80 / 120 s | Threat points (high = 5, medium = 2) that trigger a block |
| `WHITELIST` | empty | Addresses that are never blocked (loopback and own IPs always are) |
| `NOTIFY_MAX_PRIORITY` | 1 | 1 = notify on high alerts, 2 = high + medium |
| `TELEGRAM_BOT_TOKEN`, `TELEGRAM_CHAT_ID` | empty | Telegram alerts |
| `WEBHOOK_URL` | empty | Slack / Discord / any JSON webhook |
| `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS`, `MAIL_TO` | empty | E-mail alerts |

## Add your own rule
```
alert tcp any any -> $HOME_NET 80 (msg:"IDS WEB admin page probe"; flow:to_server,established; content:"/admin"; nocase; classtype:web-application-activity; sid:1000100; rev:1;)
```
Add an entry for the SID to `dashboard/rules_meta.py` (a test enforces this), validate with `snort -T -c config/snort.conf`, then `docker compose restart ids`.

## Documentation
- **[docs/EXPLANATION.md](docs/EXPLANATION.md)** - how everything works, rule by rule, 15 viva questions, 5-minute demo script
- **[docs/REPORT.md](docs/REPORT.md)** - project report ready to adapt for submission
- **[docs/ADVANCED.md](docs/ADVANCED.md)** - inline IPS mode, Snort 3 migration, SIEM, hardening (not covered by tests)

## Project layout
```
config/snort.conf          Snort configuration          rules/local.rules      19 custom rules
ids/                       Snort container              attacker/simulate.sh   11-stage attack simulator
dashboard/                 Flask console, parser, notifier, responder, MITRE table, UI
scripts/                   installer, loopback test, verify_detection.py
tests/                     16 unit tests                sample/                real Snort output
```

## Verified
Snort 2.9.20 configuration test, live attack simulation (19 / 19 rules detected), 16 unit tests, dashboard checked in a headless browser.
**Not verified here:** the Docker images and the real `iptables` call (no container runtime or netfilter in the build sandbox). If the firewall step fails on your machine the dashboard shows `failed: <reason>` for that block, and detection keeps working.

## Safety
Use only on networks and machines you own or are authorised to test. The dashboard has no login; keep it on localhost or behind a VPN (see docs/ADVANCED.md).
