INTERN ID:CIS959


## How it works
Snort inspects every packet reaching the victim and writes an alert when one of 19 custom rules matches.
A Flask console reads those alerts, explains them with MITRE ATT&CK context, sends notifications,
and blocks sources that keep attacking.

## Requirements
Docker and Docker Compose (recommended), or Ubuntu/Kali with `sudo` for the native setup. About 1 GB of free disk space.

## Troubleshooting
| Problem | Fix |
|---|---|
| Dashboard shows "No alerts yet" | Run the simulator, then check `docker compose logs ids` for errors |
| Block shows `failed: ...` | The host may lack iptables support; set `AUTOBLOCK=dry` in `.env` |
| Attacker can no longer reach the target | It was blocked. Click **Unblock** in the dashboard |
| `snort -T` reports an error | Check the paths in `config/snort.conf` match your Snort install |

## Roadmap
- [ ] Inline IPS mode
- [ ] Snort 3 migration
- [ ] Login and HTTPS for the dashboard
- [ ] ELK / Grafana integration


