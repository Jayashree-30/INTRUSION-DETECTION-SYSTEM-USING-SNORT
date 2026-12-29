# Advanced extensions

> The sections below describe configurations that are **not exercised by this project's automated tests**.
> They are starting points, not verified recipes.

## 1. Inline IPS mode (Snort itself drops packets)
Snort 2 can sit between two interfaces and drop malicious packets.
1. Put the Snort host between the attacker side (`eth0`) and the protected side (`eth1`) (bridge or two NICs).
2. Convert rules to drop: `sed 's/^alert /drop /' rules/local.rules > rules/ips.rules`
3. Run: `snort -Q --daq afpacket -i eth0:eth1 -c config/snort.conf -l /var/log/snort -k none`

Start in alert mode first; a bad inline rule cuts legitimate traffic.

## 2. Migrating to Snort 3
Snort 3 is a rewrite: configuration is Lua (`snort.lua`); rules are mostly compatible.
```lua
HOME_NET = 'any'
EXTERNAL_NET = 'any'
include 'snort_defaults.lua'
stream = { }  stream_tcp = { }  stream_udp = { }  stream_icmp = { }
http_inspect = { }
binder = { { when = { proto = 'tcp', ports = '80 8000 8080' }, use = { type = 'http_inspect' } } }
ips = { enable_builtin_rules = false, include = 'rules/local.rules', variables = default_variables }
alert_fast = { file = true }
```
Run: `snort -c snort.lua -i eth0 -A alert_fast`. Adapt: `threshold:` options become `detection_filter` or `event_filter`; web rules gain precision with `http_uri` / `http_header` buffers; the fast-alert layout differs slightly, so check the regex in `alert_parser.py`.

## 3. Community / commercial rule sets
Download the Snort Community or Emerging Threats rules into `/etc/snort/rules/`, add `include $RULE_PATH/<file>.rules` to `snort.conf`, and re-run `snort -T`. Expect many alerts; tune them. Rules without an entry in `rules_meta.py` still show in the dashboard, just without an explanation.

## 4. Shipping alerts to a SIEM
Point Filebeat at `/var/log/snort/alert` and view in Kibana/Grafana for long-term storage and correlation.

## 5. Securing the dashboard
Bind to localhost (`HOST=127.0.0.1`), put it behind a reverse proxy with authentication (nginx basic auth, Authelia) and HTTPS. The mutating endpoints require a JSON request body as a basic cross-site guard, but there is no user login.
