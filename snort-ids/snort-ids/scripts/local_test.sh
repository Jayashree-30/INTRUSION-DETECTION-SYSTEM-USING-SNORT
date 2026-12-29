#!/usr/bin/env bash
# Docker-free end-to-end test on the loopback interface (needs sudo, snort and nmap installed).
# Starts a throw-away web server, Snort and the attack simulator, then prints a summary.
set -e
[ "$EUID" -eq 0 ] || { echo "Run with sudo"; exit 1; }
DIR="$(cd "$(dirname "$0")/.." && pwd)"
LOG=/tmp/snort_lab; mkdir -p $LOG; : > $LOG/alert
cp "$DIR/rules/local.rules" /etc/snort/rules/local.rules
python3 -m http.server 8000 --directory /tmp >/dev/null 2>&1 & WP=$!
snort -q -c "$DIR/config/snort.conf" -i lo -A fast -l $LOG -k none & SP=$!
trap 'kill $SP $WP 2>/dev/null; sleep 1; kill -9 $SP 2>/dev/null; true' EXIT
sleep 4
HTTP_PORT=8000 "$DIR/attacker/simulate.sh" 127.0.0.1
sleep 2
true
python3 "$DIR/scripts/verify_detection.py" $LOG/alert || true
echo; echo "Full log: $LOG/alert"
echo "View in dashboard:  ALERT_FILE=$LOG/alert python3 $DIR/dashboard/app.py"
