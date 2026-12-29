#!/bin/sh
set -e
mkdir -p /var/log/snort
: > /var/log/snort/alert
echo "[ids] validating configuration..."
snort -T -q -c /etc/snort/snort.conf -i "${IFACE:-eth0}"
echo "[ids] sniffing on ${IFACE:-eth0}; alerts -> /var/log/snort/alert"
exec snort -q -c /etc/snort/snort.conf -i "${IFACE:-eth0}" -A fast -l /var/log/snort -k none
