#!/usr/bin/env bash
# Installs Snort 2.9 on Ubuntu/Debian/Kali and deploys this project's config + rules.
set -e
[ "$EUID" -eq 0 ] || { echo "Run with sudo"; exit 1; }
export DEBIAN_FRONTEND=noninteractive
echo "snort snort/address_range string any" | debconf-set-selections
echo "snort snort/interface string $(ip route | awk '/default/ {print $5; exit}')" | debconf-set-selections
apt-get update && apt-get install -y snort nmap curl python3-pip
DIR="$(cd "$(dirname "$0")/.." && pwd)"
cp /etc/snort/snort.conf /etc/snort/snort.conf.orig 2>/dev/null || true
cp "$DIR/config/snort.conf" /etc/snort/snort.conf
cp "$DIR/rules/local.rules" /etc/snort/rules/local.rules
pip3 install --break-system-packages -r "$DIR/dashboard/requirements.txt"
snort -T -c /etc/snort/snort.conf && echo "[+] Installed. See README for run commands."
