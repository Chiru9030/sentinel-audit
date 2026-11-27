#!/usr/bin/env bash
set -euo pipefail

# Hardened Ubuntu/Debian VM Provisioning Script for Sentinel Audit
APP_DIR="/opt/sentinel-audit"
RUN_USER="sentinel"

if ! id -u "$RUN_USER" >/dev/null 2>&1; then
  sudo useradd --system --create-home --shell /usr/sbin/nologin "$RUN_USER"
fi

sudo mkdir -p "$APP_DIR"
sudo rsync -a --exclude '.venv' --exclude '.git' ./ "$APP_DIR/"
sudo python3 -m venv "$APP_DIR/.venv"
sudo "$APP_DIR/.venv/bin/pip" install --no-cache-dir -r "$APP_DIR/requirements.txt"
sudo "$APP_DIR/.venv/bin/pip" install --no-cache-dir --no-deps "$APP_DIR"
sudo chown -R "$RUN_USER:$RUN_USER" "$APP_DIR"

echo "Sentinel Audit provisioned at $APP_DIR. Test with: sudo -u $RUN_USER $APP_DIR/.venv/bin/python -m sentinel_audit --help"
