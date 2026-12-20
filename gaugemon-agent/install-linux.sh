#!/bin/bash
# Usage: sudo ./install-linux.sh https://pi.local:8443 API_KEY /path/to/server.crt
set -e
[ "$EUID" -eq 0 ] || { echo "Run with sudo"; exit 1; }
SERVER="$1"; KEY="$2"; CA="$3"
[ -n "$SERVER" ] && [ -n "$KEY" ] && [ -f "$CA" ] || { echo "Usage: sudo $0 https://host:8443 API_KEY /path/to/server.crt"; exit 1; }
apt-get install -y python3-venv >/dev/null 2>&1 || true
id gaugemon >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin gaugemon
mkdir -p /opt/gaugemon-agent /etc/gaugemon
cp "$(dirname "$0")/agent.py" /opt/gaugemon-agent/
cp "$CA" /etc/gaugemon/server.crt
python3 -m venv /opt/gaugemon-agent/venv
/opt/gaugemon-agent/venv/bin/pip install -q psutil
cat > /etc/gaugemon/agent.json <<CONF
{"server": "$SERVER", "key": "$KEY", "ca": "/etc/gaugemon/server.crt", "interval": 15}
CONF
chown -R gaugemon: /etc/gaugemon
chmod 600 /etc/gaugemon/agent.json
cat > /etc/systemd/system/gaugemon-agent.service <<UNIT
[Unit]
Description=GaugeMon agent
After=network-online.target
Wants=network-online.target

[Service]
User=gaugemon
ExecStart=/opt/gaugemon-agent/venv/bin/python /opt/gaugemon-agent/agent.py --config /etc/gaugemon/agent.json
Restart=always
RestartSec=10

[Install]
WantedBy=multi-user.target
UNIT
systemctl daemon-reload
systemctl enable --now gaugemon-agent
echo "Installed. Check: systemctl status gaugemon-agent   (logs: journalctl -u gaugemon-agent -f)"
