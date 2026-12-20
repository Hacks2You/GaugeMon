<p align="center"><img src="server/static/icon.svg" width="96" alt="GaugeMon icon"></p>

# GaugeMon

Self-hosted system monitoring for your own computers. Small agents on Windows and Linux machines send CPU, memory, disk, network, GPU and temperature data over TLS 1.3 to a server that runs in Docker on a Raspberry Pi (or any Linux host). A web dashboard shows each machine's status, charts and security findings, and turns yellow or red at warning and alert levels that you configure.

## Features

- **Metrics:** CPU load, RAM, network down/up (KB/s), GPU load, CPU and GPU temperature, and every disk with percent used plus current read/write speed.
- **Dashboard:** one card per machine with green / yellow / red values, an overall status and a security summary. Selectable auto-refresh.
- **Charts:** 1 hour, 6 hours, 24 hours or 7 days per metric and per disk, with time and values on the axes and the warning/alert levels drawn in.
- **Configurable thresholds:** warning and alert level for every metric, set in the web GUI.
- **Security scans** (switched on per machine by an admin): open ports, firewall and pending updates on the computer; devices and risky open ports on the local network; outdated or known-bad service versions. New devices and ports are flagged.
- **Users and roles:** Admin, User and Display (dashboard only, never logged out, for a wall screen). Automatic logout after inactivity, and optional two-factor login (TOTP authenticator app) per user.
- **TLS 1.3 only** between agents and server, with a self-signed certificate generated on first start, or your own.
- **Agents:** Windows tray app with "Start with Windows", and a Linux systemd service.
- **SQLite storage** in a single data folder, with automatic cleanup after 30 days.
- **About page** in the web GUI that explains how to use the app.

Planned: a Home Assistant integration. Until then, anything can report through the [ingest API](#ingest-api).

## How it works

```
 Windows / Linux agents  --TLS 1.3-->  GaugeMon server (Docker)  -->  SQLite
   psutil, nvidia-smi        HTTPS :8443    Flask + gunicorn              |
                                                  |                       v
                                            Web GUI (browser)       ./data folder
```

Each agent has its own API key, created by an admin in the web GUI. The agent reports every 15 seconds. The server answers with the scan settings for that machine, so scans are controlled centrally.

## Quick start

### 1. Server

Requirements: Docker with the Compose plugin (64-bit Raspberry Pi OS recommended).

```bash
git clone https://github.com/Hacks2You/gaugemon.git /opt/gaugemon
cd /opt/gaugemon
nano docker-compose.yml        # set CERT_HOST, CERT_IPS and ADMIN_PASSWORD
docker compose up -d --build
```

Open `https://<server>:8443` (accept the browser warning for the self-signed certificate) and log in as `admin` with the password from `docker-compose.yml`. If you leave `ADMIN_PASSWORD` unset, a random one is printed once in `docker compose logs`.

| Variable | Default | Meaning |
|---|---|---|
| `CERT_HOST` | `localhost` | Name clients use to reach the server (goes into the certificate) |
| `CERT_IPS` | empty | Comma-separated IP addresses to add to the certificate, for example `192.168.1.42` |
| `ADMIN_PASSWORD` | random | Password of the first `admin` user (only used while no user exists) |
| `RETENTION_DAYS` | `30` | How long metrics and scan results are kept |
| `DATA_DIR` | `/data` | Folder for the database, secret key and certificate |

Everything persistent is in `./data` (database, `secret.key`, `certs/`). Back it up and keep it private.

### 2. Add a client

In the web GUI go to **Clients**, enter a name and press **Add client**. Tick **Show** next to the client to see its API key. Use **New key** if a key is ever exposed.

### 3. Install the agent

Get the server certificate to each machine (`data/certs/server.crt`), or use `--accept-selfsigned` (see [TLS and certificates](#tls-and-certificates)).

**Windows** (Python 3.9 or newer):

```bat
cd agent
py -m pip install psutil pystray pillow
py agent.py
```

The first run creates `%APPDATA%\GaugeMon\config.json` and opens it in Notepad. Fill in `server` and `key`, put `server.crt` next to the file, and start the agent again. A gauge icon appears in the system tray. Its menu has the status, a link to the dashboard, "Edit settings", **Start with Windows**, and Quit.

To build a single exe:

```bat
py -m pip install pyinstaller
py -m PyInstaller --onefile --noconsole --hidden-import pystray._win32 --name GaugeMonAgent agent.py
```

**Linux** (installs a systemd service in its own virtual environment):

```bash
cd agent
sudo ./install-linux.sh https://<server IP>:8443 YOUR_API_KEY /path/to/server.crt
systemctl status gaugemon-agent
journalctl -u gaugemon-agent -f
```

Settings are in `/etc/gaugemon/agent.json`. Restart with `sudo systemctl restart gaugemon-agent` after changing them or updating `agent.py` in `/opt/gaugemon-agent/`.

Within about 15 seconds the machine appears on the dashboard.

## Agent settings

Settings come from the config file (`%APPDATA%\GaugeMon\config.json` on Windows, `~/.config/gaugemon/config.json` on Linux, `/etc/gaugemon/agent.json` for the service). Command-line options and `GM_<NAME>` environment variables override the file. The file is re-read every cycle, so changes apply without a restart.

```json
{
  "server": "https://<server IP>:8443",
  "key": "YOUR_API_KEY",
  "ca": "server.crt",
  "interval": 15,
  "accept_selfsigned": false
}
```

| Option | Meaning |
|---|---|
| `--server` | Server URL, for example `https://<server IP>:8443` |
| `--key` | API key of this client |
| `--ca` | Server certificate to trust (relative paths are looked up next to the config file) |
| `--interval` | Seconds between reports (default 15) |
| `--accept-selfsigned` | Do not verify the server certificate (see below) |
| `--config` | Use another config file |
| `--save` | Write the given options to the config file and exit |
| `--no-tray` | Windows: run without the tray icon |

When it runs without a console, the agent writes errors to `agent.log` in the config folder and shows a message box if it crashes.

## TLS and certificates

The server only accepts **TLS 1.3**. On first start it creates a self-signed certificate (valid 10 years) in `data/certs/`. You have three options:

1. **Trust the certificate:** copy `data/certs/server.crt` to each agent and use `--ca`. Set `CERT_HOST` / `CERT_IPS` so the name or IP the agent connects to is in the certificate, and delete the old certificate files before restarting if you change them.
2. **Skip verification:** start the agent with `--accept-selfsigned` **and** tick *Accept agents using a self-signed certificate* under **Settings** in the web GUI. The connection stays encrypted, but the agent no longer checks the server's identity.
3. **Use a trusted certificate:** put your own `server.crt` (full chain) and `server.key` in `data/certs/` and restart. For example, a Let's Encrypt certificate for your own domain, or one created with [mkcert](https://github.com/FiloSottile/mkcert) for devices that trust your local CA.

## Using the web GUI

- **Dashboard:** latest values per machine. Click a name for charts, or the **Security** line for scan results. The **Auto-refresh** menu is saved per browser.
- **Clients** (admin): add, delete, show API keys, create new keys, and switch security scans on per machine. **Scan now** starts a scan within about 15 seconds.
- **Settings** (admin): warning and alert thresholds (default: CPU, RAM and GPU load 80 / 95 %, disk 85 / 95 %, CPU temperature 70 / 85 °C, GPU temperature 75 / 90 °C; 0 switches a level off), scan interval, automatic logout time (default 30 minutes) and self-signed certificate acceptance.
- **Users** (admin): add users, set roles, reset passwords, remove 2FA.
- **Roles:** *Admin* manages everything. *User* sees the dashboard, statistics and security results. *Display* sees only the dashboard and is never logged out.
- **My account:** change your password and enable two-factor login by scanning the QR code with an authenticator app.
- **About:** how to use the app, and credits.

## Security scans

Enabled per client under **Clients**:

| Scan | What it does |
|---|---|
| Computer | Listening ports (open to the network or local only), firewall status, pending updates |
| Network | Finds devices on the agent's own private network (at most a /24) and checks common and risky ports |
| Vulnerability | Reads service banners and flags outdated or known-bad software versions |

The vulnerability check is a short list of version rules. **It is not a CVE database**, and a clean result does not mean a system is secure. Use a dedicated scanner such as Greenbone/OpenVAS for that. Network scanning makes many short connections and can trigger alarms, so only scan networks you own.

## Ingest API

Anything can report metrics with an API key. The transport must be TLS 1.3.

`POST /api/ingest` with header `X-API-Key: <key>` and a JSON body. All fields are optional.

```json
{
  "cpu": 12.3, "ram": 40.1, "disk": 55.0,
  "disks": [{"mount": "C:\\", "pct": 55.0, "total_gb": 476.0, "read_kbs": 120.5, "write_kbs": 30.2}],
  "net_rx": 120.0, "net_tx": 30.0,
  "gpu": 8.0, "cpu_temp": 48.0, "gpu_temp": 41.0
}
```

Units: percent, degrees Celsius, KB/s. The response contains the scan settings for that client.

`POST /api/scan` sends security findings (`{"type": "host" | "network" | "vuln", "findings": [{"key", "severity": "info" | "warn" | "alert", "title", "detail"}]}`). The server rejects scan types that are not enabled for the client.

## Project structure

```
docker-compose.yml        server container definition
server/                   Flask app, gunicorn config (TLS 1.3), Dockerfile
  app.py
  gunicorn.conf.py
  templates/  static/     web GUI and icon
agent/
  agent.py                agent for Windows and Linux (tray on Windows)
  install-linux.sh        installs the agent as a systemd service
```

## Updating

Server: pull the new code, then `docker compose up -d --build`. The database is upgraded automatically.
Agents: replace `agent.py` and restart (rebuild the exe on Windows). Older agents keep working but report fewer values.

## Troubleshooting

| Message | Cause and fix |
|---|---|
| `CERTIFICATE_VERIFY_FAILED` | The agent's `server.crt` does not match the server's current certificate. Copy it again. |
| `IP address mismatch` | The address is not in the certificate. Set `CERT_IPS`, delete the old certificate files, restart. |
| `HTTP 401` | Wrong API key. Use **Show** or **New key** under Clients. |
| `HTTP 403` about certificate verification | The agent uses `--accept-selfsigned` but the server option is off. Tick it under Settings. |
| Linux service restarts with a `usage:` error | `/opt/gaugemon-agent/agent.py` is an old version. Replace it with the current `agent/agent.py`. |
| No tray icon on Windows | Check the hidden icons (`^`) and `%APPDATA%\GaugeMon\agent.log`. |

## Limitations

- GPU values need an NVIDIA GPU (`nvidia-smi`). CPU temperature on Windows depends on what the hardware exposes.
- Partitions that share one physical drive show the same read/write speed.
- Login attempts are rate-limited per IP in memory only, and the server uses a single worker process (SQLite).
- Put the server behind your own firewall or VPN rather than exposing it to the internet.

## License
 
GaugeMon is **source-available**: you can read, modify and share the code, but the license is not an OSI-approved open-source license, because it charges for organisation use.
 
| Use | Cost |
|---|---|
| Personal, private use (home network, hobby) | Free |
| Company, business or other organisation: the server | DKK 5,000, one time, per server |
| Company, business or other organisation: each monitored agent | DKK 1,000, one time, per agent |
 
Prices exclude VAT. A paid license is perpetual and includes updates within the same major version. To buy a license, contact [your e-mail address]. Read the full terms in [LICENSE](LICENSE).
 
## Credits and copyright
 
GaugeMon was created by **David Pommer**.
 
Copyright © 2026 David Pommer. All rights reserved except as granted in the [LICENSE](LICENSE).
