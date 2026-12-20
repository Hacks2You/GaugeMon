# GaugeMon

## Server (Raspberry Pi OS 64-bit, Docker)
1. Edit `docker-compose.yml`: set `CERT_HOST` / `CERT_IPS` to the name/IP clients use, and `ADMIN_PASSWORD`.
2. `docker compose up -d --build`
3. Open `https://<pi>:8443`, log in as `admin`, then:
   - **Clients** → add a client, copy its API key (shown once)
   - **Thresholds** → set warning/alert levels
   - **My account** → enable 2FA with an authenticator app
4. Data lives in `./data` (SQLite DB, secret key, TLS cert). Back it up.
   The self-signed certificate is `./data/certs/server.crt`; copy it to each client.
   Replace it with your own cert/key in the same folder if you prefer.

## Agent (Windows / Linux)
    pip install psutil
    python agent.py --server https://pi.local:8443 --key API_KEY --ca server.crt

## Ingest API (for a Home Assistant integration or other clients)
`POST /api/ingest` with header `X-API-Key` and JSON:
`{"cpu":12.3,"ram":40,"disk":55,"gpu":null,"cpu_temp":48,"gpu_temp":null,"net_rx":120,"net_tx":30}`
(percent, °C, KB/s; missing values are allowed). TLS 1.3 is enforced by the server.
