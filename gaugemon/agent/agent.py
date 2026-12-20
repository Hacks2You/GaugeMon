#!/usr/bin/env python3
"""GaugeMon agent for Windows and Linux. Needs: pip install psutil
Example: python agent.py --server https://pi.local:8443 --key API_KEY --ca server.crt"""
import argparse, json, os, platform, shutil, ssl, subprocess, time, urllib.request
import psutil

p = argparse.ArgumentParser()
p.add_argument("--server", default=os.environ.get("GM_SERVER"), required=not os.environ.get("GM_SERVER"))
p.add_argument("--key", default=os.environ.get("GM_KEY"), required=not os.environ.get("GM_KEY"))
p.add_argument("--ca", default=os.environ.get("GM_CA"), help="server.crt for the self-signed server certificate")
p.add_argument("--interval", type=int, default=15)
args = p.parse_args()

ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
ctx.minimum_version = ssl.TLSVersion.TLSv1_3          # TLS 1.3 only
ctx.load_verify_locations(args.ca) if args.ca else ctx.load_default_certs()


def cpu_temp():
    try:
        t = psutil.sensors_temperatures()
        for n in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "acpitz"):
            if t.get(n):
                return max(x.current for x in t[n])
    except AttributeError:
        pass
    if platform.system() == "Windows":   # best effort; many PCs do not expose this
        try:
            o = subprocess.run(["powershell", "-NoProfile", "-Command",
                "(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Select -First 1).CurrentTemperature"],
                capture_output=True, text=True, timeout=10).stdout.strip()
            return int(o) / 10 - 273.15
        except Exception:
            pass
    return None


def gpu():
    if not shutil.which("nvidia-smi"):
        return None, None
    try:
        o = subprocess.run(["nvidia-smi", "--query-gpu=utilization.gpu,temperature.gpu",
                            "--format=csv,noheader,nounits"], capture_output=True, text=True, timeout=10).stdout
        u, t = o.splitlines()[0].split(",")
        return float(u), float(t)
    except Exception:
        return None, None


last, t_last = psutil.net_io_counters(), time.time()
psutil.cpu_percent(None)
while True:
    time.sleep(args.interval)
    n, t = psutil.net_io_counters(), time.time()
    dt = max(t - t_last, 1e-3)
    g_use, g_temp = gpu()
    data = dict(cpu=psutil.cpu_percent(None), ram=psutil.virtual_memory().percent,
                disk=psutil.disk_usage(os.path.abspath(os.sep)).percent,
                net_rx=(n.bytes_recv - last.bytes_recv) / dt / 1024,
                net_tx=(n.bytes_sent - last.bytes_sent) / dt / 1024,
                gpu=g_use, cpu_temp=cpu_temp(), gpu_temp=g_temp)
    last, t_last = n, t
    req = urllib.request.Request(args.server.rstrip("/") + "/api/ingest", json.dumps(data).encode(),
                                 {"Content-Type": "application/json", "X-API-Key": args.key})
    try:
        urllib.request.urlopen(req, timeout=10, context=ctx).read()
    except Exception as e:
        print("send failed:", e, flush=True)
