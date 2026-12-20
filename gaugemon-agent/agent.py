#!/usr/bin/env python3
"""GaugeMon agent. Windows: system tray icon + optional autostart. Linux: headless (systemd).
Windows setup:  py -m pip install psutil pystray pillow
Settings file:  Windows %APPDATA%\\GaugeMon\\config.json, Linux ~/.config/gaugemon/config.json"""
import argparse, concurrent.futures as cf, errno, ipaddress, json, os, platform, re, shutil, socket, ssl, subprocess, sys, threading, time
import urllib.error, urllib.request, webbrowser
import psutil

WIN = platform.system() == "Windows"
if WIN:
    CFG_DIR = os.path.join(os.environ.get("APPDATA", os.path.expanduser("~")), "GaugeMon")
else:
    CFG_DIR = os.path.join(os.path.expanduser("~"), ".config", "gaugemon")

if sys.stdout is None or sys.stderr is None:      # no console (pythonw / --noconsole exe): log to a file
    os.makedirs(CFG_DIR, exist_ok=True)
    _lp = os.path.join(CFG_DIR, "agent.log")
    _lf = open(_lp, "w" if os.path.exists(_lp) and os.path.getsize(_lp) > 1_000_000 else "a", buffering=1, encoding="utf-8")
    sys.stdout = sys.stdout or _lf
    sys.stderr = sys.stderr or _lf

p = argparse.ArgumentParser()
p.add_argument("--server"); p.add_argument("--key"); p.add_argument("--ca")
p.add_argument("--interval", type=int)
p.add_argument("--accept-selfsigned", action="store_true",
               help="do not verify the server certificate (self-signed); the server admin must allow this")
p.add_argument("--config", default=os.path.join(CFG_DIR, "config.json"))
p.add_argument("--save", action="store_true", help="write the given options to the config file and exit")
p.add_argument("--no-tray", action="store_true", help="Windows: run without tray icon")
args = p.parse_args()

state = {"status": "Starting...", "icon": None}
stop = threading.Event()


def load_cfg():
    cfg = {"server": "", "key": "", "ca": "", "interval": 15, "accept_selfsigned": False}
    try:
        with open(args.config) as f:
            cfg.update(json.load(f))
    except (OSError, ValueError):
        pass
    for k in cfg:
        v = getattr(args, k, None) or os.environ.get("GM_" + k.upper())
        if v:
            cfg[k] = v
    cfg["accept_selfsigned"] = str(cfg["accept_selfsigned"]).lower() in ("1", "true", "yes")
    if cfg["ca"] and not os.path.isabs(cfg["ca"]):
        cfg["ca"] = os.path.join(os.path.dirname(os.path.abspath(args.config)), cfg["ca"])
    return cfg


def make_ctx(cfg):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3      # TLS 1.3 only
    if cfg["accept_selfsigned"]:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    elif cfg["ca"]:
        ctx.load_verify_locations(cfg["ca"])
    else:
        ctx.load_default_certs()
    return ctx


def cpu_temp():
    try:
        t = psutil.sensors_temperatures()
        for n in ("coretemp", "k10temp", "zenpower", "cpu_thermal", "cpu-thermal", "acpitz"):
            if t.get(n):
                return max(x.current for x in t[n])
    except AttributeError:
        pass
    if WIN:   # best effort; many PCs do not expose this
        try:
            o = subprocess.run(["powershell", "-NoProfile", "-Command",
                "(Get-CimInstance -Namespace root/wmi -ClassName MSAcpi_ThermalZoneTemperature | Select -First 1).CurrentTemperature"],
                capture_output=True, text=True, timeout=10, creationflags=0x08000000).stdout.strip()
            return int(o) / 10 - 273.15
        except Exception:
            pass
    return None


def gpu():
    if not shutil.which("nvidia-smi"):
        return None, None
    try:
        o = subprocess.run(["nvidia-smi", "--query-gpu=utilization.gpu,temperature.gpu",
                            "--format=csv,noheader,nounits"], capture_output=True, text=True,
                           timeout=10, creationflags=0x08000000 if WIN else 0).stdout
        u, t = o.splitlines()[0].split(",")
        return float(u), float(t)
    except Exception:
        return None, None


SKIP_FS = {"squashfs", "tmpfs", "devtmpfs", "overlay", "iso9660", "udf", "proc", "sysfs", "cgroup"}
_io = {"t": 0.0, "c": {}, "map": None}


def win_disk_map():
    """Windows: drive letter -> physical disk name, e.g. 'C' -> 'PhysicalDrive0'."""
    m = {}
    try:
        o = run(["powershell", "-NoProfile", "-Command",
                 "Get-Partition | Where-Object DriveLetter | ForEach-Object { $_.DriveLetter.ToString() + ' ' + $_.DiskNumber.ToString() }"], 30)
        for line in o.splitlines():
            x = line.split()
            if len(x) == 2 and x[1].isdigit():
                m[x[0].upper()] = "PhysicalDrive" + x[1]
    except Exception:
        pass
    return m


def io_name(p):
    """Name psutil uses for the I/O counters of this partition."""
    if WIN:
        if _io["map"] is None:
            _io["map"] = win_disk_map()
        return _io["map"].get(p.mountpoint[:1].upper())
    try:
        st = os.stat(p.mountpoint).st_dev
        return os.path.basename(os.path.realpath(f"/sys/dev/block/{os.major(st)}:{os.minor(st)}"))
    except Exception:
        return os.path.basename(os.path.realpath(p.device))


def io_rates():
    """Read/write speed in KB/s per device since the previous call."""
    try:
        cur = psutil.disk_io_counters(perdisk=True) or {}
    except Exception:
        return {}
    now, rates = time.time(), {}
    if _io["c"]:
        dt = max(now - _io["t"], 1e-3)
        for name, c in cur.items():
            o = _io["c"].get(name)
            if o:
                rates[name] = (max(c.read_bytes - o.read_bytes, 0) / dt / 1024,
                               max(c.write_bytes - o.write_bytes, 0) / dt / 1024)
    _io["t"], _io["c"] = now, cur
    return rates


def disk_list():
    """All real disks/partitions: percent used and current read/write bandwidth."""
    out, seen, rates = [], set(), io_rates()
    try:
        parts = psutil.disk_partitions(all=False)
    except Exception:
        parts = []
    for p in parts:
        if not p.fstype or p.fstype in SKIP_FS or "cdrom" in p.opts or p.device in seen:
            continue
        if p.mountpoint.startswith(("/snap", "/var/lib/docker", "/sys", "/proc", "/dev")):
            continue
        try:
            u = psutil.disk_usage(p.mountpoint)
        except Exception:
            continue
        if u.total:
            seen.add(p.device)
            r = rates.get(io_name(p))
            out.append({"mount": p.mountpoint, "pct": u.percent, "total_gb": round(u.total / 1e9, 1),
                        "read_kbs": round(r[0], 1) if r else None, "write_kbs": round(r[1], 1) if r else None})
    return out[:16]


def set_status(text):
    state["status"] = text
    if state["icon"]:
        state["icon"].title = "GaugeMon: " + text


def run_loop():
    last, t_last = psutil.net_io_counters(), time.time()
    psutil.cpu_percent(None)
    while True:
        cfg = load_cfg()                      # settings are re-read each round
        if stop.wait(max(int(cfg["interval"]), 5)):
            return
        n, t = psutil.net_io_counters(), time.time()
        dt = max(t - t_last, 1e-3)
        g_use, g_temp = gpu()
        rx, tx = (n.bytes_recv - last.bytes_recv) / dt / 1024, (n.bytes_sent - last.bytes_sent) / dt / 1024
        disks = disk_list()
        try:
            fullest = max(d["pct"] for d in disks) if disks else psutil.disk_usage(os.path.abspath(os.sep)).percent
        except Exception:
            fullest = None
        data = dict(cpu=psutil.cpu_percent(None), ram=psutil.virtual_memory().percent,
                    disk=fullest, disks=disks, net_rx=rx, net_tx=tx,
                    gpu=g_use, cpu_temp=cpu_temp(), gpu_temp=g_temp)
        if cfg["accept_selfsigned"]:
            data["insecure"] = True
        last, t_last = n, t
        try:
            apply_scan_cfg(post(cfg, "/api/ingest", data))
            set_status("OK, sent " + time.strftime("%H:%M:%S"))
        except Exception as e:
            if isinstance(e, urllib.error.HTTPError):
                try:
                    e = f"HTTP {e.code}: " + json.loads(e.read()).get("error", "")
                except Exception:
                    pass
            set_status("Send failed: " + str(e)[:80])
            print("send failed:", e, flush=True)


# ---------- security scans (switched on per client by the server admin) ----------
NOWIN = 0x08000000 if WIN else 0
RISKY = {21: "FTP (unencrypted)", 23: "Telnet (unencrypted)", 135: "Windows RPC", 139: "NetBIOS",
         445: "SMB file sharing", 1433: "SQL Server", 2375: "Docker API without TLS", 3306: "MySQL",
         3389: "Remote Desktop", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 9200: "Elasticsearch",
         27017: "MongoDB"}
PROBE = sorted(set(RISKY) | {22, 25, 53, 80, 110, 143, 443, 8080, 8443})
# Simple banner rules: outdated or known-bad software. This is NOT a CVE database.
RULES = [
    (r"SSH-1\.(?!99)", "alert", "SSH protocol 1 is insecure"),
    (r"vsFTPd 2\.3\.4", "alert", "vsftpd 2.3.4 has a known backdoor (CVE-2011-2523)"),
    (r"OpenSSH_[0-7]\.", "warn", "OpenSSH older than 8.0 is outdated"),
    (r"Apache/2\.[0-2]\.", "warn", "Apache 2.2 or older is end of life"),
    (r"nginx/1\.(?:[0-9]|1[0-7])\.", "warn", "nginx older than 1.18 is outdated"),
    (r"Microsoft-IIS/[1-7]\.", "warn", "IIS 7.5 or older is end of life"),
    (r"PHP/[1-7]\.", "warn", "PHP 7 or older is end of life"),
    (r"OpenSSL/(?:0\.|1\.)", "warn", "OpenSSL 1.x or older is end of life"),
]
scan_cfg = {"types": [], "interval": 21600, "now": False}


def F(key, sev, title, detail=""):
    return {"key": key, "severity": sev, "title": title, "detail": detail}


def post(cfg, path, data):
    if cfg["accept_selfsigned"]:
        data = dict(data, insecure=True)
    req = urllib.request.Request(cfg["server"].rstrip("/") + path, json.dumps(data).encode(),
                                 {"Content-Type": "application/json", "X-API-Key": cfg["key"]})
    body = urllib.request.urlopen(req, timeout=20, context=make_ctx(cfg)).read()
    try:
        return json.loads(body or b"{}")
    except ValueError:
        return {}


def apply_scan_cfg(r):
    sc = r.get("scans") or {}
    scan_cfg["types"] = [t for t in ("host", "network", "vuln") if sc.get(t)]
    scan_cfg["interval"] = max(int(r.get("scan_interval") or 21600), 600)
    if r.get("scan_now"):
        scan_cfg["now"] = True


def listening():
    try:
        return [(c.laddr.ip, c.laddr.port, c.pid) for c in psutil.net_connections(kind="inet")
                if c.status == psutil.CONN_LISTEN and c.laddr]
    except (psutil.AccessDenied, OSError):
        return None


def run(cmd, timeout=30):
    return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, creationflags=NOWIN).stdout


def host_scan():
    out, seen = [], set()
    conns = listening()
    if conns is None:
        out.append(F("host:noaccess", "info", "Could not list listening ports", "Start the agent with more rights"))
    for ip, port, pid in conns or []:
        exposed = ip not in ("127.0.0.1", "::1")
        key = f"{'port' if exposed else 'lport'}:{port}"
        if key in seen:
            continue
        seen.add(key)
        try:
            proc = psutil.Process(pid).name() if pid else "?"
        except Exception:
            proc = "?"
        if exposed and port in RISKY:
            out.append(F(key, "warn", f"Port {port} open to the network: {RISKY[port]}", f"process {proc}, address {ip}"))
        else:
            out.append(F(key, "info", f"Port {port} listening " + ("on the network" if exposed else "locally only"),
                         f"process {proc}, address {ip}"))
    try:
        if WIN:
            st = run(["powershell", "-NoProfile", "-Command",
                      "Get-NetFirewallProfile | ForEach-Object { $_.Enabled }"]).split()
            if st and all(s.lower() == "true" for s in st):
                out.append(F("fw", "info", "Firewall is on"))
            elif st:
                out.append(F("fw", "alert", "Firewall is OFF for at least one profile", " ".join(st)))
        else:
            act = [s for s in ("ufw", "firewalld", "nftables")
                   if subprocess.run(["systemctl", "is-active", "--quiet", s], timeout=10).returncode == 0]
            out.append(F("fw", "info", "Firewall active: " + act[0]) if act else
                       F("fw", "warn", "No firewall service detected", "ufw, firewalld or nftables not active"))
    except Exception:
        out.append(F("fw", "info", "Firewall status unknown"))
    try:
        if WIN:
            n = int(run(["powershell", "-NoProfile", "-Command",
                         "(New-Object -ComObject Microsoft.Update.Session).CreateUpdateSearcher()"
                         ".Search('IsInstalled=0 and Type=''Software''').Updates.Count"], 180).strip())
        elif shutil.which("apt"):
            n = len([x for x in run(["apt", "list", "--upgradable"], 60).splitlines() if "/" in x])
        else:
            n = None
        if n is not None:
            out.append(F("updates", "warn" if n else "info", f"{n} pending update(s)" if n else "System is up to date"))
    except Exception:
        pass
    return out


def neighbors():
    m = {}
    try:
        o = run(["arp", "-a"] if WIN else ["ip", "neigh"], 15)
        for x in re.finditer(r"(\d+\.\d+\.\d+\.\d+)\s+(?:dev\s+\S+\s+lladdr\s+)?([0-9a-fA-F]{2}(?:[:-][0-9a-fA-F]{2}){5})", o):
            m[x.group(1)] = x.group(2).lower().replace("-", ":")
    except Exception:
        pass
    return m


def probe(t):
    s = socket.socket()
    s.settimeout(0.5)
    try:
        return t[0], t[1], s.connect_ex((str(t[0]), t[1]))
    except OSError:
        return t[0], t[1], -1
    finally:
        s.close()


def network_scan():
    net = None
    skip = ("docker", "br-", "veth", "virbr", "vethernet", "vmware", "virtualbox", "loopback")
    for name, addrs in psutil.net_if_addrs().items():
        if name.lower() == "lo" or name.lower().startswith(skip):
            continue
        for a in addrs:
            if a.family == socket.AF_INET and a.netmask and not net:
                ip = ipaddress.ip_address(a.address)
                if ip.is_private and not ip.is_loopback and not ip.is_link_local:
                    net = ipaddress.ip_network(f"{a.address}/{a.netmask}", strict=False)
                    if net.prefixlen < 24:
                        net = ipaddress.ip_network(f"{a.address}/24", strict=False)
    if not net:      # only private networks (max /24) are ever scanned
        return [F("net:none", "info", "No private network found to scan")], {}
    hosts = list(net.hosts())
    found = {}
    with cf.ThreadPoolExecutor(128) as ex:
        for h, p, r in ex.map(probe, [(h, p) for h in hosts for p in PROBE]):
            if r == 0:
                found.setdefault(str(h), set()).add(p)
            elif r in (errno.ECONNREFUSED, 10061):
                found.setdefault(str(h), set())
    macs = neighbors()
    valid = {str(h) for h in hosts}
    for h in macs:
        if h in valid:
            found.setdefault(h, set())
    names = {}
    with cf.ThreadPoolExecutor(32) as ex:
        futs = {h: ex.submit(lambda x=h: socket.gethostbyaddr(x)[0]) for h in found}
        for h, f in futs.items():
            try:
                names[h] = f.result(timeout=3)
            except Exception:
                pass
    out = []
    for h in sorted(found, key=lambda x: ipaddress.ip_address(x)):
        ps, mac = sorted(found[h]), macs.get(h, "")
        bad = [p for p in ps if p in RISKY]
        title = f"Device {h}" + (f" ({names[h]})" if h in names else "") + (f", MAC {mac}" if mac else "")
        detail = "open ports: " + (", ".join(map(str, ps)) or "none")
        if bad:
            detail += "; risky: " + ", ".join(f"{p} {RISKY[p]}" for p in bad)
        out.append(F(f"dev:{mac or h}", "warn" if bad else "info", title, detail))
    return out, found


def grab(host, port):
    try:
        s = socket.create_connection((host, port), timeout=2)
        s.settimeout(2)
        if port in (443, 8443):
            c = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
            c.check_hostname = False
            c.verify_mode = ssl.CERT_NONE
            s = c.wrap_socket(s)
        if port in (80, 443, 8000, 8080, 8443, 8888):
            s.sendall(b"HEAD / HTTP/1.0\r\nHost: x\r\n\r\n")
        data = s.recv(1024).decode("latin-1", "replace")
        s.close()
        return data
    except Exception:
        return ""


def vuln_scan(net_hosts):
    targets = [("127.0.0.1", p) for p in sorted({p for _, p, _ in (listening() or [])})]
    for h, ps in net_hosts.items():
        targets += [(h, p) for p in sorted(ps)]
    out, checked = [], 0
    with cf.ThreadPoolExecutor(16) as ex:
        for (h, p), banner in zip(targets[:300], ex.map(lambda t: grab(*t), targets[:300])):
            if not banner.strip():
                continue
            checked += 1
            first = banner.strip().splitlines()[0][:80]
            for i, (rx, sev, msg) in enumerate(RULES):
                if re.search(rx, banner):
                    out.append(F(f"vuln:{h}:{p}:{i}", sev, f"{h}:{p} {msg}", first))
    if not out:
        out.append(F("vuln:ok", "info", f"No known outdated software found ({checked} service banners checked)"))
    return out


def run_scans(types):
    cfg, net_hosts = load_cfg(), {}
    for t in ("host", "network", "vuln"):
        if t not in types:
            continue
        try:
            if t == "host":
                res = host_scan()
            elif t == "network":
                res, net_hosts = network_scan()
            else:
                res = vuln_scan(net_hosts)
            post(cfg, "/api/scan", {"type": t, "findings": res})
        except Exception as e:
            print("scan failed:", t, e, flush=True)


def scan_loop():
    last = {}
    while not stop.wait(10):
        now, due = time.time(), []
        for t in scan_cfg["types"]:
            if scan_cfg["now"] or now - last.get(t, 0) >= scan_cfg["interval"]:
                due.append(t)
        if due:
            scan_cfg["now"] = False
            for t in due:
                last[t] = now
            run_scans(due)


# ---------- Windows tray ----------
def autostart_cmd():
    if getattr(sys, "frozen", False):
        return f'"{sys.executable}"'
    exe = sys.executable
    pyw = os.path.join(os.path.dirname(exe), "pythonw.exe")
    return f'"{pyw if os.path.exists(pyw) else exe}" "{os.path.abspath(__file__)}"'


def autostart_enabled():
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
            winreg.QueryValueEx(k, "GaugeMon")
        return True
    except OSError:
        return False


def set_autostart(on):
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run",
                        0, winreg.KEY_SET_VALUE) as k:
        if on:
            winreg.SetValueEx(k, "GaugeMon", 0, winreg.REG_SZ, autostart_cmd())
        else:
            try:
                winreg.DeleteValue(k, "GaugeMon")
            except OSError:
                pass


def tray():
    import pystray
    from PIL import Image, ImageDraw
    im = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    d = ImageDraw.Draw(im)
    d.rounded_rectangle((0, 0, 63, 63), 12, fill=(31, 41, 51, 255))
    box = (10, 16, 54, 60)
    d.arc(box, 180, 240, fill=(46, 158, 79, 255), width=7)
    d.arc(box, 240, 300, fill=(242, 176, 30, 255), width=7)
    d.arc(box, 300, 360, fill=(214, 52, 44, 255), width=7)
    d.line((32, 38, 27, 21), fill="white", width=3)
    d.ellipse((28, 34, 36, 42), fill="white")

    def toggle(icon, item):
        set_autostart(not autostart_enabled())

    def quit_(icon, item):
        stop.set(); icon.stop()

    menu = pystray.Menu(
        pystray.MenuItem(lambda i: "Status: " + state["status"], None, enabled=False),
        pystray.MenuItem("Open dashboard", lambda i, it: webbrowser.open(load_cfg()["server"])),
        pystray.MenuItem("Edit settings", lambda i, it: os.startfile(args.config)),
        pystray.MenuItem("Start with Windows", toggle, checked=lambda i: autostart_enabled()),
        pystray.MenuItem("Quit", quit_))
    icon = pystray.Icon("GaugeMon", im, "GaugeMon agent", menu)
    state["icon"] = icon
    icon.run()


def main():
    if args.save:
        cfg = load_cfg()
        os.makedirs(os.path.dirname(os.path.abspath(args.config)), exist_ok=True)
        with open(args.config, "w") as f:
            out = {k: getattr(args, k) or cfg[k] for k in ("server", "key", "ca", "interval")}
            out["accept_selfsigned"] = args.accept_selfsigned or cfg["accept_selfsigned"]
            json.dump(out, f, indent=2)
        print("Saved", args.config)
        return
    cfg = load_cfg()
    if not cfg["server"] or not cfg["key"]:
        os.makedirs(os.path.dirname(os.path.abspath(args.config)), exist_ok=True)
        if not os.path.exists(args.config):
            with open(args.config, "w") as f:
                json.dump({"server": "", "key": "", "ca": "server.crt", "interval": 15}, f, indent=2)
        msg = f"Fill in server and key in {args.config} (put server.crt next to it), then start again."
        if WIN and not args.no_tray:
            os.startfile(args.config)
            return
        sys.exit(msg)
    if cfg["accept_selfsigned"]:
        print("WARNING: server certificate is NOT verified (--accept-selfsigned).", file=sys.stderr, flush=True)
    t = threading.Thread(target=run_loop, daemon=True)
    t.start()
    threading.Thread(target=scan_loop, daemon=True).start()
    if WIN and not args.no_tray:
        tray()
    else:
        try:
            while t.is_alive():
                t.join(1)
        except KeyboardInterrupt:
            stop.set()


try:
    main()
except SystemExit:
    raise
except BaseException:
    import traceback
    err = traceback.format_exc()
    print(err, file=sys.stderr, flush=True)
    if WIN:
        try:
            import ctypes
            ctypes.windll.user32.MessageBoxW(0, "GaugeMon agent crashed:\n\n" + err[-900:], "GaugeMon", 0x10)
        except Exception:
            pass
    sys.exit(1)
