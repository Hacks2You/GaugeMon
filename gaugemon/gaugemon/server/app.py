import base64, hashlib, io, json, math, os, secrets, sqlite3, time
from collections import defaultdict
from functools import wraps

import pyotp, qrcode, qrcode.image.svg
from cryptography.fernet import Fernet
from flask import (Flask, abort, flash, g, jsonify, redirect, render_template,
                   request, session, url_for)
from markupsafe import Markup
from werkzeug.security import check_password_hash, generate_password_hash

DATA = os.environ.get("DATA_DIR", "/data")
os.makedirs(DATA, exist_ok=True)
DB = os.path.join(DATA, "monitor.db")
RETENTION = int(os.environ.get("RETENTION_DAYS", "30")) * 86400
OFFLINE_AFTER = 120

# key: (label, unit, default warn, default alert, fixed y-max or None). 0 = disabled
METRICS = {
    "cpu": ("CPU load", "%", 80, 95, 100),
    "ram": ("RAM", "%", 80, 95, 100),
    "disk": ("Disk (fullest)", "%", 85, 95, 100),
    "gpu": ("GPU load", "%", 80, 95, 100),
    "cpu_temp": ("CPU temp", "°C", 70, 85, None),
    "gpu_temp": ("GPU temp", "°C", 75, 90, None),
    "net_rx": ("Net down", "KB/s", 0, 0, None),
    "net_tx": ("Net up", "KB/s", 0, 0, None),
}
RANK = {"none": 0, "ok": 0, "warn": 1, "alert": 2}

app = Flask(__name__)
_kf = os.path.join(DATA, "secret.key")
if not os.path.exists(_kf):
    with open(_kf, "w") as f:
        f.write(secrets.token_hex(32))
    os.chmod(_kf, 0o600)
app.secret_key = open(_kf).read().strip()
_fernet = Fernet(base64.urlsafe_b64encode(hashlib.sha256(app.secret_key.encode()).digest()))
enc = lambda t: _fernet.encrypt(t.encode()).decode()


def dec(t):
    try:
        return _fernet.decrypt(t.encode()).decode() if t else None
    except Exception:
        return None


app.config.update(MAX_CONTENT_LENGTH=2_000_000, SESSION_COOKIE_SECURE=True, SESSION_COOKIE_HTTPONLY=True,
                  SESSION_COOKIE_SAMESITE="Lax", PERMANENT_SESSION_LIFETIME=365 * 86400)

SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, username TEXT UNIQUE NOT NULL,
  pw_hash TEXT NOT NULL, is_admin INTEGER NOT NULL DEFAULT 0, totp_secret TEXT, is_display INTEGER NOT NULL DEFAULT 0);
CREATE TABLE IF NOT EXISTS clients(id INTEGER PRIMARY KEY, name TEXT UNIQUE NOT NULL,
  key_hash TEXT UNIQUE NOT NULL, last_seen INTEGER, key_enc TEXT);
CREATE TABLE IF NOT EXISTS metrics(ts INTEGER NOT NULL, client_id INTEGER NOT NULL,
  cpu REAL, ram REAL, disk REAL, net_rx REAL, net_tx REAL, gpu REAL, cpu_temp REAL, gpu_temp REAL, net_pct REAL);
CREATE INDEX IF NOT EXISTS ix_metrics ON metrics(client_id, ts);
CREATE TABLE IF NOT EXISTS settings(metric TEXT PRIMARY KEY, warn REAL, alert REAL);
CREATE TABLE IF NOT EXISTS config(key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE IF NOT EXISTS scans(id INTEGER PRIMARY KEY, client_id INTEGER NOT NULL, ts INTEGER NOT NULL, type TEXT NOT NULL, data TEXT NOT NULL);
CREATE INDEX IF NOT EXISTS ix_scans ON scans(client_id, type, ts);
CREATE TABLE IF NOT EXISTS disks(ts INTEGER NOT NULL, client_id INTEGER NOT NULL, mount TEXT NOT NULL, pct REAL, total_gb REAL, read_kbs REAL, write_kbs REAL);
CREATE INDEX IF NOT EXISTS ix_disks ON disks(client_id, ts);
"""


def init_db():
    c = sqlite3.connect(DB)
    c.execute("PRAGMA journal_mode=WAL")
    c.executescript(SCHEMA)
    if not any(r[1] == "key_enc" for r in c.execute("PRAGMA table_info(clients)")):
        c.execute("ALTER TABLE clients ADD COLUMN key_enc TEXT")
    have = {r[1] for r in c.execute("PRAGMA table_info(clients)")}
    for col in ("scan_host", "scan_net", "scan_vuln", "scan_now"):
        if col not in have:
            c.execute(f"ALTER TABLE clients ADD COLUMN {col} INTEGER NOT NULL DEFAULT 0")
    for col in ("read_kbs", "write_kbs"):
        if col not in {r[1] for r in c.execute("PRAGMA table_info(disks)")}:
            c.execute(f"ALTER TABLE disks ADD COLUMN {col} REAL")
    if "net_pct" not in {r[1] for r in c.execute("PRAGMA table_info(metrics)")}:
        c.execute("ALTER TABLE metrics ADD COLUMN net_pct REAL")
    if "is_display" not in {r[1] for r in c.execute("PRAGMA table_info(users)")}:
        c.execute("ALTER TABLE users ADD COLUMN is_display INTEGER NOT NULL DEFAULT 0")
    for k, m in METRICS.items():
        c.execute("INSERT OR IGNORE INTO settings VALUES(?,?,?)", (k, m[2], m[3]))
    if not c.execute("SELECT 1 FROM users").fetchone():
        pw = os.environ.get("ADMIN_PASSWORD") or secrets.token_urlsafe(12)
        if not os.environ.get("ADMIN_PASSWORD"):
            print(f"*** First start: login admin / {pw}", flush=True)
        c.execute("INSERT INTO users(username,pw_hash,is_admin) VALUES('admin',?,1)",
                  (generate_password_hash(pw),))
    c.commit(); c.close()


init_db()


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB, timeout=10)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


sha = lambda s: hashlib.sha256(s.encode()).hexdigest()


# ---------- auth / csrf ----------
fails = defaultdict(list)


def throttled(ip):
    now = time.time()
    fails[ip] = [t for t in fails[ip] if now - t < 300]
    return len(fails[ip]) >= 5


@app.before_request
def guard():
    g.user = None
    if "uid" in session:
        g.user = db().execute("SELECT * FROM users WHERE id=?", (session["uid"],)).fetchone()
        if not g.user:
            session.clear()
    if g.user and request.endpoint != "static":
        if g.user["is_display"]:                       # display role: dashboard only, never logged out
            if request.endpoint not in ("dashboard", "logout"):
                return redirect(url_for("dashboard"))
        else:
            now = time.time()
            if now - session.get("last", now) > int(get_cfg("idle_minutes", "30")) * 60:
                session.clear()
                flash("You were logged out because of inactivity.")
                return redirect(url_for("login"))
            if not request.args.get("_r"):             # automatic page refreshes are not activity
                session["last"] = now
    if request.method == "POST" and not request.path.startswith("/api/"):
        tok = session.get("csrf")
        if not tok or not secrets.compare_digest(tok, request.form.get("csrf", "")):
            abort(400)


@app.context_processor
def inject():
    if "csrf" not in session:
        session["csrf"] = secrets.token_hex(16)
    return dict(csrf=session["csrf"], user=g.user)


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        return f(*a, **k) if g.user else redirect(url_for("login"))
    return w


def admin_required(f):
    @wraps(f)
    @login_required
    def w(*a, **k):
        return f(*a, **k) if g.user["is_admin"] else abort(403)
    return w


@app.route("/login", methods=["GET", "POST"])
def login():
    if request.method == "POST":
        ip = request.remote_addr
        if throttled(ip):
            flash("Too many attempts. Wait 5 minutes.")
            return render_template("login.html")
        u = db().execute("SELECT * FROM users WHERE username=?",
                         (request.form.get("username", "").strip(),)).fetchone()
        if u and check_password_hash(u["pw_hash"], request.form.get("password", "")):
            session.clear()
            if u["totp_secret"]:
                session["pre2fa"], session["pre2fa_t"] = u["id"], time.time()
                return redirect(url_for("twofa"))
            session["uid"] = u["id"]; session["last"] = time.time(); session.permanent = True
            return redirect(url_for("dashboard"))
        fails[ip].append(time.time())
        flash("Wrong username or password.")
    return render_template("login.html")


@app.route("/login/2fa", methods=["GET", "POST"])
def twofa():
    uid = session.get("pre2fa")
    if not uid or time.time() - session.get("pre2fa_t", 0) > 300:
        return redirect(url_for("login"))
    if request.method == "POST":
        ip = request.remote_addr
        u = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
        if throttled(ip):
            flash("Too many attempts. Wait 5 minutes.")
        elif u and pyotp.TOTP(u["totp_secret"]).verify(request.form.get("code", "").strip(), valid_window=1):
            session.clear(); session["uid"] = uid; session["last"] = time.time(); session.permanent = True
            return redirect(url_for("dashboard"))
        else:
            fails[ip].append(time.time()); flash("Invalid code.")
    return render_template("twofa.html")


@app.post("/logout")
def logout():
    session.clear()
    return redirect(url_for("login"))


# ---------- helpers ----------
def get_cfg(k, default=""):
    r = db().execute("SELECT value FROM config WHERE key=?", (k,)).fetchone()
    return r["value"] if r else default


def set_cfg(k, v):
    db().execute("INSERT INTO config(key,value) VALUES(?,?) ON CONFLICT(key) DO UPDATE SET value=excluded.value", (k, v))
    db().commit()


SEV = {"info": 0, "warn": 1, "alert": 2}
SCAN_COL = {"host": "scan_host", "network": "scan_net", "vuln": "scan_vuln"}


def latest_scans(cid):
    out = {}
    for t in SCAN_COL:
        r = db().execute("SELECT ts, data FROM scans WHERE client_id=? AND type=? ORDER BY ts DESC LIMIT 1",
                         (cid, t)).fetchone()
        if r:
            out[t] = dict(ts=r["ts"], findings=json.loads(r["data"]))
    return out


def latest_disks(cid):
    return db().execute("SELECT mount, pct, total_gb, read_kbs, write_kbs FROM disks WHERE client_id=? AND ts=(SELECT MAX(ts) FROM disks WHERE client_id=?) ORDER BY mount",
                        (cid, cid)).fetchall()


def sec_summary(c):
    enabled = [t for t, col in SCAN_COL.items() if c[col]]
    if not enabled:
        return None
    res, al, wa, nw = latest_scans(c["id"]), 0, 0, 0
    got = [t for t in enabled if t in res]
    if not got:
        return dict(level="none", text="Waiting for first scan")
    for t in got:
        for f in res[t]["findings"]:
            al += f["severity"] == "alert"
            wa += f["severity"] == "warn"
            nw += bool(f["new"])
    lv = "alert" if al else "warn" if wa else "ok"
    parts = ([f"{al} alert{'s' if al != 1 else ''}"] if al else []) + ([f"{wa} warning{'s' if wa != 1 else ''}"] if wa else [])
    text = ", ".join(parts) or "No issues"
    return dict(level=lv, text=text + (f", {nw} new" if nw else ""))


def thresholds():
    return {r["metric"]: (r["warn"], r["alert"]) for r in db().execute("SELECT * FROM settings")}


def level(v, w, a):
    if v is None:
        return "none"
    if a and v >= a:
        return "alert"
    if w and v >= w:
        return "warn"
    return "ok"


def fmt(v, unit):
    return "–" if v is None else (f"{v:.0f} {unit}" if unit != "°C" else f"{v:.0f}{unit}")


def rate(kbs):
    return "–" if kbs is None else (f"{kbs / 1024:.1f} MB/s" if kbs >= 1024 else f"{kbs:.0f} KB/s")


def nice(x):
    e = 10 ** math.floor(math.log10(x)) if x > 0 else 1
    return next((m * e for m in (1, 2, 2.5, 5, 10) if x <= m * e), 10 * e)


def ylabel(v):
    return f"{v / 1000:g}k" if v >= 1000 else f"{v:g}"


def spark(points, w, a, ymax, W=340, H=125):
    pts = [(t, v) for t, v in points if v is not None]
    if len(pts) < 2:
        return Markup('<div class="muted">No data</div>')
    if len(pts) > 200:
        pts = pts[::len(pts) // 200 + 1]
    top = ymax or nice(max(max(v for _, v in pts), a or 0, w or 0, 1) * 1.05)
    t0, t1 = pts[0][0], pts[-1][0]
    span = max(t1 - t0, 1)
    L, R, T, B = 38, 8, 8, 22
    pw, ph = W - L - R, H - T - B
    sx = lambda t: L + pw * (t - t0) / span
    sy = lambda v: T + ph - ph * min(max(v, 0), top) / top
    out = f'<svg viewBox="0 0 {W} {H}" class="spark">'
    for f in (0, .5, 1):                                   # y axis: grid + values
        y = sy(top * f)
        out += (f'<line x1="{L}" x2="{W - R}" y1="{y:.1f}" y2="{y:.1f}" stroke="currentColor" opacity=".15"/>'
                f'<text class="ax" x="{L - 4}" y="{y + 3:.1f}" text-anchor="end">{ylabel(top * f)}</text>')
    long = "1" if span > 86400 else "0"
    for f, anchor in ((0, "start"), (.5, "middle"), (1, "end")):   # x axis: times
        t = t0 + span * f
        txt = time.strftime("%d/%m %H:%M" if long == "1" else "%H:%M", time.gmtime(t))
        out += (f'<text class="ax" x="{L + pw * f:.1f}" y="{H - 6}" text-anchor="{anchor}" '
                f'data-ts="{int(t)}" data-long="{long}">{txt}</text>')
    for val, col in ((w, "#f2b01e"), (a, "#d6342c")):
        if val and val <= top:
            out += f'<line x1="{L}" x2="{W - R}" y1="{sy(val):.1f}" y2="{sy(val):.1f}" stroke="{col}" stroke-dasharray="4 3"/>'
    line = " ".join(f"{sx(t):.1f},{sy(v):.1f}" for t, v in pts)
    return Markup(out + f'<polyline points="{line}" fill="none" stroke="#3b82f6" stroke-width="1.6"/></svg>')


# ---------- pages ----------
@app.route("/")
@login_required
def dashboard():
    th, now, rows = thresholds(), time.time(), []
    for c in db().execute("SELECT * FROM clients ORDER BY name"):
        m = db().execute("SELECT * FROM metrics WHERE client_id=? ORDER BY ts DESC LIMIT 1", (c["id"],)).fetchone()
        offline = not c["last_seen"] or now - c["last_seen"] > OFFLINE_AFTER
        chips, worst = [], "ok"
        disks = latest_disks(c["id"])
        for k, (label, unit, *_r) in METRICS.items():
            if k == "disk" and disks:
                continue
            v = m[k] if m else None
            lv = level(v, *th[k])
            worst = max(worst, lv, key=RANK.get) if lv != "none" else worst
            chips.append((label, fmt(v, unit), lv))
        for dk in disks:
            lv = level(dk["pct"], *th["disk"])
            worst = max(worst, lv, key=RANK.get)
            chips.append((f"Disk {dk['mount']}", fmt(dk["pct"], "%"), lv))
            if dk["read_kbs"] is not None:
                chips.append((f"Disk {dk['mount']} speed", f"R {rate(dk['read_kbs'])} · W {rate(dk['write_kbs'])}", "none"))
        rows.append(dict(c=c, chips=chips, status="offline" if offline else worst, sec=sec_summary(c)))
    return render_template("dashboard.html", rows=rows)


@app.route("/client/<int:cid>")
@login_required
def client(cid):
    c = db().execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone() or abort(404)
    hours = request.args.get("hours", 24, type=int)
    hours = hours if hours in (1, 6, 24, 168) else 24
    rows = db().execute("SELECT * FROM metrics WHERE client_id=? AND ts>=? ORDER BY ts",
                        (cid, int(time.time()) - hours * 3600)).fetchall()
    th, charts = thresholds(), []
    drows = db().execute("SELECT ts, mount, pct, total_gb, read_kbs, write_kbs FROM disks WHERE client_id=? AND ts>=? ORDER BY ts",
                         (cid, int(time.time()) - hours * 3600)).fetchall()
    for k, (label, unit, _w, _a, ymax) in METRICS.items():
        if k == "disk" and drows:
            continue
        vals = [r[k] for r in rows if r[k] is not None]
        cur = vals[-1] if vals else None
        charts.append(dict(label=f"{label} ({unit})", now=fmt(cur, unit), lv=level(cur, *th[k]),
                           avg=fmt(sum(vals) / len(vals), unit) if vals else "–",
                           max=fmt(max(vals), unit) if vals else "–",
                           svg=spark([(r["ts"], r[k]) for r in rows], *th[k], ymax)))
    for mount in sorted({r["mount"] for r in drows}):
        pts = [r for r in drows if r["mount"] == mount]
        vals = [r["pct"] for r in pts]
        size = f" · {pts[-1]['total_gb']:g} GB" if pts[-1]["total_gb"] else ""
        charts.append(dict(label=f"Disk {mount}{size} (%)", now=fmt(vals[-1], "%"), lv=level(vals[-1], *th["disk"]),
                           avg=fmt(sum(vals) / len(vals), "%"), max=fmt(max(vals), "%"),
                           svg=spark([(r["ts"], r["pct"]) for r in pts], *th["disk"], 100)))
        io = [r for r in pts if r["read_kbs"] is not None]
        if io:                                         # bandwidth used by this disk
            tot = [r["read_kbs"] + r["write_kbs"] for r in io]
            charts.append(dict(label=f"Disk {mount} read + write (KB/s)", lv="none",
                               now=f"R {rate(io[-1]['read_kbs'])} · W {rate(io[-1]['write_kbs'])}",
                               avg=rate(sum(tot) / len(tot)), max=rate(max(tot)),
                               svg=spark([(r["ts"], r["read_kbs"] + r["write_kbs"]) for r in io], 0, 0, None)))
    return render_template("client.html", c=c, charts=charts, hours=hours)


@app.route("/client/<int:cid>/security")
@login_required
def security(cid):
    c = db().execute("SELECT * FROM clients WHERE id=?", (cid,)).fetchone() or abort(404)
    res, sections = latest_scans(cid), []
    for t, label in (("host", "This computer"), ("network", "Local network"), ("vuln", "Vulnerability checks")):
        r = res.get(t)
        fl = sorted(r["findings"], key=lambda f: (-SEV[f["severity"]], not f["new"], f["title"])) if r else []
        sections.append(dict(label=label, enabled=bool(c[SCAN_COL[t]]), ts=r["ts"] if r else None,
                             when=time.strftime("%Y-%m-%d %H:%M", time.gmtime(r["ts"])) + " UTC" if r else None,
                             findings=fl))
    return render_template("security.html", c=c, sections=sections)


@app.route("/about")
@login_required
def about():
    return render_template("about.html")


@app.route("/settings", methods=["GET", "POST"])
@admin_required
def settings():
    if request.method == "POST":
        try:
            new = {}
            for k in METRICS:
                w = float(request.form.get(f"warn_{k}") or 0)
                a = float(request.form.get(f"alert_{k}") or 0)
                if w < 0 or a < 0 or (w and a and w > a):
                    raise ValueError(METRICS[k][0])
                new[k] = (w, a)
            for k, (w, a) in new.items():
                db().execute("UPDATE settings SET warn=?, alert=? WHERE metric=?", (w, a, k))
            db().commit(); flash("Thresholds saved.")
        except ValueError as e:
            flash(f"Invalid values for {e} (warning must be ≤ alert).")
        return redirect(url_for("settings"))
    return render_template("settings.html", th=thresholds(), metrics=METRICS,
                           accept_ss=get_cfg("accept_selfsigned") == "1",
                           scan_h=get_cfg("scan_interval_h", "6"),
                           idle_m=get_cfg("idle_minutes", "30"))


@app.post("/settings/idle")
@admin_required
def settings_idle():
    m = request.form.get("minutes", type=int)
    if m in (5, 15, 30, 60, 240):
        set_cfg("idle_minutes", str(m)); flash("Automatic logout time saved.")
    return redirect(url_for("settings"))


@app.post("/settings/scan")
@admin_required
def settings_scan():
    h = request.form.get("hours", type=int)
    if h in (1, 3, 6, 12, 24):
        set_cfg("scan_interval_h", str(h)); flash("Scan interval saved.")
    return redirect(url_for("settings"))


@app.post("/settings/tls")
@admin_required
def settings_tls():
    on = bool(request.form.get("accept_selfsigned"))
    set_cfg("accept_selfsigned", "1" if on else "0")
    flash("Agents using a self-signed certificate are now accepted." if on else
          "Agents that skip certificate verification are now rejected.")
    return redirect(url_for("settings"))


@app.route("/clients", methods=["GET", "POST"])
@admin_required
def clients():
    new_key = None
    if request.method == "POST":
        act, cid = request.form.get("action"), request.form.get("id", type=int)
        if act == "add":
            name = request.form.get("name", "").strip()
            if name:
                new_key = secrets.token_urlsafe(32)
                try:
                    db().execute("INSERT INTO clients(name,key_hash,key_enc) VALUES(?,?,?)",
                                 (name, sha(new_key), enc(new_key)))
                    db().commit()
                except sqlite3.IntegrityError:
                    new_key = None; flash("Name already exists.")
        elif act == "regen":
            new_key = secrets.token_urlsafe(32)
            db().execute("UPDATE clients SET key_hash=?, key_enc=? WHERE id=?", (sha(new_key), enc(new_key), cid))
            db().commit()
            flash("New key created. The old key no longer works; update the agent.")
        elif act == "scan_opts":
            f = request.form
            db().execute("UPDATE clients SET scan_host=?, scan_net=?, scan_vuln=? WHERE id=?",
                         (1 if f.get("host") else 0, 1 if f.get("network") else 0, 1 if f.get("vuln") else 0, cid))
            db().commit(); flash("Scan options saved.")
        elif act == "scan_now":
            db().execute("UPDATE clients SET scan_now=1 WHERE id=?", (cid,)); db().commit()
            flash("Scan requested. It starts when the agent next reports (within about 15 s).")
        elif act == "delete":
            db().execute("DELETE FROM scans WHERE client_id=?", (cid,))
            db().execute("DELETE FROM disks WHERE client_id=?", (cid,))
            db().execute("DELETE FROM metrics WHERE client_id=?", (cid,))
            db().execute("DELETE FROM clients WHERE id=?", (cid,)); db().commit()
    rows = []
    for c in db().execute("SELECT * FROM clients ORDER BY name"):
        seen = time.strftime("%Y-%m-%d %H:%M:%S", time.localtime(c["last_seen"])) if c["last_seen"] else "never"
        rows.append(dict(id=c["id"], name=c["name"], seen=seen, key=dec(c["key_enc"]), host=bool(c["scan_host"]),
                         network=bool(c["scan_net"]), vuln=bool(c["scan_vuln"])))
    return render_template("clients.html", clients=rows, new_key=new_key)


@app.route("/users", methods=["GET", "POST"])
@admin_required
def users():
    if request.method == "POST":
        act, uid = request.form.get("action"), request.form.get("id", type=int)
        admins = db().execute("SELECT COUNT(*) FROM users WHERE is_admin=1").fetchone()[0]
        target = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone() if uid else None
        pw = request.form.get("password", "")
        if act == "add":
            name = request.form.get("username", "").strip()
            role = request.form.get("role", "user")
            if not name or len(pw) < 10:
                flash("Username required, password min. 10 characters.")
            else:
                try:
                    db().execute("INSERT INTO users(username,pw_hash,is_admin,is_display) VALUES(?,?,?,?)",
                                 (name, generate_password_hash(pw), 1 if role == "admin" else 0, 1 if role == "display" else 0))
                    db().commit()
                except sqlite3.IntegrityError:
                    flash("Username already exists.")
        elif target:
            last_admin = target["is_admin"] and admins <= 1
            if act == "delete" and target["id"] != g.user["id"] and not last_admin:
                db().execute("DELETE FROM users WHERE id=?", (uid,))
            elif act == "set_role" and request.form.get("role") in ("user", "admin", "display") \
                    and target["id"] != g.user["id"] and not (last_admin and request.form.get("role") != "admin"):
                r = request.form.get("role")
                db().execute("UPDATE users SET is_admin=?, is_display=? WHERE id=?",
                             (1 if r == "admin" else 0, 1 if r == "display" else 0, uid))
            elif act == "reset_pw" and len(pw) >= 10:
                db().execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(pw), uid))
            elif act == "remove_2fa":
                db().execute("UPDATE users SET totp_secret=NULL WHERE id=?", (uid,))
            else:
                flash("Action not allowed (last admin, yourself, or password too short).")
            db().commit()
        return redirect(url_for("users"))
    return render_template("users.html", users=db().execute("SELECT * FROM users ORDER BY username"))


@app.route("/profile", methods=["GET", "POST"])
@login_required
def profile():
    qr = secret = None
    if request.method == "POST":
        act = request.form.get("action")
        if act == "password":
            new = request.form.get("new", "")
            if not check_password_hash(g.user["pw_hash"], request.form.get("current", "")) or len(new) < 10:
                flash("Wrong current password or new password shorter than 10 characters.")
            else:
                db().execute("UPDATE users SET pw_hash=? WHERE id=?", (generate_password_hash(new), g.user["id"]))
                db().commit(); flash("Password changed.")
        elif act == "2fa_start":
            session["new_totp"] = pyotp.random_base32()
        elif act == "2fa_confirm":
            s = session.get("new_totp")
            if s and pyotp.TOTP(s).verify(request.form.get("code", "").strip(), valid_window=1):
                db().execute("UPDATE users SET totp_secret=? WHERE id=?", (s, g.user["id"])); db().commit()
                session.pop("new_totp"); flash("Two-factor authentication enabled.")
            else:
                flash("Invalid code, try again.")
        elif act == "2fa_disable":
            t = g.user["totp_secret"]
            if t and check_password_hash(g.user["pw_hash"], request.form.get("current", "")) \
                    and pyotp.TOTP(t).verify(request.form.get("code", "").strip(), valid_window=1):
                db().execute("UPDATE users SET totp_secret=NULL WHERE id=?", (g.user["id"],)); db().commit()
                flash("Two-factor authentication disabled.")
            else:
                flash("Password or code wrong.")
        if act != "2fa_start" and not (act == "2fa_confirm" and session.get("new_totp")):
            return redirect(url_for("profile"))
    secret = session.get("new_totp")
    if secret:
        uri = pyotp.TOTP(secret).provisioning_uri(name=g.user["username"], issuer_name="GaugeMon")
        buf = io.BytesIO()
        qrcode.make(uri, image_factory=qrcode.image.svg.SvgPathImage).save(buf)
        qr = "data:image/svg+xml;base64," + base64.b64encode(buf.getvalue()).decode()
    return render_template("profile.html", qr=qr, secret=secret)


# ---------- client ingest API ----------
_last_purge = 0


def num(x):
    try:
        v = float(x)
        return v if -60 <= v <= 1e9 else None
    except (TypeError, ValueError):
        return None


@app.post("/api/ingest")
def ingest():
    global _last_purge
    c = db().execute("SELECT * FROM clients WHERE key_hash=?", (sha(request.headers.get("X-API-Key", "")),)).fetchone()
    if not c:
        return jsonify(error="invalid key"), 401
    d = request.get_json(silent=True) or {}
    if d.get("insecure") and get_cfg("accept_selfsigned") != "1":
        return jsonify(error="Server does not accept agents that skip certificate verification. "
                             "An admin can allow it under Settings."), 403
    now = int(time.time())
    db().execute(f"INSERT INTO metrics(ts,client_id,{','.join(METRICS)}) VALUES(?,?,{','.join('?' * len(METRICS))})",
                 (now, c["id"], *[num(d.get(k)) for k in METRICS]))
    for dk in (d.get("disks") or [])[:16]:
        if isinstance(dk, dict) and num(dk.get("pct")) is not None:
            db().execute("INSERT INTO disks(ts,client_id,mount,pct,total_gb,read_kbs,write_kbs) VALUES(?,?,?,?,?,?,?)",
                         (now, c["id"], str(dk.get("mount", "?"))[:60], num(dk.get("pct")), num(dk.get("total_gb")),
                          num(dk.get("read_kbs")), num(dk.get("write_kbs"))))
    db().execute("UPDATE clients SET last_seen=? WHERE id=?", (now, c["id"]))
    if now - _last_purge > 3600:
        _last_purge = now
        db().execute("DELETE FROM metrics WHERE ts<?", (now - RETENTION,))
        db().execute("DELETE FROM scans WHERE ts<?", (now - RETENTION,))
        db().execute("DELETE FROM disks WHERE ts<?", (now - RETENTION,))
    if c["scan_now"]:
        db().execute("UPDATE clients SET scan_now=0 WHERE id=?", (c["id"],))
    db().commit()
    return jsonify(ok=True, scans=dict(host=bool(c["scan_host"]), network=bool(c["scan_net"]), vuln=bool(c["scan_vuln"])),
                   scan_interval=int(get_cfg("scan_interval_h", "6")) * 3600, scan_now=bool(c["scan_now"]))


@app.post("/api/scan")
def api_scan():
    c = db().execute("SELECT * FROM clients WHERE key_hash=?", (sha(request.headers.get("X-API-Key", "")),)).fetchone()
    if not c:
        return jsonify(error="invalid key"), 401
    d = request.get_json(silent=True) or {}
    if d.get("insecure") and get_cfg("accept_selfsigned") != "1":
        return jsonify(error="Server does not accept agents that skip certificate verification."), 403
    typ = d.get("type")
    if typ not in SCAN_COL or not c[SCAN_COL[typ]]:
        return jsonify(error="this scan type is not enabled for this client"), 403
    prev = db().execute("SELECT data FROM scans WHERE client_id=? AND type=? ORDER BY ts DESC LIMIT 1",
                        (c["id"], typ)).fetchone()
    prev_keys = {f["key"] for f in json.loads(prev["data"])} if prev else None
    out = []
    for f in (d.get("findings") or [])[:500]:
        if not isinstance(f, dict):
            continue
        key = str(f.get("key", ""))[:120]
        sev = f.get("severity") if f.get("severity") in SEV else "info"
        new = prev_keys is not None and key not in prev_keys
        if new and key.startswith(("dev:", "port:")) and SEV[sev] < 1:
            sev = "warn"                      # a new device or newly exposed port is worth a warning
        out.append(dict(key=key, severity=sev, title=str(f.get("title", ""))[:200],
                        detail=str(f.get("detail", ""))[:300], new=new))
    db().execute("INSERT INTO scans(client_id,ts,type,data) VALUES(?,?,?,?)",
                 (c["id"], int(time.time()), typ, json.dumps(out)))
    db().commit()
    return jsonify(ok=True)
