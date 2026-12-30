import os, json, time, hmac, secrets, hashlib, sqlite3, smtplib
from datetime import datetime
from email.message import EmailMessage
from functools import wraps
from flask import (send_from_directory, Flask, g, render_template, request, redirect, url_for, session, flash, abort, make_response)
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError, InvalidHashError
from geo import lookup
from risk import evaluate, decide, band, LABELS, W

app = Flask(__name__)
app.config.update(SECRET_KEY=os.environ.get("SECRET_KEY") or secrets.token_hex(32),
                  SESSION_COOKIE_HTTPONLY=True, SESSION_COOKIE_SAMESITE="Strict", PERMANENT_SESSION_LIFETIME=1800)
if os.environ.get("TRUST_PROXY") == "1":   # behind Render/Railway: read the visitor's real IP, force secure cookies
    from werkzeug.middleware.proxy_fix import ProxyFix
    app.wsgi_app = ProxyFix(app.wsgi_app, x_for=1, x_proto=1, x_host=1)
    app.config["SESSION_COOKIE_SECURE"] = True
DEMO = os.environ.get("DEMO_MODE", "1") == "1"   # shows the attack simulator on the login page
SAMPLES = {"My real network": "", "Russia (Yandex)": "77.88.8.8", "United States (Google)": "8.8.8.8",
           "Brazil (NIC.br)": "200.160.2.3", "Tor exit node": "185.220.101.1"}
DB = os.environ.get("DB_PATH") or os.path.join(os.path.dirname(__file__), "intellilogin.db")
SCHEMA = """
CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY, email TEXT UNIQUE, pw TEXT, home TEXT, is_admin INT, typing REAL);
CREATE TABLE IF NOT EXISTS devices(id INTEGER PRIMARY KEY, user_id INT, token TEXT, label TEXT, first_seen REAL);
CREATE TABLE IF NOT EXISTS events(id INTEGER PRIMARY KEY, user_id INT, email TEXT, ts REAL, ip TEXT, country TEXT, city TEXT,
  lat REAL, lon REAL, result TEXT, action TEXT, score INT, rule INT, ml INT, reasons TEXT, feat TEXT);
"""
ph = PasswordHasher()           # Argon2id
DUMMY = ph.hash("timing-dummy")


def db():
    if "db" not in g:
        g.db = sqlite3.connect(DB)
        g.db.row_factory = sqlite3.Row
    return g.db


@app.teardown_appcontext
def close_db(_):
    d = g.pop("db", None)
    if d:
        d.close()


with app.app_context():
    db().executescript(SCHEMA)


# ---------- helpers ----------
def sha(s): return hashlib.sha256(s.encode()).hexdigest()


def check_pw(h, pw):
    try:
        return ph.verify(h, pw)
    except (VerifyMismatchError, InvalidHashError):
        return False


def send_mail(to, subject, body):
    host = os.environ.get("SMTP_HOST")
    if not host:
        print(f"\n===== EMAIL (dev mode: set SMTP_HOST to send real mail) =====\nTo: {to}\nSubject: {subject}\n{body}\n=====\n", flush=True)
        return
    try:
        m = EmailMessage()
        m["From"], m["To"], m["Subject"] = os.environ.get("SMTP_FROM", os.environ["SMTP_USER"]), to, subject
        m.set_content(body)
        with smtplib.SMTP(host, int(os.environ.get("SMTP_PORT", 587))) as s:
            s.starttls()
            s.login(os.environ["SMTP_USER"], os.environ["SMTP_PASS"])
            s.send_message(m)
    except Exception as e:
        print("Email failed:", e, flush=True)


def record(uid, email, ip, geo, result, action, score=None, rule=None, ml=None, reasons=None, feat=None):
    cur = db().execute("INSERT INTO events(user_id,email,ts,ip,country,city,lat,lon,result,action,score,rule,ml,reasons,feat) "
                       "VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                       (uid, email, time.time(), ip, geo["country"], geo["city"], geo["lat"], geo["lon"],
                        result, action, score, rule, ml, reasons, feat))
    db().commit()
    return cur.lastrowid


def add_device(uid, token):
    db().execute("INSERT INTO devices(user_id,token,label,first_seen) VALUES(?,?,?,?)",
                 (uid, sha(token), request.user_agent.string[:70], time.time()))
    db().commit()


def login_required(f):
    @wraps(f)
    def w(*a, **k):
        return f(*a, **k) if session.get("uid") else redirect(url_for("login"))
    return w


@app.before_request
def csrf_check():
    if request.method == "POST" and not hmac.compare_digest(request.form.get("csrf", ""), session.get("csrf", "x")):
        abort(400, "Bad CSRF token")


@app.context_processor
def inject():
    def csrf():
        return session.setdefault("csrf", secrets.token_hex(16))
    return dict(csrf=csrf, labels=LABELS, weights=W)


@app.template_filter("band")
def band_f(s): return band(s or 0)


@app.template_filter("dt")
def dt_f(t): return datetime.fromtimestamp(t).strftime("%d %b %H:%M")


@app.template_filter("actname")
def act_f(a):
    return {"allow": "Allowed", "step_up": "Code required", "mfa_ok": "Code passed", "block": "Blocked",
            "fail": "Wrong password", "locked": "Locked out", "register": "Registered"}.get(a, a)


def finish(user, pend, trust):
    token = pend.get("token") or secrets.token_urlsafe(24)
    known = db().execute("SELECT 1 FROM devices WHERE user_id=? AND token=?", (user["id"], sha(token))).fetchone()
    if not known and trust:
        add_device(user["id"], token)
    t = pend.get("typing")
    if t:
        db().execute("UPDATE users SET typing=? WHERE id=?", (t if not user["typing"] else user["typing"] * .7 + t * .3, user["id"]))
        db().commit()
    session.clear()    # new session after login (prevents fixation)
    session.update(uid=user["id"], admin=bool(user["is_admin"]), restricted=pend["restricted"], csrf=secrets.token_hex(16))
    session.permanent = True
    resp = make_response(redirect(url_for("dashboard")))
    resp.set_cookie("il_dev", token, max_age=31536000, httponly=True, samesite="Strict", secure=request.is_secure)
    return resp


# ---------- routes ----------
@app.route("/")
def index():
    return redirect(url_for("dashboard" if session.get("uid") else "login"))


@app.route("/register", methods=["GET", "POST"])
def register():
    if request.method == "POST":
        email, pw = request.form["email"].strip().lower(), request.form["password"]
        if "@" not in email or len(pw) < 10:
            flash("Enter a valid email and a password of 10 or more characters.", "err")
        elif db().execute("SELECT 1 FROM users WHERE email=?", (email,)).fetchone():
            flash("That email is already registered.", "err")
        else:
            geo = lookup(request.remote_addr)
            first = db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"] == 0
            t = float(request.form.get("typing") or 0) or None
            cur = db().execute("INSERT INTO users(email,pw,home,is_admin,typing) VALUES(?,?,?,?,?)",
                               (email, ph.hash(pw), geo["country"], int(first), t))
            db().commit()
            token = secrets.token_urlsafe(24)
            add_device(cur.lastrowid, token)
            record(cur.lastrowid, email, request.remote_addr, geo, "ok", "mfa_ok", 0, 0, 0, "{}", None)
            flash("Account created. Sign in to continue." + (" You are the admin." if first else ""), "ok")
            resp = make_response(redirect(url_for("login")))
            resp.set_cookie("il_dev", token, max_age=31536000, httponly=True, samesite="Strict", secure=request.is_secure)
            return resp
    return render_template("register.html")


@app.route("/login", methods=["GET", "POST"])
def login():
    page = lambda: render_template("login.html", demo=DEMO, samples=SAMPLES)
    if request.method == "GET":
        return page()
    email, pw = request.form["email"].strip().lower(), request.form["password"]
    ip = request.remote_addr
    if DEMO and request.form.get("demo_ip"):
        ip = request.form["demo_ip"]
    geo, now = lookup(ip), time.time()
    fails = db().execute("SELECT COUNT(*) c FROM events WHERE email=? AND result='fail' AND ts>?", (email, now - 900)).fetchone()["c"]
    user = db().execute("SELECT * FROM users WHERE email=?", (email,)).fetchone()
    if fails >= 5:
        record(user["id"] if user else None, email, ip, geo, "fail", "locked")
        flash("Too many failed attempts. Try again in 15 minutes.", "err")
        return page()
    if not check_pw(user["pw"] if user else DUMMY, pw) or not user:
        record(user["id"] if user else None, email, ip, geo, "fail", "fail")
        flash("Wrong email or password.", "err")    # same message for unknown user and wrong password
        return page()
    token = request.cookies.get("il_dev", "")
    known = bool(token) and db().execute("SELECT 1 FROM devices WHERE user_id=? AND token=?", (user["id"], sha(token))).fetchone() is not None
    if DEMO and request.form.get("demo_new_device"):
        known = False
    hour = 3 if (DEMO and request.form.get("demo_night")) else datetime.now().hour
    ok_sql = "user_id=? AND result='ok' AND action IN ('allow','mfa_ok')"
    last = db().execute(f"SELECT * FROM events WHERE {ok_sql} ORDER BY ts DESC LIMIT 1", (user["id"],)).fetchone()
    hist = [json.loads(r["feat"]) for r in db().execute(
        f"SELECT feat FROM events WHERE {ok_sql} AND feat IS NOT NULL ORDER BY ts DESC LIMIT 200", (user["id"],))]
    typing = float(request.form.get("typing") or 0) or None
    r = evaluate(dict(hour=hour, geo=geo, known=known, fails=fails, typing=typing, user_typing=user["typing"],
                      last=dict(last) if last else None, now=now), hist)
    action = decide(r["score"])
    eid = record(user["id"], email, ip, geo, "ok", action, r["score"], r["rule"], r["ml"], json.dumps(r["parts"]), json.dumps(r["feat"]))
    where = f"{geo['city']}, {geo['country']}" if geo["city"] else geo["country"]
    if action == "block":
        send_mail(email, "IntelliLogin: sign-in blocked", f"We blocked a sign-in from {where} (IP {ip}). Risk score {r['score']}/100.\nIf this was you, contact the admin.")
        flash("Sign-in blocked because it looked too risky. The account owner has been alerted.", "err")
        return page()
    pend = dict(uid=user["id"], eid=eid, token=token, typing=typing, restricted=r["score"] >= 60)
    if action == "allow":
        return finish(user, pend, False)
    code = f"{secrets.randbelow(10**6):06d}"
    session["pending"] = dict(pend, otp=sha(code), exp=now + 300, tries=0)
    send_mail(email, "Your IntelliLogin code", f"Your one-time code is {code}. It expires in 5 minutes.\nSign-in attempt from {where} (IP {ip}), risk score {r['score']}/100.")
    return redirect(url_for("otp"))


@app.route("/otp", methods=["GET", "POST"])
def otp():
    p = session.get("pending")
    if not p:
        return redirect(url_for("login"))
    if request.method == "POST":
        if time.time() > p["exp"] or p["tries"] >= 5:
            session.pop("pending")
            flash("Code expired. Sign in again.", "err")
            return redirect(url_for("login"))
        if hmac.compare_digest(sha(request.form["code"].strip()), p["otp"]):
            db().execute("UPDATE events SET action='mfa_ok' WHERE id=?", (p["eid"],))
            db().commit()
            user = db().execute("SELECT * FROM users WHERE id=?", (p["uid"],)).fetchone()
            return finish(user, p, bool(request.form.get("trust")))
        p["tries"] += 1
        session["pending"] = p
        flash("That code is wrong.", "err")
    return render_template("otp.html")


@app.route("/dashboard")
@login_required
def dashboard():
    uid = session["uid"]
    user = db().execute("SELECT * FROM users WHERE id=?", (uid,)).fetchone()
    events = db().execute("SELECT * FROM events WHERE user_id=? ORDER BY ts DESC LIMIT 30", (uid,)).fetchall()
    last = next((e for e in events if e["score"] is not None and e["reasons"] != "{}" or (e["score"] or 0) > 0), None) or (events[0] if events else None)
    parts = json.loads(last["reasons"]) if last and last["reasons"] else {}
    devices = db().execute("SELECT * FROM devices WHERE user_id=?", (uid,)).fetchall()
    cur = sha(request.cookies["il_dev"]) if request.cookies.get("il_dev") else ""
    return render_template("dashboard.html", user=user, events=events, last=last, parts=parts, devices=devices, cur=cur)


@app.route("/devices/<int:did>/remove", methods=["POST"])
@login_required
def remove_device(did):
    db().execute("DELETE FROM devices WHERE id=? AND user_id=?", (did, session["uid"]))
    db().commit()
    return redirect(url_for("dashboard"))


@app.route("/admin")
@login_required
def admin():
    if not session.get("admin"):
        abort(403)
    events = db().execute("SELECT * FROM events ORDER BY ts DESC LIMIT 80").fetchall()
    allev = db().execute("SELECT action, score FROM events").fetchall()
    counts = {k: sum(1 for e in allev if e["action"] == k) for k in ("allow", "mfa_ok", "step_up", "block", "fail", "locked")}
    bands = {"Low": 0, "Medium": 0, "High": 0, "Critical": 0}
    for e in allev:
        if e["score"] is not None and e["action"] not in ("fail", "locked"):
            bands[band(e["score"])[0]] += 1
    users = db().execute("SELECT COUNT(*) c FROM users").fetchone()["c"]
    return render_template("admin.html", events=events, counts=counts, bands=bands, users=users, mx=max(bands.values()) or 1)


@app.route("/sw.js")
def sw():
    return send_from_directory(app.static_folder, "sw.js", mimetype="application/javascript")


@app.route("/logout", methods=["POST"])
def logout():
    session.clear()
    return redirect(url_for("login"))


if __name__ == "__main__":
    app.run(debug=False)
