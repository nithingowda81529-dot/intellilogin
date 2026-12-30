# IntelliLogin: AI-powered risk-based login (Flask)

## Run in VS Code
1. Open this folder in VS Code, then open a terminal (Ctrl+`).
2. `python -m venv venv`, then activate it:
   - Windows: `venv\Scripts\activate`
   - Mac/Linux: `source venv/bin/activate`
3. `pip install -r requirements.txt`
4. `python app.py`
5. Open http://127.0.0.1:5000 in Chrome.

## Try it
1. Create an account (the first account is the admin). Your real country is detected from your IP.
2. Sign in normally: low risk, straight in.
3. Open **Attack simulator**: choose Russia, Tor or an unknown device, tick "3 AM". The score rises, a code is requested, or the login is blocked.
4. The one-time code is sent by email. Without SMTP settings it prints in the VS Code terminal ("dev mode").
5. Check **Dashboard** (your decision breakdown, devices) and **Admin** (all events, risk chart).

## Real email codes (Gmail example)
Create a Gmail App Password, then set before running:
`SMTP_HOST=smtp.gmail.com SMTP_PORT=587 SMTP_USER=you@gmail.com SMTP_PASS=app-password`
(Windows PowerShell: `$env:SMTP_HOST="smtp.gmail.com"` etc.)

## Settings
- `DEMO_MODE=0` hides the attack simulator (use for real deployments).
- `SECRET_KEY=...` keeps sessions valid across restarts.
- Offline IP lookup: put MaxMind `GeoLite2-City.mmdb` in `data/` and `pip install geoip2`.

## What is real
Argon2id hashing, IP geolocation (ip-api.com or GeoLite2), impossible-travel check, VPN/proxy/Tor detection, email OTP,
CSRF tokens, HttpOnly + SameSite cookies, session reset at login, account lockout (5 fails / 15 min), SQLite audit log,
Isolation Forest anomaly model (global baseline, then trained per user after 20 good logins).

## Files
app.py (routes, OTP, sessions) · risk.py (rules + ML) · geo.py (location) · templates/ · static/ · data/

## Limits
ip-api.com is free for non-commercial use over HTTP only. For production use GeoLite2, HTTPS, a production server (gunicorn) and a persistent SECRET_KEY.
Netlify cannot host Flask. Use Render, Railway or PythonAnywhere to put it online.

## Put it online (free link) and make an APK
1. Create a GitHub repository and upload everything in this folder (the `.gitignore` keeps the database out).
2. On render.com: **New → Blueprint** (or **Web Service**), connect the repo. `render.yaml` sets everything up. Build: `pip install -r requirements.txt`, Start: `gunicorn app:app`.
3. In Render, add `SMTP_HOST`, `SMTP_PORT`, `SMTP_USER`, `SMTP_PASS` to send real email codes.
4. Your link is `https://intellilogin-xxxx.onrender.com`. Real visitor IPs are used because `TRUST_PROXY=1`.
5. **Install on phone:** open the link in Chrome, then ⋮ → Add to Home screen.
6. **Real APK:** go to pwabuilder.com, paste the link, Package for stores, Android, download the `.apk`.

Free Render sleeps when idle (first load takes about 30 seconds) and its disk is wiped on redeploy, so accounts reset. For permanent data add a Render Disk and set `DB_PATH=/var/data/intellilogin.db`.
