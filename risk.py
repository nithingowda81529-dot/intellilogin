"""Risk engine = explainable rules + Isolation Forest anomaly detection."""
import math
import numpy as np
from sklearn.ensemble import IsolationForest
from geo import haversine

W = {"new_device": 30, "geo": 25, "network": 15, "failures": 15, "odd_time": 8, "typing": 7}
LABELS = {"new_device": "Unknown device", "geo": "New country / impossible travel", "network": "VPN, proxy or Tor",
          "failures": "Recent failed attempts", "odd_time": "Unusual hour", "typing": "Typing rhythm changed"}


def band(s):
    return ("Low", "low") if s < 30 else ("Medium", "med") if s < 60 else ("High", "high") if s < 85 else ("Critical", "crit")


def decide(s):
    return "block" if s >= 85 else "step_up" if s >= 30 else "allow"


_rng = np.random.default_rng(42)


def _synthetic(n=400):
    h = _rng.normal(14, 5, n) % 24
    return np.column_stack([np.sin(2 * np.pi * h / 24), np.cos(2 * np.pi * h / 24),
                            (_rng.random(n) < .03) * 1.0, _rng.exponential(.03, n), _rng.exponential(.01, n),
                            (_rng.random(n) < .05) * 1.0, (_rng.random(n) < .02) * 1.0,
                            _rng.exponential(.08, n).clip(0, 1)])


_GLOBAL = IsolationForest(n_estimators=100, random_state=42).fit(_synthetic())


def _ml(feat, hist):
    """Anomaly 0-100. Uses the user's own history once it has 20+ good logins, else a global baseline."""
    model = _GLOBAL
    if len(hist) >= 20:
        model = IsolationForest(n_estimators=100, random_state=42).fit(np.array(hist))
    df = model.decision_function(np.array([feat]))[0]
    return int(max(0, min(100, -df * 400)))


def evaluate(ctx, hist):
    g, last = ctx["geo"], ctx["last"]
    dist = hours = speed = 0.0
    if last and g["lat"] is not None and last["lat"] is not None:
        dist = haversine(last["lat"], last["lon"], g["lat"], g["lon"])
        hours = max((ctx["now"] - last["ts"]) / 3600, 0.02)
        speed = dist / hours
    changed = bool(last) and g["country"] != last["country"] and g["country"] != "Unknown"
    geo = (1.0 if (speed > 900 or hours < 6) else 0.7) if changed else (1.0 if speed > 900 and dist > 500 else 0.0)
    anon = 1.0 if g["tor"] else 0.6 if g["anon"] else 0.0
    tdev = 0.0
    if ctx["typing"] and ctx["user_typing"]:
        tdev = abs(ctx["typing"] - ctx["user_typing"]) / ctx["user_typing"]
    s = {"new_device": 0.0 if ctx["known"] else 1.0, "geo": geo, "network": anon,
         "failures": min(ctx["fails"] / 5, 1), "odd_time": 1.0 if ctx["hour"] < 6 else 0.0,
         "typing": min(tdev / 0.6, 1) if tdev > 0.35 else 0.0}
    parts = {k: round(W[k] * v) for k, v in s.items() if round(W[k] * v)}
    rule = min(100, sum(parts.values()))
    h = ctx["hour"]
    feat = [math.sin(2 * math.pi * h / 24), math.cos(2 * math.pi * h / 24), s["new_device"],
            min(dist, 5000) / 1000, min(speed, 2000) / 500, min(ctx["fails"], 5), anon, min(tdev, 1)]
    ml = _ml(feat, hist)
    return dict(score=min(100, rule + round(ml * 0.25)), rule=rule, ml=ml, parts=parts, feat=feat)
