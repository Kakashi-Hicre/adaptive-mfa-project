"""
Sentinel risk engine.

How a login is scored
---------------------
1. BEHAVIOUR (machine learning)
   An Isolation Forest is trained on this user's own trusted past logins
   (hour of day, typing rhythm, mouse activity, gap since last login).
   A brand-new user falls back to a general model until enough history exists.
   The model's output is turned into a percentile against the user's own
   history, so "99" means "stranger than 99% of your normal logins".

2. CONTEXT (rules for hard signals the forest cannot learn)
   New device, new IP address, recent failed attempts.

3. DECISION
   score < 30  -> LOW    -> allow
   score < 60  -> MEDIUM -> email OTP
   score >= 60 -> HIGH   -> email OTP (shorter expiry) + alert email

The model is rebuilt automatically whenever the user's history grows, so the
system keeps learning from every confirmed-legitimate login.
"""

import math

import numpy as np
from sklearn.ensemble import IsolationForest

# ----------------------------------------------------------------------
# Settings
# ----------------------------------------------------------------------

MIN_SAMPLES = 8            # trusted logins needed before a personal model is used
MAX_TRAIN = 500            # use at most the latest N trusted logins

PERSONAL_MAX_POINTS = 50   # risk points a fully anomalous behaviour adds
GLOBAL_MAX_POINTS = 35     # less trust in the general model

NEW_DEVICE_POINTS = 30
NEW_IP_POINTS = 15
FAILED_POINTS_EACH = 10
FAILED_POINTS_MAX = 30

OTP_THRESHOLD = 30
HIGH_THRESHOLD = 60

FEATURE_NAMES = ["hour_sin", "hour_cos", "typing_speed", "mouse_speed", "log_hours"]


# ----------------------------------------------------------------------
# Feature vector
# ----------------------------------------------------------------------

def to_vector(f):
    """Turn a login's features into the numeric vector the model uses."""
    hour = float(f["login_hour"])
    angle = 2.0 * math.pi * hour / 24.0

    hours_since = f.get("hours_since_last")
    if hours_since is None:
        hours_since = 24.0                       # first login: neutral value
    hours_since = max(0.0, min(float(hours_since), 720.0))

    return [
        math.sin(angle),                         # hour is cyclic: 23:00 is near 01:00
        math.cos(angle),
        float(f["typing_speed"]),
        float(f["mouse_speed"]),
        math.log1p(hours_since),
    ]


# ----------------------------------------------------------------------
# Models
# ----------------------------------------------------------------------

def _fit(X):
    model = IsolationForest(n_estimators=100, random_state=42)
    model.fit(X)
    train_scores = np.sort(-model.score_samples(X))   # higher = more anomalous
    return model, train_scores


def _percentile(sorted_scores, score):
    """Share (0-100) of training logins that are no more anomalous than `score`."""
    return 100.0 * np.searchsorted(sorted_scores, score, side="right") / len(sorted_scores)


_GLOBAL = {}
_PERSONAL = {}      # user_id -> (signature, model, train_scores)


def _global_model():
    """General model trained on synthetic 'typical user' behaviour."""
    if "model" not in _GLOBAL:
        rng = np.random.default_rng(7)
        n = 600

        hours = np.round(rng.normal(14, 4.5, n)) % 24
        night = rng.random(n) < 0.03
        hours[night] = rng.integers(0, 5, night.sum())

        typing = np.clip(np.abs(rng.normal(190, 70, n)), 60, 600)
        typing[rng.random(n) < 0.08] = 0                      # autofill / paste

        mouse = np.clip(np.abs(rng.normal(30, 25, n)), 0, 200)
        mouse[rng.random(n) < 0.20] = 0                       # keyboard-only users

        gaps = np.exp(rng.uniform(math.log(0.02), math.log(168), n))

        X = [
            to_vector({
                "login_hour": h, "typing_speed": t,
                "mouse_speed": m, "hours_since_last": g,
            })
            for h, t, m, g in zip(hours, typing, mouse, gaps)
        ]
        model, scores = _fit(np.array(X))
        _GLOBAL["model"] = model
        _GLOBAL["scores"] = scores

    return _GLOBAL["model"], _GLOBAL["scores"]


def _personal_model(user_id, history):
    """Personal model, rebuilt automatically when the user's history changes."""
    signature = (len(history), history[0]["id"])      # history is newest-first
    cached = _PERSONAL.get(user_id)

    if cached and cached[0] == signature:
        return cached[1], cached[2]

    X = np.array([to_vector(h) for h in history])
    model, scores = _fit(X)
    _PERSONAL[user_id] = (signature, model, scores)
    return model, scores


# ----------------------------------------------------------------------
# History
# ----------------------------------------------------------------------

def load_history(db, user_id):
    """
    Trusted past logins of this user, newest first.

    Included: low-risk logins, and logins that passed an OTP.
    Excluded: HIGH-risk logins that passed an OTP. A stolen password plus a
    stolen inbox must not be able to slowly retrain the model, so those wait
    for the owner's confirmation before they count.
    """
    rows = db.execute(
        """
        SELECT id, login_hour, typing_speed, mouse_speed, is_new_ip,
               is_new_device, failed_recent, hours_since_last
        FROM behaviour_samples
        WHERE user_id = ?
          AND (
                outcome = 'allowed'
                OR (outcome = 'otp_passed'
                    AND (risk_score IS NULL OR risk_score < ?))
              )
          AND (label IS NULL OR label = 0)
        ORDER BY id DESC
        LIMIT ?
        """,
        (user_id, HIGH_THRESHOLD, MAX_TRAIN),
    ).fetchall()

    return [dict(r) for r in rows]


# ----------------------------------------------------------------------
# Reason codes
# ----------------------------------------------------------------------

def _hour_label(hour):
    return f"{int(round(hour)) % 24:02d}:00"


def _behaviour_reasons(history, f):
    """Plain-English reasons why this login differs from the user's habits."""
    reasons = []

    # Login hour (circular statistics)
    hours = np.array([h["login_hour"] for h in history], dtype=float)
    angles = 2 * math.pi * hours / 24.0
    mean_hour = (math.atan2(np.sin(angles).mean(), np.cos(angles).mean())
                 * 24.0 / (2 * math.pi)) % 24
    diffs = ((hours - mean_hour + 12) % 24) - 12
    spread = max(float(np.sqrt((diffs ** 2).mean())), 1.5)
    current_diff = ((f["login_hour"] - mean_hour + 12) % 24) - 12

    if abs(current_diff) >= 3 and abs(current_diff) / spread > 2.5:
        reasons.append(
            f"Login time {_hour_label(f['login_hour'])} is unusual for you "
            f"(you usually sign in around {_hour_label(mean_hour)})"
        )

    # Typing rhythm
    typing = np.array([h["typing_speed"] for h in history], dtype=float)
    t_mean = float(typing.mean())
    t_std = max(float(typing.std()), 0.15 * t_mean, 10.0)

    if f["typing_speed"] == 0 and t_mean > 20:
        reasons.append("No typing detected (password pasted or entered by a script)")
    elif abs(f["typing_speed"] - t_mean) / t_std > 3:
        reasons.append(
            f"Typing rhythm differs from yours "
            f"({f['typing_speed']:.0f} ms/key vs your usual ~{t_mean:.0f})"
        )

    # Mouse activity
    mouse = np.array([h["mouse_speed"] for h in history], dtype=float)
    m_mean = float(mouse.mean())
    m_std = max(float(mouse.std()), 0.3 * m_mean, 5.0)

    if f["mouse_speed"] == 0 and m_mean > 5:
        reasons.append("No mouse movement (unusual for you; possible bot)")
    elif abs(f["mouse_speed"] - m_mean) / m_std > 3:
        reasons.append(
            f"Mouse activity differs from yours "
            f"({f['mouse_speed']:.0f} moves/s vs your usual ~{m_mean:.0f})"
        )

    # Gap since last login
    hs = f.get("hours_since_last")
    if hs is not None and hs > 72:
        logs = np.array([math.log1p(min(h["hours_since_last"] or 24.0, 720.0))
                         for h in history])
        z = (math.log1p(min(hs, 720.0)) - logs.mean()) / max(float(logs.std()), 1.0)
        if z > 3:
            reasons.append(f"Unusually long time since your last login ({hs / 24:.0f} days)")

    return reasons


# ----------------------------------------------------------------------
# Public API
# ----------------------------------------------------------------------

def risk_level_for(score):
    if score < OTP_THRESHOLD:
        return "LOW"
    if score < HIGH_THRESHOLD:
        return "MEDIUM"
    return "HIGH"


def action_for(level):
    return {"LOW": "ALLOW", "MEDIUM": "OTP", "HIGH": "OTP_ALERT"}[level]


def assess_login(db, user_id, f):
    """
    Score one login.

    f must contain: login_hour, typing_speed, mouse_speed, is_new_ip,
    is_new_device, failed_recent, hours_since_last (may be None).
    """
    history = load_history(db, user_id)
    x = to_vector(f)
    reasons = []

    # ---- 1. Behaviour model ----
    if len(history) >= MIN_SAMPLES:
        model_used = "personal"
        max_points = PERSONAL_MAX_POINTS
        model, scores = _personal_model(user_id, history)
        behaviour_reasons = _behaviour_reasons(history, f)
    else:
        model_used = "global"
        max_points = GLOBAL_MAX_POINTS
        model, scores = _global_model()
        behaviour_reasons = []
        reasons.append(
            f"Still learning your behaviour ({len(history)}/{MIN_SAMPLES} "
            f"trusted logins), using the general model"
        )

    anomaly = float(-model.score_samples([x])[0])
    ml_percentile = float(_percentile(scores, anomaly))

    # Only the top 10% of "strangeness" earns risk points.
    ml_points = max_points * min(max((ml_percentile - 90.0) / 10.0, 0.0), 1.0)

    if ml_points >= 15 and not behaviour_reasons:
        behaviour_reasons.append(
            "Combination of behaviour signals is unusual for you"
            if model_used == "personal"
            else "Behaviour pattern is unusual compared with typical users"
        )

    # ---- 2. Context rules ----
    context_points = 0

    if f["is_new_device"]:
        context_points += NEW_DEVICE_POINTS
        reasons.append("Login from a device you have not used before")

    if f["is_new_ip"]:
        context_points += NEW_IP_POINTS
        reasons.append("Login from a new network / IP address")

    failed = int(f["failed_recent"] or 0)
    if failed > 0:
        context_points += min(failed * FAILED_POINTS_EACH, FAILED_POINTS_MAX)
        reasons.append(f"{failed} failed attempt(s) in the last hour")

    reasons.extend(behaviour_reasons)

    # ---- 3. Decision ----
    score = int(round(min(100.0, ml_points + context_points)))
    level = risk_level_for(score)

    return {
        "risk_score": score,
        "risk_level": level,
        "action": action_for(level),
        "ml_score": round(ml_percentile, 1),
        "ml_points": round(ml_points, 1),
        "context_points": context_points,
        "model_used": model_used,
        "samples_used": len(history),
        "reasons": reasons,
    }


def profile_summary(db, user_id):
    """What the system has learned about this user's normal behaviour."""
    history = load_history(db, user_id)

    devices = db.execute(
        """
        SELECT COUNT(DISTINCT device_hash) AS n
        FROM behaviour_samples
        WHERE user_id = ? AND outcome IN ('allowed', 'otp_passed')
        """,
        (user_id,),
    ).fetchone()["n"]

    if not history:
        return {
            "usual_hour": None, "typing_ms": None, "mouse_per_s": None,
            "known_devices": devices,
        }

    hours = [h["login_hour"] for h in history]
    return {
        "usual_hour": max(set(hours), key=hours.count),
        "typing_ms": round(float(np.median([h["typing_speed"] for h in history])), 1),
        "mouse_per_s": round(float(np.median([h["mouse_speed"] for h in history])), 1),
        "known_devices": devices,
    }


def model_status(db, user_id):
    """Short summary of what the system knows about a user."""
    n = len(load_history(db, user_id))
    return {
        "trusted_samples": n,
        "model": "personal" if n >= MIN_SAMPLES else "global",
        "needed_for_personal": max(0, MIN_SAMPLES - n),
    }