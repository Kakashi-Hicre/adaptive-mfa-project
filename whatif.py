"""
What-if analyser (read-only, changes nothing).

Shows how Sentinel would score different logins for a real account, using
that account's own learned model.

Usage (from the project folder):
    python whatif.py you@example.com                 # runs a table of scenarios
    python whatif.py you@example.com --hour 3 --new-device --typing 40
    python whatif.py you@example.com --failed 4

Anything you don't specify defaults to the account's normal behaviour.
"""

import argparse

import numpy as np

from database import get_db, init_db
from ml.risk_engine import assess_login, load_history, model_status


def typical(db, user_id):
    history = load_history(db, user_id)
    if not history:
        return {"hour": 10, "typing": 180.0, "mouse": 25.0}
    hours = [h["login_hour"] for h in history]
    return {
        "hour": max(set(hours), key=hours.count),          # most common hour
        "typing": float(np.median([h["typing_speed"] for h in history])),
        "mouse": float(np.median([h["mouse_speed"] for h in history])),
    }


def make(base, **over):
    f = {
        "login_hour": base["hour"],
        "typing_speed": base["typing"],
        "mouse_speed": base["mouse"],
        "is_new_ip": 0,
        "is_new_device": 0,
        "failed_recent": 0,
        "hours_since_last": 2.0,
    }
    f.update(over)
    return f


def show(name, result):
    print(f"\n{name}")
    print(f"  risk {result['risk_score']:>3}  {result['risk_level']:<6}  -> {result['action']}"
          f"   (behaviour {result['ml_points']:.0f} + context {result['context_points']},"
          f" {result['model_used']} model)")
    for reason in result["reasons"]:
        print(f"    - {reason}")


def main():
    parser = argparse.ArgumentParser(description="Score hypothetical logins.")
    parser.add_argument("email")
    parser.add_argument("--hour", type=int)
    parser.add_argument("--typing", type=float)
    parser.add_argument("--mouse", type=float)
    parser.add_argument("--gap", type=float, help="hours since last login")
    parser.add_argument("--failed", type=int, default=0)
    parser.add_argument("--new-device", action="store_true")
    parser.add_argument("--new-ip", action="store_true")
    args = parser.parse_args()

    init_db()
    with get_db() as db:
        user = db.execute(
            "SELECT id FROM users WHERE email = ?", (args.email.strip().lower(),)
        ).fetchone()
        if user is None:
            raise SystemExit(f"No account found for {args.email}")

        user_id = user["id"]
        base = typical(db, user_id)
        status = model_status(db, user_id)

        print(f"Account: {args.email}")
        print(f"Trusted logins learned from: {status['trusted_samples']}  "
              f"-> {status['model']} model")
        print(f"Normal behaviour: ~{base['hour']:02d}:00, typing ~{base['typing']:.0f} ms/key, "
              f"mouse ~{base['mouse']:.0f} moves/s")

        custom = any([
            args.hour is not None, args.typing is not None, args.mouse is not None,
            args.gap is not None, args.failed, args.new_device, args.new_ip,
        ])

        if custom:
            over = {}
            if args.hour is not None:
                over["login_hour"] = args.hour
            if args.typing is not None:
                over["typing_speed"] = args.typing
            if args.mouse is not None:
                over["mouse_speed"] = args.mouse
            if args.gap is not None:
                over["hours_since_last"] = args.gap
            over["failed_recent"] = args.failed
            over["is_new_device"] = int(args.new_device)
            over["is_new_ip"] = int(args.new_ip)
            show("Custom login", assess_login(db, user_id, make(base, **over)))
            return

        night = (base["hour"] + 12) % 24
        night = 3 if abs(((night - 3 + 12) % 24) - 12) < 4 else night

        scenarios = [
            ("1. Normal login (you, your device)", make(base)),
            ("2. You, but at an odd hour", make(base, login_hour=night)),
            ("3. Your habits, but a NEW DEVICE", make(base, is_new_device=1)),
            ("4. New device + new network", make(base, is_new_device=1, is_new_ip=1)),
            ("5. Stolen password: new device, odd hour, different typing",
             make(base, is_new_device=1, is_new_ip=1, login_hour=night,
                  typing_speed=max(30.0, base["typing"] * 0.3), mouse_speed=base["mouse"] * 6 + 80)),
            ("6. Bot: pasted password, no mouse, new device",
             make(base, is_new_device=1, is_new_ip=1, typing_speed=0, mouse_speed=0,
                  failed_recent=3)),
            ("7. Brute force: 5 failed attempts first", make(base, failed_recent=5)),
        ]

        for name, features in scenarios:
            show(name, assess_login(db, user_id, features))


if __name__ == "__main__":
    main()