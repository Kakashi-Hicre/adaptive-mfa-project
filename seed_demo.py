"""
Demo seeder.

Gives an EXISTING account a realistic history of trusted logins so the
personal model has something to learn from straight away.

The seeded behaviour is built around the account's REAL measured behaviour
(typing, mouse, device) so your own normal logins look normal.

Usage (from the project folder):
    python seed_demo.py you@example.com
    python seed_demo.py you@example.com --hour 9        # the hour you usually log in
    python seed_demo.py you@example.com --count 60
    python seed_demo.py you@example.com --typing 180 --mouse 25   # override habits
    python seed_demo.py you@example.com --remove        # delete the seeded rows

Log in to the account at least once first (and finish the OTP if asked),
so there is real behaviour to copy.
"""

import argparse
import math
from datetime import datetime, timedelta

import numpy as np

from database import get_db, init_db

SEED_TAG = "seed"


def seed(email, count=40, hour=None, typing=None, mouse=None, rng_seed=1):
    init_db()
    rng = np.random.default_rng(rng_seed)

    with get_db() as db:
        user = db.execute(
            "SELECT id FROM users WHERE email = ?", (email.strip().lower(),)
        ).fetchone()

        if user is None:
            raise SystemExit(f"No account found for {email}. Register it first.")

        user_id = user["id"]

        # Remove any earlier seeded rows so the script can be re-run.
        db.execute(
            "DELETE FROM behaviour_samples WHERE user_id = ? AND model_used = ?",
            (user_id, SEED_TAG),
        )

        real = db.execute(
            """
            SELECT login_hour, typing_speed, mouse_speed, device_hash, device_label
            FROM behaviour_samples
            WHERE user_id = ? AND outcome IN ('allowed', 'otp_passed')
            ORDER BY id DESC LIMIT 20
            """,
            (user_id,),
        ).fetchall()

        if not real:
            raise SystemExit(
                "This account has no completed logins yet. Log in once in the "
                "browser (finish the OTP if asked), then run this again."
            )

        device_hash = real[0]["device_hash"]
        device_label = real[0]["device_label"]

        base_hour = hour if hour is not None else real[0]["login_hour"]
        base_typing = typing if typing is not None else float(
            np.mean([r["typing_speed"] for r in real]))
        base_mouse = mouse if mouse is not None else float(
            np.mean([r["mouse_speed"] for r in real]))

        typing_std = max(0.15 * base_typing, 12.0)
        mouse_std = max(0.35 * base_mouse, 6.0)

        now = datetime.utcnow()

        for i in range(count):
            h = int(round(rng.normal(base_hour, 1.5))) % 24
            t = 0.0 if base_typing == 0 else max(20.0, rng.normal(base_typing, typing_std))
            m = 0.0 if base_mouse == 0 else max(0.0, rng.normal(base_mouse, mouse_std))
            gap = math.exp(rng.uniform(math.log(0.02), math.log(72)))

            days_ago = (count - i) * 40.0 / count
            created = (now - timedelta(days=days_ago)).strftime("%Y-%m-%d %H:%M:%S")

            db.execute(
                """
                INSERT INTO behaviour_samples
                (user_id, login_hour, typing_speed, mouse_speed,
                 is_new_ip, is_new_device, failed_recent, hours_since_last,
                 device_hash, device_label, model_used, outcome, label, created_at)
                VALUES (?, ?, ?, ?, 0, 0, 0, ?, ?, ?, ?, 'allowed', 0, ?)
                """,
                (user_id, h, round(t, 1), round(m, 1), round(gap, 2),
                 device_hash, device_label, SEED_TAG, created),
            )

    print(f"Seeded {count} trusted logins for {email}")
    print(f"  usual hour   : around {int(base_hour):02d}:00")
    print(f"  typing speed : ~{base_typing:.0f} ms/key")
    print(f"  mouse speed  : ~{base_mouse:.0f} moves/s")
    print("The personal model is now active for this account.")


def remove(email):
    init_db()
    with get_db() as db:
        user = db.execute(
            "SELECT id FROM users WHERE email = ?", (email.strip().lower(),)
        ).fetchone()
        if user is None:
            raise SystemExit(f"No account found for {email}.")
        cur = db.execute(
            "DELETE FROM behaviour_samples WHERE user_id = ? AND model_used = ?",
            (user["id"], SEED_TAG),
        )
    print(f"Removed {cur.rowcount} seeded rows for {email}")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description="Seed a demo login history.")
    parser.add_argument("email")
    parser.add_argument("--count", type=int, default=40)
    parser.add_argument("--hour", type=int, help="usual login hour (0-23)")
    parser.add_argument("--typing", type=float, help="usual typing speed (ms/key)")
    parser.add_argument("--mouse", type=float, help="usual mouse speed (moves/s)")
    parser.add_argument("--remove", action="store_true", help="delete seeded rows")
    args = parser.parse_args()

    if args.remove:
        remove(args.email)
    else:
        seed(args.email, args.count, args.hour, args.typing, args.mouse)