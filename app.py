import hashlib
import json
import os
import re
import secrets
import sqlite3
from datetime import datetime, timedelta, timezone
from pathlib import Path

from flask import (
    Flask,
    flash,
    jsonify,
    redirect,
    render_template,
    request,
    session,
    url_for,
)
from werkzeug.security import (
    check_password_hash,
    generate_password_hash,
)

from database import get_db, init_db
from email_service import (
    send_otp_email,
    send_password_reset_email,
    send_security_alert_email,
)
from ml.risk_engine import (
    MIN_SAMPLES,
    assess_login,
    load_history,
    model_status,
    profile_summary,
)

# --------------------------------------------------
# 1. APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

# Set SECRET_KEY in your environment before deployment.
app.config["SECRET_KEY"] = os.environ.get("SECRET_KEY", "")

if not app.config["SECRET_KEY"]:
    # Convenient for local development only.
    app.config["SECRET_KEY"] = secrets.token_hex(32)
    print("WARNING: Using a temporary development secret key.")

app.config.update(
    SESSION_COOKIE_HTTPONLY=True,
    SESSION_COOKIE_SAMESITE="Lax",
    SESSION_COOKIE_SECURE=os.environ.get("COOKIE_SECURE", "0") == "1",
    PERMANENT_SESSION_LIFETIME=timedelta(minutes=30),
)

BASE_DIR = Path(__file__).resolve().parent

OTP_EXPIRY_MINUTES = 10
HIGH_RISK_OTP_EXPIRY_MINUTES = 5

# Brute-force protection: this many failed password/OTP attempts inside the
# window locks the account until the window passes.
MAX_FAILED_ATTEMPTS = 5
LOCK_WINDOW_MINUTES = 15

# Create the database tables.
init_db()


# --------------------------------------------------
# 2. HELPER FUNCTIONS
# --------------------------------------------------

def valid_email(email):
    return bool(
        isinstance(email, str)
        and re.fullmatch(r"[^@\s]+@[^@\s]+\.[^@\s]+", email)
    )


def get_client_ip():
    """
    Return the direct client IP address.
    Configure trusted proxy handling separately if deployed behind a proxy.
    """
    return request.remote_addr or "unknown"


def get_is_new_ip(db, user_id, ip_address):
    """Check whether this user has previously logged in from this IP."""
    previous = db.execute(
        """
        SELECT id
        FROM login_events
        WHERE user_id = ?
          AND ip_address = ?
          AND event_type = 'successful_login'
        LIMIT 1
        """,
        (user_id, ip_address),
    ).fetchone()

    return 0 if previous else 1


def get_is_new_device(db, user_id, device_hash):
    """Check whether this user has logged in successfully from this device."""
    previous = db.execute(
        """
        SELECT id
        FROM behaviour_samples
        WHERE user_id = ?
          AND device_hash = ?
          AND outcome IN ('allowed', 'otp_passed')
        LIMIT 1
        """,
        (user_id, device_hash),
    ).fetchone()

    return 0 if previous else 1


def get_failed_recent(db, user_id, minutes=60):
    """Count failed password/OTP attempts for this user recently."""
    row = db.execute(
        """
        SELECT COUNT(*) AS n
        FROM login_events
        WHERE user_id = ?
          AND event_type IN ('failed_login', 'otp_failed')
          AND created_at >= datetime('now', ?)
        """,
        (user_id, f"-{int(minutes)} minutes"),
    ).fetchone()

    return int(row["n"])


def get_lockout_minutes(db, user_id):
    """
    Minutes left on a temporary lockout (0 if the account is not locked).

    Locked when there are MAX_FAILED_ATTEMPTS failed password/OTP attempts
    within the last LOCK_WINDOW_MINUTES.
    """
    row = db.execute(
        """
        SELECT COUNT(*) AS n,
               (julianday('now') - julianday(MAX(created_at))) * 1440.0 AS age
        FROM login_events
        WHERE user_id = ?
          AND event_type IN ('failed_login', 'otp_failed')
          AND created_at >= datetime('now', ?)
        """,
        (user_id, f"-{LOCK_WINDOW_MINUTES} minutes"),
    ).fetchone()

    if row["n"] < MAX_FAILED_ATTEMPTS:
        return 0

    remaining = LOCK_WINDOW_MINUTES - (row["age"] or 0)
    return max(1, int(remaining + 0.999))


def lockout_response(minutes):
    return jsonify({
        "status": "TEMPORARILY_LOCKED",
        "message": (
            "Too many failed attempts. For your security this account is "
            f"locked for about {minutes} more minute(s)."
        ),
    }), 429


def get_hours_since_last(db, user_id):
    """Hours since this user's last successful login (None if first)."""
    row = db.execute(
        """
        SELECT (julianday('now') - julianday(created_at)) * 24.0 AS hours
        FROM login_events
        WHERE user_id = ?
          AND event_type = 'successful_login'
        ORDER BY id DESC
        LIMIT 1
        """,
        (user_id,),
    ).fetchone()

    if row is None or row["hours"] is None:
        return None

    return round(row["hours"], 2)


def clean_text(value, limit=200):
    return str(value or "").strip()[:limit]


def get_behaviour(data):
    """Validate and normalize the submitted behavior features."""
    behaviour = data.get("behaviour") or {}

    if not isinstance(behaviour, dict):
        return None

    try:
        login_hour = int(behaviour.get("login_hour", datetime.now().hour))
        typing_speed = float(behaviour.get("typing_speed", 0))
        mouse_speed = float(behaviour.get("mouse_speed", 0))

        if not 0 <= login_hour <= 23:
            return None

        if (
            not 0 <= typing_speed <= 10000
            or not 0 <= mouse_speed <= 100000
        ):
            return None

        # Device fingerprint: hash of stable browser/device signals.
        user_agent = clean_text(behaviour.get("userAgent"))
        device_raw = "|".join([
            user_agent,
            clean_text(behaviour.get("screen"), 30),
            clean_text(behaviour.get("timezone"), 60),
            clean_text(behaviour.get("language"), 20),
            clean_text(behaviour.get("platform"), 40),
        ])
        device_hash = hashlib.sha256(device_raw.encode()).hexdigest()[:16]

        return {
            "login_hour": login_hour,
            "typing_speed": typing_speed,
            "mouse_speed": mouse_speed,
            "device_hash": device_hash,
            "device_label": user_agent[:120],
        }

    except (ValueError, TypeError):
        return None


def log_event(
    db,
    event_type,
    user_id=None,
    email=None,
    risk_score=None,
    risk_level=None,
    ip_address=None,
):
    db.execute(
        """
        INSERT INTO login_events
        (user_id, email, event_type, risk_score, risk_level, ip_address)
        VALUES (?, ?, ?, ?, ?, ?)
        """,
        (
            user_id,
            email,
            event_type,
            risk_score,
            risk_level,
            ip_address,
        ),
    )


def save_sample(
    db,
    user_id,
    behaviour,
    is_new_ip,
    is_new_device,
    failed_recent,
    hours_since_last,
):
    """Store the behaviour features of this login attempt."""
    cursor = db.execute(
        """
        INSERT INTO behaviour_samples
        (user_id, login_hour, typing_speed, mouse_speed,
         is_new_ip, is_new_device, failed_recent, hours_since_last,
         device_hash, device_label, outcome)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending')
        """,
        (
            user_id,
            behaviour["login_hour"],
            behaviour["typing_speed"],
            behaviour["mouse_speed"],
            is_new_ip,
            is_new_device,
            failed_recent,
            hours_since_last,
            behaviour["device_hash"],
            behaviour["device_label"],
        ),
    )
    return cursor.lastrowid


def update_sample(
    db,
    sample_id,
    outcome,
    risk_score=None,
    risk_level=None,
    ml_score=None,
    model_used=None,
    reasons=None,
):
    """Record what happened to a stored sample (and how it was scored)."""
    if not sample_id:
        return

    db.execute(
        """
        UPDATE behaviour_samples
        SET outcome = ?,
            risk_score = COALESCE(?, risk_score),
            risk_level = COALESCE(?, risk_level),
            ml_score = COALESCE(?, ml_score),
            model_used = COALESCE(?, model_used),
            reasons = COALESCE(?, reasons)
        WHERE id = ?
        """,
        (
            outcome,
            risk_score,
            risk_level,
            ml_score,
            model_used,
            json.dumps(reasons) if reasons is not None else None,
            sample_id,
        ),
    )


def create_otp(db, user_id, reasons=None, expiry_minutes=OTP_EXPIRY_MINUTES):
    """Generate a hashed, short-lived, one-time OTP."""
    otp = f"{secrets.randbelow(1_000_000):06d}"
    code_hash = generate_password_hash(otp)
    expires_at = (
        datetime.utcnow() + timedelta(minutes=expiry_minutes)
    ).isoformat()

    # Invalidate previous unused codes for this user.
    db.execute(
        """
        UPDATE otp_codes
        SET used = 1
        WHERE user_id = ? AND used = 0
        """,
        (user_id,),
    )

    db.execute(
        """
        INSERT INTO otp_codes (user_id, code_hash, expires_at)
        VALUES (?, ?, ?)
        """,
        (user_id, code_hash, expires_at),
    )

    # Demo-only delivery. Replace this with an email provider.
    print(f"DEMO OTP for user {user_id}: {otp}")

    # Send the same OTP to the user's registered email
    user = db.execute(
        "SELECT email FROM users WHERE id = ?",
        (user_id,)
    ).fetchone()

    if user:
        try:
            send_otp_email(
                user["email"],
                otp,
                reasons=reasons,
                expiry_minutes=expiry_minutes,
            )
            print(f"OTP email sent to {user['email']}")
        except Exception as error:
            print(f"Failed to send OTP email: {error}")
            raise
    else:
        raise ValueError("User not found; OTP email could not be sent.")


# --------------------------------------------------
# 3. HOME PAGE
# --------------------------------------------------

@app.route("/")
def index():
    if session.get("user_id"):
        return redirect(url_for("security"))

    return render_template("login.html")


# --------------------------------------------------
# 4. USER REGISTRATION
# --------------------------------------------------

@app.route("/api/register", methods=["POST"])
def register():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "")
    password = data.get("password", "")

    if not isinstance(email, str):
        return jsonify({
            "status": "FAILED",
            "message": "Enter a valid email address.",
        }), 400

    email = email.strip().lower()

    if not valid_email(email):
        return jsonify({
            "status": "FAILED",
            "message": "Enter a valid email address.",
        }), 400

    if not isinstance(password, str) or len(password) < 12:
        return jsonify({
            "status": "FAILED",
            "message": "Password must be at least 12 characters.",
        }), 400

    password_hash = generate_password_hash(password)

    try:
        with get_db() as db:
            cursor = db.execute(
                """
                INSERT INTO users (email, password_hash)
                VALUES (?, ?)
                """,
                (email, password_hash),
            )

            user_id = cursor.lastrowid

            log_event(
                db,
                event_type="registration",
                user_id=user_id,
                email=email,
                ip_address=get_client_ip(),
            )

        return jsonify({
            "status": "SUCCESS",
            "message": "Account created successfully.",
        }), 201

    except sqlite3.IntegrityError:
        return jsonify({
            "status": "FAILED",
            "message": "An account with this email already exists.",
        }), 409


# --------------------------------------------------
# 5. DATABASE-BACKED LOGIN + ADAPTIVE MFA
# --------------------------------------------------

@app.route("/api/login", methods=["POST"])
def login():
    data = request.get_json(silent=True) or {}

    email = data.get("email", "")
    password = data.get("password", "")

    if not isinstance(email, str):
        return jsonify({
            "status": "FAILED",
            "message": "Email and password are required.",
        }), 400

    email = email.strip().lower()

    if not email or not isinstance(password, str) or not password:
        return jsonify({
            "status": "FAILED",
            "message": "Email and password are required.",
        }), 400

    behaviour = get_behaviour(data)

    if behaviour is None:
        return jsonify({
            "status": "FAILED",
            "message": "Invalid behavioral data.",
        }), 400

    ip_address = get_client_ip()

    with get_db() as db:
        user = db.execute(
            """
            SELECT id, email, password_hash, is_active
            FROM users
            WHERE email = ?
            """,
            (email,),
        ).fetchone()

        if user is None:
            log_event(
                db,
                event_type="failed_login",
                email=email,
                ip_address=ip_address
            )

            return jsonify({
                "status": "EMAIL_NOT_REGISTERED",
                "message": "This email address is not registered. Please create an account first."
            }), 404

        if not user["is_active"]:
            log_event(
                db,
                event_type="failed_login",
                user_id=user["id"],
                email=email,
                ip_address=ip_address
            )
            return jsonify({
                "status": "ACCOUNT_DISABLED",
                "message": "This account has been disabled. Please contact support."
            }), 403

        # Temporary lockout after repeated failures (checked before the
        # password, so a brute-forcer gets no feedback while locked).
        locked_minutes = get_lockout_minutes(db, user["id"])

        if locked_minutes:
            log_event(
                db,
                event_type="login_blocked",
                user_id=user["id"],
                email=email,
                ip_address=ip_address
            )
            return lockout_response(locked_minutes)

        if not check_password_hash(user["password_hash"], password):
            log_event(
                db,
                event_type="failed_login",
                user_id=user["id"],
                email=email,
                ip_address=ip_address
            )

            return jsonify({
                "status": "WRONG_PASSWORD",
                "message": "The password you entered is incorrect."
            }), 401

        user_id = user["id"]

        # ---- Collect the features for this login attempt ----
        is_new_ip = get_is_new_ip(db, user_id, ip_address)
        is_new_device = get_is_new_device(
            db, user_id, behaviour["device_hash"]
        )
        failed_recent = get_failed_recent(db, user_id)
        hours_since_last = get_hours_since_last(db, user_id)

        # Store them: this is the data the ML models learn from.
        sample_id = save_sample(
            db,
            user_id,
            behaviour,
            is_new_ip,
            is_new_device,
            failed_recent,
            hours_since_last,
        )

        # Score the login: personal ML model + context rules.
        assessment = assess_login(db, user_id, {
            "login_hour": behaviour["login_hour"],
            "typing_speed": behaviour["typing_speed"],
            "mouse_speed": behaviour["mouse_speed"],
            "is_new_ip": is_new_ip,
            "is_new_device": is_new_device,
            "failed_recent": failed_recent,
            "hours_since_last": hours_since_last,
        })

        risk_score = assessment["risk_score"]
        risk_level = assessment["risk_level"]
        reasons = assessment["reasons"]

        print(
            f"Login risk for {email}: {risk_score} ({risk_level}) "
            f"[{assessment['model_used']} model, "
            f"{assessment['samples_used']} samples, "
            f"behaviour {assessment['ml_points']} + "
            f"context {assessment['context_points']}]"
        )
        for reason in reasons:
            print(f"   - {reason}")

        scoring = {
            "ml_score": assessment["ml_score"],
            "model_used": assessment["model_used"],
            "reasons": reasons,
        }

        if assessment["action"] == "ALLOW":
            # Low-risk login: authenticate immediately.
            session.clear()
            session.permanent = True
            session["user_id"] = user_id
            session["email"] = user["email"]

            update_sample(
                db, sample_id, "allowed", risk_score, risk_level, **scoring
            )

            log_event(
                db,
                event_type="successful_login",
                user_id=user_id,
                email=user["email"],
                risk_score=risk_score,
                risk_level=risk_level,
                ip_address=ip_address,
            )

            return jsonify({
                "status": "SUCCESS",
                "message": "Login successful.",
                "risk_score": risk_score,
                "risk_level": risk_level,
                "reasons": reasons,
                "user": {
                    "id": user_id,
                    "email": user["email"],
                },
            })

        # Medium/high risk: require step-up verification.
        high_risk = assessment["action"] == "OTP_ALERT"

        create_otp(
            db,
            user_id,
            reasons=reasons,
            expiry_minutes=(
                HIGH_RISK_OTP_EXPIRY_MINUTES if high_risk else OTP_EXPIRY_MINUTES
            ),
        )

        update_sample(
            db, sample_id, "otp_required", risk_score, risk_level, **scoring
        )

        if high_risk:
            # Graduated response: also warn the account owner.
            try:
                send_security_alert_email(
                    user["email"], risk_score, reasons, ip_address
                )
                print(f"Security alert email sent to {user['email']}")
            except Exception as error:
                print(f"Failed to send security alert email: {error}")

        log_event(
            db,
            event_type="otp_required",
            user_id=user_id,
            email=user["email"],
            risk_score=risk_score,
            risk_level=risk_level,
            ip_address=ip_address,
        )

        # Do not authenticate the user yet.
        session.clear()
        session["pending_user_id"] = user_id
        session["pending_email"] = user["email"]
        session["pending_risk_score"] = risk_score
        session["pending_risk_level"] = risk_level
        session["pending_ip"] = ip_address
        session["pending_sample_id"] = sample_id

        return jsonify({
            "status": "OTP_REQUIRED",
            "message": "Additional verification is required.",
            "risk_score": risk_score,
            "risk_level": risk_level,
            "reasons": reasons,
        }), 200


# --------------------------------------------------
# 5b. PASSWORD RESET REQUEST
# --------------------------------------------------

@app.route("/forgot-password", methods=["GET", "POST"])
def forgot_password():
    if request.method == "POST":
        email = request.form.get("email", "").strip().lower()
        reset_link = None

        with get_db() as db:
            user = db.execute(
                "SELECT id, email FROM users WHERE email = ?",
                (email,),
            ).fetchone()

            if user:
                # Generate a secure random token and store only its hash.
                token = secrets.token_urlsafe(32)
                token_hash = hashlib.sha256(token.encode()).hexdigest()
                expires_at = datetime.now(timezone.utc) + timedelta(minutes=15)

                # Invalidate older reset links for this user.
                db.execute(
                    """
                    UPDATE password_reset_tokens
                    SET used = 1
                    WHERE user_id = ?
                    """,
                    (user["id"],),
                )

                db.execute(
                    """
                    INSERT INTO password_reset_tokens
                    (user_id, token_hash, expires_at)
                    VALUES (?, ?, ?)
                    """,
                    (user["id"], token_hash, expires_at.isoformat()),
                )

                reset_link = url_for(
                    "reset_password",
                    token=token,
                    _external=True,
                )
                reset_email = user["email"]

        # Send the email after the token is safely committed.
        if reset_link:
            try:
                send_password_reset_email(reset_email, reset_link)
            except Exception:
                app.logger.exception("Password reset email failed")

        # Same message whether or not the account exists.
        flash(
            "If an account exists for that email, "
            "password reset instructions have been sent.",
            "info",
        )
        return redirect(url_for("forgot_password"))

    return render_template("forgot_password.html")


# --------------------------------------------------
# 5c. VALIDATE RESET LINK AND SAVE NEW PASSWORD
# --------------------------------------------------

@app.route("/reset-password/<token>", methods=["GET", "POST"])
def reset_password(token):
    token_hash = hashlib.sha256(token.encode()).hexdigest()

    with get_db() as db:
        reset_record = db.execute(
            """
            SELECT id, user_id, expires_at
            FROM password_reset_tokens
            WHERE token_hash = ? AND used = 0
            """,
            (token_hash,),
        ).fetchone()

        # Reject missing or already-used tokens.
        if not reset_record:
            flash("This reset link is invalid or has already been used.", "danger")
            return redirect(url_for("forgot_password"))

        expiry = datetime.fromisoformat(reset_record["expires_at"])

        if datetime.now(timezone.utc) >= expiry:
            db.execute(
                "UPDATE password_reset_tokens SET used = 1 WHERE id = ?",
                (reset_record["id"],),
            )
            flash("Your reset link has expired. Please request another.", "warning")
            return redirect(url_for("forgot_password"))

        if request.method == "POST":
            password = request.form.get("password", "")
            confirm_password = request.form.get("confirm_password", "")

            if password != confirm_password:
                flash("Passwords do not match.", "danger")
                return render_template("reset_password.html", token=token)

            if len(password) < 12:
                flash("Your password must contain at least 12 characters.", "danger")
                return render_template("reset_password.html", token=token)

            db.execute(
                "UPDATE users SET password_hash = ? WHERE id = ?",
                (generate_password_hash(password), reset_record["user_id"]),
            )

            # Invalidate this and any other outstanding reset links.
            db.execute(
                "UPDATE password_reset_tokens SET used = 1 WHERE user_id = ?",
                (reset_record["user_id"],),
            )

            # Do not automatically log the user in.
            session.clear()
            flash("Password successfully reset. Please log in.", "success")
            return redirect(url_for("index"))

    return render_template("reset_password.html", token=token)


# --------------------------------------------------
# 6. OTP VERIFICATION
# --------------------------------------------------

@app.route("/api/verify-otp", methods=["POST"])
def verify_otp():
    data = request.get_json(silent=True) or {}
    submitted_otp = data.get("otp", "")

    user_id = session.get("pending_user_id")

    if not user_id:
        return jsonify({
            "status": "FAILED",
            "message": "No pending verification. Please log in again.",
        }), 401

    if (
        not isinstance(submitted_otp, str)
        or not re.fullmatch(r"\d{6}", submitted_otp)
    ):
        return jsonify({
            "status": "FAILED",
            "message": "Enter a valid six-digit OTP.",
        }), 400

    with get_db() as db:
        locked_minutes = get_lockout_minutes(db, user_id)

        if locked_minutes:
            # Burn any outstanding codes and drop the pending login.
            db.execute(
                "UPDATE otp_codes SET used = 1 WHERE user_id = ?",
                (user_id,),
            )
            session.clear()
            return lockout_response(locked_minutes)

        otp_record = db.execute(
            """
            SELECT id, code_hash, expires_at
            FROM otp_codes
            WHERE user_id = ? AND used = 0
            ORDER BY id DESC
            LIMIT 1
            """,
            (user_id,),
        ).fetchone()

        if otp_record is None:
            return jsonify({
                "status": "FAILED",
                "message": "No active OTP. Please log in again.",
            }), 400

        try:
            expires_at = datetime.fromisoformat(otp_record["expires_at"])
        except ValueError:
            return jsonify({
                "status": "FAILED",
                "message": "OTP record is invalid.",
            }), 400

        if datetime.utcnow() > expires_at:
            db.execute(
                "UPDATE otp_codes SET used = 1 WHERE id = ?",
                (otp_record["id"],),
            )

            return jsonify({
                "status": "FAILED",
                "message": "OTP expired. Please log in again.",
            }), 400

        if not check_password_hash(
            otp_record["code_hash"], submitted_otp
        ):
            log_event(
                db,
                event_type="otp_failed",
                user_id=user_id,
                email=session.get("pending_email"),
                ip_address=get_client_ip(),
            )

            # That may have been the last allowed attempt.
            locked_minutes = get_lockout_minutes(db, user_id)

            if locked_minutes:
                db.execute(
                    "UPDATE otp_codes SET used = 1 WHERE user_id = ?",
                    (user_id,),
                )
                session.clear()
                return lockout_response(locked_minutes)

            return jsonify({
                "status": "FAILED",
                "message": "Incorrect OTP.",
            }), 401

        # OTP is valid. Mark it as used.
        db.execute(
            "UPDATE otp_codes SET used = 1 WHERE id = ?",
            (otp_record["id"],),
        )

        email = session.get("pending_email")
        risk_score = session.get("pending_risk_score")
        risk_level = session.get("pending_risk_level")
        ip_address = session.get("pending_ip")

        # The login is now confirmed legitimate: it joins the training data.
        update_sample(db, session.get("pending_sample_id"), "otp_passed")

        log_event(
            db,
            event_type="successful_login",
            user_id=user_id,
            email=email,
            risk_score=risk_score,
            risk_level=risk_level,
            ip_address=ip_address,
        )

    # Establish authenticated session only after OTP verification.
    session.clear()
    session.permanent = True
    session["user_id"] = user_id
    session["email"] = email

    return jsonify({
        "status": "SUCCESS",
        "message": "OTP verified. Login successful.",
        "risk_score": risk_score,
        "risk_level": risk_level,
    })


# --------------------------------------------------
# 7. DASHBOARD
# --------------------------------------------------

@app.route("/dashboard")
def dashboard():
    user_id = session.get("user_id")

    if not user_id:
        return redirect(url_for("index"))

    with get_db() as db:
        user = db.execute(
            """
            SELECT id, email, created_at
            FROM users
            WHERE id = ?
            """,
            (user_id,),
        ).fetchone()

    if user is None:
        session.clear()
        return redirect(url_for("index"))

    return render_template(
        "dashboard.html",
        user=dict(user),
    )


# --------------------------------------------------
# 7b. SECURITY PROFILE (shows what the system has learned)
# --------------------------------------------------

@app.route("/security")
def security_page():
    if not session.get("user_id"):
        return redirect(url_for("index"))

    return render_template("security.html", email=session.get("email", ""))


@app.route("/api/security-status")
def security_status():
    user_id = session.get("user_id")

    if not user_id:
        return jsonify({"status": "FAILED", "message": "Not logged in."}), 401

    with get_db() as db:
        status = model_status(db, user_id)
        profile = profile_summary(db, user_id)

        rows = db.execute(
            """
            SELECT created_at, login_hour, risk_score, risk_level, outcome,
                   model_used, reasons, is_new_device, is_new_ip
            FROM behaviour_samples
            WHERE user_id = ?
              AND (model_used IS NULL OR model_used != 'seed')
              AND outcome != 'pending'
            ORDER BY id DESC
            LIMIT 15
            """,
            (user_id,),
        ).fetchall()

        blocked = db.execute(
            """
            SELECT COUNT(*) AS n
            FROM login_events
            WHERE user_id = ?
              AND event_type IN ('failed_login', 'otp_failed')
              AND created_at >= datetime('now', '-24 hours')
            """,
            (user_id,),
        ).fetchone()["n"]

    recent = []
    for r in rows:
        try:
            reasons = json.loads(r["reasons"]) if r["reasons"] else []
        except ValueError:
            reasons = []

        recent.append({
            "time_utc": r["created_at"],
            "hour": r["login_hour"],
            "risk_score": r["risk_score"],
            "risk_level": r["risk_level"],
            "outcome": r["outcome"],
            "model": r["model_used"],
            "reasons": reasons,
        })

    return jsonify({
        "email": session.get("email"),
        "min_samples": MIN_SAMPLES,
        "model": status,
        "profile": profile,
        "failed_last_24h": blocked,
        "recent": recent,
    })


# --------------------------------------------------
# 7c. ADMIN ANALYTICS + ATTACK SIMULATOR
# --------------------------------------------------

def admin_allowed():
    """Any signed-in user may view /admin (demo). To restrict it, set
    ADMIN_EMAILS=you@example.com,other@example.com in .env."""
    if not session.get("user_id"):
        return False

    allowed = [
        e.strip().lower()
        for e in os.environ.get("ADMIN_EMAILS", "").split(",")
        if e.strip()
    ]
    return not allowed or session.get("email", "").lower() in allowed


REASON_GROUPS = [
    ("New device", "device you have not used"),
    ("New network / IP", "new network"),
    ("Failed attempts", "failed attempt"),
    ("Unusual login time", "login time"),
    ("Typing differs", "typing"),
    ("Mouse differs", "mouse"),
    ("Long gap since last login", "long time since"),
    ("Unusual combination", "combination"),
    ("Unlike typical users", "typical users"),
]

SIM_ACTIONS = {
    "ALLOW": "Logged in directly",
    "OTP": "Email OTP required",
    "OTP_ALERT": "OTP (5 min) + security alert email",
}

# key: (label, is_attack, function(base) -> feature overrides)
SCENARIOS = {
    "normal": ("Normal login", False, lambda b: {}),
    "odd_hour": ("Your device, odd hour", False,
                 lambda b: {"login_hour": (b["hour"] + 12) % 24}),
    "new_device": ("Your habits, new device", False,
                   lambda b: {"is_new_device": 1}),
    "insider": ("Someone else on your device", True, lambda b: {
        "login_hour": (b["hour"] + 6) % 24,
        "typing_speed": b["typing"] * 0.45 + 20,
        "mouse_speed": b["mouse"] * 3 + 60,
    }),
    "stolen": ("Stolen password", True, lambda b: {
        "login_hour": (b["hour"] + 12) % 24,
        "typing_speed": max(30.0, b["typing"] * 0.3),
        "mouse_speed": b["mouse"] * 6 + 80,
        "is_new_device": 1, "is_new_ip": 1,
    }),
    "bot": ("Bot / brute force", True, lambda b: {
        "typing_speed": 0.0, "mouse_speed": 0.0,
        "is_new_device": 1, "is_new_ip": 1, "failed_recent": 3,
    }),
}


@app.route("/admin")
def admin_page():
    if not admin_allowed():
        return redirect(url_for("index"))

    return render_template("admin.html", email=session.get("email", ""))


@app.route("/api/admin/scenarios")
def admin_scenarios():
    if not admin_allowed():
        return jsonify({"status": "FAILED"}), 401

    return jsonify({"scenarios": [
        {"key": k, "label": v[0], "attack": v[1]} for k, v in SCENARIOS.items()
    ]})


@app.route("/api/admin/simulate", methods=["POST"])
def admin_simulate():
    """Score a hypothetical login against the signed-in user's learned profile.
    Read-only: nothing is saved and no email is sent."""
    if not admin_allowed():
        return jsonify({"status": "FAILED", "message": "Not allowed."}), 401

    key = (request.get_json(silent=True) or {}).get("scenario")

    if key not in SCENARIOS:
        return jsonify({"status": "FAILED", "message": "Unknown scenario."}), 400

    import numpy as np

    user_id = session["user_id"]
    label, _, build = SCENARIOS[key]

    with get_db() as db:
        history = load_history(db, user_id)

        if history:
            hours = [h["login_hour"] for h in history]
            base = {
                "hour": max(set(hours), key=hours.count),
                "typing": float(np.median([h["typing_speed"] for h in history])),
                "mouse": float(np.median([h["mouse_speed"] for h in history])),
            }
        else:
            base = {"hour": 10, "typing": 150.0, "mouse": 20.0}

        features = {
            "login_hour": base["hour"],
            "typing_speed": base["typing"],
            "mouse_speed": base["mouse"],
            "is_new_ip": 0,
            "is_new_device": 0,
            "failed_recent": 0,
            "hours_since_last": 2.0,
        }
        features.update(build(base))

        result = assess_login(db, user_id, features)

    return jsonify({
        "label": label,
        "risk_score": result["risk_score"],
        "risk_level": result["risk_level"],
        "outcome": SIM_ACTIONS[result["action"]],
        "model_used": result["model_used"],
        "reasons": result["reasons"],
    })


@app.route("/api/admin/stats")
def admin_stats():
    if not admin_allowed():
        return jsonify({"status": "FAILED"}), 401

    base_sql = (
        "FROM behaviour_samples s JOIN users u ON u.id = s.user_id "
        "WHERE (s.model_used IS NULL OR s.model_used != 'seed') "
        "AND s.outcome != 'pending'"
    )

    def parse(raw):
        try:
            return json.loads(raw) if raw else []
        except ValueError:
            return []

    with get_db() as db:
        day = db.execute(
            f"""SELECT COUNT(*) AS n,
                       COALESCE(SUM(s.risk_score >= 30), 0) AS ch,
                       COALESCE(SUM(s.risk_score >= 60), 0) AS hi
                {base_sql} AND s.created_at >= datetime('now', '-24 hours')"""
        ).fetchone()

        events = {
            r["event_type"]: r["n"]
            for r in db.execute(
                """SELECT event_type, COUNT(*) AS n FROM login_events
                   WHERE created_at >= datetime('now', '-24 hours')
                   GROUP BY event_type"""
            )
        }

        timeline = [
            {"time_utc": r["created_at"], "email": r["email"],
             "risk_score": r["risk_score"], "risk_level": r["risk_level"]}
            for r in reversed(db.execute(
                f"""SELECT s.created_at, u.email, s.risk_score, s.risk_level
                    {base_sql} ORDER BY s.id DESC LIMIT 40"""
            ).fetchall())
        ]

        counts = {}
        for r in db.execute(
            f"""SELECT s.reasons {base_sql} AND s.reasons IS NOT NULL
                ORDER BY s.id DESC LIMIT 200"""
        ):
            for reason in parse(r["reasons"]):
                text = reason.lower()
                for name, needle in REASON_GROUPS:
                    if needle in text:
                        counts[name] = counts.get(name, 0) + 1
                        break

        reasons = [
            {"name": k, "count": v}
            for k, v in sorted(counts.items(), key=lambda kv: -kv[1])
        ]

        flagged = [
            {"time_utc": r["created_at"], "email": r["email"],
             "risk_score": r["risk_score"], "risk_level": r["risk_level"],
             "outcome": r["outcome"], "reasons": parse(r["reasons"])}
            for r in db.execute(
                f"""SELECT s.created_at, u.email, s.risk_score, s.risk_level,
                           s.outcome, s.reasons
                    {base_sql} AND s.risk_score >= 30
                    ORDER BY s.id DESC LIMIT 10"""
            )
        ]

        users = []
        for u in db.execute("SELECT id, email FROM users ORDER BY id LIMIT 50"):
            st = model_status(db, u["id"])
            last = db.execute(
                """SELECT risk_score, risk_level FROM behaviour_samples
                   WHERE user_id = ? AND outcome != 'pending'
                     AND (model_used IS NULL OR model_used != 'seed')
                   ORDER BY id DESC LIMIT 1""",
                (u["id"],),
            ).fetchone()
            users.append({
                "email": u["email"],
                "trusted_samples": st["trusted_samples"],
                "model": st["model"],
                "needed": st["needed_for_personal"],
                "last_score": last["risk_score"] if last else None,
                "last_level": last["risk_level"] if last else None,
            })

    return jsonify({
        "totals": {
            "attempts": day["n"],
            "challenged": day["ch"],
            "high": day["hi"],
            "failed": events.get("failed_login", 0) + events.get("otp_failed", 0),
            "lockouts": events.get("login_blocked", 0),
        },
        "timeline": timeline,
        "reasons": reasons,
        "flagged": flagged,
        "users": users,
    })


# --------------------------------------------------
# 8. LOGOUT
# --------------------------------------------------

@app.route("/logout")
def logout():
    # Remove the authenticated user's session
    session.clear()

    # Send the user back to the login page
    return redirect("/")


# --------------------------------------------------
# 9. SIGN-UP PAGE + RUN APPLICATION
# --------------------------------------------------

@app.route("/signup")
def signup():
    return render_template("signup.html")


if __name__ == "__main__":
    app.run(debug=True)