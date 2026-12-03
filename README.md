# Sentinel: Adaptive Multi-Factor Authentication

Adaptive MFA using **behaviour analytics** and **machine-learning anomaly detection** for web application security.

Sentinel decides, on every login, **how much to trust the person typing the password**. Low-risk logins go straight in. Risky ones must pass an emailed one-time code, and the riskiest also trigger a security alert. The system learns each user's normal behaviour over time, explains every decision in plain English, and learns from the owner's feedback.

> Built as a Flask + SQLite + scikit-learn demo. It is a learning and demonstration project, **not production-ready** (see [Limitations](#limitations)).

---

## Features

- **Per-user behaviour model**: an Isolation Forest per user, trained on their own trusted logins (login hour, typing rhythm, mouse activity, time since last login). New users fall back to a general model until 8 trusted logins exist.
- **Continuous learning**: the model rebuilds itself as trusted logins accumulate.
- **Context signals**: new device, new network/IP, recent failed attempts.
- **Graduated response**: allow, email OTP, or OTP with a shorter expiry plus a security alert email.
- **Explainable decisions**: reason codes such as *"Typing rhythm differs from yours (40 ms/key vs your usual ~152)"* in the pop-up, the email and the database.
- **"Was this you?" feedback loop**: the owner confirms or reports a risky login by email, and the answer becomes a training label.
- **Training-data protection**: high-risk logins are not learned from until the owner confirms them, and reported logins never are.
- **Brute-force protection**: account lockout after 5 failed password/OTP attempts in 15 minutes.
- **Live pages**: `/security` (what the system has learned about you) and `/admin` (analytics plus an attack simulator).
- **Evaluation harness**: compares models and the original design on simulated users, with charts.

## How a login is scored

| Signal | Risk points |
|---|---|
| Behaviour unusual for this user (ML) | up to 50 (up to 35 with the general model) |
| Login from a new device | +30 |
| Login from a new network / IP | +15 |
| Each failed attempt in the last hour | +10 (max 30) |

| Score | Level | Action |
|---|---|---|
| below 30 | LOW | Logged in directly |
| 30 to 59 | MEDIUM | Email OTP (10 minutes) |
| 60 or more | HIGH | Email OTP (5 minutes) plus a security alert email |

---

## Quick start

### 1. Requirements

- Python 3.10 or newer
- An email account that can send via SMTP (for example Gmail with an *App Password*)

### 2. Get the code and install

```bash
git clone https://github.com/<your-username>/<your-repo>.git
cd <your-repo>

python -m venv .venv
```

Activate the virtual environment:

```powershell
# Windows (PowerShell)
.venv\Scripts\Activate.ps1
# If scripts are blocked, run once:  Set-ExecutionPolicy -Scope Process Bypass
```
```bash
# macOS / Linux
source .venv/bin/activate
```

Install the dependencies:

```bash
pip install -r requirements.txt
```

### 3. Configure email and secrets

Create a file named `.env` in the project root (never commit it):

```env
SECRET_KEY=replace-with-a-long-random-string

SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USERNAME=youraddress@gmail.com
SMTP_PASSWORD=your-16-character-app-password
MAIL_FROM=youraddress@gmail.com
MAIL_FROM_NAME=Sentinel Security

# Optional
# ADMIN_EMAILS=you@example.com     # restrict /admin to these accounts
# SMTP_VERIFY_TLS=1                # verify the mail server certificate
# COOKIE_SECURE=1                  # when served over HTTPS
```

Notes:
- **Gmail**: turn on 2-Step Verification, then create an *App Password* (Google Account, Security, App passwords). A normal password will not work.
- `SECRET_KEY` signs the "Was this you?" links. If it changes, old links stop working.
- Generate a key with: `python -c "import secrets; print(secrets.token_hex(32))"`

Check email works before anything else:

```bash
python test_email.py
```

### 4. Run

```bash
python app.py
```

Open **http://127.0.0.1:5000**. Use `127.0.0.1` every time, not `localhost`, because the two can be treated as different network addresses.

The database (`sentinel.db`) is created automatically on first run.

---

## Using the app

1. **Create an account** at `/signup` (password of 12 or more characters).
2. **Log in.** Your first logins will ask for an OTP, because the system does not yet know your device or habits. The code is emailed (and also printed in the terminal as `DEMO OTP`).
3. After the OTP you reach the dashboard. Each trusted login teaches the model.
4. Open **`/security`** to watch it learn: progress toward the personal model, what it thinks is normal for you, and your recent sign-ins with reasons.
5. After **8 trusted logins** the personal model switches on and ordinary logins go straight in.
6. Try logging in from a **different browser**: it is a new device, so you get an OTP, and the pop-up and email list the reasons.
7. After a risky login passes the OTP you receive a **"was this sign-in you?"** email. *Yes* labels it legitimate, *No, secure my account* labels it an attack and emails you a password reset link.
8. Enter a wrong password 5 times to see the **lockout**.
9. Use **Forgot password** on the login page to test the reset flow.

### Demo tools

Skip the waiting period and show the system's behaviour on demand. Log in once first, then in a second terminal:

```bash
# Give an account a realistic history so the personal model is active straight away
python seed_demo.py you@example.com --hour 9      # use the hour you usually log in
python seed_demo.py you@example.com --remove      # delete the seeded history

# Score 7 what-if logins (read-only, changes nothing)
python whatif.py you@example.com
python whatif.py you@example.com --hour 3 --new-device --typing 40
```

Then sign in and open **`/admin`**:

- live tiles, a risk chart, why logins were flagged, recent flagged sign-ins, and per-user model status
- an **attack simulator**: six scenarios (normal, odd hour, new device, someone else on your device, stolen password, bot) scored against your learned profile. It saves nothing and sends no email.

By default any signed-in user can open `/admin`. Set `ADMIN_EMAILS` in `.env` to restrict it.

---

## Evaluation

`evaluate.py` tests the system on **simulated** users and attackers. It touches no real accounts or data.

```bash
python evaluate.py              # about a minute
python evaluate.py --quick      # a few seconds
python evaluate.py --users 40 --seed 7
```

It writes to `evaluation/`: `summary.md` (tables), three CSV files and three charts.

It reports:
1. **Model comparison**: Isolation Forest vs Local Outlier Factor vs One-Class SVM vs one global model.
2. **Original design vs Sentinel**: false alarms and attack detection by attack type.
3. **Learning curve**: detection quality as the system sees more of a user's logins.

Example run (20 simulated users, seed 42):

| | Original design | Sentinel |
|---|---|---|
| Real user wrongly asked for an OTP | 20% | 7% |
| Attacks challenged | 78% | 85% |
| Overall F1 | 0.79 | 0.88 |

A personal Isolation Forest reached ROC-AUC 0.946 versus 0.724 for a single global model. These results come from simulated data and show the design works under the stated assumptions, not how it performs on real people.

---

## Project structure

```
.
├── app.py                  Flask app: routes, login flow, OTP, lockout, feedback, admin API
├── database.py             SQLite schema and connection helper
├── email_service.py        OTP, security alert, feedback and reset emails
├── ml/
│   └── risk_engine.py      Behaviour model, risk scoring, reason codes
├── static/
│   └── tracker.js          Collects typing, mouse and device signals in the browser
├── templates/              login, signup, dashboard, forgot/reset password,
│                           security, admin, feedback pages
├── seed_demo.py            Gives an account a demo history
├── whatif.py               Scores hypothetical logins (read-only)
├── evaluate.py             Simulation, model comparison, charts
├── test_email.py           Sends a test OTP email
├── requirements.txt
└── .env                    Your settings (not committed)
```

`model.py` and `model.pkl` belong to the original static prototype and are no longer used.

Suggested `.gitignore`:

```
.env
sentinel.db
.venv/
__pycache__/
evaluation/
```

---

## Troubleshooting

| Problem | Fix |
|---|---|
| `Import "flask" could not be resolved` in VS Code | Select the `.venv` interpreter (Ctrl+Shift+P, *Python: Select Interpreter*) and run `pip install -r requirements.txt` |
| Login shows "Unable to process your login" | Email settings are wrong. Run `python test_email.py` and read the error |
| Gmail rejects the login | Use an App Password, not your normal password |
| OTP email not arriving | The code is also printed in the terminal as `DEMO OTP` |
| "Was this you?" link says invalid | `SECRET_KEY` changed since the email was sent, or the link is older than 7 days |
| Account locked while testing | Wait 15 minutes, or clear it: `python -c "import sqlite3; d=sqlite3.connect('sentinel.db'); d.execute(\"delete from login_events where event_type in ('failed_login','otp_failed','login_blocked')\"); d.commit()"` |
| Want to start fresh | Stop the app and delete `sentinel.db` |

---

## Limitations

- The evaluation uses **simulated** users and attackers. Real-world performance is untested.
- Typing and mouse signals are crude, and they are collected in the browser, so a determined attacker could fake them.
- An attacker who copies the user's habits exactly can only be caught by context signals (new device, network, failed attempts).
- Risk thresholds (30 and 60) are hand-set, not tuned on real data.
- A new device always triggers an OTP, which is safe but adds friction.
- Development settings: the Flask debug server, OTPs printed to the console, and SMTP certificate checks off by default. Do not deploy as is.

## Tech stack

Python, Flask, SQLite, scikit-learn (Isolation Forest), NumPy, Matplotlib (evaluation charts only), vanilla JavaScript.
