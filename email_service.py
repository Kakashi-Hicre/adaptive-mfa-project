import os
import smtplib
import ssl
from email.message import EmailMessage

from dotenv import load_dotenv

load_dotenv()


def _sender():
    name = os.getenv("MAIL_FROM_NAME", "Sentinel Security")
    return f"{name} <{os.getenv('MAIL_FROM')}>"


def _deliver(message):
    """Send one prepared message through the SMTP server in .env."""
    smtp_host = os.getenv("SMTP_HOST")
    smtp_port = int(os.getenv("SMTP_PORT", "587"))
    smtp_username = os.getenv("SMTP_USERNAME")
    smtp_password = os.getenv("SMTP_PASSWORD")
    sender_email = os.getenv("MAIL_FROM")

    if not all([smtp_host, smtp_username, smtp_password, sender_email]):
        raise RuntimeError("Email settings are missing from the .env file.")

    # Set SMTP_VERIFY_TLS=1 in .env to verify the server certificate.
    context = (
        ssl.create_default_context()
        if os.getenv("SMTP_VERIFY_TLS", "0") == "1"
        else None
    )

    with smtplib.SMTP(smtp_host, smtp_port, timeout=20) as server:
        server.ehlo()
        server.starttls(context=context)
        server.ehlo()
        server.login(smtp_username, smtp_password)
        server.send_message(message)


def send_otp_email(recipient_email, otp, reasons=None, expiry_minutes=10):
    """Send a six-digit verification code, with the reasons it was requested."""
    message = EmailMessage()
    message["Subject"] = "Your MFA verification code"
    message["From"] = _sender()
    message["To"] = recipient_email

    why = ""
    if reasons:
        why = "We asked for extra verification because:\n" + "\n".join(
            f"  - {r}" for r in reasons
        ) + "\n\n"

    message.set_content(
        f"""Hello,

Your verification code is: {otp}

This code expires in {expiry_minutes} minutes and can only be used once.

{why}If you did not attempt to sign in, you can ignore this email.

Sentinel Security Team
"""
    )

    _deliver(message)
    return True


def send_security_alert_email(recipient_email, risk_score, reasons, ip_address):
    """Warn the account owner about a high-risk sign-in attempt."""
    message = EmailMessage()
    message["Subject"] = "Sentinel security alert: suspicious sign-in attempt"
    message["From"] = _sender()
    message["To"] = recipient_email

    lines = "\n".join(f"  - {r}" for r in (reasons or ["Unusual login pattern"]))

    message.set_content(
        f"""Hello,

Someone entered your correct password in a sign-in attempt that Sentinel
rated HIGH risk (score {risk_score}/100).

Network address: {ip_address}

Why it looks suspicious:
{lines}

The sign-in is on hold until the one-time code sent to you is entered.
If this was not you, do NOT share that code, and reset your password now.

Sentinel Security Team
"""
    )

    _deliver(message)
    return True


def send_password_reset_email(email, reset_link):
    message = EmailMessage()
    message["Subject"] = "Sentinel - Password Reset"
    message["From"] = _sender()
    message["To"] = email
    message.set_content(
        f"""Hello,

We received a request to reset your Sentinel account password.
Click the link below to create a new password:

{reset_link}

This link expires in 15 minutes and can only be used once.
If you did not request this reset, you can ignore this email.

Sentinel Security Team
"""
    )

    _deliver(message)
    return True