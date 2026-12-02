import getpass
from email_service import send_otp_email

recipient = input("Enter your test email address: ").strip()
test_code = "123456"

try:
    send_otp_email(recipient, test_code)
    print("Email submitted successfully.")

except Exception as error:
    print(f"Email sending failed: {error}")
