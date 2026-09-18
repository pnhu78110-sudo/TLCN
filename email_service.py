"""Transactional email helper for account verification.

Configure SMTP_* variables in the process environment.  The app never stores
SMTP passwords in the database or repository.
"""

import os
import smtplib
from email.message import EmailMessage


class EmailDeliveryError(RuntimeError):
    pass


def send_verification_otp(recipient: str, code: str) -> None:
    send_otp_email(recipient, code, "Mã xác nhận tài khoản SecPipe", "xác nhận tài khoản")


def send_password_reset_otp(recipient: str, code: str) -> None:
    send_otp_email(recipient, code, "Mã đặt lại mật khẩu SecPipe", "đặt lại mật khẩu")


def send_otp_email(recipient: str, code: str, subject: str, purpose: str) -> None:
    host = os.environ.get("SMTP_HOST")
    username = os.environ.get("SMTP_USERNAME")
    password = os.environ.get("SMTP_PASSWORD")
    sender = os.environ.get("SMTP_FROM", username or "")
    port = int(os.environ.get("SMTP_PORT", "587"))

    if not all((host, username, password, sender)):
        raise EmailDeliveryError("Chưa cấu hình SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD và SMTP_FROM")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Mã OTP SecPipe để {purpose} của bạn là: {code}\n\nMã có hiệu lực trong 10 phút. "
        "Không chia sẻ mã này với bất kỳ ai."
    )

    with smtplib.SMTP(host, port, timeout=15) as smtp:
        smtp.starttls()
        smtp.login(username, password)
        smtp.send_message(message)
