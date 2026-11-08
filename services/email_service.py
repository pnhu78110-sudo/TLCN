"""Transactional email helper for account verification.

Configure SMTP_* variables in the process environment.  The app never stores
SMTP passwords in the database or repository.
"""

import os
import smtplib
from email.message import EmailMessage


class EmailDeliveryError(RuntimeError):
    pass


def _configured_smtp_port() -> int:
    """Return a valid SMTP port without exposing configuration tracebacks."""
    raw_port = (os.environ.get("SMTP_PORT") or "587").strip()
    try:
        port = int(raw_port)
    except ValueError as error:
        raise EmailDeliveryError("SMTP_PORT phải là số nguyên trong khoảng 1 đến 65535.") from error

    if not 1 <= port <= 65535:
        raise EmailDeliveryError("SMTP_PORT phải nằm trong khoảng 1 đến 65535.")
    return port


def send_verification_otp(recipient: str, code: str) -> None:
    send_otp_email(recipient, code, "Mã xác nhận tài khoản SentriAI", "xác nhận tài khoản")


def send_password_reset_otp(recipient: str, code: str) -> None:
    send_otp_email(recipient, code, "Mã đặt lại mật khẩu SentriAI", "đặt lại mật khẩu")


def send_otp_email(recipient: str, code: str, subject: str, purpose: str) -> None:
    host = os.environ.get("SMTP_HOST")
    username = os.environ.get("SMTP_USERNAME")
    password = os.environ.get("SMTP_PASSWORD")
    sender = os.environ.get("SMTP_FROM", username or "")
    port = _configured_smtp_port()

    if not all((host, username, password, sender)):
        raise EmailDeliveryError("Chưa cấu hình SMTP_HOST, SMTP_USERNAME, SMTP_PASSWORD và SMTP_FROM")

    message = EmailMessage()
    message["Subject"] = subject
    message["From"] = sender
    message["To"] = recipient
    message.set_content(
        f"Mã OTP SentriAI để {purpose} của bạn là: {code}\n\nMã có hiệu lực trong 10 phút. "
        "Không chia sẻ mã này với bất kỳ ai."
    )

    try:
        with smtplib.SMTP(host, port, timeout=15) as smtp:
            smtp.starttls()
            smtp.login(username, password)
            smtp.send_message(message)
    except (OSError, smtplib.SMTPException) as error:
        # Hide SMTP responses from the browser.
        raise EmailDeliveryError("Không thể gửi email qua SMTP. Kiểm tra mạng, Spam hoặc cấu hình Gmail.") from error
