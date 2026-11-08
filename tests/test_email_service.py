"""Tests for safe SMTP configuration handling."""

import pytest

from services.email_service import EmailDeliveryError, send_otp_email


@pytest.mark.parametrize("port", ["not-a-port", "0", "65536"])
def test_invalid_smtp_port_returns_safe_configuration_error(monkeypatch, port):
    monkeypatch.setenv("SMTP_HOST", "smtp.example.test")
    monkeypatch.setenv("SMTP_USERNAME", "audit")
    monkeypatch.setenv("SMTP_PASSWORD", "audit")
    monkeypatch.setenv("SMTP_FROM", "audit@example.test")
    monkeypatch.setenv("SMTP_PORT", port)

    with pytest.raises(EmailDeliveryError, match="SMTP_PORT"):
        send_otp_email("recipient@example.test", "123456", "Audit", "xác nhận")
