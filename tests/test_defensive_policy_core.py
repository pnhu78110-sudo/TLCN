"""Focused regressions for password, repository and deployment policies."""

import pytest

from core.auth import password_policy_error
from core.security import (
    MemoryRateLimiter, environment_is_production, security_response_headers,
    trusted_proxy_hops, validate_production_debug, validate_production_secret,
)
from repository.repository_policy import (
    RepositoryUrlError, normalize_repository_url, repository_url_for_display, validate_project_name,
)


@pytest.mark.parametrize(("password", "message"), [
    ("Aa1!short", "từ 12 đến 256"),
    ("SENTRIAI2026!", "chữ thường"),
    ("sentriai2026!", "chữ hoa"),
    ("SentriAIpolicy!", "chữ số"),
    ("SentriAI2026", "ký hiệu đặc biệt"),
    ("Aa1!" + "x" * 253, "từ 12 đến 256"),
])
def test_password_policy_rejects_each_missing_requirement(password, message):
    assert message in (password_policy_error(password) or "")


def test_password_policy_accepts_a_strong_password():
    assert password_policy_error("SentriAI!2026") is None


def test_security_deployment_helpers_fail_closed_only_in_production():
    assert not environment_is_production({"SENTRIAI_ENV": "development"})
    assert environment_is_production({"SENTRIAI_ENV": "production"})
    validate_production_secret(None, {"SENTRIAI_ENV": "development"})
    with pytest.raises(RuntimeError):
        validate_production_secret("too-short", {"SENTRIAI_ENV": "production"})
    validate_production_secret("x" * 32, {"SENTRIAI_ENV": "production"})
    assert "Strict-Transport-Security" in security_response_headers(https_enabled=True)


def test_trusted_proxy_hops_is_explicit_and_bounded():
    assert trusted_proxy_hops({}) == 0
    assert trusted_proxy_hops({"SENTRIAI_TRUST_PROXY_HOPS": "1"}) == 1
    with pytest.raises(RuntimeError, match="SENTRIAI_TRUST_PROXY_HOPS"):
        trusted_proxy_hops({"SENTRIAI_TRUST_PROXY_HOPS": "outside"})
    with pytest.raises(RuntimeError, match="SENTRIAI_TRUST_PROXY_HOPS"):
        trusted_proxy_hops({"SENTRIAI_TRUST_PROXY_HOPS": "4"})


def test_production_rejects_flask_debug():
    with pytest.raises(RuntimeError, match="FLASK_DEBUG"):
        validate_production_debug({"SENTRIAI_ENV": "production", "FLASK_DEBUG": "1"})
    validate_production_debug({"SENTRIAI_ENV": "development", "FLASK_DEBUG": "1"})


def test_rate_limiter_window():
    limiter = MemoryRateLimiter()
    assert limiter.allowed("login:test", 2, 60)
    assert limiter.allowed("login:test", 2, 60)
    assert not limiter.allowed("login:test", 2, 60)


def test_rate_limiter_can_check_without_charging_and_clear_a_key():
    limiter = MemoryRateLimiter()
    assert limiter.available("login:test", 1, 60)
    assert limiter.allowed("login:test", 1, 60)
    assert not limiter.available("login:test", 1, 60)
    limiter.clear("login:test")
    assert limiter.available("login:test", 1, 60)


def test_repository_url_policy_rejects_credentials_and_network_targets():
    assert normalize_repository_url("https://github.com/owner/repository.git") == (
        "https://github.com/owner/repository.git"
    )
    assert normalize_repository_url("git@gitlab.com:owner/repository.git") == (
        "git@gitlab.com:owner/repository.git"
    )
    for value in (
        "https://token@example.test/repository.git",
        "https://token@github.com/owner/repository.git",
        "http://github.com/owner/repository.git",
        "https://github.com:8443/owner/repository.git",
        "https://github.com/owner/repository.git?access_token=secret",
        "https://github.com/a/..",
        "https://github.com/owner/repository/extra",
    ):
        with pytest.raises(RepositoryUrlError):
            normalize_repository_url(value)
    assert repository_url_for_display("https://token:secret@github.com/owner/repository.git?x=1") == (
        "https://github.com/owner/repository.git"
    )
    with pytest.raises(ValueError):
        validate_project_name("\x00bad")
