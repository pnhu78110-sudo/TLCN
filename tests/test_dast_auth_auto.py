import pytest

from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_form_probe import FormProbeError


def _not_a_form(*_args, **_kwargs):
    raise FormProbeError("No conventional form", kind="not_form")


def _no_openapi(*_args, **_kwargs):
    return None


def test_auto_auth_prefers_real_form_field_evidence():
    result = detect_dast_auth_configuration(
        "http://localhost/app/", "http://localhost/app/login.php",
        form_detector=lambda *_args: {
            "login_url": "http://localhost/app/login.php",
            "username_field": "email", "password_field": "password",
            "csrf_field": "csrf_token", "extra_fields": "login=",
        },
    )
    assert result["mode"] == "form"
    assert result["username_field"] == "email"
    assert result["csrf_field"] == "csrf_token"
    assert result["extra_fields"] == "login="


def test_auto_auth_detects_oauth_and_api_without_exposing_field_controls():
    oauth = detect_dast_auth_configuration(
        "https://api.example.test", "https://api.example.test/oauth2/token",
        username="person@example.test", form_detector=_not_a_form, openapi_loader=_no_openapi,
    )
    assert oauth["mode"] == "oauth2_password"
    assert oauth["token_path"] == "access_token"

    api = detect_dast_auth_configuration(
        "https://api.example.test", "https://api.example.test/api/auth/login",
        username="person@example.test", form_detector=_not_a_form, openapi_loader=_no_openapi,
    )
    assert api["mode"] == "api_jwt"
    assert api["username_field"] == "email"


def test_auto_auth_uses_current_repository_architecture_for_spa_fallback():
    result = detect_dast_auth_configuration(
        "http://localhost:3000", "http://localhost:3000/login",
        architecture={"classification": "full_stack_hybrid"}, form_detector=_not_a_form,
        openapi_loader=_no_openapi,
    )
    assert result["mode"] == "browser"


def test_auto_auth_never_masks_a_login_url_that_cannot_be_opened():
    def unavailable(*_args, **_kwargs):
        raise FormProbeError("Login is unreachable", kind="unavailable")

    with pytest.raises(FormProbeError, match="unreachable"):
        detect_dast_auth_configuration(
            "http://localhost:3000", "http://localhost:3000/login",
            architecture={"classification": "spa"}, form_detector=unavailable,
            openapi_loader=_no_openapi,
        )


def test_auto_auth_uses_inline_openapi_hints_for_custom_api_fields():
    specification = {
        "openapi": "3.1.0",
        "paths": {
            "/api/v1/auth/login": {
                "post": {
                    "requestBody": {"content": {"application/json": {"schema": {
                        "type": "object", "properties": {
                            "identifier": {"type": "string"}, "password": {"type": "string"},
                        },
                    }}}},
                    "responses": {"200": {"content": {"application/json": {"schema": {
                        "type": "object", "properties": {"data": {"type": "object", "properties": {
                            "accessToken": {"type": "string"},
                        }}},
                    }}}}},
                }
            }
        },
    }
    result = detect_dast_auth_configuration(
        "http://localhost:5001", "http://localhost:5001/api/v1/auth/login",
        username="admin", form_detector=_not_a_form,
        openapi_loader=lambda *_args: specification,
    )
    assert result["mode"] == "api_jwt"
    assert result["username_field"] == "identifier"
    assert result["password_field"] == "password"
    assert result["token_path"] == "data.accessToken"
