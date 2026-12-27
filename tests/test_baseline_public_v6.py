"""Public Baseline policy. All calls use isolated SQLite or mocks."""
import json
from unittest.mock import Mock

import pytest
from flask import Flask
from flask_login import LoginManager
from sqlalchemy import create_engine
from sqlalchemy.orm import Session

from dast.dast_execution_policy import BASELINE_PUBLIC_ONLY, BASELINE_RESAVE
from dast.dast_readiness import check_dast_readiness
from models import Base, Finding, Project, ScanRun, Team
from routes import dast_config_routes, scan_routes
from scanning import pipeline


TARGET = "https://example.test"
PUBLIC = dict(dast_enabled="1", scan_consent="1", dast_target_url=TARGET,
              dast_target_type="auto", dast_profile="baseline")


@pytest.mark.parametrize("profile", ["baseline", "active"])
def test_saved_scope_consent_on_overview_reload(isolated, profile):
    from pathlib import Path
    _, project, client = isolated
    project.dast_profile = profile
    template = (Path(__file__).resolve().parents[1] / "templates/overview.html").read_text(encoding="utf8")
    view = client.application.jinja_env.from_string(
        "\n".join(line for line in template.splitlines() if 'name="scan_consent"' in line
                  or 'name="active_scan_consent"' in line))
    for enabled, authorized, target, expected in (
        (1, 1, TARGET, True), (1, 0, TARGET, False), (0, 1, TARGET, False), (1, 1, "", False)
    ):
        project.dast_enabled, project.dast_authorized, project.dast_target_url = enabled, authorized, target
        consent, active = view.render(project=project).splitlines()
        assert ("checked" in consent) == expected
        assert "checked" not in active


def forbidden(*args, **kwargs):
    pytest.fail("Unexpected access to credentials, verification, Docker or worker")


@pytest.fixture
def isolated(monkeypatch):
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    db = Session(engine)
    project = Project(team=Team(name="QA"), name="public", repo_url="https://example.test/a/b",
                      dast_target_url=TARGET, dast_enabled=1, dast_authorized=1)
    db.add(project)
    db.commit()
    app = Flask(__name__)
    app.config.update(TESTING=True, LOGIN_DISABLED=True, SECRET_KEY="isolated-fixture")
    LoginManager(app)
    app.add_url_rule("/project/<int:project_id>", "overview", lambda project_id: "overview")
    passthrough = lambda f: f
    key = lambda i: f"r{i}"
    dast_config_routes.register_dast_config_routes(
        app, lambda: db, passthrough, passthrough, Mock(), forbidden, key, forbidden, forbidden)
    scan_routes.register_scan_routes(
        app, lambda: db, passthrough, passthrough, passthrough, forbidden, forbidden,
        forbidden, forbidden, forbidden, forbidden, forbidden, key, None, forbidden, forbidden, forbidden, 600)
    monkeypatch.setattr(dast_config_routes, "decrypt_secret", forbidden)
    for name in ("decrypt_secret", "ensure_docker_available", "_verify_form_login",
                 "_verify_api_login", "_verify_browser_login"):
        monkeypatch.setattr(pipeline, name, forbidden)
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", forbidden)
    yield db, project, app.test_client()
    db.close()
    engine.dispose()


def configured(p, mode):
    p.dast_auth_enabled = 1
    p.dast_auth_mode = mode
    p.dast_auth_username_enc = "opaque-id"
    p.dast_auth_password_enc = "opaque-value"
    p.dast_auth_login_url = TARGET + "/login"
    p.dast_auth_verify_url = TARGET + "/verify"


def test_public_default(isolated):
    db, p, client = isolated
    assert p.dast_profile == "baseline" and not p.dast_auth_enabled
    assert client.post("/project/1/dast", data=PUBLIC).status_code == 302
    assert p.dast_authorized and not p.dast_auth_enabled


@pytest.mark.parametrize("mode", ["browser", "form", "api_jwt", "oauth2_password"])
@pytest.mark.parametrize("profile", ["baseline", "active"])
def test_public_save_keeps_secrets_and_history(isolated, profile, mode):
    db, p, client = isolated
    p.dast_profile = profile
    configured(p, mode)
    old = ScanRun(project_id=p.id, scan_scope="dast", scan_profile=profile,
                  status="completed", dast_preflight_json=json.dumps({"auth_mode": mode}))
    db.add(old)
    db.flush()
    finding = Finding(scan_run_id=old.id, tool="zap", title="fixture", severity="low",
                      fingerprint="f" * 64, status="fixed")
    db.add(finding)
    db.commit()
    if profile == "baseline":
        for path in ("dast-readiness", "scan-dast"):
            with client.session_transaction() as state:
                state["r1"] = {"ready": True}
                state["r1:password_entered"] = {"signature": "old"}
            client.post("/project/1/" + path, data=PUBLIC)
            with client.session_transaction() as state:
                assert state["_flashes"][-1][1] == BASELINE_RESAVE
                assert "r1" not in state and "r1:password_entered" not in state
    assert client.post("/project/1/dast", data=PUBLIC).status_code == 302
    db.expire_all()
    assert p.dast_profile == "baseline" and not p.dast_auth_enabled
    assert p.dast_auth_mode == mode and p.dast_auth_login_url == TARGET + "/login"
    assert (p.dast_auth_username_enc, p.dast_auth_password_enc) == ("opaque-id", "opaque-value")
    assert db.query(ScanRun).count() == 1 and json.loads(old.dast_preflight_json)["auth_mode"] == mode
    assert finding.status == "fixed" and finding.fingerprint == "f" * 64


@pytest.mark.parametrize("path", ["dast", "dast-readiness", "scan-dast"])
@pytest.mark.parametrize("key", ["dast_auth_enabled", "dast_auth_password", "dast_auth_login_url",
                                  "dast_auth_verify_url", "dast_auth_username", "dast_auth_mode"])
def test_no_injected_form_fields(isolated, path, key):
    db, p, client = isolated
    client.post("/project/1/" + path, data={**PUBLIC, key: "1"})
    with client.session_transaction() as state:
        assert state["_flashes"][-1][1] == BASELINE_PUBLIC_ONLY
    assert not p.dast_auth_enabled and not db.query(ScanRun).count()


@pytest.mark.parametrize("mode", ["browser", "form", "api_jwt", "oauth2_password"])
def test_no_baseline_auth_at_any_layer(isolated, mode):
    db, p, _ = isolated
    configured(p, mode)
    job = ScanRun(project_id=p.id, scan_scope="dast", scan_profile="baseline", status="queued")
    db.add(job)
    db.commit()
    auth = {"mode": mode, "verify_url": TARGET + "/private"}
    ready = check_dast_readiness(TARGET, profile="baseline", auth=auth)
    assert not ready["ready"] and ready["items"][0]["label"] == BASELINE_PUBLIC_ONLY
    for func in (pipeline.run_dast_preflight, pipeline.run_zap_scan):
        with pytest.raises(pipeline.ScannerError, match="Baseline chỉ hỗ trợ quét công khai"):
            func(TARGET, profile="baseline", auth=auth)
    result = pipeline.run_full_scan(db, p, scan_run=job, scan_scope="dast")
    assert result.status == "failed" and result.error_message == BASELINE_RESAVE
    assert not result.dast_preflight_json and not result.findings

@pytest.mark.parametrize("profile", ["baseline", "active"])
def test_explicit_save_scope_matches_backend_and_profile(isolated, profile):
    db, p, client = isolated
    form = {**PUBLIC, "dast_profile": profile, "dast_extra_origin": "https://backend.test"}
    if profile == "active":
        form["active_scan_consent"] = "1"
    client.post("/project/1/dast", data=form)
    assert not p.dast_authorized and not p.dast_extra_origin
    form["dast_extra_origin_consent"] = "1"
    client.post("/project/1/dast", data=form)
    db.expire_all()
    assert p.dast_authorized and not p.dast_auth_enabled
    assert p.dast_profile == profile and p.dast_extra_origin == form["dast_extra_origin"]
    form["dast_scan_preset"] = p.dast_scan_preset
    assert scan_routes._dast_form_matches_saved(p, form, None)
    for key, value in (("dast_extra_origin", ""), ("dast_target_url", "https://other.test"),
                       ("dast_auth_enabled", "1"), ("dast_profile", "changed"), ("scan_consent","0")):
        assert not scan_routes._dast_form_matches_saved(p, {**form, key:value}, None)


def test_baseline_detaches_changed_origin_without_deleting_secrets(isolated):
    db, p, client = isolated
    configured(p, "form")
    p.dast_profile = "active"
    db.commit()
    client.post("/project/1/dast", data={**PUBLIC, "dast_target_url": "https://other.test"})
    db.expire_all()
    assert p.dast_profile == "baseline" and not p.dast_auth_enabled
    assert not p.dast_auth_login_url and not p.dast_auth_verify_url
    assert p.dast_auth_username_enc == "opaque-id" and p.dast_auth_password_enc == "opaque-value"


def test_profile_account_visibility_and_secrets(isolated):
    from pathlib import Path
    db, p, client = isolated
    configured(p, "form")
    template = (Path(__file__).resolve().parents[1] / "templates/overview.html").read_text(encoding="utf8")
    assert not any(x in template for x in ("confirm_login_url", "document_file", "auth-save-error", "confirm_mode"))
    fragment = template[template.index("{% set active_account"):template.index("Lưu cấu hình DAST</button>")]
    view = client.application.jinja_env.from_string(fragment)
    for profile in ("baseline", "active", "baseline"):
        p.dast_profile = profile
        html = view.render(project=p, dast_auth_suggestions={})
        assert ("hidden disabled" in html) == (profile == "baseline")
        assert (p.dast_auth_login_url in html) == (profile == "active")
        assert "opaque-value" not in html
    for value in ("https://example.test/path?token=sample", "https://user@example.test/path"):
        assert not dast_config_routes._display_address(value)
