import json
import os
import re
from contextlib import contextmanager
from threading import Thread

import pytest
from flask import Flask, redirect, request
from sqlalchemy import create_engine
from sqlalchemy.orm import Session
from werkzeug.serving import make_server

from dast.dast_execution_policy import BASELINE_EXCLUDE_PATHS, is_baseline_navigation, is_executable_dast_url
from models import Base, Project, ScanRun, Team
from scanning import pipeline


@pytest.mark.parametrize("path", [
    "/[REDACTED]/profile", "/%5Bredacted_jwt%5D", "/%255Bmasked%255D", "/{value}",
    "/broken%X0", "/%0a", "/a b", "/a#fragment", "/?id=%5BREDACTED%5D",
])
def test_invalid_url_values_cannot_enter_an_active_plan(tmp_path, path):
    target = "http://example.test:8080"
    assert not is_executable_dast_url(target + path)
    with pytest.raises(pipeline.DastUrlValidationError, match="Danh sách dẫn đường có URL không hợp lệ") as error:
        pipeline._write_auto_dast_plan(tmp_path, target, 1, 4, "active", seed_urls=[target + path])
    assert target not in str(error.value)
    assert not list(tmp_path.iterdir())


def test_configuration_and_saved_candidate_failures_are_distinct_and_redacted(monkeypatch, caplog):
    def docker_unexpected():
        pytest.fail("Invalid inputs reached Docker")

    monkeypatch.setattr(pipeline, "ensure_docker_available", docker_unexpected)
    target = "http://example.test:8080"
    masked = target + "/%5BREDACTED%5D?token=fixture-private-data"
    with pytest.raises(pipeline.DastUrlValidationError) as config_error:
        pipeline.run_zap_scan(masked, profile="active")
    saved = [target + "/help", masked]
    original = saved.copy()
    with pytest.raises(pipeline.DastUrlValidationError) as candidate_error:
        pipeline.run_zap_scan(target, profile="active", seed_urls=saved)

    assert pipeline.summarize_dast_failure(config_error.value) == "Target DAST không hợp lệ. Kiểm tra cấu hình DAST."
    assert pipeline.summarize_dast_failure(candidate_error.value) == (
        "Danh sách dẫn đường có URL không hợp lệ. Chưa kiểm thử chủ động."
    )
    assert saved == original
    assert "source=configuration" in caplog.text and "source=candidate" in caplog.text
    assert "reason=redacted" in caplog.text
    assert target not in caplog.text and "fixture-private-data" not in caplog.text
    assert "đã bị dừng hoặc hủy" not in pipeline.summarize_dast_failure(
        "Đường dẫn trong kế hoạch ZAP chứa URL không hợp lệ. Dừng trước khi gửi yêu cầu."
    )


def test_blocked_historical_candidates_cannot_enlarge_active_execution(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: pytest.fail("Unsafe history reached ZAP"))
    with pytest.raises(pipeline.DastUrlValidationError, match="Danh sách dẫn đường") as error:
        pipeline.run_zap_scan("http://example.test", profile="active", seed_urls=["http://example.test/help"],
                              seed_guidance={"_blocked_history_urls": True})
    assert error.value.code == "invalid_historical_url"


@pytest.mark.parametrize("also_blocked_history", [False, True])
def test_blocked_exclusion_stops_active_with_a_scope_error(monkeypatch, caplog, also_blocked_history):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: pytest.fail("Unsafe exclusion reached ZAP"))
    with pytest.raises(pipeline.DastUrlValidationError) as error:
        pipeline.run_zap_scan("http://example.test", profile="active", seed_urls=["http://example.test/help"],
                              seed_guidance={"_blocked_history_urls": also_blocked_history},
                              active_guidance={"_blocked_exclusion_urls": True})
    assert error.value.code == "invalid_exclusion_url"
    assert "field=exclusion reason=invalid code=invalid_exclusion_url" in caplog.text
    assert pipeline.summarize_dast_failure(error.value) == (
        "Danh sách dẫn đường có URL không hợp lệ. Chưa kiểm thử chủ động."
    )


@pytest.mark.parametrize(("kwargs", "expected"), [
    ({"extra_origin": "http://example.test:bad"}, "Origin bổ sung"),
    ({"auth": {"mode": "form", "login_url": "http://example.test/%5BREDACTED%5D"}}, "URL đăng nhập"),
    ({"auth": {"mode": "form", "verify_url": "http://example.test/verify#fragment"}}, "URL kiểm tra đăng nhập"),
    ({"target_type": "openapi"}, "URL tài liệu API chưa được cấu hình"),
])
def test_reports_the_invalid_configuration_field(monkeypatch, kwargs, expected):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: pytest.fail("Invalid settings reached Docker"))
    with pytest.raises(pipeline.DastUrlValidationError, match=expected):
        pipeline.run_zap_scan("http://example.test", profile="active", **kwargs)


def test_worker_saves_a_url_failure_without_modifying_saved_discovery(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    target = "http://example.test"
    invalid = target + "/[REDACTED]/page"
    snapshot = json.dumps({"urls": [invalid], "auth_context_kind": "public"})
    monkeypatch.setattr(pipeline, "_dast_seed_guidance", lambda *args, **kwargs: {
        "urls": [invalid], "eligible_urls": [], "metadata": {},
    })
    monkeypatch.setattr(pipeline, "run_dast_preflight", lambda *args, **kwargs: {"checks": {}})
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: pytest.fail("Invalid candidate reached Docker"))
    with Session(engine) as session:
        project = Project(team=Team(name="Fixture"), name="Fixture", repo_url="unused", dast_enabled=1,
                          dast_authorized=1, dast_profile="active", dast_target_url=target)
        saved = ScanRun(project=project, scan_scope="dast", scan_profile="baseline", status="completed",
                        dast_target_snapshot=target, dast_discovery_json=snapshot)
        session.add(saved)
        session.commit()
        run = pipeline.run_full_scan(session, project, scan_scope="dast")
        assert run.status == "failed" and run.dast_discovery_json is None
        assert run.tool_runs[0].error_message == (
            "Danh sách dẫn đường có URL không hợp lệ. Chưa kiểm thử chủ động."
        )
        assert saved.dast_discovery_json == snapshot


@pytest.mark.parametrize(("field", "code"), [("planned", "invalid_candidate_url"),
                                             ("excluded_urls", "invalid_exclusion_url")])
def test_normalization_cannot_strip_a_masked_value_from_an_active_candidate(monkeypatch, field, code):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "validate_dast_target", lambda value: value)
    target = "http://example.test"
    url = target + "/page?token=%5BREDACTED%5D"
    values = ([{"reason": "verify_after_fix", "url": url}] if field == "planned" else [url])
    with pytest.raises(pipeline.DastUrlValidationError, match="Danh sách dẫn đường") as error:
        pipeline.run_zap_scan(target, profile="active", active_guidance={field: values})
    assert error.value.code == code


@pytest.mark.parametrize(("url", "reason"), [
    ("http://example.test/%5BREDACTED%5D?token=fixture-private-data", "redacted"),
    ("http://example.test:8081/page?token=fixture-private-data", "outside_scope"),
])
def test_final_plan_check_reports_invalid_exclusions_without_writing_a_plan(tmp_path, caplog, url, reason):
    with pytest.raises(pipeline.DastUrlValidationError) as error:
        pipeline._write_auto_dast_plan(tmp_path, "http://example.test", 1, 4, "active", excluded_active_urls=[url])
    assert error.value.code == "invalid_exclusion_url"
    assert f"reason={reason} code=invalid_exclusion_url" in caplog.text
    assert "fixture-private-data" not in caplog.text
    assert not list(tmp_path.iterdir())


@pytest.mark.parametrize("path", ["/ops/reset", "/groups/4/edit", "/admin/panel", "/deactivate-account",
                                  "/%65dit", "/a//b", "/view?operation=change"])
def test_baseline_navigation_and_spider_context_reject_the_same_action_paths(path):
    url = "http://site.test:8080" + path
    assert not is_baseline_navigation(url)
    assert any(re.fullmatch(pattern, url) for pattern in BASELINE_EXCLUDE_PATHS)


def test_baseline_uses_traditional_spider_and_sends_only_safe_explicit_seeds(tmp_path):
    target = "http://[::1]:8080"
    assert is_executable_dast_url(target + "/help")
    path = pipeline._write_auto_dast_plan(
        tmp_path, target, 1, 4, "baseline", client_hint=True,
        seed_urls=[target + "/help", target + "/[REDACTED]", target + "/ops/reset", target + "/page?key=value"],
        openapi_document={"openapi": "3.0.3", "paths": {"/help": {"get": {}}}},
    )
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    jobs = {job["type"]: job for job in plan["jobs"]}
    assert set(jobs) == {"script", "spider", "requestor", "passiveScan-wait", "export", "report"}
    assert [job["parameters"]["action"] for job in plan["jobs"][:2]] == ["add", "run"]
    assert jobs["spider"]["parameters"]["processForm"] is False
    assert jobs["spider"]["parameters"]["postForm"] is False
    assert jobs["requestor"]["requests"] == [{"url": target + "/help", "method": "GET"}]
    assert not (tmp_path / "openapi.json").exists()


def test_baseline_rejects_unsafe_verification_before_docker(monkeypatch):
    def unexpected_docker():
        pytest.fail("Docker was called before Baseline safety validation")

    monkeypatch.setattr(pipeline, "ensure_docker_available", unexpected_docker)
    target = "http://example.test"
    with pytest.raises(pipeline.ScannerError, match="Baseline chỉ hỗ trợ quét công khai"):
        pipeline.run_dast_preflight(target, profile="baseline", auth={
            "mode": "form", "login_url": target + "/login", "verify_url": target + "/record/create",
        })
    with pytest.raises(pipeline.ScannerError, match="Baseline chỉ hỗ trợ quét công khai"):
        pipeline.run_dast_preflight(target, profile="baseline", auth={
            "mode": "browser", "login_url": target + "/login", "verify_url": target + "/profile",
        })


def test_redacted_api_document_cannot_enter_an_active_plan(tmp_path):
    with pytest.raises(pipeline.ScannerError, match="Tài liệu API có giá trị đã che"):
        pipeline._write_auto_dast_plan(tmp_path, "http://example.test", 1, 4, "active",
            openapi_document={"paths": {"/api/%255BREDACTED%255D": {"get": {}}}})
    assert not list(tmp_path.iterdir())


@contextmanager
def _serve(app):
    server = make_server("0.0.0.0", 0, app, threaded=True)
    worker = Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        yield server.server_port
    finally:
        server.shutdown()
        worker.join(timeout=5)
        server.server_close()


@pytest.mark.skipif(os.environ.get("SENTRIAI_BASELINE_SAFETY_LIVE") != "1", reason="requires local Docker and ZAP")
def test_zap_baseline_does_not_submit_forms_or_forward_credentials():
    site = Flask("baseline-safety")
    outside = Flask("outside-authorized-origin")
    seen, received_outside = [], []

    @outside.route("/landing", methods=["GET", "POST"])
    def outside_landing():
        received_outside.append((request.method, bool(request.headers.get("Cookie")), bool(request.form)))
        return "outside"

    @site.before_request
    def record_request():
        seen.append((request.method, request.path, bool(request.query_string), bool(request.cookies.get("fixture"))))

    @site.get("/")
    def index():
        return ("<a href='/help'>Help</a><a href='/groups/4/edit'>Edit</a>"
                "<a href='/history?operation=change'>Query</a><a href='/jump'>Redirect</a>"
                "<form action='/feedback' method='post'><input name='choice' value='one'></form>"
                "<form action='/filter' method='get'><input name='choice' value='one'></form>")

    @site.get("/jump")
    def jump():
        return redirect(external + "/landing", code=307)

    @site.route("/login", methods=["GET", "POST"])
    def login():
        if request.method == "GET":
            return "Login"
        response = site.make_response("OK")
        response.set_cookie("fixture", "session")
        return response

    @site.route("/login-redirect", methods=["GET", "POST"])
    def login_redirect():
        return redirect(external + "/landing", code=307) if request.method == "POST" else "Login"

    @site.get("/profile")
    def profile():
        return ("Profile", 200) if request.cookies.get("fixture") else ("Sign in", 401)

    @site.route("/<path:path>", methods=["GET", "POST"])
    def fixture_page(path):
        return "Fixture page"

    with _serve(outside) as external_port, _serve(site) as site_port:
        external = f"http://host.docker.internal:{external_port}"
        target = f"http://localhost:{site_port}"
        zap_target = f"http://host.docker.internal:{site_port}"
        public = pipeline.run_zap_scan(target, client_hint=True, seed_urls=[zap_target + "/seed",
                                                                          zap_target + "/groups/4/edit"])
        assert public.discovery["auth_context_kind"] == "public"
        assert {path for _, path, _, _ in seen} >= {"/help", "/seed"}
        assert not any(method != "GET" or query or path in {"/groups/4/edit", "/feedback", "/filter"}
                       for method, path, query, _ in seen)
        assert not received_outside

        seen.clear()
        auth = {"mode": "form", "username": "fixture-user", "password": "fixture-password",
                "username_field": "username", "password_field": "password",
                "login_url": target + "/login", "verify_url": target + "/profile"}
        result = pipeline.run_zap_scan(target, auth=auth)
        assert result.discovery["auth_context_kind"] == "authenticated"
        assert sum(path == "/profile" and cookie for _, path, _, cookie in seen) >= 2
        assert {path for method, path, _, _ in seen if method == "POST"} == {"/login"}
        assert not received_outside

        with pytest.raises(pipeline.ScannerError):
            pipeline.run_zap_scan(target, auth={**auth, "login_url": target + "/login-redirect"})
        assert any(method == "POST" and path == "/login-redirect" for method, path, _, _ in seen)
        assert not received_outside


@pytest.mark.skipif(os.environ.get("SENTRIAI_BASELINE_SAFETY_LIVE") != "1", reason="requires local Docker and ZAP")
def test_zap_baseline_limits_api_credentials_to_the_authorized_backend():
    web = Flask("baseline-frontend")
    api = Flask("baseline-backend")
    third = Flask("baseline-unapproved-origin")
    web_headers, api_checks, outside_requests = [], [], []
    token = "baseline-fixture-token"

    @web.before_request
    def record_frontend():
        web_headers.append(bool(request.headers.get("Authorization") or request.headers.get("Cookie")))

    @web.get("/")
    def landing():
        return "Frontend"

    @third.route("/landing", methods=["GET", "POST"])
    def outside():
        outside_requests.append(request.method)
        return "Outside"

    @api.post("/token")
    def sign_in():
        return {"access_token": token, "token_type": "Bearer"}

    @api.get("/profile")
    def profile():
        verified = request.headers.get("Authorization") == "Bearer " + token
        api_checks.append(verified)
        return ("Profile", 200) if verified else ("Sign in", 401)

    @api.get("/jump")
    def jump():
        return redirect(external + "/landing", code=307)

    with _serve(web) as web_port, _serve(api) as api_port, _serve(third) as outside_port:
        target = f"http://localhost:{web_port}"
        backend = f"http://localhost:{api_port}"
        external = f"http://host.docker.internal:{outside_port}"
        zap_backend = f"http://host.docker.internal:{api_port}"
        auth = {"mode": "api_jwt", "username": "fixture-user", "password": "fixture-password",
                "username_field": "username", "password_field": "password", "token_path": "access_token",
                "header_name": "Authorization", "header_prefix": "Bearer ",
                "login_url": backend + "/token", "verify_url": backend + "/profile"}

        scan = pipeline.run_zap_scan(target, extra_origin=backend, auth=auth, seed_urls=[zap_backend + "/jump"])
        assert scan.discovery["auth_context_kind"] == "authenticated"
        assert False in api_checks
        assert api_checks.count(True) >= 2
        assert web_headers and not any(web_headers)
        assert not outside_requests
        assert token not in json.dumps(scan.discovery)
