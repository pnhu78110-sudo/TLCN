import json
import os
import subprocess
from types import SimpleNamespace

import pytest

from dast.dast_readiness import check_dast_readiness
from dast.dast_runtime import zap_image_status
from scanning.pipeline import summarize_dast_failure


def test_unsafe_saved_baseline_verify_rejected_before_docker(monkeypatch):
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", lambda **kw: pytest.fail("unexpected Docker"))
    for path in ("/posts/create/", "/password/change/", "/logout", "/profile?session=secret-value"):
        result = check_dast_readiness("https://example.test", profile="baseline", auth={
            "mode": "form", "login_url": "https://example.test/login", "verify_url": "https://example.test" + path,
        })
        assert result["ready"] is False
        assert "Baseline chỉ hỗ trợ quét công khai" in result["items"][0]["label"]
        assert "secret-value" not in json.dumps(result)


@pytest.mark.parametrize("extra", [None, "https://api.example.test"])
def test_baseline_browser_reports_auth_policy_before_connection(monkeypatch, extra):
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", lambda **kw: pytest.fail("unexpected Docker"))
    result = check_dast_readiness("https://example.test", profile="baseline", extra_origin=extra, auth={
        "mode": "browser", "login_url": "https://example.test/login",
        "verify_url": "https://example.test/profile", "password": "secret-value",
    })
    assert not result["ready"]
    assert result["items"][0]["key"] == "auth"
    assert "Baseline chỉ hỗ trợ quét công khai" in result["items"][0]["label"]
    assert "secret-value" not in json.dumps(result)


@pytest.mark.parametrize("exc_type", ["configuration", "unknown"])
def test_readiness_does_not_echo_failed_preflight_or_blame_docker(monkeypatch, exc_type):
    from scanning.pipeline import DastUrlValidationError, ScannerError
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", _runtime_ready)
    monkeypatch.setattr("dast.dast_readiness.zap_image_status", _image_ready)
    def failed(*args, **kwargs):
        error = DastUrlValidationError if exc_type == "configuration" else ScannerError
        raise error("secret-value")
    monkeypatch.setattr("dast.dast_readiness.run_dast_preflight", failed)
    result = check_dast_readiness("https://example.test")
    assert result["ready"] is False and "secret-value" not in json.dumps(result)
    assert "Docker" not in result["items"][-1]["label"]
    assert result["items"][-1]["key"] == ("configuration" if exc_type == "configuration" else "target")


@pytest.mark.parametrize("status,extra", [
    (200, {}), (200, {"redirect_to_login": True}), (403, {"host_origin_restricted": True}),
    (302, {"redirect_to_login": False}), (429, {}), (None, {"reachable": False}),
])
def test_anonymous_denial_needs_reliable_control(monkeypatch, status, extra):
    from scanning import pipeline
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda *_: {
        "target": {"reachable": True}, "login": {"reachable": True},
        "auth_check": {"reachable": True, "http_status": status, **extra},
    })
    monkeypatch.setattr(pipeline, "_verify_form_login", lambda *a: pytest.fail("unexpected login"))
    result = pipeline.run_dast_preflight("https://example.test", profile="active", auth={
        "mode": "form", "login_url": "https://example.test/login", "verify_url": "https://example.test/",
    })
    assert result["auth_status"] == "unverified"


@pytest.mark.parametrize("after", [200, 401, 403, 302])
def test_form_session_rejects_expired_or_denied_access_without_logging_body(monkeypatch, after, caplog):
    from scanning import pipeline
    base = "https://example.test"
    auth = {"mode": "form", "login_url": base + "/login", "verify_url": base + "/private",
            "username": "secret-user", "password": "secret-word"}
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda *_: {
        "target": {"reachable": True}, "login": {"reachable": True},
        "auth_check": {"reachable": True, "http_status": 302, "redirect_to_login": True},
    })
    monkeypatch.setattr(pipeline, "_prepare_form_auth_for_zap", lambda *a: None)
    monkeypatch.setattr(pipeline, "_configure_form_plan", lambda *a: None)
    output = "requestor secret-output"
    if after != 200:
        output += f" Difference in response code values for message GET {base}/private Expected : 200 Received : {after}"
    monkeypatch.setattr(pipeline, "preparation_command", lambda *a, **kw: SimpleNamespace(
        returncode=0, stdout=output, stderr="secret-error"))
    result = pipeline.run_dast_preflight(base, profile="active", auth=auth)
    assert (result["auth_status"] == "preflight_verified") == (after == 200)
    assert result["auth_diagnostic"]["http_status"] == after
    assert "secret-" not in json.dumps(result) + caplog.text


def test_public_page_variations_do_not_prove_identity_or_retain_content():
    import sys
    import threading
    from http.server import BaseHTTPRequestHandler, HTTPServer
    from dast.dast_preflight import _PROBE

    pages = [b"<a>Log in</a>", b"<a>Sign out</a>", b"<p>new timestamp</p>", b"Host not allowed"]
    visits = []
    class Page(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            visits.append(self.path)
            self.send_response(403 if len(visits) == len(pages) else 200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Set-Cookie", "sid=secret-session")
            self.end_headers()
            self.wfile.write(pages[len(visits) - 1] + b"secret-content")

    with HTTPServer(("127.0.0.1", 0), Page) as server:
        worker = threading.Thread(target=server.serve_forever, daemon=True)
        worker.start()
        try:
            for i in range(len(pages)):
                result = subprocess.run([sys.executable, "-c", _PROBE],
                    input=json.dumps({"auth_check": f"http://127.0.0.1:{server.server_port}/"}),
                    capture_output=True, text=True, timeout=10, check=True,
                    env={**os.environ, "NO_PROXY": "127.0.0.1"})
                assert "secret-" not in result.stdout + result.stderr
                check = json.loads(result.stdout)["auth_check"]
                assert check["http_status"] == (403 if i == 3 else 200)
                assert check["host_origin_restricted"] is (i == 3)
                assert "body" not in check and "verified" not in check
        finally:
            server.shutdown()
            worker.join(timeout=3)
    assert visits == ["/"] * len(pages)


def _runtime_ready(**_kwargs):
    return {"state": "ready", "label": "Docker sẵn sàng", "message": "ready"}


def _image_ready(*_args, **_kwargs):
    return {"state": "ready", "label": "ZAP image đã sẵn sàng", "message": "ready"}


def test_zap_image_status_reports_missing_without_pulling(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 1, "", "not present")

    monkeypatch.setattr("dast.dast_runtime.subprocess.run", fake_run)
    result = zap_image_status("ghcr.io/zaproxy/zaproxy:2.16.1")
    assert result["state"] == "missing"
    assert calls == [["docker", "image", "inspect", "ghcr.io/zaproxy/zaproxy:2.16.1"]]


def test_readiness_accepts_http_200_target_without_creating_a_scan(monkeypatch):
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", _runtime_ready)
    monkeypatch.setattr("dast.dast_readiness.zap_image_status", _image_ready)
    monkeypatch.setattr("dast.dast_readiness.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": True, "http_status": 200}},
        "auth_status": "not_configured",
    })

    result = check_dast_readiness("http://localhost:3000")
    assert result["ready"] is True
    assert [(item["key"], item["state"]) for item in result["items"]] == [
        ("docker", "passed"), ("image", "passed"), ("target", "passed"), ("auth", "passed"),
    ]


def test_readiness_explains_404_and_dev_host_restriction(monkeypatch):
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", _runtime_ready)
    monkeypatch.setattr("dast.dast_readiness.zap_image_status", _image_ready)
    monkeypatch.setattr("dast.dast_readiness.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": True, "http_status": 404}},
        "auth_status": "not_configured",
    })
    missing_route = check_dast_readiness("http://localhost:3000")
    assert missing_route["ready"] is False
    assert "404" in missing_route["items"][-2]["label"]

    monkeypatch.setattr("dast.dast_readiness.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": True, "http_status": 403, "host_origin_restricted": True}},
        "auth_status": "not_configured",
    })
    blocked_host = check_dast_readiness("http://localhost:3000")
    assert blocked_host["ready"] is False
    assert "host" in blocked_host["items"][-2]["message"].lower()


def test_readiness_requires_verified_login_and_supported_openapi(monkeypatch):
    monkeypatch.setattr("dast.dast_readiness.docker_runtime_status", _runtime_ready)
    monkeypatch.setattr("dast.dast_readiness.zap_image_status", _image_ready)
    monkeypatch.setattr("dast.dast_readiness.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {
            "target": {"reachable": True, "http_status": 200},
            "openapi": {"reachable": True, "http_status": 200, "openapi_json_detected": True},
            "login": {"reachable": True, "http_status": 200},
        },
        "auth_status": "unverified",
        "auth_diagnostic": {"reason": "anonymous_check_not_protected"},
    })
    monkeypatch.setattr("dast.dast_readiness.probe_openapi_spec", lambda *_args, **_kwargs: {
        "status": "unsupported_version", "version": "3.2.0",
    })
    auth = {"mode": "form", "login_url": "http://localhost:3000/login", "verify_url": "http://localhost:3000/me"}
    result = check_dast_readiness("http://localhost:3000", api_definition_url="http://localhost:3000/openapi.json", auth=auth)
    assert result["ready"] is False
    failed = {item["key"]: item["message"] for item in result["items"] if item["state"] == "failed"}
    assert "OpenAPI" in failed["openapi"]
    assert "trả 2xx" in failed["auth"]


def test_zap_failure_summary_is_short_and_categorized():
    assert "Docker chưa sẵn sàng" in summarize_dast_failure("docker daemon is not running")
    assert "không kết nối được target" in summarize_dast_failure("Job spider error accessing URL status code returned : 404")
    assert "đăng nhập" in summarize_dast_failure("Chưa xác minh được đăng nhập").lower()
    assert "OpenAPI" in summarize_dast_failure("unsupported OpenAPI version")
    assert "Automation" in summarize_dast_failure("ZAP did not create a JSON report")


def test_zap_failure_summary_keeps_bounded_root_cause_without_secrets():
    failure = (
        "ZAP did not create a JSON report (exit code 2): "
        "[Fatal Error] :1:1: Content is not allowed in prolog. "
        "Authorization: Bearer eyJhbGci.eyJzdWIi.abc"
    )
    message = summarize_dast_failure(failure)
    assert "Automation" in message
    assert "exit code 2" in message
    assert "Content is not allowed in prolog" in message
    assert "eyJhbGci" not in message
    assert "Bearer" not in message
    assert len(message) < 600


def test_zap_failure_summary_identifies_missing_jwt_runtime_receipt():
    message = summarize_dast_failure(
        "ZAP không lưu đủ bằng chứng kiểm tra phiên API trước và sau lượt quét."
    )
    assert "không xác minh được phiên JWT trong chính lượt quét" in message
    assert "thất bại" in message


def test_zap_failure_summary_does_not_infer_cause_from_generic_recovery_text():
    message = summarize_dast_failure(
        "zap: ZAP không hoàn tất — chạy Kiểm tra sẵn sàng DAST để phân loại Docker, target, đăng nhập hoặc OpenAPI trước khi quét lại."
    )
    assert "Chưa xác minh được đăng nhập" not in message
    assert "OpenAPI không hợp lệ" not in message
    assert "Docker/ZAP không kết nối được target" not in message
