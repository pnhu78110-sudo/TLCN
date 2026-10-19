"""Regression checks for the most important SecPipe security flows."""

import json
import os
import re
import tempfile
import hashlib
import hmac
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

# Set before importing app so tests never touch the developer's app.db.
TEST_DB = Path(tempfile.gettempdir()) / "secpipe_pytest.db"
if TEST_DB.exists():
    TEST_DB.unlink()
os.environ["SECPIPE_DATABASE_URL"] = f"sqlite:///{TEST_DB.as_posix()}"
os.environ["FLASK_SECRET_KEY"] = "test-only-secret-key"

from app import (app, SessionLocal, build_project_report_data, canonical_github_repo_url,
                 normalize_webhook_public_base_url, project_report_markdown, project_report_pdf)  # noqa: E402
from ai_service import (finding_evidence_pack, generate_grounded_finding_analysis,
                        redact_sensitive_text, scanner_guidance, validate_evidence_citations)  # noqa: E402
from diff_logic import apply_diff_to_status, diff_latest_two_runs  # noqa: E402
from models import Base, Finding, Project, ScanRun, Team, User  # noqa: E402
from pipeline import (  # noqa: E402
    _find_dependency_line, _get_api_auth_header, _redact_scan_diagnostic, _write_client_spider_plan,
    _dast_scope_regex, _is_dast_url_in_scope, _prepare_form_auth_for_zap, _write_zap_form_auth_context, _write_zap_scope_context, resolve_code_scan_scope,
    _run_json_command, normalize_dast_target, run_full_scan, run_zap_scan,
)
from security import MemoryRateLimiter  # noqa: E402
from secrets_store import decrypt_secret, encrypt_secret  # noqa: E402


def csrf_from(response):
    match = re.search(r"name='_csrf_token'.*?value=t", response.get_data(as_text=True))
    # The token is inserted by JS; obtain it from the signed test-client session.
    assert match
    return None


def session_csrf(client):
    client.get("/login")
    with client.session_transaction() as flask_session:
        return flask_session["_csrf_token"]


def test_csrf_blocks_missing_token_and_allows_login_form():
    client = app.test_client()
    blocked = client.post("/login", data={"email": "nobody@example.com", "password": "bad"})
    assert blocked.status_code == 400

    token = session_csrf(client)
    allowed = client.post("/login", data={"email": "nobody@example.com", "password": "bad", "_csrf_token": token})
    assert allowed.status_code == 200


def test_viewer_cannot_start_scan_even_with_csrf():
    client = app.test_client()
    client.get("/")  # seeds isolated demo database
    token = session_csrf(client)
    login = client.post("/login", data={"email": "gvhd@school.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302
    denied = client.post("/project/1/scan-now", data={"_csrf_token": token})
    assert denied.status_code == 403


def test_owner_cannot_enable_dast_without_explicit_authorization():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    response = client.post("/project/1/dast", data={"_csrf_token": token, "dast_enabled": "1",
                           "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
                           "dast_profile": "baseline"}, follow_redirects=True)
    assert "Cần xác nhận" in response.get_data(as_text=True)
    assert not SessionLocal().get(Project, 1).dast_authorized


def test_owner_cannot_add_backend_without_explicit_origin_authorization():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    project = db.get(Project, 1)
    project.dast_extra_origin = "http://localhost:5001"
    db.commit()
    db.close()
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    response = client.post("/project/1/dast", data={"_csrf_token": token, "dast_enabled": "1",
        "dast_target_url": "http://localhost:5173", "dast_target_type": "auto", "scan_consent": "1",
        "dast_extra_origin": "http://localhost:5001", "dast_profile": "baseline"}, follow_redirects=True)
    assert "xác nhận quyền kiểm thử origin bổ sung" in response.get_data(as_text=True)
    assert not SessionLocal().get(Project, 1).dast_extra_origin


def test_rate_limiter_window():
    limiter = MemoryRateLimiter()
    assert limiter.allowed("login:test", 2, 60)
    assert limiter.allowed("login:test", 2, 60)
    assert not limiter.allowed("login:test", 2, 60)


def test_dast_localhost_is_rewritten_for_zap_docker():
    assert normalize_dast_target("http://localhost:3000") == "http://host.docker.internal:3000"
    assert normalize_dast_target("https://example.org") == "https://example.org"
    with pytest.raises(Exception):
        normalize_dast_target("not-a-url")


def test_overview_template_compiles_after_dast_update():
    assert app.jinja_env.get_template("overview.html") is not None


def test_overview_renders_new_inventory_and_openapi_evidence():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    code = db.query(ScanRun).filter_by(project_id=1, scan_scope="code").order_by(ScanRun.created_at.desc()).first()
    original = code.code_coverage_json
    code.code_coverage_json = json.dumps({"total": 1, "truncated": False, "excludes": [],
        "counts": {"bandit": {"tool ghi nhận file": 1}},
        "files": [{"path": "routes/orders.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}}],
        "routes": {"items": [{"framework": "NestJS", "method": "GET", "path": "/api/orders", "file": "routes/orders.py", "line": 1, "note": "prefix", "mount_unknown": False}], "notice": "ước lượng", "truncated": False}})
    run = ScanRun(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
        dast_preflight_json=json.dumps({"checks": {"target": {"reachable": True, "http_status": 200}},
            "auth_status": "unverified", "auth_diagnostic": {"verified": False,
                "reason": "authenticated_http_status", "http_status": 401}}),
        dast_discovery_json=json.dumps({"total": 1, "urls": ["http://localhost/api/orders"], "truncated": False,
            "strategy": "automatic", "origins": [], "requests": {"items": [], "total": 0, "truncated": False},
            "openapi_import_attempted": True, "openapi_version": "3.1.0",
            "openapi_job": {"job_finished": True, "reported_url_count": 1}}))
    db.add(run); db.commit()
    try:
        response = client.get("/project/1")
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert "Kiểm kê 1 file" in body
        assert "Đối chiếu 1 ứng viên route" in body
        assert "ZAP báo job đã kết thúc" in body
        assert "Ưu tiên xem" in body
        assert "Critical · ZAP tối đa High" not in body
        assert '<div class="l">Critical</div>' in body
        assert "Chưa xác định" in body
        assert "nhận HTTP 401 thay vì 200" in body
        assert "Chưa thể xác định là đăng nhập thất bại hay phiên không được gửi đúng" in body
    finally:
        db.delete(run)
        code.code_coverage_json = original
        db.commit()


def test_dast_scope_keeps_only_web_and_openapi_targets():
    with pytest.raises(Exception, match="target DAST"):
        run_zap_scan("https://example.org", target_type="graphql")


def test_web_dast_scope_keeps_same_origin_and_rejects_external_links(tmp_path):
    target = "http://host.docker.internal:3000"
    scope_regex = _dast_scope_regex(target)
    assert re.match(scope_regex, "http://host.docker.internal:3000/san-pham")
    assert not re.match(scope_regex, "https://www.facebook.com/login.php")
    assert _is_dast_url_in_scope("http://host.docker.internal:3000/san-pham", target)
    assert not _is_dast_url_in_scope("https://www.facebook.com/login.php", target)
    assert not _is_dast_url_in_scope("http://host.docker.internal:5001/api", target)
    context_path = _write_zap_scope_context(str(tmp_path), target)
    assert scope_regex in Path(context_path).read_text(encoding="utf-8")


def test_form_login_url_uses_docker_host_and_cannot_escape_target_scope():
    target = "http://host.docker.internal:8001"
    auth = {"login_url": "http://localhost:8001/accounts/login/"}
    prepared = _prepare_form_auth_for_zap(target, auth)
    assert prepared["login_url"] == "http://host.docker.internal:8001/accounts/login/"
    assert auth["login_url"] == "http://localhost:8001/accounts/login/"
    with pytest.raises(Exception, match="Login URL Form POST"):
        _prepare_form_auth_for_zap(target, {"login_url": "https://example.org/login"})


def test_form_auth_context_adds_csrf_placeholder_only_when_configured(tmp_path):
    base_auth = {
        "login_url": "http://host.docker.internal:8001/accounts/login/",
        "username": "test@example.org", "password": "not-printed",
        "username_field": "login", "password_field": "password",
    }
    context_path = _write_zap_form_auth_context(
        str(tmp_path), "http://host.docker.internal:8001", base_auth | {"csrf_field": "csrfmiddlewaretoken"},
    )
    rendered = Path(context_path).read_text(encoding="utf-8")
    assert "csrfmiddlewaretoken=sentriai-csrf-placeholder" in rendered
    context_path = _write_zap_form_auth_context(
        str(tmp_path), "http://host.docker.internal:8001", base_auth,
    )
    assert "sentriai-csrf-placeholder" not in Path(context_path).read_text(encoding="utf-8")


def test_api_jwt_auth_reads_nested_token_without_logging_credentials(monkeypatch):
    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"authentication": {"token": "test-jwt-token"}}

    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured["json"] = kwargs["json"]
        return FakeResponse()

    monkeypatch.setattr("pipeline.requests.post", fake_post)
    header_name, header_value = _get_api_auth_header({
        "login_url": "http://localhost:3000/rest/user/login",
        "username": "test@example.org", "password": "not-printed",
        "username_field": "email", "password_field": "password",
        "token_path": "authentication.token",
        "header_name": "Authorization", "header_prefix": "Bearer ",
    })
    assert captured["json"] == {"email": "test@example.org", "password": "not-printed"}
    assert header_name == "Authorization"
    assert header_value == "Bearer test-jwt-token"


def test_api_jwt_auth_reports_rejected_test_account(monkeypatch):
    class RejectedResponse:
        status_code = 401

    monkeypatch.setattr("pipeline.requests.post", lambda *_args, **_kwargs: RejectedResponse())
    with pytest.raises(Exception, match="HTTP 401"):
        _get_api_auth_header({
            "login_url": "http://localhost:3000/rest/user/login",
            "username": "test@example.org", "password": "wrong",
            "username_field": "email", "password_field": "password",
            "token_path": "authentication.token",
            "header_name": "Authorization", "header_prefix": "Bearer ",
        })


def test_scan_diagnostic_redacts_jwt():
    token = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6InRlc3QifQ.signature"
    rendered = _redact_scan_diagnostic(f"Authorization: Bearer {token}")
    assert token not in rendered
    assert "[REDACTED]" in rendered
    assert "[REDACTED_JWT]" in _redact_scan_diagnostic(f"token={token}")


def test_json_scanner_accepts_a_warning_prefix(monkeypatch):
    class Result:
        returncode = 1
        stdout = "WARNING: deprecated option\n{\"results\": [{\"id\": \"B101\"}]}"
        stderr = ""

    monkeypatch.setattr("pipeline.subprocess.run", lambda *args, **kwargs: Result())
    assert _run_json_command(["bandit"], "Bandit", 1)["results"][0]["id"] == "B101"


def test_json_scanner_keeps_a_safe_diagnostic_when_output_is_invalid(monkeypatch):
    class Result:
        returncode = 2
        stdout = "not-json"
        stderr = "SyntaxError: invalid syntax in demo.py"

    monkeypatch.setattr("pipeline.subprocess.run", lambda *args, **kwargs: Result())
    with pytest.raises(Exception, match="SyntaxError"):
        _run_json_command(["bandit"], "Bandit", 1)


def test_ai_context_redacts_jwt_and_private_key():
    value = "token=abc -----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY----- eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.signature"
    rendered = redact_sensitive_text(value)
    assert "PRIVATE KEY" not in rendered
    assert "[REDACTED_JWT]" in rendered


def test_scanner_guidance_is_deterministic_for_dependency_cve():
    class FindingStub:
        tool = "osv-scanner"
        rule_id = "CVE-2024-0001"
        title = "Vulnerable dependency"
        raw_output = ""

    guidance = scanner_guidance(FindingStub())
    assert guidance["source"] == "osv-scanner · CVE-2024-0001"
    assert guidance["reference"] == "https://osv.dev/vulnerability/CVE-2024-0001"
    assert "package" in guidance["triage"].lower()


def test_grounded_ai_evidence_pack_and_citation_validation():
    class FindingStub:
        tool = "bandit"
        severity = "high"
        rule_id = "B105"
        file_path = "app.py"
        line_number = 12
        title = "Possible hardcoded password"
        code_snippet = "password = 'not-a-real-secret'"
        raw_output = ""

    pack = finding_evidence_pack(FindingStub())
    assert [source["id"] for source in pack["sources"]] == ["E1", "E2", "E3"]
    assert validate_evidence_citations("Nhận định dựa trên [E1] và [E2].", pack)["verified"]
    invalid = validate_evidence_citations("Nguồn không tồn tại [E99].", pack)
    assert invalid["verified"] is False
    assert invalid["invalid_ids"] == ["E99"]


def test_sca_ai_evidence_can_include_bounded_official_osv_snapshot(monkeypatch):
    class Response:
        status_code = 200

        def json(self):
            return {"id": "GHSA-demo-1234", "summary": "Official summary", "details": "Official details",
                    "aliases": ["CVE-2026-0001"], "references": [{"url": "https://example.org/advisory"}]}

    class FindingStub:
        tool = "osv-scanner"
        rule_id = "GHSA-demo-1234"
        severity = "high"
        file_path = "package-lock.json"
        line_number = 8
        title = "Demo dependency advisory"
        code_snippet = ""
        raw_output = "{}"

    monkeypatch.setattr("ai_service.requests.get", lambda *args, **kwargs: Response())
    pack = finding_evidence_pack(FindingStub(), include_official_advisory=True)
    assert any(source["label"].startswith("Snapshot advisory") for source in pack["sources"])
    assert any("Official summary" in source["content"] for source in pack["sources"])


def test_grounded_ai_retries_when_first_answer_has_no_citation(monkeypatch):
    class FindingStub:
        tool = "bandit"
        rule_id = "B105"
        severity = "high"
        file_path = "app.py"
        line_number = 12
        title = "Possible hardcoded password"
        code_snippet = "password = 'demo'"
        raw_output = ""

    replies = iter(["Không có citation.", "Nhận định dựa trên [E1] và [E2]."])
    monkeypatch.setattr("ai_service.generate_gemini_text", lambda _prompt: next(replies))
    answer, _pack, check = generate_grounded_finding_analysis(FindingStub())
    assert answer.endswith("[E1] và [E2].")
    assert check["verified"] is True


def test_osv_dependency_location_points_to_package_lock_version(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text('''{
  "packages": {
    "node_modules/form-data": {
      "version": "3.0.1"
    }
  }
}''', encoding="utf-8")
    assert _find_dependency_line(str(lockfile), "form-data", "3.0.1") == 4


def test_code_scan_scope_is_relative_and_bounded_to_cloned_repository(tmp_path):
    (tmp_path / "server").mkdir()
    targets, excludes = resolve_code_scan_scope(str(tmp_path), "server", "node_modules, dist")
    assert targets == [str((tmp_path / "server").resolve())]
    assert excludes == ["node_modules", "dist"]
    with pytest.raises(Exception, match="đường dẫn tương đối"):
        resolve_code_scan_scope(str(tmp_path), "../outside", "")


def test_diff_never_marks_missing_finding_fixed_automatically():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    user = User(name="Test", email="test@example.org", password_hash="x")
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([user, team, project]); session.commit()
    previous = ScanRun(project_id=project.id, trigger="manual", status="completed")
    latest = ScanRun(project_id=project.id, trigger="manual", status="completed")
    session.add_all([previous, latest]); session.commit()
    old = Finding(scan_run_id=previous.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    same = Finding(scan_run_id=previous.id, tool="bandit", severity="low", status="new", title="Same", fingerprint="same")
    same_new = Finding(scan_run_id=latest.id, tool="bandit", severity="low", status="new", title="Same", fingerprint="same")
    new = Finding(scan_run_id=latest.id, tool="semgrep", severity="medium", status="new", title="New", fingerprint="new")
    session.add_all([old, same, same_new, new]); session.commit()
    result = diff_latest_two_runs(session, project.id)
    assert [finding.fingerprint for finding in result["new"]] == ["new"]
    assert [finding.fingerprint for finding in result["fixed"]] == ["old"]
    apply_diff_to_status(session, project.id, user.id)
    assert session.get(Finding, old.id).status == "new"


def test_dast_profiles_are_compared_independently():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    baseline = ScanRun(project_id=project.id, trigger="manual", status="completed",
                       scan_scope="dast", scan_profile="baseline")
    active = ScanRun(project_id=project.id, trigger="manual", status="completed",
                     scan_scope="dast", scan_profile="active")
    session.add_all([baseline, active]); session.commit()
    session.add(Finding(scan_run_id=baseline.id, tool="zap", severity="medium",
                        status="new", title="Only baseline", fingerprint="baseline-only"))
    session.add(Finding(scan_run_id=active.id, tool="zap", severity="medium",
                        status="new", title="Only active", fingerprint="active-only"))
    session.commit()

    active_diff = diff_latest_two_runs(session, project.id, "dast", "active")
    baseline_diff = diff_latest_two_runs(session, project.id, "dast", "baseline")
    assert [finding.fingerprint for finding in active_diff["new"]] == ["active-only"]
    assert [finding.fingerprint for finding in baseline_diff["new"]] == ["baseline-only"]
    assert active_diff["fixed"] == []
    assert baseline_diff["fixed"] == []


def test_combined_report_keeps_each_scan_stream_and_exports_cleanly():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Report team")
    project = Project(team=team, name="Report project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    code = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="code",
                   scan_profile="code", created_at=now)
    baseline = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="dast",
                       scan_profile="baseline", created_at=now + timedelta(seconds=1))
    active = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="dast",
                     scan_profile="active", created_at=now + timedelta(seconds=2))
    session.add_all([code, baseline, active]); session.commit()
    session.add_all([
        Finding(scan_run_id=code.id, tool="semgrep", severity="high", status="new", title="Code issue", fingerprint="report-code"),
        Finding(scan_run_id=baseline.id, tool="zap", severity="medium", status="new", title="Baseline issue", fingerprint="report-baseline"),
        Finding(scan_run_id=active.id, tool="zap", severity="low", status="fixed", title="Active issue", fingerprint="report-active"),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")
    assert data["total_findings"] == 3
    assert len(data["latest_dast_runs"]) == 2
    markdown = project_report_markdown(project, data)
    assert "## 0. Nguồn số liệu" in markdown
    assert f"Code Scan · Run #{code.id}" in markdown
    assert f"DAST Baseline · Run #{baseline.id}" in markdown
    assert f"DAST Active · Run #{active.id}" in markdown
    assert "Lần quét dùng làm số liệu" not in markdown

    pdf = project_report_pdf(project, data)
    assert pdf.startswith(b"%PDF")


def test_partial_scan_never_declares_missing_finding_fixed():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    completed = ScanRun(project_id=project.id, trigger="manual", status="completed", created_at=now)
    partial = ScanRun(project_id=project.id, trigger="manual", status="partial", created_at=now + timedelta(seconds=1))
    session.add_all([completed, partial]); session.commit()
    old = Finding(scan_run_id=completed.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    session.add(old); session.commit()
    result = diff_latest_two_runs(session, project.id)
    assert result["is_partial"] is True
    assert result["fixed"] == []
    apply_diff_to_status(session, project.id)
    assert session.get(Finding, old.id).status == "new"


def test_dast_scan_does_not_clone_repository(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="not-a-repository",
                      dast_enabled=1, dast_authorized=1, dast_target_url="https://example.org", dast_profile="baseline")
    session.add_all([team, project]); session.commit()

    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: pytest.fail("DAST must not clone repo"))
    monkeypatch.setattr("pipeline.run_zap_scan", lambda *_args, **_kwargs: [])
    monkeypatch.setattr("pipeline.run_dast_preflight", lambda *_args, **_kwargs: {"checks": {"target": {"reachable": True}}, "auth_status": "not_configured"})
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "completed"


def test_dast_preflight_failure_is_saved_and_scan_is_not_started(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://example.org/repo",
                      dast_enabled=1, dast_authorized=1, dast_target_url="http://localhost:9999", dast_profile="baseline")
    session.add_all([team, project]); session.commit()
    monkeypatch.setattr("pipeline.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": False}}, "auth_status": "not_configured"})
    monkeypatch.setattr("pipeline.run_zap_scan", lambda *_args, **_kwargs: pytest.fail("unreachable target"))
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "failed"
    assert json.loads(run.dast_preflight_json)["checks"]["target"]["reachable"] is False
    assert "Docker/ZAP" in run.error_message


def test_logout_requires_post():
    client = app.test_client()
    assert client.get("/logout").status_code == 405


def test_project_secret_is_encrypted_at_rest():
    encrypted = encrypt_secret("github_pat_test_only")
    assert encrypted.startswith("fernet:v1:")
    assert "github_pat_test_only" not in encrypted
    assert decrypt_secret(encrypted) == "github_pat_test_only"


def test_webhook_url_and_repo_normalization_are_safe():
    assert normalize_webhook_public_base_url("https://demo.trycloudflare.com/") == "https://demo.trycloudflare.com"
    with pytest.raises(ValueError, match="HTTPS"):
        normalize_webhook_public_base_url("http://localhost:5000")
    assert canonical_github_repo_url("git@github.com:Owner/Demo.git") == "github.com/owner/demo"
    assert canonical_github_repo_url("https://github.com/owner/demo.git") == "github.com/owner/demo"


def test_github_webhook_queues_only_signed_default_branch_push(monkeypatch):
    session = SessionLocal()
    team = Team(name="Webhook team")
    project = Project(team=team, name="Webhook project",
                      repo_url="https://github.com/example/demo.git",
                      webhook_enabled=1, webhook_secret="webhook-test-secret")
    session.add_all([team, project])
    session.commit()
    project_id = project.id
    SessionLocal.remove()
    queued = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: queued.append((pid, run_id)))

    payload = {"after": "a" * 40, "ref": "refs/heads/main", "repository": {
        "clone_url": "https://github.com/example/demo.git", "default_branch": "main"}}
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    client = app.test_client()
    response = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push", "X-GitHub-Delivery": "delivery-1"})
    assert response.status_code == 202
    assert queued and queued[0][0] == project_id

    payload["ref"] = "refs/heads/feature"
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    ignored = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push"})
    assert ignored.status_code == 202
    assert len(queued) == 1


def test_dast_test_account_uses_same_encrypted_secret_store():
    encrypted_username = encrypt_secret("dast-test@example.org")
    encrypted_password = encrypt_secret("test-password-only")
    assert encrypted_username.startswith("fernet:v1:")
    assert encrypted_password.startswith("fernet:v1:")
    assert "dast-test@example.org" not in encrypted_username
    assert "test-password-only" not in encrypted_password
    assert decrypt_secret(encrypted_username) == "dast-test@example.org"
    assert decrypt_secret(encrypted_password) == "test-password-only"


def test_client_spider_plan_is_bounded_and_generates_json_report(tmp_path):
    plan_path = _write_client_spider_plan(str(tmp_path), "https://example.org", 2, 4)
    plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    jobs = {job["type"]: job for job in plan["jobs"]}
    assert jobs["spiderClient"]["parameters"]["maxDuration"] == 2
    assert jobs["activeScan"]["parameters"]["maxScanDurationInMins"] == 4
    assert jobs["report"]["parameters"]["reportFile"] == "report.json"
    assert plan["env"]["contexts"][0]["includePaths"] == [_dast_scope_regex("https://example.org")]
