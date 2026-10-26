"""Regression checks for the most important SecPipe security flows."""

import json
import os
import re
import tempfile
import hashlib
import hmac
import sys
import time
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
# Demo fixtures are opt-in in the application; tests that exercise the UI
# explicitly request them in their isolated database.
os.environ["SECPIPE_SEED_DEMO"] = "1"

from app import (app, SessionLocal, assign_project_scan_numbers, build_project_report_data, canonical_github_repo_url,
                 normalize_webhook_public_base_url, project_report_markdown, project_report_pdf,
                 _reject_transient_dast_auth_url, _ai_dast_context)  # noqa: E402
from ai_service import chat_prompt  # noqa: E402
from ai_service import (finding_evidence_pack, generate_grounded_finding_analysis,
                        redact_sensitive_text, scanner_guidance, validate_evidence_citations)  # noqa: E402
from diff_logic import apply_diff_to_status, diff_latest_two_runs  # noqa: E402
from models import Base, DastEndpointInventory, Finding, Project, ScanRun, Team, User  # noqa: E402
from pipeline import (  # noqa: E402
    _find_dependency_line, _get_api_auth_header, _redact_scan_diagnostic, _write_client_spider_plan, ScanStopped,
    _scan_stop_check, _run_interruptible,
    _dast_scope_regex, _is_dast_url_in_scope, _prepare_form_auth_for_zap, _write_zap_form_auth_context, _write_zap_scope_context, resolve_code_scan_scope,
    _run_json_command, _not_applicable, normalize_dast_target, run_full_scan, run_zap_scan, ScannerError,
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


def test_dast_inventory_page_shows_only_the_current_project_repository_generation():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302

    db = SessionLocal()
    project = db.get(Project, 1)
    current = DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation,
        origin_scope="target", target_key="http://scan.test", method="GET", path="/safe-current",
        source_dast=1, observed_by_zap=1, seed_eligible=1,
    )
    stale = DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation + 1,
        origin_scope="target", target_key="http://scan.test", method="GET", path="/other-repository",
        source_dast=1, observed_by_zap=1, seed_eligible=1,
    )
    db.add_all([current, stale]); db.commit()
    try:
        response = client.get("/project/1/dast-inventory")
        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert "Endpoint inventory" in body
        assert "/safe-current" in body
        assert "/other-repository" not in body
        assert "ZAP request" in body
        assert "Đã ZAP quan sát" in body
        assert "Tất cả độ phủ" in body
    finally:
        db.delete(current); db.delete(stale); db.commit(); db.close()


def test_project_assistant_uses_public_repo_guide_only_for_setup_question(monkeypatch):
    # Login rate limiting is covered separately. Keep this integration check
    # independent from the shared in-memory limiter used by earlier UI tests.
    monkeypatch.setattr("app.rate_limiter", MemoryRateLimiter())
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]

    monkeypatch.setattr("app.cached_repository_setup_context", lambda _url: "REPO GUIDE: npm run dev")
    page = client.get("/project/1/assistant")
    assert page.status_code == 200
    assert "Hướng dẫn clone &amp; chạy repo" in page.get_data(as_text=True)

    def fake_model(prompt):
        assert "REPO GUIDE: npm run dev" in prompt
        assert "YÊU CẦU HỆ THỐNG KHI HỎI VỀ CLONE/CHẠY REPOSITORY" in prompt
        return "Hướng dẫn dựa trên metadata GitHub."

    monkeypatch.setattr("app.generate_gemini_text", fake_model)
    response = client.post(
        "/project/1/assistant/chat",
        json={"message": "Hãy hướng dẫn clone và chạy repository này"},
        headers={"X-CSRF-Token": token},
    )
    assert response.status_code == 200
    assert response.get_json()["answer"] == "Hướng dẫn dựa trên metadata GitHub."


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


def test_owner_can_save_oauth2_password_dast_configuration():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    response = client.post("/project/1/dast", data={
        "_csrf_token": token, "dast_enabled": "1", "scan_consent": "1",
        "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
        "dast_profile": "active", "active_scan_consent": "1", "dast_scan_preset": "demo",
        "dast_auth_enabled": "1", "dast_auth_mode": "oauth2_password",
        "dast_auth_login_url": "http://localhost:8000/auth/login",
        "dast_auth_verify_url": "http://localhost:8000/auth/me",
        "dast_auth_username": "demo-user", "dast_auth_password": "demo-password",
        "dast_auth_username_field": "username", "dast_auth_password_field": "password",
        "dast_auth_token_path": "access_token", "dast_auth_header_name": "Authorization",
        "dast_auth_header_prefix": "Bearer ",
    }, follow_redirects=True)
    assert response.status_code == 200
    project = SessionLocal().get(Project, 1)
    assert project.dast_auth_mode == "oauth2_password"
    assert project.dast_auth_token_path == "access_token"
    assert decrypt_secret(project.dast_auth_password_enc) == "demo-password"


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


def test_dast_rejects_nextjs_rsc_request_as_a_durable_auth_url():
    with pytest.raises(ScannerError, match="nội bộ Next.js"):
        _reject_transient_dast_auth_url("http://localhost:3000/login?_rsc=volatile", "Login URL")
    _reject_transient_dast_auth_url("http://localhost:3000/login?callbackUrl=%2Fapp", "Login URL")


def test_project_ai_receives_only_non_secret_dast_context():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="AI DAST"), name="tenant", repo_url="unused",
                      dast_enabled=1, dast_profile="active", dast_scan_preset="fast",
                      dast_auth_enabled=1, dast_auth_mode="browser",
                      dast_target_url="http://localhost:3000",
                      dast_auth_username_enc="person@example.test",
                      dast_auth_password_enc="never-share-this")
    session.add(project); session.commit()
    code_run = ScanRun(project_id=project.id, scan_scope="code", status="completed",
                       code_coverage_json=json.dumps({"routes": {"items": [
                           {"method": "GET", "path": "/login", "file": "src/app/login/page.tsx"},
                           {"method": "GET", "path": "/app", "file": "src/app/app/page.tsx"},
                       ]}}))
    session.add(code_run); session.commit()

    context = _ai_dast_context(session, project)
    assert "/login" in context and "/app" in context
    assert "person@example.test" not in context and "never-share-this" not in context
    prompt = chat_prompt(project, "", [], "Hướng dẫn DAST", context)
    assert "/login" in prompt and "Không cung cấp hoặc suy luận credential/token" in prompt


def test_scan_display_number_starts_at_one_for_each_project():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    first = Project(team=team, name="First", repo_url="https://github.com/example/first")
    second = Project(team=team, name="Second", repo_url="https://github.com/example/second")
    session.add_all([team, first, second]); session.commit()
    session.add_all([
        ScanRun(project_id=first.id, trigger="manual", created_at=datetime(2026, 1, 1, tzinfo=timezone.utc)),
        ScanRun(project_id=second.id, trigger="manual", created_at=datetime(2026, 1, 2, tzinfo=timezone.utc)),
        ScanRun(project_id=first.id, trigger="manual", created_at=datetime(2026, 1, 3, tzinfo=timezone.utc)),
    ])
    session.commit()
    first_runs = session.query(ScanRun).filter_by(project_id=first.id).order_by(ScanRun.created_at).all()
    second_run = session.query(ScanRun).filter_by(project_id=second.id).one()
    assign_project_scan_numbers(session, first.id)
    assign_project_scan_numbers(session, second.id)
    assert [run.display_number for run in first_runs] == [1, 2]
    assert second_run.display_number == 1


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
    # Route priority is only permitted for a Semgrep finding whose persisted
    # scanner payload can be verified.
    next(finding for finding in code.findings if finding.tool == "semgrep").raw_output = json.dumps({"extra": {"severity": "CRITICAL"}})
    code.code_coverage_json = json.dumps({"total": 3, "truncated": False, "excludes": [],
        "counts": {"bandit": {"tool ghi nhận file": 1}},
        "files": [{"path": "routes/orders.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "lỗi phân tích/đọc", "osv-scanner": "chưa xác định"}},
                  {"path": "package-lock.json", "status": {"bandit": "ngoài phạm vi SAST đã chọn", "semgrep": "tool bỏ qua: ignored", "osv-scanner": "nguồn có finding được OSV ghi nhận"}},
                  {"path": "broken.py", "status": {"bandit": "lỗi phân tích/đọc", "semgrep": "chưa xác định (thiếu dữ liệu tool)", "osv-scanner": "chưa xác định"}, "error_details": {"bandit": ["syntax error <parser>"]}}],
        "routes": {"items": [
            {"framework": "NestJS", "method": "GET", "path": "/api/orders", "file": "routes/orders.py", "line": 1, "note": "prefix", "mount_unknown": False},
            {"framework": "NestJS", "method": "GET", "path": "/api/units", "file": "routes/units.py", "line": 2, "note": "prefix", "mount_unknown": False},
            {"framework": "NestJS", "method": "GET", "path": "/api/orders/:id", "file": "routes/orders.py", "line": 3, "note": "route động", "mount_unknown": False}], "notice": "ước lượng", "truncated": True}})
    run = ScanRun(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
        dast_preflight_json=json.dumps({"checks": {"target": {"reachable": True, "http_status": 200}},
            "auth_status": "unverified", "auth_diagnostic": {"verified": False,
                "reason": "authenticated_http_status", "http_status": 401}}),
        dast_discovery_json=json.dumps({"total": 1, "urls": ["http://localhost/api/orders"], "truncated": False,
            "strategy": "automatic", "origins": [], "requests": {"items": [{"method": "GET", "url": "http://localhost/api/units"}], "total": 1, "truncated": False},
            "openapi_import_attempted": True, "openapi_version": "3.1.0",
            "openapi_job": {"job_finished": True, "reported_url_count": 1}}))
    db.add(run); db.commit()
    try:
        response = client.get("/project/1")
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert "Xem chi tiết lượt quét" in body
        assert "ZAP báo job đã kết thúc" not in body
        assert "Critical · ZAP tối đa High" not in body
        assert '<div class="l">Critical</div>' in body
        assert "Chưa xác định" in body
        body = client.get(f"/project/1?scan_detail={run.id}").get_data(as_text=True)
        assert "Đối chiếu 3 ứng viên route" in body
        assert body.count('data-table-state="missing"') == 1
        assert body.count('data-table-state="seen"') == 1
        assert body.count('data-table-state="uncertain"') == 1
        assert "Danh sách route từ code bị giới hạn" in body
        assert "không xét origin" in body
        assert "data-table-filter" in body
        assert "ZAP báo job đã kết thúc" in body
        assert "Ưu tiên xem" in body
        assert "nhận HTTP 401 thay vì 200" in body
        assert "Chưa thể xác định là đăng nhập thất bại hay phiên không được gửi đúng" in body
        code_body = client.get(f"/project/1?scan_detail={code.id}").get_data(as_text=True)
        assert "Kiểm kê 3 file" in code_body
        assert 'data-inventory-tool="bandit"' in code_body
        assert 'data-inventory-tool="semgrep"' in code_body
        assert 'data-inventory-tool="osv-scanner"' in code_body
        assert 'data-inventory-bandit="recorded"' in code_body
        assert 'data-inventory-semgrep="unknown"' in code_body
        assert 'data-inventory-osv-scanner="unknown"' in code_body
        assert 'data-inventory-bandit="not_scanned" data-inventory-semgrep="not_scanned" data-inventory-osv-scanner="recorded"' in code_body
        assert 'data-inventory-bandit="error" data-inventory-semgrep="unknown"' in code_body
        assert "Tool bỏ qua / ngoài phạm vi" in code_body
        assert "Chi tiết từ bandit:" in code_body
        assert "syntax error &lt;parser&gt;" in code_body
        assert "Không có chi tiết lỗi được lưu cho lượt quét này." in code_body
        assert "Lượt quét này chưa lưu thống kê file loại trừ" in code_body
        assert "Lượt cũ chưa đếm trước khi quét" in code_body

        db = SessionLocal()
        code = db.get(ScanRun, code.id)
        code.code_coverage_json = json.dumps({"total": 3, "truncated": False, "excludes": ["node_modules"],
            "counts": {}, "initial_repository": {"total": 4, "incomplete": False, "walk_error_count": 0},
            "sast_scope_summary": {"default_excluded": 1, "outside_scope": 1,
                "eligible": 1, "walk_incomplete": False, "walk_error_count": 0,
                "default_excluded_dirs": ["node_modules"]},
            "files": [
                {"path": "src/app.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}, "sast_scope_group": "eligible"},
                {"path": "node_modules/dep.py", "status": {"bandit": "chưa xác định", "semgrep": "chưa xác định", "osv-scanner": "nguồn có finding được OSV ghi nhận"}, "sast_scope_group": "default_excluded", "sast_excluded_dir": "node_modules"},
                {"path": "other.py", "status": {"bandit": "ngoài phạm vi SAST đã chọn", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}, "sast_scope_group": "outside_scope"}]})
        db.commit()
        code_body = client.get(f"/project/1?scan_detail={code.id}").get_data(as_text=True)
        assert "Tổng quan file trong repository" in code_body
        assert "TỔNG FILE REPO BAN ĐẦU" in code_body
        assert "<strong>4</strong>" in code_body
        assert "Số ban đầu và số sau quét được đếm ở hai thời điểm" in code_body
        assert "OSV có phạm vi riêng" in code_body
        unresolved = code_body.split('data-inventory-mode="unrecorded"', 1)[1].split('PHẠM VI SAST', 1)[0]
        assert "src/app.py" in unresolved
        assert "node_modules/dep.py" not in unresolved and "other.py" not in unresolved
        excluded = code_body.split('PHẠM VI SAST', 1)[1]
        assert "node_modules/dep.py" in excluded and "other.py" in excluded
        assert "Trùng thư mục loại trừ: node_modules" in excluded
    finally:
        db = SessionLocal()
        code = db.get(ScanRun, code.id)
        run = db.get(ScanRun, run.id)
        db.delete(run)
        code.code_coverage_json = original
        db.commit()


def test_overview_compares_completed_dast_and_separates_information():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    common = dict(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
                  dast_scan_preset="fast", dast_target_type="auto", dast_target_snapshot="https://repro.example")
    before = ScanRun(**common, created_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    after = ScanRun(**common, created_at=datetime.now(timezone.utc), dast_discovery_json=json.dumps({
        "total": 0, "urls": [], "truncated": False,
        "scan_metadata": {"zap_version": "2.16.1", "image": "zap:stable", "profile": "active",
                          "preset": "fast", "target_type": "auto", "auth_mode": "none",
                          "spider_budget_minutes": 1, "active_budget_minutes": 2,
                          "automation_jobs": ["activeScan"], "active_settings": None}}))
    before.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                               raw_output=json.dumps({"alert": {"riskcode": "2"}}))]
    after.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                              raw_output=json.dumps({"alert": {"riskcode": "2"}})),
                      Finding(tool="zap", severity="informational", status="new", title="Info alert", fingerprint="info",
                              raw_output=json.dumps({"alert": {"riskcode": "0"}}))]
    db.add_all([before, after]); db.commit()
    try:
        body = client.get("/project/1").get_data(as_text=True)
        assert "1 cảnh báo bảo mật · 1 thông tin" in body
        assert "Thông tin đối chiếu cấu hình ZAP" not in body
        body = client.get(f"/project/1?scan_detail={after.id}").get_data(as_text=True)
        assert f"So finding với lượt #{before.id}: 1 trùng · +1 / -0" in body
        assert "<td>Info alert</td><td>informational</td>" in body
        assert "Phiên bản ZAP từ báo cáo: 2.16.1" in body
        assert "không có nghĩa là đã sửa" in body
        assert "Chưa lưu mức hoàn thành theo từng rule/request" in body
        finding_body = client.get(f"/project/1/findings?scope=dast&run_id={after.id}").get_data(as_text=True)
        assert "CĂN CỨ MỨC ĐỘ" in finding_body
        assert "Dựa trên riskcode của ZAP" in finding_body
    finally:
        db.delete(after); db.delete(before); db.commit(); db.close()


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


def test_oauth2_password_auth_uses_standard_form_grant(monkeypatch):
    class FakeResponse:
        status_code = 200

        def raise_for_status(self):
            return None

        def json(self):
            return {"access_token": "test-oauth-token", "token_type": "bearer"}

    captured = {}

    def fake_post(url, **kwargs):
        captured["url"] = url
        captured.update(kwargs)
        return FakeResponse()

    monkeypatch.setattr("pipeline.requests.post", fake_post)
    header_name, header_value = _get_api_auth_header({
        "mode": "oauth2_password", "login_url": "http://localhost:8000/auth/login",
        "username": "demo", "password": "not-printed",
        "username_field": "username", "password_field": "password",
        "token_path": "access_token", "header_name": "Authorization", "header_prefix": "Bearer ",
    })
    assert captured["data"] == {"grant_type": "password", "username": "demo", "password": "not-printed"}
    assert "json" not in captured
    assert captured["headers"] == {"Accept": "application/json"}
    assert header_name == "Authorization"
    assert header_value == "Bearer test-oauth-token"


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
        Finding(scan_run_id=code.id, tool="semgrep", severity="high", status="new", title="Code issue", fingerprint="report-code",
                raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=baseline.id, tool="zap", severity="medium", status="new", title="Baseline issue", fingerprint="report-baseline",
                raw_output=json.dumps({"alert": {"riskcode": "2"}})),
        Finding(scan_run_id=active.id, tool="zap", severity="low", status="fixed", title="Active issue", fingerprint="report-active",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=code.id, tool="semgrep", severity="critical", status="new", title="Legacy row without raw output", fingerprint="report-legacy"),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")
    assert data["total_findings"] == 3
    assert data["unverified_finding_count"] == 1
    assert len(data["latest_dast_runs"]) == 2
    markdown = project_report_markdown(project, data)
    assert "## 0. Nguồn số liệu" in markdown
    assert "Code Scan · Lượt #1" in markdown
    assert "DAST Baseline · Lượt #2" in markdown
    assert "DAST Active · Lượt #3" in markdown
    assert "Lần quét dùng làm số liệu" not in markdown
    assert "Đã loại 1 bản ghi thiếu raw output scanner" in markdown

    pdf = project_report_pdf(project, data)
    assert pdf.startswith(b"%PDF")


@pytest.mark.parametrize("incomplete_status", ["partial", "stopped"])
def test_partial_scan_never_declares_missing_finding_fixed(incomplete_status):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    completed = ScanRun(project_id=project.id, trigger="manual", status="completed", created_at=now)
    partial = ScanRun(project_id=project.id, trigger="manual", status=incomplete_status, created_at=now + timedelta(seconds=1))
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


def test_code_scan_counts_initial_repository_before_scanners(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    (tmp_path / "source.py").write_text("pass", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dependency.js").write_text("", encoding="utf-8")
    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("pipeline.cleanup_repo", lambda *_args: None)
    def scan_then_create_file(*_args):
        (tmp_path / "created-during-scan.py").write_text("pass", encoding="utf-8")
        return []
    monkeypatch.setattr("pipeline.run_bandit", scan_then_create_file)
    monkeypatch.setattr("pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("pipeline.run_osv_scanner", lambda *_args: [])
    run = run_full_scan(session, project, scan_scope="code")
    coverage = json.loads(run.code_coverage_json)
    assert run.status == "completed"
    assert coverage["initial_repository"]["total"] == 2
    assert coverage["total"] == 3


def test_non_applicable_code_tool_does_not_make_scan_partial(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="PHP project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "index.php").write_text("<?php echo 'hello';", encoding="utf-8")
    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("pipeline.run_bandit", lambda *_args: _not_applicable("Bandit chỉ phân tích mã Python."))
    monkeypatch.setattr("pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("pipeline.run_osv_scanner", lambda *_args: _not_applicable("Không có manifest dependency."))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "completed"
    by_tool = {tool.tool: tool for tool in run.tool_runs}
    assert by_tool["bandit"].status == "not_applicable"
    assert by_tool["osv-scanner"].status == "not_applicable"
    assert "Python" in by_tool["bandit"].error_message


def test_stopped_code_scan_keeps_completed_tool_findings(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    def stop_during_semgrep(*_args):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "stopping"})
        session.commit()
        raise ScanStopped()
    monkeypatch.setattr("pipeline.run_semgrep", stop_during_semgrep)
    monkeypatch.setattr("pipeline.run_osv_scanner", lambda *_args: pytest.fail("OSV must not start after stop"))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "stopped" and len(run.findings) == 1
    assert [(item.tool, item.status) for item in run.tool_runs] == [("bandit", "completed"), ("semgrep", "stopped")]
    assert diff_latest_two_runs(session, project.id)["is_partial"]
    assert not diff_latest_two_runs(session, project.id)["fixed"]


def test_cancelled_code_scan_discards_findings_and_is_not_used_for_diff(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    old_run = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="code", scan_profile="code")
    session.add(old_run); session.commit()
    old = Finding(scan_run_id=old_run.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    session.add(old); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    def cancel_during_semgrep(*_args):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "cancelling"})
        session.commit()
        raise ScanStopped()
    monkeypatch.setattr("pipeline.run_semgrep", cancel_during_semgrep)
    monkeypatch.setattr("pipeline.run_osv_scanner", lambda *_args: pytest.fail("OSV must not start after cancel"))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "cancelled"
    assert session.query(Finding).filter_by(scan_run_id=run.id).count() == 0
    assert run.code_coverage_json is None
    assert all(tool.finding_count == 0 for tool in run.tool_runs)
    assert diff_latest_two_runs(session, project.id)["fixed"] == []
    apply_diff_to_status(session, project.id)
    assert session.get(Finding, old.id).status == "new"


def test_cancel_during_finding_save_does_not_publish_results(monkeypatch, tmp_path):
    import pipeline
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    monkeypatch.setattr("pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("pipeline.run_osv_scanner", lambda *_args: [])
    original_fingerprint = pipeline._finding_fingerprint
    def cancel_while_saving(item):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "cancelling"})
        session.commit()
        return original_fingerprint(item)
    monkeypatch.setattr("pipeline._finding_fingerprint", cancel_while_saving)
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "cancelled"
    assert session.query(Finding).filter_by(scan_run_id=run.id).count() == 0
    assert run.code_coverage_json is None


@pytest.mark.parametrize("inactive_status", ["stopped", "cancelled"])
def test_worker_never_starts_a_stopped_queued_job(monkeypatch, inactive_status):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    run = ScanRun(project_id=project.id, scan_scope="code", status=inactive_status, trigger="manual")
    session.add(run); session.commit()
    monkeypatch.setattr("pipeline.clone_repo", lambda *_args, **_kwargs: pytest.fail("stopped job must not clone"))
    assert run_full_scan(session, project, scan_scope="code", scan_run=run).status == inactive_status


def test_stop_interrupts_owned_scanner_process():
    started = time.monotonic()
    token = _scan_stop_check.set(lambda: time.monotonic() - started > 0.2)
    try:
        with pytest.raises(ScanStopped):
            _run_interruptible([sys.executable, "-c", "import time; time.sleep(30)"], timeout=10)
        assert time.monotonic() - started < 10
    finally:
        _scan_stop_check.reset(token)


def test_stop_also_terminates_scanner_child_process(tmp_path):
    ready = tmp_path / "ready.txt"
    survivor = tmp_path / "survivor.txt"
    child_code = ("import pathlib,time; pathlib.Path(%r).write_text('ready'); "
                  "time.sleep(3); pathlib.Path(%r).write_text('still running')") % (str(ready), str(survivor))
    parent_code = ("import subprocess,sys,time; subprocess.Popen([sys.executable,'-c',%r]); "
                   "time.sleep(30)") % child_code
    token = _scan_stop_check.set(ready.exists)
    try:
        with pytest.raises(ScanStopped):
            _run_interruptible([sys.executable, "-c", parent_code], timeout=10)
        time.sleep(3.5)
        assert not survivor.exists()
    finally:
        _scan_stop_check.reset(token)


def test_scan_stop_requires_editor_and_keeps_delete_separate():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    queued = ScanRun(project_id=1, trigger="manual", status="queued", scan_scope="code", scan_profile="code")
    running = ScanRun(project_id=1, trigger="manual", status="running", scan_scope="code", scan_profile="code")
    db.add_all([queued, running]); db.commit()
    queued_id, running_id = queued.id, running.id
    with client.session_transaction() as session_data:
        token = session_data["_csrf_token"]
    try:
        response = client.post(f"/project/1/scan-runs/{queued_id}/stop", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, queued_id).status == "stopped"
        response = client.post(f"/project/1/scan-runs/{running_id}/stop", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "stopping"
        response = client.post(f"/project/1/scan-runs/{running_id}/delete", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "stopping"
        response = client.get(f"/project/1/findings?run_id={queued_id}")
        assert response.status_code == 200
        response = client.post(f"/project/1/scan-runs/{queued_id}/delete", data={"_csrf_token": token})
        assert response.status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, queued_id) is None
    finally:
        db = SessionLocal()
        for scan_id in (queued_id, running_id):
            scan = db.get(ScanRun, scan_id)
            if scan: db.delete(scan)
        db.commit()


def test_viewer_cannot_stop_scan_even_with_csrf():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "gvhd@school.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as session_data:
        token = session_data["_csrf_token"]
    response = client.post("/project/1/scan-runs/1/stop", data={"_csrf_token": token})
    assert response.status_code == 403
    response = client.post("/project/1/scan-runs/1/cancel", data={"_csrf_token": token})
    assert response.status_code == 403


def test_cancel_queued_or_running_keeps_history_and_prevents_delete_while_stopping():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    queued = ScanRun(project_id=1, trigger="manual", status="queued", scan_scope="code", scan_profile="code")
    running = ScanRun(project_id=1, trigger="manual", status="running", scan_scope="code", scan_profile="code")
    db.add_all([queued, running]); db.commit()
    queued_id, running_id = queued.id, running.id
    with client.session_transaction() as session_data:
        token = session_data["_csrf_token"]
    try:
        assert client.post(f"/project/1/scan-runs/{queued_id}/cancel", data={"_csrf_token": token}).status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, queued_id).status == "cancelled"
        assert client.post(f"/project/1/scan-runs/{running_id}/cancel", data={"_csrf_token": token}).status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "cancelling"
        assert client.post(f"/project/1/scan-runs/{running_id}/delete", data={"_csrf_token": token}).status_code == 302
        db = SessionLocal()
        assert db.get(ScanRun, running_id).status == "cancelling"
        assert client.get("/project/1").status_code == 200
    finally:
        db = SessionLocal()
        for scan_id in (queued_id, running_id):
            scan = db.get(ScanRun, scan_id)
            if scan: db.delete(scan)
        db.commit()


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
