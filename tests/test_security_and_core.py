"""Regression tests for SentriAI core behavior."""

from security_core_support import (
    AIChatMessage,
    AIUsageEvent,
    AuditLog,
    Base,
    DastEndpointInventory,
    Finding,
    Notification,
    Path,
    Project,
    ScanRun,
    ScannerError,
    SessionLocal,
    SimpleNamespace,
    Team,
    TeamMember,
    User,
    _configure_form_plan,
    _dast_form_matches_saved,
    _dast_origin_aggregation,
    _dast_scope_regex,
    _get_api_auth_header,
    _is_dast_url_in_scope,
    _prepare_form_auth_for_zap,
    _reject_transient_dast_auth_url,
    _write_zap_form_auth_context,
    _write_zap_scope_context,
    app,
    create_engine,
    decrypt_secret,
    encrypt_secret,
    engine,
    hash_password,
    json,
    normalize_dast_target,
    parse_dast_form_extra_fields,
    pytest,
    rate_limiter,
    re,
    run_full_scan,
    run_zap_scan,
    session_csrf,
    sessionmaker,
    text,
    time,
    validate_dast_target,
)



def setup_module():
    from app import seed_demo_data

    session = SessionLocal()
    try:
        seed_demo_data(session)
        project = session.get(Project, 1)
        assert project is not None
        project.repo_url = "https://github.com/example/vuln-test-repo"
        session.commit()
    finally:
        SessionLocal.remove()


def test_sqlite_runtime_enforces_foreign_keys():
    if engine.dialect.name != "sqlite":
        pytest.skip("Foreign-key PRAGMA applies only to SQLite")
    with engine.connect() as connection:
        assert connection.execute(text("PRAGMA foreign_keys")).scalar_one() == 1


def test_extracted_route_modules_keep_public_endpoint_names():
    endpoints = {rule.endpoint for rule in app.url_map.iter_rules()}
    expected = {
        "overview", "dast_inventory", "findings_list", "finding_detail", "finding_evidence_receipt",
        "index", "empty_workspace", "login", "register", "verify_email", "resend_verification_email",
        "forgot_password", "reset_password", "resend_password_reset_otp", "logout",
        "team_detail", "add_team_member", "update_team_member_role",
        "transfer_team_owner", "remove_team_member", "create_project", "project_settings", "delete_project",
        "project_reports", "export_project_report_markdown", "export_project_report_pdf", "export_project_report_docx",
        "github_webhook", "scan_now", "scan_confirmed_push_change", "scan_dast_now", "check_project_dast_readiness",
        "configure_dast",
        "stop_scan_run", "cancel_scan_run", "delete_scan_run", "delete_scan_history",
        "assign_finding", "accept_finding_assignment", "decline_finding_assignment",
        "request_finding_reassignment", "submit_finding_verification",
        "project_notifications", "read_all_notifications", "read_notification",
        "add_finding_comment", "rate_ai_explanation", "update_status",
        "generate_finding_remediation", "generate_finding_explanation", "ask_ai_about_finding",
        "assistant_chat", "assistant_chat_history", "assistant_chat_message",
    }
    assert expected <= endpoints


def test_templates_only_reference_registered_literal_endpoints():
    """A route extraction must not leave a stale ``url_for`` in a template."""
    endpoint_names = {rule.endpoint for rule in app.url_map.iter_rules()}
    references = {}
    pattern = re.compile(r'''url_for\(\s*["']([A-Za-z_][A-Za-z0-9_]*)["']''')
    for template_path in (Path(__file__).resolve().parents[1] / "templates").glob("*.html"):
        names = sorted(set(pattern.findall(template_path.read_text(encoding="utf-8"))))
        if names:
            references[template_path.name] = names
    missing = {
        template: sorted(name for name in names if name not in endpoint_names)
        for template, names in references.items()
    }
    missing = {template: names for template, names in missing.items() if names}
    assert not missing, f"Template references missing endpoints: {missing}"


def test_owner_can_delete_an_inactive_project_with_its_project_data():
    """The destructive action must not leave direct project foreign keys behind."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Delete Project Owner", email="delete.project.owner@example.test",
        password_hash=hash_password("Delete-project-123!"), is_email_verified=1,
    )
    team = Team(name="Delete Project Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Remove Me", repo_url="https://example.test/remove-me")
    db.add(project)
    db.flush()
    run = ScanRun(
        project_id=project.id, repository_generation=project.repository_generation,
        scan_scope="code", status="completed",
    )
    db.add(run)
    db.flush()
    finding = Finding(
        scan_run_id=run.id, tool="semgrep", severity="medium", title="Delete project finding",
        fingerprint="delete-project-finding", raw_output=json.dumps({"severity": "WARNING"}),
    )
    db.add(finding)
    db.flush()
    db.add_all([
        DastEndpointInventory(project_id=project.id, repository_generation=1, path="/health"),
        Notification(user_id=owner.id, project_id=project.id, finding_id=finding.id, message="Delete me"),
        AIChatMessage(project_id=project.id, user_id=owner.id, role="user", content="Delete me"),
        AIUsageEvent(project_id=project.id, user_id=owner.id, action="assistant_chat"),
        AuditLog(team_id=team.id, project_id=project.id, actor_user_id=owner.id, action="project.created"),
    ])
    db.commit()
    project_id = project.id
    team_id = team.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "delete.project.owner@example.test",
        "password": "Delete-project-123!",
        "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(
        f"/project/{project_id}/delete", data={"_csrf_token": token}, follow_redirects=False,
    )
    assert response.status_code == 302
    db = SessionLocal()
    assert db.get(Project, project_id) is None
    assert not db.query(ScanRun).filter_by(project_id=project_id).count()
    assert not db.query(DastEndpointInventory).filter_by(project_id=project_id).count()
    assert not db.query(Notification).filter_by(project_id=project_id).count()
    assert not db.query(AIChatMessage).filter_by(project_id=project_id).count()
    assert not db.query(AIUsageEvent).filter_by(project_id=project_id).count()
    assert not db.query(AuditLog).filter_by(project_id=project_id).count()
    assert db.query(AuditLog).filter_by(team_id=team_id, action="project.deleted").count() == 1
    SessionLocal.remove()


def test_owner_cannot_delete_project_while_a_scan_is_active():
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Active Delete Owner", email="active.delete.owner@example.test",
        password_hash=hash_password("Active-delete-123!"), is_email_verified=1,
    )
    team = Team(name="Active Delete Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Active Scan", repo_url="https://example.test/active-delete")
    db.add(project)
    db.flush()
    db.add(ScanRun(project_id=project.id, scan_scope="dast", scan_profile="baseline", status="running"))
    db.commit()
    project_id = project.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "active.delete.owner@example.test",
        "password": "Active-delete-123!",
        "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(
        f"/project/{project_id}/delete", data={"_csrf_token": token}, follow_redirects=True,
    )
    assert "Không thể xóa dự án khi còn lượt quét đang chạy." in response.get_data(as_text=True)
    db = SessionLocal()
    assert db.get(Project, project_id) is not None
    SessionLocal.remove()


def test_dast_origin_aggregation_exposes_only_safe_count():
    finding = Finding(
        tool="zap",
        raw_output=json.dumps({
            "aggregation": {
                "kind": "origin_configuration", "affected_url_count": 42,
                "request": "Authorization: should-not-be-exposed",
            },
        }),
    )
    assert _dast_origin_aggregation(finding) == {
        "affected_url_count": 42,
        "note": "Cùng cấu hình HTTP/header được ZAP ghi nhận trên nhiều URL của một origin; SentriAI gộp thành một finding để tránh đếm lặp.",
    }
    assert _dast_origin_aggregation(Finding(tool="bandit", raw_output="{}")) is None


def test_dast_scan_rejects_a_legacy_target_configuration_before_queueing():
    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    }).status_code == 302
    db_session = SessionLocal()
    project = Project(
        team_id=1, name="Legacy DAST", repo_url="https://github.com/example/legacy",
        dast_enabled=1, dast_authorized=1, dast_target_url="http://localhost:8000",
        dast_target_type="web",
    )
    db_session.add(project)
    db_session.commit()
    project_id = project.id
    SessionLocal.remove()

    response = client.post(
        f"/project/{project_id}/scan-dast", data={"_csrf_token": session_csrf(client)},
        follow_redirects=True,
    )
    assert "Cấu hình DAST này thuộc luồng cũ" in response.get_data(as_text=True)
    assert not SessionLocal().query(ScanRun).filter_by(project_id=project_id).count()


def test_dast_form_compares_preset_only_for_active():
    project = SimpleNamespace(dast_target_url="http://localhost:8000", dast_extra_origin=None,
                              dast_api_definition_url=None, dast_profile="baseline",
                              dast_scan_preset="balanced", dast_enabled=1, dast_authorized=1,
                              dast_auth_enabled=0)
    form = {"dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
            "dast_profile": "baseline", "dast_enabled": "1", "scan_consent": "1"}
    assert _dast_form_matches_saved(project, form, None)
    project.dast_api_definition_url = "http://localhost:8000/old-spec.json"
    assert _dast_form_matches_saved(project, form, None)
    project.dast_profile = "active"
    form["dast_profile"] = "active"
    assert not _dast_form_matches_saved(project, form, None)
    form["dast_scan_preset"] = "balanced"
    assert _dast_form_matches_saved(project, form, None)
    form["dast_scan_preset"] = "fast"
    assert not _dast_form_matches_saved(project, form, None)


@pytest.mark.parametrize("saved_preset", ["fast", "advanced"])
def test_retired_dast_presets_keep_history_and_validate_new_runs(monkeypatch, saved_preset):
    from app import _dast_readiness_signature, _dast_readiness_session_key

    client = app.test_client()
    client.get("/")
    db = SessionLocal()
    team = Team(name="Preset compatibility fixture")
    owner = User(name="Owner", email=f"preset-{time.time_ns()}@example.test",
                 password_hash="fixture", is_email_verified=1)
    db.add_all([team, owner])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    target = "http://localhost:8000"
    project = Project(team_id=team.id, name="Old preset", repo_url="https://github.com/example/old-preset",
                      dast_enabled=1, dast_authorized=1, dast_target_url=target,
                      dast_profile="active", dast_scan_preset=saved_preset, dast_target_type="auto")
    db.add(project)
    db.flush()
    old = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                  dast_scan_preset=saved_preset, dast_target_snapshot=target)
    db.add(old)
    db.commit()
    project_id, old_id = project.id, old.id
    owner_id = owner.id
    signature = _dast_readiness_signature(project)
    SessionLocal.remove()

    with client.session_transaction() as state:
        state["_user_id"] = str(owner_id)
        state["_fresh"] = True
    monkeypatch.setattr("dast.dast_runtime.subprocess.run", lambda *args, **kwargs:
                        SimpleNamespace(returncode=0, stdout="linux|test", stderr=""))
    page = client.get(f"/project/{project_id}").get_data(as_text=True)
    options = page.split('id="dast-scan-preset"', 1)[1].split("</select>", 1)[0]
    assert re.findall(r'<option value="([^"]+)"', options) == ["demo", "balanced", "deep"]
    if saved_preset == "advanced":
        assert 'value="" disabled selected' in options
        assert "Nâng cao · 8 phút (cũ)" in page
        assert "<strong>Cần chọn lại</strong>" in page
    else:
        assert re.search(r'<option value="balanced"\s+selected', options)
        assert "Nhanh · 2 phút (cũ)" in page

    form = {"_csrf_token": session_csrf(client), "dast_enabled": "1", "scan_consent": "1",
            "dast_target_url": target, "dast_target_type": "auto", "dast_profile": "active",
            "active_scan_consent": "1", "dast_scan_preset": saved_preset}
    saved = client.post(f"/project/{project_id}/dast", data=form, follow_redirects=True)
    assert "Chế độ thời gian DAST không hợp lệ" in saved.get_data(as_text=True)
    blocked = client.post(f"/project/{project_id}/scan-dast", data=form, follow_redirects=True)
    if saved_preset == "advanced":
        assert "Hãy chọn lại mức thời lượng Active" in blocked.get_data(as_text=True)
        no_preset = {key: value for key, value in form.items() if key != "dast_scan_preset"}
        invalid_save = client.post(f"/project/{project_id}/dast", data=no_preset, follow_redirects=True)
        assert "Hãy chọn lại mức thời lượng Active" in invalid_save.get_data(as_text=True)
        readiness = client.post(f"/project/{project_id}/dast-readiness", data={**form, "dast_scan_preset": "balanced"},
                                follow_redirects=True)
        assert "Hãy chọn lại mức thời lượng Active" in readiness.get_data(as_text=True)
    else:
        assert "Cấu hình DAST đã thay đổi" in blocked.get_data(as_text=True)
    assert SessionLocal().query(ScanRun).filter_by(project_id=project_id).count() == 1
    SessionLocal.remove()

    new_form = {**form, "dast_scan_preset": "balanced"}
    if saved_preset == "advanced":
        assert client.post(f"/project/{project_id}/dast", data=new_form).status_code == 302
        db = SessionLocal()
        project = db.get(Project, project_id)
        assert project.dast_scan_preset == "balanced"
        signature = _dast_readiness_signature(project)
        SessionLocal.remove()
    with client.session_transaction() as session:
        session[_dast_readiness_session_key(project_id)] = {
            "signature": signature, "checked_at_epoch": time.time(),
            "result": {"ready": True, "items": []},
        }
    queued = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: queued.append(run_id))
    client.post(f"/project/{project_id}/scan-dast", data=new_form)
    assert len(queued) == 1
    db = SessionLocal()
    assert db.get(ScanRun, queued[0]).dast_scan_preset == "balanced"
    assert db.get(ScanRun, queued[0]).task_limit_seconds is None
    assert db.get(ScanRun, old_id).dast_scan_preset == saved_preset
    assert db.get(Project, project_id).dast_scan_preset == ("balanced" if saved_preset == "advanced" else "fast")
    SessionLocal.remove()


def test_dast_readiness_requires_password_and_matches_unsaved_account_choice(monkeypatch):
    import dast.dast_readiness as readiness_module

    calls = []
    monkeypatch.setattr(readiness_module, "docker_runtime_status", lambda **kwargs: {
        "state": "ready", "label": "Docker sẵn sàng", "message": "OK"})
    monkeypatch.setattr(readiness_module, "zap_image_status", lambda image: {
        "state": "ready", "label": "ZAP sẵn sàng", "message": "OK"})

    def fake_preflight(target, api_definition_url=None, auth=None, extra_origin=None, *, profile=None):
        assert profile == ("active" if auth else "baseline")
        assert api_definition_url is None
        calls.append(auth)
        return {"checks": {"target": {"reachable": True, "http_status": 200},
                           "login": {"reachable": True, "http_status": 200}},
                "auth_status": "preflight_verified" if auth else "not_configured"}

    monkeypatch.setattr(readiness_module, "run_dast_preflight", fake_preflight)
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    assert client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token}).status_code == 302
    db = SessionLocal()
    project = Project(team_id=1, name="Auth readiness", repo_url="https://github.com/example/auth",
                      dast_enabled=1, dast_authorized=1, dast_target_url="http://localhost:8000",
                      dast_api_definition_url="http://localhost:8000/old-spec.json",
                      dast_profile="active", dast_scan_preset="balanced", dast_target_type="auto",
                      dast_auth_enabled=1, dast_auth_mode="form",
                      dast_auth_login_url="http://localhost:8000/login",
                      dast_auth_verify_url="http://localhost:8000/private",
                      dast_auth_username_enc=encrypt_secret("test-user"),
                      dast_auth_password_enc=encrypt_secret("test-password"))
    db.add(project); db.commit()
    project_id = project.id
    SessionLocal.remove()
    assert 'name="dast_api_definition_url"' not in client.get(f"/project/{project_id}").get_data(as_text=True)
    form = {"_csrf_token": session_csrf(client), "dast_enabled": "1", "scan_consent": "1",
            "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
            "dast_profile": "active", "active_scan_consent": "1", "dast_scan_preset": "balanced", "dast_auth_enabled": "1",
            "dast_auth_username": "test-user", "dast_auth_login_url": "http://localhost:8000/login",
            "dast_auth_verify_url": "http://localhost:8000/private"}
    url = f"/project/{project_id}/dast-readiness"
    unsafe = "http://localhost:8000/records/create/"
    refused = client.post(f"/project/{project_id}/dast", data={**form, "dast_profile": "baseline", "dast_auth_verify_url": unsafe},
                          follow_redirects=True)
    assert "Baseline chỉ hỗ trợ quét công khai" in refused.get_data(as_text=True) and not calls
    db = SessionLocal()
    saved = db.get(Project, project_id)
    assert saved.dast_auth_verify_url == form["dast_auth_verify_url"]
    saved.dast_auth_verify_url = unsafe
    db.commit()
    SessionLocal.remove()
    legacy = client.post(url, data={**form, "dast_profile": "baseline", "dast_auth_verify_url": unsafe}, follow_redirects=True)
    assert "Baseline chỉ hỗ trợ quét công khai" in legacy.get_data(as_text=True) and not calls
    assert "Bắt đầu quét DAST" not in legacy.get_data(as_text=True)
    db = SessionLocal()
    saved = db.get(Project, project_id)
    assert saved.dast_auth_verify_url == unsafe
    saved.dast_auth_verify_url = form["dast_auth_verify_url"]
    db.commit()
    SessionLocal.remove()
    missing = client.post(url, data=form, follow_redirects=True).get_data(as_text=True)
    assert "Hãy nhập mật khẩu test account" in missing and not calls
    wrong = client.post(url, data={**form, "dast_auth_password": "wrong"}, follow_redirects=True).get_data(as_text=True)
    assert "Mật khẩu không khớp cấu hình đã lưu" in wrong and not calls
    success = client.post(url, data={**form, "dast_auth_password": "test-password"}, follow_redirects=True).get_data(as_text=True)
    assert "Đăng nhập đã xác minh" in success and len(calls) == 1
    assert "test-password" not in success

    public_form = {key: value for key, value in form.items() if key != "dast_auth_enabled"}
    response = client.post(f"/project/{project_id}/scan-dast", data=public_form, follow_redirects=True)
    assert "Cấu hình DAST đã thay đổi" in response.get_data(as_text=True)
    assert not SessionLocal().query(ScanRun).filter_by(project_id=project_id).count()
    mismatch = client.post(url, data=public_form, follow_redirects=True).get_data(as_text=True)
    assert "Cấu hình DAST đã thay đổi" in mismatch and len(calls) == 1

    client.post(url, data={**form, "dast_auth_password": "test-password"})
    monkeypatch.setattr("dast.dast_runtime.subprocess.run", lambda *args, **kwargs:
                        SimpleNamespace(returncode=0, stdout="linux|test", stderr=""))
    queued = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda project_id, run_id: queued.append(run_id))
    assert "Bắt đầu quét DAST" in success
    for removed in ("Tùy chọn nâng cao", "task_limit_seconds", "dast-advanced", "task-limit", "Giới hạn mục tiêu"):
        assert removed not in success
    url_scan = f"/project/{project_id}/scan-dast"
    for value in ("0", "60", "121", "301", ["120", "300"], ["", "300"]):
        assert client.post(url_scan, data={**form, "task_limit_seconds": value}).status_code == 400
    for seconds in ("120", "300"):
        stale = client.post(url_scan, data={**form, "task_limit_seconds": seconds}, follow_redirects=True)
        assert "Biểu mẫu DAST đã cũ" in stale.get_data(as_text=True)
    assert not queued
    response = client.post(url_scan, data=form)
    with client.session_transaction() as state:
        flashes = list(state.get("_flashes", []))
    assert any("Đã đưa DAST scan vào nền" in message for _, message in flashes), flashes
    assert len(queued) == 1
    db = SessionLocal()
    queued_run = db.get(ScanRun, queued[0])
    assert queued_run.task_limit_seconds is None and queued_run.scan_profile == "active"
    assert queued_run.started_at is None and queued_run.finished_at is None
    assert queued_run.dast_scan_preset == "balanced"
    db.delete(queued_run); db.commit(); SessionLocal.remove()

    public_form = {k:v for k,v in public_form.items() if not k.startswith("dast_auth_")}
    public_form["dast_profile"] = "baseline"
    response = client.post(f"/project/{project_id}/dast", data=public_form, follow_redirects=True)
    assert "Đã bật ZAP Baseline" in response.get_data(as_text=True)
    db = SessionLocal()
    assert db.get(Project, project_id).dast_auth_enabled == 0
    SessionLocal.remove()
    public = client.post(url, data=public_form, follow_redirects=True).get_data(as_text=True)
    assert "Không dùng test account" in public and len(calls) == 3 and calls[-1] is None


def test_dast_password_entered_when_saving_is_usable_once_after_redirect(monkeypatch):
    import dast.dast_readiness as readiness_module

    calls = []
    monkeypatch.setattr(readiness_module, "docker_runtime_status", lambda **kwargs: {
        "state": "ready", "label": "Docker sẵn sàng", "message": "OK"})
    monkeypatch.setattr(readiness_module, "zap_image_status", lambda image: {
        "state": "ready", "label": "ZAP sẵn sàng", "message": "OK"})
    monkeypatch.setattr(readiness_module, "run_dast_preflight", lambda target, **kwargs: (
        calls.append(kwargs.get("auth")) or
        {"checks": {"target": {"reachable": True, "http_status": 200},
                    "login": {"reachable": True, "http_status": 200}},
         "auth_status": "preflight_verified"}))
    monkeypatch.setattr("app.detect_dast_auth_configuration", lambda *args, **kwargs: {
        "mode": "form", "login_url": "http://localhost:8000/login", "username_field": "email",
        "password_field": "password", "csrf_field": "", "extra_fields": "", "token_path": "token",
        "header_name": "Authorization", "header_prefix": "Bearer ", "label": "Form POST"})

    client = app.test_client(); client.get("/")
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234",
                                "_csrf_token": session_csrf(client)})
    db = SessionLocal()
    project = Project(team_id=1, name="Save then check", repo_url="https://github.com/example/save-check")
    db.add(project); db.commit(); project_id = project.id
    SessionLocal.remove()
    form = {"_csrf_token": session_csrf(client), "dast_enabled": "1", "scan_consent": "1",
            "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
            "dast_profile": "active", "active_scan_consent": "1", "dast_scan_preset": "balanced", "dast_auth_enabled": "1", "dast_auth_url_mode": "manual",
            "dast_auth_username": "test-user", "dast_auth_login_url": "http://localhost:8000/login",
            "dast_auth_verify_url": "http://localhost:8000/private"}
    saved = client.post(f"/project/{project_id}/dast", data={**form, "dast_auth_password": "test-password"},
                        follow_redirects=True).get_data(as_text=True)
    assert "bật ZAP Active" in saved and "test-password" not in saved
    with client.session_transaction() as state:
        assert "test-password" not in json.dumps(dict(state))
    readiness_url = f"/project/{project_id}/dast-readiness"
    checked = client.post(readiness_url, data=form, follow_redirects=True).get_data(as_text=True)
    assert "Đăng nhập đã xác minh" in checked and len(calls) == 1
    repeated = client.post(readiness_url, data=form, follow_redirects=True).get_data(as_text=True)
    assert "Hãy nhập mật khẩu test account" in repeated and len(calls) == 1

    client.post(f"/project/{project_id}/dast", data={**form, "dast_auth_password": "test-password"})
    with client.session_transaction() as state:
        state[f"dast_readiness:{project_id}:password_entered"]["entered_at"] = time.time() - 601
        state.modified = True
    expired = client.post(readiness_url, data=form, follow_redirects=True).get_data(as_text=True)
    assert "Hãy nhập mật khẩu test account" in expired and len(calls) == 1

    client.post(f"/project/{project_id}/dast", data=form)
    without_password = client.post(readiness_url, data=form, follow_redirects=True).get_data(as_text=True)
    assert "Hãy nhập mật khẩu test account" in without_password and len(calls) == 1


def test_public_dast_mode_rejects_hostname_that_resolves_to_private_ip(monkeypatch):
    monkeypatch.setenv("DAST_ALLOW_PRIVATE_TARGETS", "0")
    monkeypatch.setattr(
        "scanning.pipeline.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("10.12.0.9", 0))],
    )
    with pytest.raises(ScannerError, match="địa chỉ nội bộ"):
        validate_dast_target("https://scan.example.test")

    monkeypatch.setattr(
        "scanning.pipeline.socket.getaddrinfo",
        lambda *_args, **_kwargs: [(2, 1, 6, "", ("8.8.8.8", 0))],
    )
    assert validate_dast_target("https://scan.example.test") == "https://scan.example.test"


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


def test_owner_can_save_automatically_detected_oauth2_dast_configuration(monkeypatch):
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    with client.session_transaction() as flask_session:
        token = flask_session["_csrf_token"]
    monkeypatch.setattr("app.detect_dast_auth_configuration", lambda *_args, **_kwargs: {
        "mode": "oauth2_password", "login_url": "http://localhost:8000/auth/token",
        "username_field": "username", "password_field": "password",
        "csrf_field": "", "extra_fields": "", "token_path": "access_token",
        "header_name": "Authorization", "header_prefix": "Bearer ",
        "label": "OAuth2 Password Flow", "reason": "test",
    })
    response = client.post("/project/1/dast", data={
        "_csrf_token": token, "dast_enabled": "1", "scan_consent": "1",
        "dast_target_url": "http://localhost:8000", "dast_target_type": "auto",
        "dast_profile": "active", "active_scan_consent": "1", "dast_scan_preset": "demo",
        "dast_auth_enabled": "1",
        "dast_auth_login_url": "http://localhost:8000/auth/token",
        "dast_auth_verify_url": "http://localhost:8000/auth/me",
        "dast_auth_username": "demo-user", "dast_auth_password": "demo-password",
    }, follow_redirects=True)
    assert response.status_code == 200
    project = SessionLocal().get(Project, 1)
    assert project.dast_auth_mode == "oauth2_password"
    assert project.dast_auth_token_path == "access_token"
    assert decrypt_secret(project.dast_auth_password_enc) == "demo-password"


def test_dast_localhost_is_rewritten_for_zap_docker():
    assert normalize_dast_target("http://localhost:3000") == "http://host.docker.internal:3000"
    assert normalize_dast_target("https://example.org") == "https://example.org"
    with pytest.raises(Exception):
        normalize_dast_target("not-a-url")


def test_dast_rejects_nextjs_rsc_request_as_a_durable_auth_url():
    with pytest.raises(ScannerError, match="nội bộ Next.js"):
        _reject_transient_dast_auth_url("http://localhost:3000/login?_rsc=volatile", "Login URL")
    _reject_transient_dast_auth_url("http://localhost:3000/login?callbackUrl=%2Fapp", "Login URL")


def test_overview_template_compiles_after_dast_update():
    assert app.jinja_env.get_template("overview.html") is not None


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


def test_form_auth_context_supports_non_secret_submit_field_and_rejects_ambiguous_input(tmp_path):
    taaza_auth = {
        "login_url": "http://host.docker.internal:8001/new-login.php",
        "username": "test@example.org", "password": "not-printed",
        "username_field": "email", "password_field": "password",
        "extra_fields": "login=",
    }
    context_path = _write_zap_form_auth_context(
        str(tmp_path), "http://host.docker.internal:8001", taaza_auth,
    )
    rendered = Path(context_path).read_text(encoding="utf-8")
    assert "login=" in rendered

    plan = {"env": {"contexts": [{}]}}
    _configure_form_plan(plan, taaza_auth["login_url"], taaza_auth)
    assert plan["env"]["contexts"][0]["authentication"]["parameters"]["loginRequestBody"].endswith("&login=")
    with pytest.raises(ScannerError, match="dòng 1"):
        parse_dast_form_extra_fields("not-a-pair")
    with pytest.raises(ScannerError, match="bị lặp"):
        parse_dast_form_extra_fields("login=\nlogin=1")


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

    monkeypatch.setattr("scanning.pipeline.requests.post", fake_post)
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

    monkeypatch.setattr("scanning.pipeline.requests.post", fake_post)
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


def test_dast_scan_saves_highest_duplicate_alert_with_its_evidence(monkeypatch):
    from scanning.severity_evidence import scanner_evidence_state
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo",
                      dast_enabled=1, dast_authorized=1, dast_target_url="https://example.org", dast_profile="baseline")
    session.add(project); session.commit()
    def alert(path, level, riskcode):
        url = "https://example.org" + path
        return {"tool": "zap", "severity": level, "title": "X-Content-Type-Options Header Missing",
                "file_path": url, "line_number": None, "rule_id": "10021",
                "raw": {"alert": {"riskcode": riskcode}, "instance": {"method": "GET", "uri": url}}}
    monkeypatch.setattr("scanning.pipeline.run_zap_scan", lambda *_args, **_kwargs: [alert("/a", "low", "1"), alert("/b", "high", "3")])
    monkeypatch.setattr("scanning.pipeline.run_dast_preflight", lambda *_args, **_kwargs: {"checks": {"target": {"reachable": True}}, "auth_status": "not_configured"})
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "completed" and len(run.findings) == 1
    saved = run.findings[0]
    raw = json.loads(saved.raw_output)
    assert saved.severity == "high" and raw["alert"]["riskcode"] == "3"
    assert len(raw["related_instances"]) == 2
    assert {item["riskcode"] for item in raw["related_alerts"]} == {"1", "3"}
    assert scanner_evidence_state(saved)["severity_consistent"]


def test_dast_preflight_failure_is_saved_and_scan_is_not_started(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://example.org/repo",
                      dast_enabled=1, dast_authorized=1, dast_target_url="http://localhost:9999", dast_profile="baseline")
    session.add_all([team, project]); session.commit()
    monkeypatch.setattr("scanning.pipeline.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": False}}, "auth_status": "not_configured"})
    monkeypatch.setattr("scanning.pipeline.run_zap_scan", lambda *_args, **_kwargs: pytest.fail("unreachable target"))
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "failed"
    assert json.loads(run.dast_preflight_json)["checks"]["target"]["reachable"] is False
    assert "Docker/ZAP" in run.error_message


def test_dast_test_account_uses_same_encrypted_secret_store():
    encrypted_username = encrypt_secret("dast-test@example.org")
    encrypted_password = encrypt_secret("test-password-only")
    assert encrypted_username.startswith("fernet:v1:")
    assert encrypted_password.startswith("fernet:v1:")
    assert "dast-test@example.org" not in encrypted_username
    assert "test-password-only" not in encrypted_password
    assert decrypt_secret(encrypted_username) == "dast-test@example.org"
    assert decrypt_secret(encrypted_password) == "test-password-only"


@pytest.mark.parametrize('found_verify', [True, False])
def test_dast_auto_discovers_backend_login_before_requiring_verify(monkeypatch, found_verify):
    from uuid import uuid4
    unique = uuid4().hex
    db = SessionLocal()
    user = User(name='fixture', email=f'{unique}@example.test', password_hash='fixture', is_email_verified=1)
    team = Team(name='fixture')
    db.add_all([user, team]); db.flush()
    db.add(TeamMember(user_id=user.id, team_id=team.id, role='owner'))
    project = Project(team_id=team.id, name='fixture', repo_url='https://github.com/fixture/repo')
    db.add(project); db.commit()
    project_id, user_id = project.id, user.id
    SessionLocal.remove()
    client = app.test_client(); client.get('/login')
    with client.session_transaction() as session:
        session['_user_id'], session['_fresh'] = str(user_id), True
        csrf = session['_csrf_token']
    login = 'http://localhost:8000/api/login'
    verify = 'http://localhost:8000/api/private' if found_verify else None
    monkeypatch.setattr('routes.dast_config_routes.discover_auth_urls', lambda *_args, **_kwargs:
                        {'login_url': login, 'verify_url': verify, 'reason': 'candidate'})
    calls = []
    def detect(*args, **kwargs):
        calls.append((args, kwargs))
        return {'mode': 'oauth2_password', 'login_url': login, 'username_field': 'username',
                'password_field': 'password', 'csrf_field': '', 'extra_fields': '',
                'token_path': 'access_token', 'header_name': 'Authorization',
                'header_prefix': 'Bearer ', 'label': 'OAuth2 Password Form'}
    monkeypatch.setattr('app.detect_dast_auth_configuration', detect)
    data = {'_csrf_token': csrf, 'dast_enabled': '1', 'scan_consent': '1',
            'dast_target_url': 'http://localhost:3000', 'dast_extra_origin': 'http://localhost:8000',
            'dast_extra_origin_consent': '1', 'dast_profile': 'active', 'active_scan_consent': '1', 'dast_scan_preset': 'demo',
            'dast_auth_enabled': '1', 'dast_auth_username': 'fixture-user', 'dast_auth_password': 'fixture-password'}
    response = client.post(f'/project/{project_id}/dast', data=data, follow_redirects=True)
    assert len(calls) == 1 and calls[0][1]['api_backend_hint'] is True
    db = SessionLocal(); saved = db.get(Project, project_id)
    if found_verify:
        assert saved.dast_auth_mode == 'oauth2_password'
        assert saved.dast_auth_login_url == login and saved.dast_auth_verify_url == verify
        assert 'preflight_verified' not in response.get_data(as_text=True)
    else:
        assert not saved.dast_auth_enabled
        assert 'URL GET kiểm tra phiên' in response.get_data(as_text=True)
    SessionLocal.remove()
