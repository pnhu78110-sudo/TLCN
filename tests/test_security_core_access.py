"""Regression tests for SentriAI access behavior."""

from security_core_support import (
    MemoryRateLimiter,
    Notification,
    Project,
    SessionLocal,
    Team,
    TeamMember,
    User,
    _public_runtime_setup_answer,
    _redact_scan_diagnostic,
    app,
    decrypt_secret,
    encrypt_secret,
    hash_password,
    rate_limiter,
    session_csrf,
)


def test_password_forms_show_live_requirements_without_relying_on_submission():
    with app.test_request_context("/"):
        register = app.jinja_env.get_template("register.html").render()
        reset = app.jinja_env.get_template("reset_password.html").render(email="test@example.test")
    for page in (register, reset):
        assert "data-password-policy" in page
        assert "data-password-feedback" in page
        assert "password-policy.js" in page
        assert 'minlength="12"' in page and 'maxlength="256"' in page


def test_authenticated_user_without_project_sees_an_empty_workspace():
    rate_limiter._events.clear()
    db = SessionLocal()
    user = User(
        name="No Project User", email="no.project@example.test",
        password_hash=hash_password("Existing-pass-123"), is_email_verified=1,
    )
    db.add(user)
    db.commit()
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "no.project@example.test", "password": "Existing-pass-123", "_csrf_token": token,
    }).status_code == 302
    response = client.get("/", follow_redirects=False)
    assert response.status_code == 302
    assert response.headers["Location"].endswith("/workspace")
    page = client.get("/workspace")
    assert page.status_code == 200
    body = page.get_data(as_text=True)
    assert "Chưa có dữ liệu quét." in body
    assert "Git repository URL" not in body


def test_new_team_collaborator_is_added_as_verified_member_by_default():
    """Adding a teammate must grant the collaboration role, not read-only access."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Team Owner", email="team.owner@example.test",
        password_hash=hash_password("owner-pass"), is_email_verified=1,
    )
    collaborator = User(
        name="Team Collaborator", email="team.collaborator@example.test",
        password_hash=hash_password("member-pass"), is_email_verified=1,
    )
    team = Team(name="Collaboration Team")
    db.add_all([owner, collaborator, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    db.add(Project(team_id=team.id, name="Collaboration Project", repo_url="https://example.test/team"))
    db.commit()
    team_id, collaborator_id = team.id, collaborator.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "team.owner@example.test", "password": "owner-pass", "_csrf_token": token,
    }).status_code == 302
    token = session_csrf(client)
    response = client.post(f"/team/{team_id}/members", data={
        "email": "team.collaborator@example.test",
        # A crafted request cannot add someone as a read-only collaborator.
        "role": "viewer",
        "_csrf_token": token,
    })
    assert response.status_code == 302

    db = SessionLocal()
    membership = db.query(TeamMember).filter_by(team_id=team_id, user_id=collaborator_id).one()
    assert membership.role == "member"
    notice = db.query(Notification).filter_by(user_id=collaborator_id, kind="team_member_added").one()
    assert notice.project.team_id == team_id
    assert notice.finding_id is None
    assert "được thêm vào nhóm" in notice.message
    SessionLocal.remove()


def test_csrf_blocks_missing_token_and_allows_login_form():
    client = app.test_client()
    blocked = client.post("/login", data={"email": "nobody@example.com", "password": "bad"})
    assert blocked.status_code == 400

    token = session_csrf(client)
    for field, headers in (({"_csrf_token": "é"}, {}), ({}, {"X-CSRF-Token": "é"})):
        invalid = client.post("/login", data={**field, "email": "nobody@example.com"}, headers=headers)
        assert invalid.status_code == 400
    allowed = client.post("/login", data={"email": "nobody@example.com", "password": "bad", "_csrf_token": token})
    assert allowed.status_code == 200


def test_browser_security_headers_and_authenticated_no_store_policy():
    client = app.test_client()
    response = client.get("/login")
    assert response.headers["X-Content-Type-Options"] == "nosniff"
    assert response.headers["X-Frame-Options"] == "DENY"
    assert "frame-ancestors 'none'" in response.headers["Content-Security-Policy"]
    assert "Strict-Transport-Security" not in response.headers

    client.get("/")
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    }).status_code == 302
    protected = client.get("/project/1")
    assert protected.headers["Cache-Control"] == "no-store"


def test_viewer_cannot_start_scan_even_with_csrf():
    client = app.test_client()
    client.get("/")  # seeds isolated demo database
    token = session_csrf(client)
    login = client.post("/login", data={"email": "gvhd@school.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302
    token = session_csrf(client)
    denied = client.post("/project/1/scan-now", data={"_csrf_token": token})
    assert denied.status_code == 403


def test_public_runtime_answer_never_falls_back_to_a_guessed_command(monkeypatch):
    project = Project(name="runtime", repo_url="https://github.com/acme/shop")
    monkeypatch.setattr("app.cached_repository_setup_run_card", lambda _url: "RUN CARD")
    assert _public_runtime_setup_answer(project, "Hướng dẫn chạy project") == "RUN CARD"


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


def test_owner_saves_separate_backend_jwt_only_with_scope_consent(monkeypatch):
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
    client = app.test_client()
    client.get('/login')
    with client.session_transaction() as flask_session:
        flask_session['_user_id'] = str(user_id)
        flask_session['_fresh'] = True
        token = flask_session['_csrf_token']
    calls = []
    def detect(target, login, **kwargs):
        calls.append((target, login, kwargs))
        return {'mode': 'api_jwt', 'login_url': login, 'username_field': 'username',
                'password_field': 'password', 'csrf_field': '', 'extra_fields': '', 'token_path': 'token',
                'header_name': 'Authorization', 'header_prefix': 'Bearer ', 'label': 'API', 'reason': 'fixture'}
    monkeypatch.setattr('app.detect_dast_auth_configuration', detect)
    data = {'_csrf_token': token, 'dast_enabled': '1', 'scan_consent': '1',
            'dast_target_url': 'http://localhost:3000', 'dast_target_type': 'auto',
            'dast_extra_origin': 'http://localhost:8000', 'dast_extra_origin_consent': '1',
            'dast_profile': 'active', 'active_scan_consent': '1', 'dast_scan_preset': 'demo', 'dast_auth_enabled': '1',
            'dast_auth_url_mode': 'manual', 'dast_auth_login_url': 'http://127.0.0.1:8000/api/login',
            'dast_auth_verify_url': 'http://localhost:8000/private', 'dast_auth_username': 'fixture-user',
            'dast_auth_password': 'fixture-password'}
    without_consent = dict(data)
    without_consent.pop('dast_extra_origin_consent')
    assert client.post(f'/project/{project_id}/dast', data=without_consent).status_code == 302
    assert calls == []
    response = client.post(f'/project/{project_id}/dast', data=data)
    assert response.status_code == 302
    db = SessionLocal()
    saved = db.get(Project, project_id)
    assert saved.dast_auth_mode == 'api_jwt' and saved.dast_auth_login_url == 'http://localhost:8000/api/login'
    assert decrypt_secret(saved.dast_auth_password_enc) == 'fixture-password'
    assert calls[0][0] == 'http://localhost:8000' and calls[0][2]['api_backend_hint'] is True
    SessionLocal.remove()


def test_owner_can_save_automatically_detected_form_submit_field(monkeypatch):
    # Isolate the process-global login throttling test.
    rate_limiter._events.clear()
    try:
        client = app.test_client()
        client.get("/")
        token = session_csrf(client)
        client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
        with client.session_transaction() as flask_session:
            token = flask_session["_csrf_token"]
        monkeypatch.setattr("app.detect_dast_auth_configuration", lambda *_args, **_kwargs: {
            "mode": "form", "login_url": "http://localhost:8000/app/login.php",
            "username_field": "email", "password_field": "password",
            "csrf_field": "", "extra_fields": "login=", "token_path": "token",
            "header_name": "Authorization", "header_prefix": "Bearer ",
            "label": "Form POST", "reason": "test",
        })
        response = client.post("/project/1/dast", data={
            "_csrf_token": token, "dast_enabled": "1", "scan_consent": "1",
            "dast_target_url": "http://localhost:8000/app/", "dast_target_type": "auto",
            "dast_profile": "active", "active_scan_consent": "1", "dast_scan_preset": "balanced",
            "dast_auth_enabled": "1",
            "dast_auth_login_url": "http://localhost:8000/app/login.php",
            "dast_auth_verify_url": "http://localhost:8000/app/dashboard.php",
            "dast_auth_username": "demo-user", "dast_auth_password": "demo-password",
        }, follow_redirects=True)
        assert response.status_code == 200
        project = SessionLocal().get(Project, 1)
        assert project.dast_auth_mode == "form"
        assert project.dast_auth_extra_fields == "login="
    finally:
        rate_limiter._events.clear()


def test_successful_login_does_not_consume_the_failed_login_budget(monkeypatch):
    limiter = MemoryRateLimiter()
    monkeypatch.setattr("app.rate_limiter", limiter)
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    successful = client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    })
    assert successful.status_code == 302
    token = session_csrf(client)
    for _ in range(8):
        failed = client.post("/login", data={
            "email": "ddung@student.edu.vn", "password": "wrong-password", "_csrf_token": token,
        })
        assert failed.status_code == 200
    assert client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "wrong-password", "_csrf_token": token,
    }).status_code == 429


def test_scan_diagnostic_redacts_jwt():
    token = "eyJhbGciOiJSUzI1NiJ9.eyJlbWFpbCI6InRlc3QifQ.signature"
    rendered = _redact_scan_diagnostic(f"Authorization: Bearer {token}")
    assert token not in rendered
    assert "[REDACTED]" in rendered
    assert "[REDACTED_JWT]" in _redact_scan_diagnostic(f"token={token}")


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


def test_logout_requires_post():
    client = app.test_client()
    assert client.get("/logout").status_code == 405


def test_project_secret_is_encrypted_at_rest():
    encrypted = encrypt_secret("github_pat_test_only")
    assert encrypted.startswith("fernet:v1:")
    assert "github_pat_test_only" not in encrypted
    assert decrypt_secret(encrypted) == "github_pat_test_only"
