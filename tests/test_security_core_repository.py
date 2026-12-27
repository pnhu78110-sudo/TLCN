"""Regression tests for SentriAI repository behavior."""

from security_core_support import (
    Base,
    Finding,
    Notification,
    PendingCodeChange,
    Project,
    ScanRun,
    SessionLocal,
    Team,
    TeamMember,
    User,
    app,
    cleanup_repo,
    clone_repo,
    create_engine,
    hash_password,
    hashlib,
    hmac,
    json,
    migrate_schema,
    pytest,
    rate_limiter,
    run_full_scan,
    session_csrf,
    sessionmaker,
    subprocess,
    text,
)


def test_changing_repository_invalidates_pending_pushes_without_deleting_history():
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(name="Repo Owner", email="repo.owner@example.test",
                 password_hash=hash_password("owner-pass"), is_email_verified=1)
    team = Team(name="Repo Team")
    db.add_all([owner, team]); db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Repo Project", repo_url="https://github.com/example/old")
    db.add(project); db.flush()
    pending = PendingCodeChange(project_id=project.id, after_commit="e" * 40, branch="main", status="pending")
    db.add(pending); db.commit()
    project_id, pending_id = project.id, pending.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={"email": "repo.owner@example.test", "password": "owner-pass", "_csrf_token": token}).status_code == 302
    token = session_csrf(client)
    assert client.post(f"/project/{project_id}/settings", data={
        "name": "Repo Project", "repo_url": "https://github.com/example/new",
        "sla_critical_hours": "24", "sla_high_hours": "168", "sla_medium_hours": "720",
        "block_release_severity": "critical", "_csrf_token": token,
    }).status_code == 302
    db = SessionLocal()
    assert db.get(PendingCodeChange, pending_id).status == "superseded"
    assert db.get(Project, project_id).repository_generation == 2
    SessionLocal.remove()


def test_migration_redacts_credentials_from_legacy_repository_urls():
    legacy_engine = create_engine("sqlite:///:memory:")
    with legacy_engine.begin() as connection:
        connection.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY, repo_url TEXT)"))
        connection.execute(text(
            "INSERT INTO projects (id, repo_url) VALUES (1, :url)"
        ), {"url": "https://token:secret@github.com/owner/private.git?token=secret"})
    migrate_schema(legacy_engine)
    with legacy_engine.connect() as connection:
        stored = connection.execute(text("SELECT repo_url FROM projects WHERE id = 1")).scalar_one()
    assert stored == "https://github.com/owner/private.git"


def test_clone_repo_keeps_fake_pat_out_of_arguments_and_unrelated_environment(monkeypatch, tmp_path):
    from types import SimpleNamespace
    import scanning.pipeline as pipeline
    calls = []
    monkeypatch.setenv('GEMINI_API_KEY', 'fake-ai-key-for-test')
    monkeypatch.setenv('SMTP_PASSWORD', 'fake-smtp-password-for-test')
    monkeypatch.setenv('GIT_TRACE', 'fake-trace-path')
    monkeypatch.setenv('GIT_SSH_COMMAND', 'fake-command')
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_: str(destination))
    def fake_run(args, **kwargs):
        calls.append((args, kwargs.get('env', {})))
        return SimpleNamespace(returncode=0, stdout='', stderr='')
    monkeypatch.setattr(pipeline.subprocess, 'run', fake_run)
    assert pipeline.clone_repo('https://github.com/example/project', token='fake-pat-value') == str(destination)
    args, environment = calls[0]
    assert 'fake-pat-value' not in ' '.join(args)
    assert all(key not in environment for key in ('GEMINI_API_KEY', 'SMTP_PASSWORD', 'GIT_TRACE', 'GIT_SSH_COMMAND'))
    assert environment['GIT_CONFIG_KEY_1'] == 'http.https://github.com/.extraheader'
    assert environment['GIT_CONFIG_VALUE_0'] == 'false'


def test_dast_scan_does_not_clone_repository(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="not-a-repository",
                      dast_enabled=1, dast_authorized=1, dast_target_url="https://example.org", dast_profile="baseline")
    session.add_all([team, project]); session.commit()

    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: pytest.fail("DAST must not clone repo"))
    monkeypatch.setattr("scanning.pipeline.run_zap_scan", lambda *_args, **_kwargs: [])
    monkeypatch.setattr("scanning.pipeline.run_dast_preflight", lambda *_args, **_kwargs: {"checks": {"target": {"reachable": True}}, "auth_status": "not_configured"})
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "completed"


@pytest.mark.parametrize(("action", "run_status"), [("stop", "stopped"), ("cancel", "cancelled")])
def test_unstarted_webhook_scan_can_be_retried_after_stop_or_cancel(action, run_status, monkeypatch):
    client = app.test_client()
    db = SessionLocal()
    owner = User(name="Queued scan owner", email=f"queued-{action}@example.test", password_hash="unused",
                 is_email_verified=1)
    team = Team(name=f"Pending retry {action}")
    project = Project(team=team, name=f"Pending retry {action}", repo_url="https://github.com/test/queued")
    db.add_all([owner, project])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    run = ScanRun(project_id=project.id, status="queued", scan_scope="code", scan_mode="changed")
    db.add(run)
    db.flush()
    change = PendingCodeChange(project_id=project.id, after_commit="a" * 40, branch="main",
                               status="scanning", scan_run_id=run.id)
    db.add(change)
    db.commit()
    project_id, run_id, change_id, owner_id = project.id, run.id, change.id, owner.id
    SessionLocal.remove()
    with client.session_transaction() as login:
        login["_user_id"] = str(owner_id)
        login["_fresh"] = True
    token = session_csrf(client)
    monkeypatch.setattr("app.dispatch_scan_job", lambda *_: None)

    response = client.post(f"/project/{project_id}/scan-runs/{run_id}/{action}", data={"_csrf_token": token})
    assert response.status_code == 302
    db = SessionLocal()
    assert db.get(ScanRun, run_id).status == run_status
    assert db.get(PendingCodeChange, change_id).status == "failed"
    SessionLocal.remove()

    response = client.post(f"/project/{project_id}/pending-changes/{change_id}/scan",
                           data={"_csrf_token": token, "selected_paths": "src/server.py"})
    assert response.status_code == 302
    db = SessionLocal()
    reopened = db.get(PendingCodeChange, change_id)
    assert reopened.status == "scanning" and reopened.scan_run_id != run_id
    assert db.get(ScanRun, reopened.scan_run_id).commit_hash == "a" * 40
    SessionLocal.remove()


def test_webhook_clone_checks_out_the_requested_commit(monkeypatch):
    requested = "a" * 40
    calls = []
    replies = iter([
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "b" * 40 + "\n", ""),
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, "", ""),
        subprocess.CompletedProcess([], 0, requested + "\n", ""),
    ])

    def fake_run(command, **_kwargs):
        calls.append(command)
        return next(replies)

    monkeypatch.setattr("scanning.pipeline.subprocess.run", fake_run)
    repo_path = clone_repo("https://github.com/example/demo.git", commit_hash=requested)
    try:
        assert ["git", "-C", repo_path, "fetch", "--depth", "1", "origin", requested] in calls
        assert ["git", "-C", repo_path, "checkout", "--detach", "FETCH_HEAD"] in calls
    finally:
        cleanup_repo(repo_path)


@pytest.mark.parametrize("delete_all", [False, True])
def test_deleting_scan_detaches_notifications_and_push_history(delete_all):
    rate_limiter._events.clear()
    db = SessionLocal()
    email = f"delete-scan-{str(delete_all).lower()}@example.test"
    owner = User(name="Scan deletion owner", email=email,
                 password_hash=hash_password("owner-pass"), is_email_verified=1)
    team = Team(name=f"Scan deletion team {delete_all}")
    db.add_all([owner, team]); db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Delete scans", repo_url="https://github.com/example/delete-scans")
    db.add(project); db.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="full")
    db.add(run); db.flush()
    finding = Finding(scan_run_id=run.id, tool="semgrep", severity="high", title="Test finding",
                      fingerprint=f"delete-test-{delete_all}", raw_output="{}")
    db.add(finding); db.flush()
    notification = Notification(user_id=owner.id, project_id=project.id, finding_id=finding.id,
                                message="Finding assignment")
    change = PendingCodeChange(project_id=project.id, after_commit="e" * 40, branch="main",
                               status="scanned", scan_run_id=run.id)
    db.add_all([notification, change]); db.commit()
    project_id, run_id, finding_id, notification_id, change_id = project.id, run.id, finding.id, notification.id, change.id
    other_project = Project(team_id=team.id, name="Other project", repo_url="https://github.com/example/other-scans")
    db.add(other_project); db.flush()
    other_run = ScanRun(project_id=other_project.id, status="completed", scan_scope="code", scan_mode="full")
    db.add(other_run); db.flush()
    other_finding = Finding(scan_run_id=other_run.id, tool="semgrep", severity="medium", title="Other finding",
                            fingerprint=f"other-delete-test-{delete_all}", raw_output="{}")
    db.add(other_finding); db.flush()
    other_notice = Notification(user_id=owner.id, project_id=other_project.id, finding_id=other_finding.id,
                                message="Other project assignment")
    db.add(other_notice); db.commit()
    other_run_id, other_finding_id, other_notice_id = other_run.id, other_finding.id, other_notice.id
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={"email": email,
                                       "password": "owner-pass", "_csrf_token": token}).status_code == 302
    token = session_csrf(client)
    path = (f"/project/{project_id}/scan-history/delete" if delete_all
            else f"/project/{project_id}/scan-runs/{run_id}/delete")
    response = client.post(path, data={"_csrf_token": token})
    assert response.status_code == 302
    db = SessionLocal()
    assert db.get(ScanRun, run_id) is None
    assert db.get(Finding, finding_id) is None
    assert db.get(Notification, notification_id).finding_id is None
    assert db.get(PendingCodeChange, change_id).scan_run_id is None
    assert db.get(ScanRun, other_run_id) is not None
    assert db.get(Notification, other_notice_id).finding_id == other_finding_id
    SessionLocal.remove()


def test_github_webhook_records_only_signed_default_branch_push_for_review(monkeypatch):
    session = SessionLocal()
    team = Team(name="Webhook team")
    project = Project(team=team, name="Webhook project",
                      repo_url="https://github.com/example/demo.git",
                      webhook_enabled=1, webhook_secret="webhook-test-secret")
    session.add_all([team, project])
    session.commit()
    project_id = project.id
    SessionLocal.remove()
    dispatched = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: dispatched.append((pid, run_id)))

    payload = {"before": "b" * 40, "after": "a" * 40, "ref": "refs/heads/main", "repository": {
        "clone_url": "https://github.com/example/demo.git", "default_branch": "main"},
        "commits": [{"added": ["src/new.py"], "modified": ["src/app.py"], "removed": ["src/old.py"]}]}
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    client = app.test_client()
    invalid = client.post(f"/webhook/{project_id}", data=raw,
                          headers={"X-Hub-Signature-256": "sha256=" + "é" * 64, "X-GitHub-Event": "push"})
    assert invalid.status_code == 403
    response = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push", "X-GitHub-Delivery": "delivery-1"})
    assert response.status_code == 202
    assert not dispatched
    pending = SessionLocal().query(PendingCodeChange).filter_by(project_id=project_id).one()
    assert pending.status == "pending"
    assert pending.after_commit == "a" * 40
    assert json.loads(pending.added_files_json) == ["src/new.py"]
    assert json.loads(pending.modified_files_json) == ["src/app.py"]
    assert json.loads(pending.removed_files_json) == ["src/old.py"]
    assert SessionLocal().query(ScanRun).filter_by(project_id=project_id).count() == 0

    payload["before"] = "a" * 40
    payload["after"] = "c" * 40
    payload["commits"] = [{"added": ["src/second.py"], "modified": [], "removed": []}]
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    second = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push", "X-GitHub-Delivery": "delivery-2"})
    assert second.status_code == 202
    changes = SessionLocal().query(PendingCodeChange).filter_by(project_id=project_id, status="pending").all()
    assert {item.after_commit for item in changes} == {"a" * 40, "c" * 40}
    assert not dispatched

    # The repository settings can invalidate a pending row while preserving history.
    session = SessionLocal()
    superseded = session.query(PendingCodeChange).filter_by(project_id=project_id, after_commit="c" * 40).one()
    superseded.status = "superseded"
    session.commit()
    superseded_id = superseded.id
    SessionLocal.remove()
    headers = {"X-Hub-Signature-256": signature, "X-GitHub-Event": "push"}
    replay = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json",
                         headers={**headers, "X-GitHub-Delivery": "delivery-2"})
    assert replay.status_code == 202 and "pending_change_id" not in replay.get_json()
    fresh = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json",
                         headers={**headers, "X-GitHub-Delivery": "delivery-3"})
    assert fresh.status_code == 202 and fresh.get_json()["pending_change_id"] != superseded_id
    assert SessionLocal().get(PendingCodeChange, superseded_id).status == "superseded"
    SessionLocal.remove()

    payload["ref"] = "refs/heads/feature"
    raw = json.dumps(payload).encode()
    signature = "sha256=" + hmac.new(b"webhook-test-secret", raw, hashlib.sha256).hexdigest()
    ignored = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
        "X-Hub-Signature-256": signature, "X-GitHub-Event": "push"})
    assert ignored.status_code == 202
    assert not dispatched


def test_confirmed_push_change_queues_exact_commit_with_changed_file_scope(monkeypatch):
    # Ensure the isolated test database contains the demo owner used by the route.
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    membership = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first()
    assert membership
    team = session.get(Team, membership.team_id)
    project = Project(team=team, name="Confirmed webhook project",
                      repo_url="https://github.com/example/queued.git")
    session.add_all([team, project]); session.commit()
    project_id = project.id
    pending = PendingCodeChange(
        project_id=project_id, before_commit="b" * 40, after_commit="c" * 40,
        branch="main", selected_paths="server/app.py\nclient/src/App.tsx",
    )
    other_pending = PendingCodeChange(
        project_id=project_id, before_commit="c" * 40, after_commit="d" * 40,
        branch="main", selected_paths="server/other.py",
    )
    session.add_all([pending, other_pending]); session.commit()
    pending_id = pending.id
    SessionLocal.remove()
    dispatched = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: dispatched.append((pid, run_id)))
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    overview = client.get(f"/project/{project_id}")
    assert overview.status_code == 200
    assert b"cccccccccccc" in overview.data and b"dddddddddddd" in overview.data
    token = session_csrf(client)
    response = client.post(
        f"/project/{project_id}/pending-changes/{pending_id}/scan",
        data={"_csrf_token": token, "scan_mode": "changed", "selected_paths": "server/app.py\nclient/src/App.tsx"},
    )
    assert response.status_code == 302
    assert dispatched and dispatched[0][0] == project_id
    queued_run = (SessionLocal().query(ScanRun).filter_by(project_id=project_id, commit_hash="c" * 40).one())
    assert queued_run.status == "queued"
    assert queued_run.scan_mode == "changed"
    assert queued_run.code_scan_include_paths == "server/app.py\nclient/src/App.tsx"
    reviewed = SessionLocal().get(PendingCodeChange, pending_id)
    assert reviewed.status == "scanning"
    assert reviewed.scan_run_id == queued_run.id
    assert SessionLocal().query(PendingCodeChange).filter_by(project_id=project_id, after_commit="d" * 40, status="pending").one()


def test_failed_push_scan_can_be_retried_without_deleting_history(monkeypatch):
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    project = Project(team=team, name="Retry push", repo_url="https://github.com/example/retry")
    session.add(project); session.flush()
    failed_run = ScanRun(project_id=project.id, status="failed", scan_scope="code", scan_profile="code",
                         scan_mode="changed", commit_hash="a" * 40)
    session.add(failed_run); session.flush()
    change = PendingCodeChange(project_id=project.id, after_commit="a" * 40, branch="main", status="failed",
                               selected_paths="app.py", scan_run_id=failed_run.id)
    session.add(change); session.commit()
    project_id, change_id, old_run_id = project.id, change.id, failed_run.id
    SessionLocal.remove()
    monkeypatch.setattr("app.dispatch_scan_job", lambda *_: None)
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert b"aaaaaaaaaaaa" in client.get(f"/project/{project_id}").data
    token = session_csrf(client)
    response = client.post(f"/project/{project_id}/pending-changes/{change_id}/scan", data={
        "_csrf_token": token, "scan_mode": "changed", "selected_paths": "app.py"})
    assert response.status_code == 302
    session = SessionLocal()
    retried = session.get(PendingCodeChange, change_id)
    assert retried.status == "scanning" and retried.scan_run_id != old_run_id
    assert session.get(ScanRun, retried.scan_run_id).commit_hash == "a" * 40
    assert session.get(ScanRun, old_run_id).status == "failed"
