"""Regression tests for SentriAI scan jobs behavior."""

from security_core_support import (
    Base,
    Finding,
    Project,
    ScanRun,
    ScanStopped,
    ScannerError,
    SessionLocal,
    Team,
    TeamMember,
    User,
    _dispatch_next_queued_code_scan,
    _not_applicable,
    _run_interruptible,
    _scan_stop_check,
    app,
    apply_diff_to_status,
    create_engine,
    diff_latest_two_runs,
    hash_password,
    importlib,
    json,
    pytest,
    rate_limiter,
    run_full_scan,
    session_csrf,
    sessionmaker,
    sys,
    time,
)


def test_thread_worker_restart_marks_unfinished_jobs_failed(monkeypatch):
    from sqlalchemy.orm import scoped_session
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    local = scoped_session(sessionmaker(bind=engine))
    monkeypatch.setattr(importlib.import_module("app"), "SessionLocal", local)
    db = local()
    project = Project(team=Team(name="Restart"), name="Example", repo_url="unused")
    db.add(project)
    db.flush()
    run = ScanRun(project_id=project.id, scan_scope="code", status="running", trigger="manual")
    db.add(run)
    db.commit()
    run_id = run.id
    local.remove()
    monkeypatch.setenv("SCAN_WORKER_MODE", "thread")
    importlib.import_module("app").mark_interrupted_scan_jobs()
    db = local()
    try:
        recovered = db.get(ScanRun, run_id)
        assert recovered.status == "failed"
        assert recovered.finished_at is not None
        assert recovered.task_end_reason == "interrupted"
    finally:
        local.remove()
        engine.dispose()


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
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    def scan_then_create_file(*_args):
        (tmp_path / "created-during-scan.py").write_text("pass", encoding="utf-8")
        return []
    monkeypatch.setattr("scanning.pipeline.run_bandit", scan_then_create_file)
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: [])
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
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: _not_applicable("Bandit chỉ phân tích mã Python."))
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: _not_applicable("Không có manifest dependency."))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "completed"
    by_tool = {tool.tool: tool for tool in run.tool_runs}
    assert by_tool["bandit"].status == "not_applicable"
    assert by_tool["osv-scanner"].status == "not_applicable"
    assert "Python" in by_tool["bandit"].error_message


def test_code_scan_with_one_failed_tool_and_clean_completed_tools_is_partial(monkeypatch, tmp_path):
    """A clean result from Semgrep/OSV is still valid fail-soft evidence."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)

    def broken_bandit(*_args):
        raise ScannerError("Bandit runtime unavailable")

    monkeypatch.setattr("scanning.pipeline.run_bandit", broken_bandit)
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: [])

    run = run_full_scan(session, project, scan_scope="code")

    assert run.status == "partial"
    assert run.findings == []
    assert {tool.tool: tool.status for tool in run.tool_runs} == {
        "bandit": "failed", "semgrep": "completed", "osv-scanner": "completed",
    }


def test_stopped_code_scan_keeps_completed_tool_findings(monkeypatch, tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    def stop_during_semgrep(*_args):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "stopping"})
        session.commit()
        raise ScanStopped()
    monkeypatch.setattr("scanning.pipeline.run_semgrep", stop_during_semgrep)
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: pytest.fail("OSV must not start after stop"))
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
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    def cancel_during_semgrep(*_args):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "cancelling"})
        session.commit()
        raise ScanStopped()
    monkeypatch.setattr("scanning.pipeline.run_semgrep", cancel_during_semgrep)
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: pytest.fail("OSV must not start after cancel"))
    run = run_full_scan(session, project, scan_scope="code")
    assert run.status == "cancelled"
    assert session.query(Finding).filter_by(scan_run_id=run.id).count() == 0
    assert run.code_coverage_json is None
    assert all(tool.finding_count == 0 for tool in run.tool_runs)
    assert diff_latest_two_runs(session, project.id)["fixed"] == []
    apply_diff_to_status(session, project.id)
    assert session.get(Finding, old.id).status == "new"


def test_code_scan_keeps_repeated_rule_at_distinct_locations(monkeypatch, tmp_path):
    import scanning.pipeline as pipeline
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    db.add(project); db.commit()
    (tmp_path / "source.py").write_text("x = 1\nx = 1\n", encoding="utf-8")
    monkeypatch.setattr(pipeline, "clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr(pipeline, "cleanup_repo", lambda *_args: None)
    def finding(line):
        return {"tool": "semgrep", "severity": "high", "title": "Test", "file_path": "source.py",
                "line_number": line, "rule_id": "rule", "raw": {"check_id": "rule",
                "start": {"line": line, "col": 1}, "end": {"line": line, "col": 6},
                "extra": {"severity": "ERROR", "lines": "x = 1"}}}
    monkeypatch.setattr(pipeline, "run_bandit", lambda *_args: [])
    monkeypatch.setattr(pipeline, "run_semgrep", lambda *_args: [finding(1), finding(2)])
    monkeypatch.setattr(pipeline, "run_osv_scanner", lambda *_args: [])
    run = run_full_scan(db, project, scan_scope="code")
    assert run.status == "completed"
    assert len(run.findings) == 2
    assert {item.line_number for item in run.findings} == {1, 2}
    assert len({item.fingerprint for item in run.findings}) == 2


def test_code_scan_duplicate_keeps_highest_consistent_evidence(monkeypatch, tmp_path):
    import scanning.pipeline as pipeline
    from scanning.severity_evidence import scanner_evidence_state
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    db.add(project); db.commit()
    (tmp_path / "source.py").write_text("x = 1\nx = 1\n", encoding="utf-8")
    monkeypatch.setattr(pipeline, "clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr(pipeline, "cleanup_repo", lambda *_args: None)
    def finding(line, severity, raw_severity):
        return {"tool": "semgrep", "severity": severity, "title": "Test", "file_path": "source.py",
                "line_number": line, "rule_id": "rule", "raw": {"check_id": "rule",
                "start": {"line": line, "col": 1}, "end": {"line": line, "col": 6},
                "extra": {"severity": raw_severity, "lines": "x = 1"}}}
    monkeypatch.setattr(pipeline, "run_bandit", lambda *_args: [])
    monkeypatch.setattr(pipeline, "run_semgrep", lambda *_args: [
        finding(1, "medium", "WARNING"), finding(1, "high", "ERROR"),
        finding(1, "critical", "WARNING"), finding(2, "low", "INFO"),
    ])
    monkeypatch.setattr(pipeline, "run_osv_scanner", lambda *_args: [])
    run = run_full_scan(db, project, scan_scope="code")
    assert run.status == "completed"
    assert {(item.line_number, item.severity) for item in run.findings} == {(1, "high"), (2, "low")}
    assert all(scanner_evidence_state(item)["severity_consistent"] for item in run.findings)
    assert all(item.due_at is None for item in run.findings)


def test_cancel_during_finding_save_does_not_publish_results(monkeypatch, tmp_path):
    import scanning.pipeline as pipeline
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()
    (tmp_path / "source.py").write_text("x = 1", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr("scanning.pipeline.cleanup_repo", lambda *_args: None)
    monkeypatch.setattr("scanning.pipeline.run_bandit", lambda *_args: [{"tool": "bandit", "severity": "high", "title": "Test",
        "file_path": "source.py", "line_number": 1, "rule_id": "B001", "raw": {}}])
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_args: [])
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_args: [])
    original_selection = pipeline._preferred_duplicate_indices
    def cancel_while_saving(items, fingerprints):
        session.query(ScanRun).filter_by(project_id=project.id, status="running").update({ScanRun.status: "cancelling"})
        session.commit()
        return original_selection(items, fingerprints)
    monkeypatch.setattr("scanning.pipeline._preferred_duplicate_indices", cancel_while_saving)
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
    monkeypatch.setattr("scanning.pipeline.clone_repo", lambda *_args, **_kwargs: pytest.fail("stopped job must not clone"))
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


def test_delete_all_scan_history_does_not_delete_when_a_scan_is_running():
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(name="Active scan owner", email="active-scan-delete@example.test",
                 password_hash=hash_password("owner-pass"), is_email_verified=1)
    team = Team(name="Active scan team")
    db.add_all([owner, team]); db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Active scan", repo_url="https://github.com/example/active")
    db.add(project); db.flush()
    runs = [ScanRun(project_id=project.id, status=status, scan_scope="code", scan_mode="full")
            for status in ("completed", "running")]
    db.add_all(runs); db.commit()
    project_id, run_ids = project.id, [run.id for run in runs]
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "active-scan-delete@example.test", "password": "owner-pass", "_csrf_token": token})
    token = session_csrf(client)
    response = client.post(f"/project/{project_id}/scan-history/delete", data={"_csrf_token": token})
    assert response.status_code == 302
    db = SessionLocal()
    assert all(db.get(ScanRun, run_id) is not None for run_id in run_ids)
    SessionLocal.remove()


def test_next_queued_code_scan_starts_only_when_project_is_idle(monkeypatch):
    session = SessionLocal()
    team = Team(name="Queued dispatcher team")
    project = Project(team=team, name="Queued dispatcher project", repo_url="https://github.com/example/dispatcher.git")
    session.add_all([team, project]); session.commit()
    waiting = ScanRun(project_id=project.id, scan_scope="code", scan_profile="code", status="queued")
    session.add(waiting); session.commit()
    project_id, waiting_id = project.id, waiting.id
    SessionLocal.remove()
    dispatched = []
    monkeypatch.setattr("app.dispatch_scan_job", lambda pid, run_id: dispatched.append((pid, run_id)))
    _dispatch_next_queued_code_scan(project_id)
    assert dispatched == [(project_id, waiting_id)]
    session = SessionLocal()
    session.add(ScanRun(project_id=project_id, scan_scope="code", scan_profile="code", status="running"))
    next_waiting = ScanRun(project_id=project_id, scan_scope="code", scan_profile="code", status="queued")
    session.add(next_waiting); session.commit(); SessionLocal.remove()
    _dispatch_next_queued_code_scan(project_id)
    assert dispatched == [(project_id, waiting_id)]
