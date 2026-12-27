"""No external tools, accounts or network traffic in these tests."""
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace
import json
from pathlib import Path
import subprocess

import pytest
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import sessionmaker

from core.db_migrations import migrate_schema
from core.task_lifetime import TaskLifetime, is_timeout, progress_snapshot, task_note
from models import Base, Project, ScanRun, ScanToolRun, Team
from scanning import pipeline


@pytest.fixture
def job():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        p = Project(team=Team(name="Fixture"), name="Task", repo_url="https://github.com/example/demo",
                    dast_target_url="https://example.org", dast_enabled=1, dast_authorized=1,
                    dast_profile="baseline")
        db.add(p)
        db.flush()
        run = ScanRun(project_id=p.id, scan_profile="baseline", status="queued",
                      repository_generation=p.repository_generation, scan_scope="dast",
                      task_limit_seconds=120)
        db.add(run)
        db.commit()
        yield db, p, run
    engine.dispose()


@pytest.mark.parametrize("limit", [None, 120, 300])
def test_baseline_after_full_code_keeps_route_metadata_separate_from_urls(job, monkeypatch, limit):
    db, project, run = job
    run.task_limit_seconds = limit
    routes = [
        {"method": "GET", "path": "/about", "mount_unknown": False, "file": "views.py"},
        {"method": "GET", "path": "/about", "mount_unknown": False, "file": "urls.py"},
        {"method": "POST", "path": "/about", "mount_unknown": False},
        {"method": "GET", "path": "/private", "mount_unknown": False, "auth_required": True},
        {"method": "GET", "path": "/unknown", "mount_unknown": True},
    ]
    db.add(ScanRun(project_id=project.id, scan_scope="code", scan_mode="full", status="completed",
                   code_coverage_json=json.dumps({"routes": {"items": routes}})))
    db.commit()
    seen = []

    def fake_tool(*args, **kwargs):
        seen.extend(kwargs["seed_guidance"]["code_route_candidates"])
        return _observations()

    result = _mock_baseline(job, monkeypatch, fake_tool)
    assert result.status == "completed" and result.task_end_reason is None
    assert len(result.tool_runs) == 1 and result.tool_runs[0].status == "completed"
    assert len(seen) == 5
    assert [item["eligible"] for item in seen] == [True, True, False, False, False]
    assert [item["origin_scope"] for item in seen] == ["target", "target", None, None, None]
    assert result.task_limit_seconds == limit


def test_route_preparation_error_survives_worker_and_scrubbing(job, monkeypatch, caplog):
    import app
    from sqlalchemy.orm import scoped_session

    db, project, run = job
    pid, rid = project.id, run.id
    worker = scoped_session(sessionmaker(bind=db.get_bind()))
    monkeypatch.setattr(app, "SessionLocal", worker)

    def invalid_metadata(*args, **kwargs):
        raise TypeError("private-value-from-fixture")

    monkeypatch.setattr(pipeline, "_dast_seed_guidance", invalid_metadata)
    monkeypatch.setattr(pipeline, "run_dast_preflight", lambda *a, **k: pytest.fail("preflight started"))
    monkeypatch.setattr(pipeline, "run_zap_scan", lambda *a, **k: pytest.fail("tool started"))
    app._run_scan_in_background(pid, rid)
    app.scrub_scan_error_secrets()
    db.refresh(run)
    assert run.status == "failed" and run.task_end_reason == "execution_error"
    assert not run.tool_runs and not run.dast_preflight_json and not run.dast_discovery_json
    assert "dữ liệu đường dẫn" in run.error_message and "ZAP chưa khởi chạy" in run.error_message
    assert pipeline.dast_failure_notice(run) == run.error_message
    assert "stage=route_metadata error=TypeError" in caplog.text
    assert "private-value-from-fixture" not in run.error_message + caplog.text


def test_generic_history_does_not_invent_a_specific_failure(job):
    _, _, run = job
    run.status = "failed"
    run.task_end_reason = "execution_error"
    run.error_message = pipeline.summarize_dast_failure(TypeError("unavailable"))
    old = run.error_message
    notice = pipeline.dast_failure_notice(run)
    assert "Chưa có bản ghi chạy ZAP" in notice and "đường dẫn" not in notice
    assert run.error_message == old
    run.tool_runs.append(ScanToolRun(tool="zap", status="failed"))
    assert not pipeline.dast_failure_notice(run)
    run.tool_runs.clear()
    run.dast_preflight_json = "{}"
    assert not pipeline.dast_failure_notice(run)


def test_no_delay_on_late_auth_response(job, monkeypatch):
    clock = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: TaskLifetime(seconds, clock=lambda: clock[0]))
    def delayed_response(url, **kwargs):
        assert kwargs["timeout"] == 0.25 and not kwargs["allow_redirects"]
        clock[0] = 121
        return object()  # A late response must not be inspected.
    monkeypatch.setattr(pipeline.requests, "post", delayed_response)
    def prepare(*args, **kwargs):
        clock[0] = 119.75
        pipeline._get_api_auth_header(dict(login_url="https://example.test/", username_field="name",
            password_field="secret", username="fixture", password="fixture"))
        pytest.fail("accepted late login")
    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: pytest.fail("tool started"), prepare)
    assert run.status == "stopped" and run.task_end_reason == "task_limit"
    assert not run.findings and not run.dast_discovery_json


@pytest.mark.parametrize("limit", [120, 300])
def test_sleeping_process_interrupts_with_time_for_cleanup(job, monkeypatch, limit):
    import sys
    import time
    db, _, row = job
    row.task_limit_seconds = limit
    db.commit()
    clock = [0]
    timer = TaskLifetime(limit)
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda s: timer)
    def tool(*a, **kw):
        timer.deadline = time.monotonic() + 5.25
        clock[0] = time.monotonic()
        pipeline._run_interruptible([sys.executable, "-c", "import time; time.sleep(20)"], timeout=15)
        pytest.fail("dummy process ran to completion")
    run = _mock_baseline(job, monkeypatch, tool)
    assert time.monotonic() - clock[0] < 10
    assert run.status == "stopped" and run.task_end_reason == "closing_budget"
    events = json.loads(run.task_timing_json)["elapsed_at"]
    assert events["process_started"] <= events["stop_started"] <= events["stop_confirmed"] <= events["results_ready"]


def test_manual_cancel_interrupts_wait_without_resending_input(job, monkeypatch):
    db, _, row = job
    class Blocked:
        returncode = None

        def __init__(self, cmd, **kw):
            assert "--name" in cmd
            self.first = True

        def communicate(self, input=None, timeout=None):
            if self.returncode is not None:
                return "", ""
            assert 0 < timeout <= 0.75
            if self.first:
                assert input == "fixture-input"
                self.first = False
            else:
                assert input is None
                row.status = "cancelling"
                db.commit()
            raise subprocess.TimeoutExpired("fixture", timeout)

        def poll(self):
            return self.returncode

    proc = None
    def spawn(*a, **kw):
        nonlocal proc
        proc = Blocked(*a, **kw)
        return proc
    def stop(command, **kw):
        assert command[:3] == ["docker", "rm", "-f"]
        proc.returncode = 1
        return subprocess.CompletedProcess([], 0, "", "")
    monkeypatch.setattr(subprocess, "Popen", spawn)
    monkeypatch.setattr(subprocess, "run", stop)
    def prepare(*args, **kwargs):
        pipeline.preparation_command(["docker", "run", "--rm", "fixture"], input="fixture-input", timeout=120)
        pytest.fail("accepted interrupted probe")
    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: pytest.fail("tool started"), prepare)
    assert run.status == "cancelled" and not run.findings and run.task_end_reason is None


def test_late_result_consistent_in_ai_and_three_reports(job, monkeypatch):
    from app import build_project_report_data, project_report_markdown, project_report_pdf, project_report_docx
    from services.ai_policy import minimal_finding_evidence
    from services.finding_verification import rescan_verification_state
    from io import BytesIO
    from docx import Document
    db, project, _ = job
    clock = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: TaskLifetime(seconds, clock=lambda: clock[0]))
    def late(*args, **kwargs):
        clock[0] = 122
        return _observations()
    run = _mock_baseline(job, monkeypatch, late)
    assert run.status == "partial" and task_note(run).startswith("Đã đạt mốc dừng")
    finding = run.findings[0]
    assert not rescan_verification_state(db, finding)["can_verify"]
    assert "Kết quả một phần" in minimal_finding_evidence(finding)["sources"][0]["content"]
    data = build_project_report_data(db, project.id, "all", run.id)
    text = project_report_markdown(project, data)
    assert "Hoàn tất một phần" in text and "Đã đạt mốc dừng" in text
    assert data["total_findings"] == 1
    doc = Document(BytesIO(project_report_docx(project, data)))
    assert "Đã đạt mốc dừng" in " ".join(p.text for p in doc.paragraphs)
    assert project_report_pdf(project, data).startswith(b"%PDF")


@pytest.mark.parametrize("preset,label", [
    ("demo", "Nhanh · tối đa 1 phút"), ("balanced", "Tiêu chuẩn · tối đa 4 phút"),
    ("deep", "Chuyên sâu · tối đa 20 phút"), ("advanced", "Nâng cao · 8 phút (cũ)"),
    ("fast", "Nhanh · 2 phút (cũ)"),
])
def test_active_step_label_independent_of_task_target(job, preset, label):
    from app import build_project_report_data, project_report_markdown
    from dast.dast_config import dast_preset_label

    db, project, run = job
    run.status = "completed"
    run.dast_target_snapshot = project.dast_target_url
    run.dast_scan_preset = preset
    assert dast_preset_label(preset) == label
    for profile, seconds in (("active", None), ("active", 300), ("baseline", 120)):
        run.scan_profile = profile
        run.task_limit_seconds = seconds
        db.flush()
        data = build_project_report_data(db, project.id, "all", run.id)
        text = project_report_markdown(project, data)
        assert (f"Giới hạn riêng của bước Active: {label}" in text) == (profile == "active")
        if seconds:
            assert f"Mục tiêu toàn tác vụ · {seconds // 60} phút" in text
        else:
            assert "Mục tiêu toàn tác vụ" not in text


def test_pinned_zap_structure_unchanged(tmp_path):
    from dast.dast_config import DEFAULT_ZAP_DOCKER_IMAGE
    assert DEFAULT_ZAP_DOCKER_IMAGE.endswith(":2.16.1")
    for minutes in (1, 4, 20):
        plan_path = pipeline._write_client_spider_plan(str(tmp_path), "https://example.test", 5, minutes)
        plan = json.loads(Path(plan_path).read_text(encoding="utf8"))
        assert "maxDuration" not in plan["env"]["parameters"]
        params = {j["type"]: j["parameters"] for j in plan["jobs"]}
        assert params["activeScan"]["maxScanDurationInMins"] == minutes
        assert params["activeScan"]["maxRuleDurationInMins"] == 1
        assert params["report"]["template"] == "traditional-json"
    doc = {"@version": "2.16.1", "site": [{"alerts": [{"riskcode": "1",
           "instances": [{"uri": "https://example.test/", "method": "GET"}]}]}]}
    report = tmp_path / "test.json"
    report.write_text(json.dumps(doc), encoding="utf8")
    assert pipeline._read_job_report(str(tmp_path), report) == doc


@pytest.mark.parametrize("old_limit", [120, 300])
@pytest.mark.parametrize("profile,preset", [
    ("baseline", "balanced"), ("active", "demo"), ("active", "balanced"), ("active", "deep"),
])
def test_new_dast_job_does_not_inherit_historical_deadline(job, old_limit, profile, preset):
    from app import _queue_scan

    db, project, previous = job
    previous.status = "stopped"
    previous.task_limit_seconds = old_limit
    previous.task_end_reason = "task_limit"
    db.commit()
    current = _queue_scan(db, project.id, None, "manual", "dast", profile, preset)
    db.expire_all()
    assert current.task_limit_seconds is None and task_note(current) == ""
    assert (current.scan_profile, current.dast_scan_preset) == (profile, preset)
    assert previous.task_limit_seconds == old_limit
    assert f"{old_limit // 60} phút" in task_note(previous)


@pytest.mark.parametrize("duration", [None, 120, 300])
def test_deadline_exactly_once(job, duration):
    session, project, run = job
    run.status = "running"
    session.commit()
    now = [100]
    timer = TaskLifetime(duration, clock=lambda: now[0])
    now[0] += (duration or 10000) - 0.01
    assert not timer.stop_due(session, project.id, run.id)
    now[0] += 0.02
    for _ in range(2):
        assert timer.stop_due(session, project.id, run.id) == (duration is not None)
    session.refresh(run)
    assert run.status == ("stopping" if duration else "running")
    assert run.task_end_reason == ("task_limit" if duration else None)


@pytest.mark.parametrize("status", ["queued", "stopping", "cancelling", "completed", "failed", "cancelled"])
def test_late_deadline_does_not_override_manual_or_terminal_state(job, status):
    db, p, run = job
    run.status = status
    db.commit()
    clock = [0]
    timer = TaskLifetime(120, clock=lambda: clock[0])
    clock[0] = 150
    timer.stop_due(db, p.id, run.id)
    db.refresh(run)
    assert run.status == status and run.task_end_reason is None and not timer.reached


def test_time_does_not_consume_queue_delay_or_fabricate_phase():
    start = datetime(2026, 1, 1)
    row = SimpleNamespace(status="queued", created_at=start, started_at=None, finished_at=None,
                          task_limit_seconds=120, task_end_reason=None, scan_scope="dast", has_preflight=False)
    now = (start + timedelta(seconds=455)).replace(tzinfo=timezone.utc)
    queued = progress_snapshot(row, [], now)
    assert queued["elapsed_seconds"] is None and queued["queue_seconds"] == 455
    row.status = "running"
    row.started_at = start + timedelta(seconds=400)
    tools = [SimpleNamespace(status="running")]
    running = progress_snapshot(row, tools, now)
    assert running["elapsed_seconds"] == 55 and running["remaining_seconds"] == 65
    row.has_preflight = True
    assert progress_snapshot(row, tools, now)["phase"] == "Đang chạy công cụ"
    row.finished_at = row.started_at + timedelta(seconds=128)
    row.status = "partial"
    row.task_end_reason = "task_limit"
    final = progress_snapshot(row, tools, now + timedelta(seconds=500))
    assert final["elapsed_seconds"] == 128 and final["remaining_seconds"] == 0
    assert "2 phút" in task_note(row)
    assert final["total_seconds"] == 528


@pytest.mark.parametrize("mode,expected,reason", [
    ("empty", "stopped", "task_limit"), ("partial", "partial", "task_limit"),
    ("late", "partial", "task_limit"),
    ("preflight", "stopped", "task_limit"), ("timeout", "failed", "tool_timeout"),
    ("unconfirmed", "failed", "unconfirmed"), ("normal", "completed", None),
])
def test_worker_deadline_and_partial_evidence(job, monkeypatch, mode, expected, reason):
    db, p, row = job
    clock = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: TaskLifetime(seconds, clock=lambda: clock[0]))

    def preflight(*args, **kwargs):
        if mode == "preflight":
            clock[0] = 121
        return {"checks": {"target": {"reachable": True}}, "auth_status": "not_configured"}

    def fake_tool(*args, **kwargs):
        assert mode != "preflight"
        if mode == "timeout":
            raise subprocess.TimeoutExpired("private-command", 2)
        if mode == "normal":
            return []
        clock[0] = 120
        if mode != "late":
            assert pipeline._scan_stop_check.get()()
        if mode == "unconfirmed":
            raise pipeline.ScanStopUnconfirmed("stop unconfirmed")
        if mode == "empty":
            raise pipeline.ScanStopped()
        url = "https://example.org/"
        return [dict(tool="zap", severity="low", title="Example", file_path=url, rule_id="10021",
                     line_number=None, raw={"alert": {"riskcode": "1"}, "instance": {"uri": url, "method": "GET"}})]

    monkeypatch.setattr(pipeline, "run_zap_scan", fake_tool)
    monkeypatch.setattr(pipeline, "run_dast_preflight", preflight)
    result = pipeline.run_full_scan(db, p, scan_run=row, scan_scope="dast")
    assert result.status == expected and result.task_end_reason == reason
    assert result.finished_at and result.started_at
    assert "private-command" not in (result.error_message or "")
    assert not db.query(ScanToolRun).filter_by(status="running").count()
    assert len(result.findings) == int(mode in ("partial", "late"))
    if mode == "partial":
        assert result.findings[0].raw_output and result.findings[0].severity == "low"


def test_timeout_chain_and_legacy_schema():
    error = RuntimeError()
    error.__cause__ = TimeoutError()
    assert is_timeout(error)
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with engine.begin() as conn:
        conn.exec_driver_sql("ALTER TABLE scan_runs DROP COLUMN task_limit_seconds")
        conn.exec_driver_sql("ALTER TABLE scan_runs DROP COLUMN task_end_reason")
        conn.exec_driver_sql("ALTER TABLE scan_runs DROP COLUMN task_timing_json")
        conn.exec_driver_sql("INSERT INTO scan_runs (id, project_id, status, repository_generation, trigger, scan_scope, scan_profile, scan_mode) VALUES (9, 2, 'completed', 1, 'manual', 'dast', 'baseline', 'full')")
    for _ in range(2):
        migrate_schema(engine)
    assert {"task_limit_seconds", "task_end_reason", "task_timing_json"} <= {c["name"] for c in inspect(engine).get_columns("scan_runs")}
    with engine.connect() as conn:
        assert conn.exec_driver_sql("SELECT status,task_limit_seconds,task_end_reason FROM scan_runs WHERE id=9").one() == ("completed", None, None)


def test_queued_legacy_start_does_not_charge_the_worker():
    created = datetime(2026, 1, 1)
    item = SimpleNamespace(created_at=created, started_at=created, finished_at=None, status="queued",
                           task_limit_seconds=120, task_end_reason=None)
    result = progress_snapshot(item, [], created + timedelta(minutes=6))
    assert result["queue_seconds"] == 360
    assert result["elapsed_seconds"] is None and result["remaining_seconds"] is None


def _mock_baseline(job, monkeypatch, scanner, preflight=None):
    db, p, row = job
    monkeypatch.setattr(pipeline, "run_dast_preflight", preflight or (lambda *a, **kw: {
        "checks": {"target": {"reachable": True}}, "auth_status": "not_configured"}))
    monkeypatch.setattr(pipeline, "run_zap_scan", scanner)
    return pipeline.run_full_scan(db, p, scan_run=row, scan_scope="dast")


def _observations():
    data = pipeline.ZapFindings()
    data.discovery = {"total": 1, "urls": ["https://example.org/about"]}
    data.append(dict(tool="zap", severity="low", title="Fixture", file_path="https://example.org/about",
                     line_number=None, rule_id="10021",
                     raw={"alert": {"riskcode": "1"}, "instance": {"method": "GET", "uri": "https://example.org/about"}}))
    return data


def test_return_at_deadline_keeps_evidence_without_completed_tool(job, monkeypatch):
    now = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda limit: TaskLifetime(limit, clock=lambda: now[0]))

    def fake(*a, **kw):
        now[0] = 120
        return _observations()

    result = _mock_baseline(job, monkeypatch, fake)
    assert result.status == "partial" and len(result.findings) == 1
    assert result.tool_runs[0].status != "completed"


def test_stopped_dast_does_not_publish_partial_inventory(job, monkeypatch):
    published = []
    monkeypatch.setattr(pipeline, "upsert_endpoint_entries", lambda *a: published.append(True))

    def fake(*a, **kw):
        out = _observations()
        out.stopped = True
        return out

    result = _mock_baseline(job, monkeypatch, fake)
    assert result.status == "stopped" and result.dast_discovery_json
    assert not published


def test_stale_worker_cannot_publish_into_final_run(job, monkeypatch):
    db, _, row = job

    def fake(*a, **kw):
        db.query(ScanRun).filter_by(id=row.id).update({
            "status": "failed", "task_end_reason": "interrupted", "finished_at": datetime.now(timezone.utc)})
        db.commit()
        return _observations()

    run = _mock_baseline(job, monkeypatch, fake)
    assert run.status == "failed" and run.task_end_reason == "interrupted"
    assert not run.findings and not run.dast_discovery_json


def test_incorrect_scope_cannot_claim_queued_work(job, monkeypatch):
    db, p, row = job
    row.scan_scope = "code"
    db.commit()
    called = []
    with pytest.raises(pipeline.ScannerError):
        _mock_baseline(job, monkeypatch, lambda *a, **k: called.append(True) or [])
    assert not called and row.status == "queued"


def test_unconfirmed_stop_is_not_described_as_a_confirmed_stop():
    text = pipeline.summarize_dast_failure(pipeline.ScanStopUnconfirmed("stop uncertain"))
    assert "chưa xác nhận" in text.lower() or "không xác nhận" in text.lower()
    assert "đã bị dừng" not in text.lower()


def test_failed_shutdown_is_not_retried_or_marked_successful(monkeypatch):
    class Process:
        returncode = 0
        count = 0

        def communicate(self, timeout=None):
            self.count += 1
            if self.count < 3:
                raise subprocess.TimeoutExpired("fixture", 1)
            return "", ""

        def poll(self):
            return self.returncode

        def kill(self):
            pass

    monkeypatch.setattr(pipeline.subprocess, "Popen", lambda *a, **kw: Process())
    attempts = []
    calls = iter([False, True, True, True])
    token = pipeline._scan_stop_check.set(lambda: next(calls))
    try:
        with pytest.raises(pipeline.ScanStopUnconfirmed):
            pipeline._run_interruptible(["fixture"], timeout=20, on_stop=lambda save: attempts.append(save) or False)
        assert attempts.count(True) == 1
    finally:
        pipeline._scan_stop_check.reset(token)


def _fake_report(monkeypatch, contents, *, timeout=False, stopped=False):
    def inert(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        if contents is not None:
            (directory / "report.json").write_text(contents, encoding="utf-8")
        if timeout:
            raise subprocess.TimeoutExpired("private-command", 1)
        return subprocess.CompletedProcess([], 0, "", ""), stopped

    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "_run_interruptible", inert)
    monkeypatch.setattr(pipeline, "run_dast_preflight", lambda *a, **kw: {
        "checks": {"target": {"reachable": True}}, "auth_status": "not_configured"})


@pytest.mark.parametrize("content", ["{", "{}", "null", '{"site": {}}', '{"site": [null]}',
                                     '{"site": [{"alerts": [{"instances": "bad"}]}]}'])
def test_invalid_document_never_means_zero_findings(job, monkeypatch, content):
    db, p, row = job
    _fake_report(monkeypatch, content)
    run = pipeline.run_full_scan(db, p, scan_scope="dast", scan_run=row)
    assert run.status == "failed" and run.task_end_reason == "invalid_report"
    assert run.tool_runs[0].status == "failed" and not run.findings


@pytest.mark.parametrize("report,expected", [(None, "failed"), ("zero", "failed"), ("valid", "partial")])
def test_tool_timeout_preserves_only_available_results(job, monkeypatch, report, expected):
    db, p, row = job
    items = [{"pluginid": "10021", "alert": "Demo", "riskcode": "1", "instances": [
        {"method": "GET", "uri": "https://example.org/about"}]}] if report == "valid" else []
    data = json.dumps({"site": [{"alerts": items}]}) if report else None
    _fake_report(monkeypatch, data, timeout=True)
    run = pipeline.run_full_scan(db, p, scan_scope="dast", scan_run=row)
    assert run.status == expected and run.task_end_reason == "tool_timeout"
    assert run.tool_runs[0].status != "completed"
    assert "private-command" not in str(run.error_message)
    assert len(run.findings) == int(report == "valid")
    if run.findings:
        assert run.findings[0].raw_output and run.findings[0].severity == "low"


@pytest.mark.parametrize("state", ["partial", "stopped"])
def test_incomplete_observation_prevents_using_an_older_clean_run(state):
    from test_dast_verification_and_groups import _fixture, _receipt
    from services.finding_verification import rescan_verification_state
    from models import Finding
    db, finding, clean = _fixture()
    clean.dast_discovery_json = _receipt()
    db.commit()
    assert rescan_verification_state(db, finding)["can_verify"]
    later = ScanRun(**{name: getattr(clean, name) for name in (
        "project_id", "repository_generation", "scan_scope", "scan_profile", "dast_target_snapshot",
        "dast_scan_preset", "dast_target_type", "dast_web_discovery", "dast_preflight_json", "dast_discovery_json")},
        status=state, created_at=clean.created_at + timedelta(seconds=1))
    db.add(later)
    db.flush()
    assert rescan_verification_state(db, finding)["can_verify"]
    later.findings.append(Finding(**{name: getattr(finding, name) for name in (
        "tool", "severity", "title", "fingerprint", "file_path", "rule_id", "raw_output")}))
    db.commit()
    check = rescan_verification_state(db, finding)
    assert not check["can_verify"] and check["state"] == "still_present"
    assert rescan_verification_state(db, finding, as_of=clean.created_at)["can_verify"]
    later.dast_discovery_json = json.dumps({"auth_identity_key": "other-session"})
    db.commit()
    assert rescan_verification_state(db, finding)["can_verify"]
    db.close()


def test_job_cap_includes_preflight_but_not_queue(job, monkeypatch):
    now = [0.0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda limit: TaskLifetime(limit, clock=lambda: now[0]))

    def delayed(*a, **kw):
        now[0] = 118.0
        assert pipeline._bounded_job_wait(45) == 2
        now[0] = 120.0
        raise subprocess.TimeoutExpired("private-command", 2)

    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: pytest.fail("tool started"), delayed)
    assert run.status == "stopped" and run.task_end_reason == "task_limit"
    timeline = json.loads(run.task_timing_json)
    assert timeline["elapsed_at"]["preflight_finished"] == 120
    assert "tool_started" not in timeline["elapsed_at"]
    assert pipeline._job_lifetime.get() is pipeline._scan_stop_check.get() is None


def test_sqlite_competing_dast_requests_claim_once(tmp_path):
    from app import _queue_scan
    from concurrent.futures import ThreadPoolExecutor
    from threading import Barrier
    engine = create_engine("sqlite:///" + (tmp_path / "queue.sqlite").as_posix())
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)
    with session() as db:
        db.add(Project(team=Team(name="Queue"), name="Test", repo_url="unused"))
        db.commit()
    ready = Barrier(2)

    def queue():
        with session() as db:
            ready.wait(timeout=5)
            run = _queue_scan(db, 1, None, "manual", scan_scope="dast", task_limit_seconds=120)
            return run.id if run else None

    with ThreadPoolExecutor(2) as pool:
        ids = list(pool.map(lambda _: queue(), range(2)))
    assert ids.count(None) == 1
    with session() as db:
        run = db.query(ScanRun).one()
        assert run.started_at is None and run.status == "queued"
        run.status = "stopped"
        db.commit()
        assert _queue_scan(db, 1, None, "manual", "dast").display_order == 2
    engine.dispose()


@pytest.mark.parametrize("state", ["stopping", "cancelling"])
def test_manual_signal_precedes_expiry_during_collection(job, monkeypatch, state):
    db, _, row = job
    now = [0.0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda limit: TaskLifetime(limit, clock=lambda: now[0]))

    def finish(*a, **kw):
        now[0] = 121
        row.status = state
        db.commit()
        return _observations()

    run = _mock_baseline(job, monkeypatch, finish)
    canceled = state == "cancelling"
    assert run.status == ("cancelled" if canceled else "stopped")
    assert run.task_end_reason is None
    assert bool(run.findings) == bool(run.tool_runs[0].finding_count) == (not canceled)
    assert bool(run.dast_discovery_json) == (not canceled)
    assert "stop_requested" in json.loads(run.task_timing_json)["elapsed_at"]


@pytest.mark.parametrize("seconds", [120, 300, None])
def test_phase_timing_is_relative_and_bounded_to_the_job(job, monkeypatch, seconds):
    db, _, row = job
    row.task_limit_seconds = seconds
    db.commit()
    now = [7.25]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda limit: TaskLifetime(limit, clock=lambda: now[0]))

    def preflight(*a, **kw):
        now[0] += 4.5
        return {"checks": {}, "auth_status": "not_configured"}

    def fake(*a, **kw):
        now[0] += 30.125
        return _observations()

    run = _mock_baseline(job, monkeypatch, fake, preflight)
    assert run.status == "completed" and run.task_end_reason is None
    meta = json.loads(run.task_timing_json)
    assert meta == {"version": 2, "limit_seconds": seconds,
                    "durations": {"preparation": 4.5, "tool": 30.125, "processing": 0, "storage": 0},
                    "elapsed_at": {
        "preparation_started": 0, "preparation_finished": 4.5,
        "preflight_started": 0, "preflight_finished": 4.5, "tool_started": 4.5,
        "tool_finished": 34.625, "processing_started": 34.625, "processing_finished": 34.625,
        "saving_started": 34.625, "save_prepared": 34.625, "results_ready": 34.625}}
    assert not pipeline._job_lifetime.get()


def test_bounded_wait_never_rounds_up_to_a_minute(monkeypatch):
    from dast.dast_runtime import ensure_zap_image_available
    seen = []

    def inert(*args, **kwargs):
        seen.append(kwargs["timeout"])
        return subprocess.CompletedProcess([], int(len(seen) == 1), "", "")

    monkeypatch.setattr(subprocess, "run", inert)
    remaining = iter([1.25, 0.25])
    ensure_zap_image_available("example/image", bound_wait=lambda cap: min(next(remaining), cap))
    assert seen == [1.25, 0.25]


def test_timeout_without_confirmed_stop_never_imports_an_artifact(job, monkeypatch):
    def fail(*args, **kwargs):
        raise pipeline.ScanStopUnconfirmed("private-command")

    run = _mock_baseline(job, monkeypatch, fail)
    assert run.status == "failed" and run.task_end_reason == "unconfirmed"
    assert not run.findings and not run.dast_discovery_json
    assert "private-command" not in (run.error_message + run.tool_runs[0].error_message)


def test_invalid_report_cannot_refer_to_an_external_file(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    other = tmp_path / "report.json"
    other.write_text('{"site": []}', encoding="utf-8")
    with pytest.raises(pipeline.InvalidScanReport):
        pipeline._read_job_report(work, other)


def test_stop_when_consumer_crashes_is_bounded_and_sanitized(monkeypatch):
    class Process:
        returncode = None

        def communicate(self, timeout=None):
            assert timeout is not None
            raise subprocess.TimeoutExpired("private-command", timeout)

        def poll(self):
            return self.returncode

        def kill(self):
            self.returncode = 1

    monkeypatch.setattr(pipeline.subprocess, "Popen", lambda *a, **kw: Process())
    decisions = iter([False, True])
    token = pipeline._scan_stop_check.set(lambda: next(decisions))
    try:
        with pytest.raises(pipeline.ScanStopUnconfirmed) as err:
            pipeline._run_interruptible(["fixture"], timeout=10, on_stop=lambda save: True)
        assert "private-command" not in str(err.value)
    finally:
        pipeline._scan_stop_check.reset(token)


@pytest.mark.parametrize("outcome", ["removed", "refused", "unreachable"])
def test_preflight_timeout_checks_cleanup_confirmation(job, monkeypatch, outcome):
    db, p, row = job
    now = [1]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda limit: TaskLifetime(limit, clock=lambda: now[0]))
    monkeypatch.setattr(pipeline, "run_zap_scan", lambda *a, **kw: pytest.fail("tool ran"))
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: now.__setitem__(0, 119))
    calls = []

    class Probe:
        def __init__(self, cmd, **kw):
            calls.append(cmd)
            self.returncode = None

        def communicate(self, timeout, input=None):
            if self.returncode is not None:
                return "", ""
            assert input and 0 < timeout <= 2
            now[0] = 121
            raise subprocess.TimeoutExpired("private-command", 2)

        def poll(self):
            return self.returncode

        def kill(self):
            self.returncode = 1

    def inert(cmd, **kw):
        calls.append(cmd)
        if outcome == "unreachable":
            raise OSError("private-command")
        if outcome == "removed":
            Probe.latest.returncode = 1
        return subprocess.CompletedProcess([], int(outcome != "removed"), "", "")

    def start(*args, **kwargs):
        Probe.latest = Probe(*args, **kwargs)
        return Probe.latest

    monkeypatch.setattr(subprocess, "Popen", start)
    monkeypatch.setattr(subprocess, "run", inert)
    run = pipeline.run_full_scan(db, p, scan_run=row, scan_scope="dast")
    assert len(calls) == 2 and calls[1][-1] == calls[0][calls[0].index("--name") + 1]
    assert "private-command" not in str(run.error_message)
    assert not run.findings
    if outcome == "removed":
        assert (run.status, run.task_end_reason) == ("stopped", "task_limit")
    else:
        assert (run.status, run.task_end_reason) == ("failed", "unconfirmed")


def test_stop_with_one_snapshot_and_cleanup_only_fallback(monkeypatch):
    class Process:
        returncode = None

        def communicate(self, timeout=None):
            assert timeout
            if self.returncode is None:
                raise subprocess.TimeoutExpired("fixture", 1)
            return "", ""

        def poll(self):
            return self.returncode

    process = Process()
    monkeypatch.setattr(subprocess, "Popen", lambda *a, **kw: process)
    checks = iter([False, True])
    signals = []

    def stop(save):
        signals.append(save)
        if not save:
            process.returncode = 1
            return True
        return False

    token = pipeline._scan_stop_check.set(lambda: next(checks))
    timer = TaskLifetime(120)
    clock_token = pipeline._job_lifetime.set(timer)
    try:
        _, stopped = pipeline._run_interruptible(["fixture"], timeout=20, on_stop=stop)
        assert stopped and signals == [True, False] and "stop_confirmed" in timer.events
    finally:
        pipeline._scan_stop_check.reset(token)
        pipeline._job_lifetime.reset(clock_token)


def test_hard_timeout_stops_only_the_local_dummy_process(tmp_path):
    import sys
    marker = tmp_path / "not_written.txt"
    dummy = ["import pathlib, time", "time.sleep(6)", f"pathlib.Path({str(marker)!r}).touch()"]
    token = pipeline._scan_stop_check.set(lambda: False)
    try:
        with pytest.raises(subprocess.TimeoutExpired):
            pipeline._run_interruptible([sys.executable, "-c", "\n".join(dummy)], timeout=0.25)
        assert not marker.exists()
    finally:
        pipeline._scan_stop_check.reset(token)


def test_restart_does_not_relabel_a_limit_or_an_invalid_document():
    for text in ("Đã đạt mốc dừng tác vụ. Chỉ giữ kết quả đã nhận.",
                 "Công cụ hết thời gian chờ.", "Báo cáo công cụ không hợp lệ hoặc chưa ghi xong."):
        assert pipeline.summarize_dast_failure(text) == text


def test_missing_auth_confirmation_cannot_fall_back_to_public(job, monkeypatch):
    db, p, row = job
    p.dast_auth_enabled = 1
    db.commit()
    monkeypatch.setattr(pipeline, "decrypt_secret", lambda value: "fixture-only")
    result = _mock_baseline(job, monkeypatch, lambda *a, **kw: pytest.fail("no auth proof"),
                            lambda *a, **kw: {"checks": {}, "auth_status": "unverified"})
    assert result.status == "failed" and not result.findings
    assert "fixture-only" not in result.error_message
    assert "tool_started" not in json.loads(result.task_timing_json)["elapsed_at"]


@pytest.mark.parametrize("state", ["queued", "running", "stopping", "cancelling"])
def test_interrupted_dast_keeps_historic_observations_and_closes_its_tool(job, monkeypatch, state):
    import app
    from sqlalchemy.orm import scoped_session
    db, p, row = job
    local = scoped_session(sessionmaker(bind=db.get_bind()))
    monkeypatch.setattr(app, "SessionLocal", local)
    monkeypatch.setenv("SCAN_WORKER_MODE", "thread")
    row.status = state
    row.dast_discovery_json = '{"total":1}'
    db.add(ScanToolRun(scan_run_id=row.id, tool="zap", status="running"))
    db.commit()
    app.mark_interrupted_scan_jobs()
    db.refresh(row)
    assert row.status == "failed" and row.task_end_reason == "interrupted"
    assert row.finished_at and row.tool_runs[0].status == "failed"
    assert row.tool_runs[0].finished_at and row.dast_discovery_json == '{"total":1}'
    local.remove()


def test_incomplete_run_is_not_republished_by_rebuilding_the_index(job):
    from dast.dast_endpoint_inventory import rebuild_endpoint_inventory_from_history
    db, project, row = job
    row.status = "stopped"
    row.dast_target_snapshot = project.dast_target_url
    row.dast_discovery_json = json.dumps({"urls": ["https://example.org/about"]})
    db.commit()
    summary = rebuild_endpoint_inventory_from_history(
        db, project.id, repository_generation=project.repository_generation,
        target_snapshot=project.dast_target_url, target=project.dast_target_url)
    assert summary["dast_runs_replayed"] == 0 and row.dast_discovery_json


def test_deadline_expires_between_inventory_batches(job, monkeypatch):
    from models import DastEndpointInventory
    db, _, _ = job
    now = [0]
    timer = TaskLifetime(120, clock=lambda: now[0])
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: timer)
    real = pipeline.upsert_endpoint_entries
    checks = []

    def during_inventory(session, pid, entries, rid, generation, expired):
        def advance():
            checks.append(None)
            if len(checks) == 2:
                now[0] = 121
            return expired()
        count = real(session, pid, entries, rid, generation, advance)
        assert count == 128
        return count

    monkeypatch.setattr(pipeline, "upsert_endpoint_entries", during_inventory)
    data = _observations()
    data.discovery = {"urls": ["https://example.org/page/" + str(i) for i in range(300)], "total": 300}
    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: data)
    assert len(checks) == 2 and run.status == "partial"
    assert len(run.findings) == 1 and len(json.loads(run.dast_discovery_json)["urls"]) == 300
    assert db.query(DastEndpointInventory).count() == 0


def test_batched_storage_preserves_scope_sources_and_earliest_observation(job):
    from models import DastEndpointInventory
    db, p, _ = job
    target = dict(origin_scope="target", target_key="https://example.test", method="GET",
                  path="/resource", source="dast")
    put = pipeline.upsert_endpoint_entries
    put(db, p.id, [target], 1, 1)
    db.flush()
    records = [dict(target, source="openapi"), dict(target, source="code")]
    records.extend(dict(target, path="/item-" + str(i)) for i in range(130))
    records.extend([dict(target, source="dast_url"), dict(target, method="POST"),
                    dict(target, origin_scope="extra", target_key="https://example.test:8000")])
    assert put(db, p.id, records, 2, 1, lambda: False) == len(records)
    put(db, p.id, [target], 3, 2, lambda: False)
    db.commit()
    rows = db.query(DastEndpointInventory).filter_by(path="/resource")
    assert rows.count() == 4
    record = rows.filter_by(repository_generation=1, method="GET", origin_scope="target").one()
    assert record.first_seen_run_id == 1 and record.last_seen_run_id == 2
    assert record.source_code == record.source_openapi == record.source_dast == record.source_site_tree == 1
    assert db.query(DastEndpointInventory).count() == 134


@pytest.mark.parametrize("limit", [120, 300])
def test_reserve_prevents_start_close_to_deadline(job, monkeypatch, limit):
    db, _, row = job
    row.task_limit_seconds = limit
    db.commit()
    now = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: TaskLifetime(seconds, clock=lambda: now[0]))

    def prepare(*args, **kwargs):
        now[0] = limit - 3
        return {"checks": {}}

    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: pytest.fail("tool started"), prepare)
    assert run.status == "stopped" and run.task_end_reason == "closing_budget"
    assert "tool_started" not in json.loads(run.task_timing_json)["elapsed_at"]
    assert "Đã đạt mốc" not in task_note(run)


def test_reserve_only_closes_active_wait_not_finished_data(job, monkeypatch):
    now = [0]
    timer = TaskLifetime(120, clock=lambda: now[0])
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: timer)

    def operator(*args, **kwargs):
        now[0] = 114.75
        assert timer.wait(25) == 0.25
        now[0] = 115
        assert pipeline._scan_stop_check.get()()
        return _observations()

    run = _mock_baseline(job, monkeypatch, operator)
    assert run.status == "partial" and run.task_end_reason == "closing_budget"
    assert len(run.findings) == 1 and timer.events["stop_requested"] == 115


@pytest.mark.parametrize("phase", ["processing", "flush", "inventory"])
def test_deadline_after_tool_is_atomic_and_cannot_publish_completed(job, monkeypatch, phase):
    from sqlalchemy import event
    from models import Finding, DastEndpointInventory

    db, project, row = job
    now = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda seconds: TaskLifetime(seconds, clock=lambda: now[0]))
    original = pipeline._finding_fingerprint
    calls = 0

    def hash_item(item):
        nonlocal calls
        calls += 1
        if phase == "processing" and calls == 260:
            now[0] = 121
        return original(item)

    def write_started(session, ctx, objects):
        if phase == "flush" and any(isinstance(obj, Finding) for obj in session.new):
            now[0] = 121

    def slow_inventory(*args):
        assert phase == "inventory"
        # A transaction-local change to the source project must also roll back.
        project.name = "Never visible"
        db.flush()
        now[0] = 123

    event.listen(db, "before_flush", write_started)
    monkeypatch.setattr(pipeline, "_finding_fingerprint", hash_item)
    monkeypatch.setattr(pipeline, "upsert_endpoint_entries", slow_inventory)
    data = _observations()
    data.extend(dict(data[0], rule_id=str(i)) for i in range(11000, 11512))
    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: data)
    assert run.status == "partial" and run.task_end_reason == "task_limit"
    assert calls == len(data) and len(run.findings) == len(data)
    assert run.tool_runs[0].status == "stopped" and run.tool_runs[0].finding_count == len(data)
    assert run.dast_discovery_json and all(f.evidence_sha256 for f in run.findings)
    assert db.query(DastEndpointInventory).count() == 0 and project.name == "Task"
    events = json.loads(run.task_timing_json)["elapsed_at"]
    assert events["results_ready"] >= 120 and events["limit_during_" + ("processing" if phase == "processing" else "save")] >= 120


def test_cancel_while_processing_keeps_no_output(job, monkeypatch):
    db, _, row = job
    original = pipeline._finding_fingerprint

    def cancel(item):
        db.query(ScanRun).filter_by(id=row.id, status="running").update({"status": "cancelling"})
        db.commit()
        return original(item)

    monkeypatch.setattr(pipeline, "_finding_fingerprint", cancel)
    run = _mock_baseline(job, monkeypatch, lambda *a, **kw: _observations())
    assert run.status == "cancelled" and run.task_end_reason is None
    assert not run.findings and not run.dast_discovery_json
    assert run.tool_runs[0].status == "stopped" and not run.tool_runs[0].finding_count


@pytest.mark.parametrize("state", ["stopping", "cancelling"])
def test_manual_state_wins_deadline_during_shutdown(job, monkeypatch, state):
    db, p, row = job
    now = [0]
    monkeypatch.setattr(pipeline, "TaskLifetime", lambda s: TaskLifetime(s, clock=lambda: now[0]))

    def tool(*args, **kwargs):
        first = db.query(ScanRun).filter_by(id=row.id, status="running").update({"status": state})
        rival = "stopping" if state == "cancelling" else "cancelling"
        second = db.query(ScanRun).filter_by(id=row.id, status="running").update({"status": rival})
        db.commit()
        assert first == 1 and second == 0
        now[0] = 120
        assert pipeline._scan_stop_check.get()()
        return _observations()

    run = _mock_baseline(job, monkeypatch, tool)
    assert run.status == ("cancelled" if state == "cancelling" else "stopped")
    assert run.task_end_reason is None
    assert len(run.findings) == int(state == "stopping")


@pytest.mark.parametrize("failure", [False, True])
def test_external_reader_visibility_and_storage_failure(tmp_path, monkeypatch, failure):
    import app
    from sqlalchemy import event
    from sqlalchemy.exc import OperationalError
    from sqlalchemy.orm import scoped_session
    from models import Finding
    engine = create_engine("sqlite:///" + (tmp_path / "publication.sqlite3").as_posix())
    Base.metadata.create_all(engine)
    factory = sessionmaker(bind=engine)
    worker = scoped_session(factory)
    with factory() as seed:
        project = Project(team=Team(name="isolated"), name="only", repo_url="https://example.org",
                          dast_enabled=1, dast_authorized=1, dast_target_url="https://example.org",
                          dast_profile="baseline")
        seed.add(project)
        seed.flush()
        row = ScanRun(project_id=project.id, scan_scope="dast", scan_profile="baseline",
                      repository_generation=project.repository_generation, status="queued", task_limit_seconds=120)
        seed.add(row)
        seed.commit()
        pid, rid = project.id, row.id
    monkeypatch.setattr(app, "SessionLocal", worker)
    monkeypatch.setattr(pipeline, "run_dast_preflight", lambda *a, **kw: {"checks": {}})
    monkeypatch.setattr(pipeline, "run_zap_scan", lambda *a, **kw: _observations())
    seen = []

    def watch(session):
        if session.in_nested_transaction():
            return
        with factory() as reader:
            run = reader.get(ScanRun, rid)
            meta = json.loads(run.task_timing_json or "{}").get("elapsed_at", {})
            if run.status == "running":
                assert not reader.query(Finding).count() and not run.dast_discovery_json
                assert all(not t.finding_count and t.status == "running" for t in run.tool_runs)
                phase = progress_snapshot(run, run.tool_runs)["phase"] if "processing_started" in meta else None
                if "saving_started" in meta:
                    seen.append(phase)
                    if failure and seen.count(phase) == 1:
                        raise OperationalError("private-sql", {}, RuntimeError("private-test-data"))
                elif "processing_started" in meta:
                    seen.append(phase)
            elif run.status == "completed":
                assert reader.query(Finding).count() == 1 and run.dast_discovery_json
                assert "results_ready" not in meta
                seen.append("committed")

    event.listen(worker(), "before_commit", watch)
    app._run_scan_in_background(pid, rid)
    with factory() as reader:
        run = reader.get(ScanRun, rid)
        assert seen[:2] == ["Đang xử lý kết quả", "Đang lưu kết quả"]
        assert run.status == ("failed" if failure else "completed")
        assert run.task_end_reason == ("storage_error" if failure else None)
        assert "private-" not in str(run.error_message)
        assert bool(run.findings) == bool(run.dast_discovery_json) == (not failure)
        assert ("results_ready" in json.loads(run.task_timing_json)["elapsed_at"]) == (not failure)
        assert ("committed" in seen) == (not failure)
        assert run.tool_runs[0].status == ("failed" if failure else "completed")
    engine.dispose()
