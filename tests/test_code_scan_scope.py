import json
from datetime import datetime, timedelta, timezone
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import Session

from core.db_migrations import migrate_schema
from models import Base, Finding, Project, ScanRun, ScanToolRun, Team
from scanning import code_scope, pipeline
from scanning.diff_logic import diff_latest_two_runs
from services.finding_verification import rescan_verification_state


@pytest.mark.parametrize("path", [
    "src/tests/support.py", "test/fixtures/a.json", "src/test_app.py", "src/app_test.py",
    "conftest.py", "lib/auth_test.go", "src/main/java/session/SessionTest.java",
    "Service.Tests/Utilities.cs", "src/router.spec.ts", "src/router.cy.ts",
    "frontend/__tests__/tools.mjs", "spec/routing.rb", "specs/routing_spec.rb",
])
def test_common_test_paths(path):
    assert code_scope.test_source_reason(path)


@pytest.mark.parametrize("path", [
    "migration/001_auth.py", "src/Contest.java", "config/settings.yaml",
    "spec/openapi.yaml", "requirements.txt", "uv.lock", "src/authorization.ts",
    "production/latest.py", "contests/score.py", "src/main.py", "config/test.yaml",
])
def test_application_and_configuration_paths_are_eligible(path):
    assert code_scope.test_source_reason(path) is None


@pytest.fixture
def project_session():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        project = Project(team=Team(name="fixture"), name="scope", repo_url="https://github.com/example/scope")
        session.add(project)
        session.commit()
        yield session, project
    engine.dispose()


def test_full_and_changed_worker_apply_the_saved_test_scope(monkeypatch, tmp_path, project_session):
    app_file, test_file = "src/app.py", "src/test_app.py"
    paths = [app_file, test_file, "migrations/001.py", "tests/dependency.txt", "web/button.spec.ts", "config.yaml", "uv.lock"]
    for relative in paths:
        path = tmp_path / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("value = 1", encoding="utf-8")
    commands = []

    def scanner(command, name, _timeout, **_kwargs):
        commands.append(command)
        if name == "Bandit":
            return {"metrics": {str(tmp_path / path): {} for path in paths if path.endswith(".py")},
                    "results": [{"filename": str(tmp_path / path), "test_id": "B101", "issue_severity": "LOW",
                                 "issue_text": "Use of assert", "line_number": 1}
                                for path in (app_file, test_file)]}
        if name == "Semgrep":
            return {"paths": {"scanned": [str(tmp_path / path) for path in paths]},
                    "results": [{"path": str(tmp_path / path), "check_id": "demo",
                                 "start": {"line": 1}, "extra": {"severity": "WARNING"}}
                                for path in ("config.yaml", "web/button.spec.ts")]}
        return {"results": [{"source": {"path": "uv.lock"}, "packages": [
            {"package": {"name": "fixture", "version": "1.0", "ecosystem": "PyPI"}}
        ]}]}

    monkeypatch.setattr(pipeline, "clone_repo", lambda *_args, **_kwargs: str(tmp_path))
    monkeypatch.setattr(pipeline, "cleanup_repo", lambda _path: None)
    monkeypatch.setattr(pipeline, "_run_json_command", scanner)

    session, project = project_session
    assert project.code_scan_include_tests == 0
    full = pipeline.run_full_scan(session, project)
    coverage = json.loads(full.code_coverage_json)
    assert full.code_scan_include_tests == 0 and full.status == "completed"
    assert set((row.tool, Path(row.file_path).as_posix()) for row in full.findings) == {
        ("bandit", app_file), ("semgrep", "config.yaml"),
    }
    assert coverage["sast_scope_summary"]["test_excluded"] == 3
    assert coverage["sast_scope_summary"]["sast_recorded"] == 4
    rows = {row["path"]: row for row in coverage["files"]}
    assert "quy ước tên tệp" in rows[test_file]["sast_scope_reason"]
    assert rows["web/button.spec.ts"]["status"]["semgrep"] == "ngoài phạm vi SAST đã chọn"
    assert coverage["tool_summaries"]["osv-scanner"]["checked_sources"] == ["uv.lock"]
    bandit_command, semgrep_command, _ = commands
    assert "*/tests/*" in bandit_command[bandit_command.index("-x") + 1]
    assert "--exclude=*.spec.ts" in semgrep_command

    # Changing settings after queuing must leave the worker's snapshot intact.
    changed = ScanRun(project_id=project.id, status="queued", scan_scope="code", scan_mode="changed",
                      code_scan_include_paths=test_file, code_scan_include_tests=0)
    session.add(changed)
    project.code_scan_include_tests = 1
    session.commit()
    commands.clear()
    pipeline.run_full_scan(session, project, scan_run=changed)
    assert not changed.findings
    assert len(commands) == 1 and commands[0][0] == "osv-scanner"
    assert json.loads(changed.code_coverage_json)["tool_summaries"]["osv-scanner"]["checked_sources"] == []

    mixed = ScanRun(project_id=project.id, status="queued", scan_scope="code", scan_mode="changed",
                    code_scan_include_paths=f"{app_file}\n{test_file}", code_scan_include_tests=0)
    session.add(mixed)
    session.commit()
    commands.clear()
    pipeline.run_full_scan(session, project, scan_run=mixed)
    assert [(item.tool, Path(item.file_path).as_posix()) for item in mixed.findings] == [("bandit", app_file)]
    for command in commands[:2]:
        assert str(tmp_path / app_file) in command and str(tmp_path / test_file) not in command

    opted_in = pipeline.run_full_scan(session, project)
    assert opted_in.code_scan_include_tests == 1
    saved = {(row.tool, Path(row.file_path).as_posix()): row for row in opted_in.findings}
    assert saved["bandit", test_file].rule_id == "B101"
    assert ("semgrep", "web/button.spec.ts") in saved
    assert next(row.fingerprint for row in full.findings if row.tool == "bandit") == saved["bandit", app_file].fingerprint
    assert not (tmp_path / ".semgrepignore").exists()


def test_scope_change_is_neither_a_fix_nor_verification_for_test_source(project_session):
    db, project = project_session
    now = datetime.now(timezone.utc)
    test_path, app_path = "tests/test_app.py", "src/app.py"
    original = ScanRun(project_id=project.id, status="completed", created_at=now)
    db.add(original)
    db.flush()
    findings = [
        Finding(scan_run_id=original.id, tool="bandit", severity="low", status="pending_verification",
                title="Assert", rule_id="B101", file_path=path, fingerprint=path,
                raw_output=json.dumps({"issue_severity": "LOW"}))
        for path in (test_path, app_path)
    ]
    # Even an accidentally retained scanner metric must not establish verification.
    covered = [{"path": path, "status": {"bandit": "tool ghi nhận file"}} for path in (test_path, app_path)]
    candidate = ScanRun(project_id=project.id, status="completed", created_at=now + timedelta(seconds=1),
                        code_scan_include_tests=0, code_coverage_json=json.dumps({"files": covered}))
    db.add_all([candidate, *findings])
    db.flush()
    db.add(ScanToolRun(scan_run_id=candidate.id, tool="bandit", status="completed"))
    db.flush()
    diff = diff_latest_two_runs(db, project.id)
    assert diff["comparison_status"] == "configuration_changed" and not diff["fixed"]
    assert not rescan_verification_state(db, findings[0])["can_verify"]
    assert "Bao gồm mã nguồn kiểm thử" in rescan_verification_state(db, findings[0])["message"]
    assert rescan_verification_state(db, findings[1])["can_verify"]
    assert all(finding.status == "pending_verification" for finding in findings)

    candidate.code_scan_include_tests = 1
    db.flush()
    assert rescan_verification_state(db, findings[0])["can_verify"]
    candidate.scan_mode = "changed"
    db.flush()
    assert not rescan_verification_state(db, findings[0])["can_verify"]


def test_scan_scope_migration_keeps_legacy_runs_unmodified():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY, repo_url TEXT)"))
        connection.execute(text("CREATE TABLE scan_runs (id INTEGER PRIMARY KEY, project_id INTEGER, commit_hash TEXT,"
                                " code_coverage_json TEXT)"))
        connection.execute(text("INSERT INTO projects VALUES (1, 'https://github.com/example/project')"))
        connection.execute(text("INSERT INTO scan_runs VALUES (1, 1, 'old-commit', '{}')"))
    migrate_schema(engine)
    migrate_schema(engine)
    with engine.connect() as connection:
        assert connection.execute(text("SELECT code_scan_include_tests FROM projects")).scalar_one() == 0
        assert tuple(connection.execute(text(
            "SELECT code_scan_include_tests, code_coverage_json FROM scan_runs")).one()) == (None, "{}")


@pytest.mark.parametrize("selection", [None, ".", "src/..", "./..", "C:app.py"])
def test_changed_scope_never_falls_back_to_repository_root(tmp_path, selection):
    (tmp_path / "src").mkdir()
    with pytest.raises(pipeline.ScannerError):
        pipeline.resolve_code_scan_scope(str(tmp_path), selection, None, changed=True)
    targets, _ = pipeline.resolve_code_scan_scope(str(tmp_path), None, None)
    assert targets == [str(tmp_path.resolve())]
