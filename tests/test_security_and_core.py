"""Regression checks for the most important SecPipe security flows."""

import os
import re
import tempfile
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

from app import app  # noqa: E402
from diff_logic import apply_diff_to_status, diff_latest_two_runs  # noqa: E402
from models import Base, Finding, Project, ScanRun, Team, User  # noqa: E402
from pipeline import normalize_dast_target  # noqa: E402
from security import MemoryRateLimiter  # noqa: E402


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


def test_diff_marks_missing_finding_fixed():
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
    assert session.get(Finding, old.id).status == "fixed"
