"""Populate the optional local demonstration with the existing sample data."""

import hashlib
import json
import os
import secrets
from datetime import datetime, timedelta, timezone

from core.auth import hash_password
from core.security import environment_is_production
from models import Finding, Project, ScanRun, Team, TeamMember, User
from scanning.fingerprints import sast_fingerprint


# Demo seed
def seed_demo_data(session):
    if environment_is_production() or os.environ.get("SECPIPE_SEED_DEMO", "").strip().lower() not in {"1", "true", "yes"}:
        return
    if (os.environ.get("SENTRIAI_ENV", "").strip().lower() != "development"
            or any(os.environ.get(name, "").strip().lower() in {"production", "prod"}
                   for name in ("SENTRIAI_ENV", "FLASK_ENV"))):
        return
    if (session.query(User).first() or session.query(Team).first()
            or session.query(Project).first()):
        return

    user = User(name="DDung", email="ddung@student.edu.vn",
                password_hash=hash_password("demo1234"), is_email_verified=1)
    viewer_user = User(name="GVHD", email="gvhd@school.edu.vn",
                        password_hash=hash_password("demo1234"), is_email_verified=1)
    member_user = User(name="Member demo", email="member@example.test",
                       password_hash=hash_password("demo1234"), is_email_verified=1)
    team = Team(name="Khóa luận TLCN")
    session.add_all([user, viewer_user, member_user, team])
    session.commit()

    session.add(TeamMember(team_id=team.id, user_id=user.id, role="owner"))
    session.add(TeamMember(team_id=team.id, user_id=viewer_user.id, role="viewer"))
    session.add(TeamMember(team_id=team.id, user_id=member_user.id, role="member"))
    session.commit()

    print("=" * 60)
    # ASCII-only so a legacy Windows cp1252 terminal cannot crash seeding.
    print("DEMO ACCOUNTS (login at /login):")
    print("  Owner : ddung@student.edu.vn")
    print("  Viewer: gvhd@school.edu.vn")
    print("  Member: member@example.test")
    print("=" * 60)

    project = Project(
        team_id=team.id, name="Dự án minh họa",
        repo_url="https://github.com/example/demo-repository",
        webhook_secret=secrets.token_hex(20),
    )
    session.add(project)
    session.commit()

    now = datetime.now(timezone.utc)
    demo_bandit_raw = json.dumps({"test_id": "B105", "issue_severity": "HIGH",
                                  "issue_confidence": "HIGH", "issue_cwe": {"id": 798}})
    demo_debug_raw = json.dumps({"check_id": "flask.debug-true", "extra": {
        "severity": "WARNING", "metadata": {"cwe": "CWE-489"}}})
    demo_zap_raw = json.dumps({"alert": {"pluginId": "40018", "riskcode": "3",
                                           "confidence": "2", "cweid": "22"}})
    demo_sqli_raw = json.dumps({"check_id": "python.flask.security.injection.sql", "extra": {
        "severity": "CRITICAL", "metadata": {"cwe": "CWE-89"}}})
    demo_osv_raw = json.dumps({"groups": [{"max_severity": 7.5,
                                              "ids": ["CVE-2018-18074"]}]})

    def demo_fingerprint(tool, file_path, rule_id, title, raw_text):
        return sast_fingerprint({
            "tool": tool, "file_path": file_path, "rule_id": rule_id, "title": title,
            "raw": json.loads(raw_text),
        })

    # Demo scan history.
    run1_finished = now - timedelta(days=6)
    run1 = ScanRun(project_id=project.id, commit_hash="1cd88af", trigger="push", status="completed",
                    created_at=run1_finished - timedelta(seconds=8),
                    started_at=run1_finished - timedelta(seconds=8), finished_at=run1_finished)
    session.add(run1)
    session.commit()
    session.add_all([
        Finding(scan_run_id=run1.id, tool="bandit", severity="high", status="new",
                title="Hardcoded database credential", file_path="config/db.py",
                line_number=14, rule_id="B105", fingerprint=demo_fingerprint(
                    "bandit", "config/db.py", "B105", "Hardcoded database credential", demo_bandit_raw), raw_output=demo_bandit_raw,
                evidence_sha256=hashlib.sha256(demo_bandit_raw.encode("utf-8")).hexdigest()),
        Finding(scan_run_id=run1.id, tool="semgrep", severity="medium", status="new",
                title="Flask debug=True trong production", file_path="app.py",
                line_number=9, rule_id="flask.debug-true", fingerprint=demo_fingerprint(
                    "semgrep", "app.py", "flask.debug-true", "Flask debug=True trong production", demo_debug_raw), raw_output=demo_debug_raw,
                evidence_sha256=hashlib.sha256(demo_debug_raw.encode("utf-8")).hexdigest()),
    ])
    session.commit()

    run2_finished = now - timedelta(days=2)
    run2 = ScanRun(project_id=project.id, commit_hash="e71bb02", trigger="manual", status="completed",
                    created_at=run2_finished - timedelta(seconds=19),
                    started_at=run2_finished - timedelta(seconds=19), finished_at=run2_finished)
    session.add(run2)
    session.commit()
    session.add_all([
        Finding(scan_run_id=run2.id, tool="bandit", severity="high", status="new",
                title="Hardcoded database credential", file_path="config/db.py",
                line_number=14, rule_id="B105", fingerprint=demo_fingerprint(
                    "bandit", "config/db.py", "B105", "Hardcoded database credential", demo_bandit_raw), raw_output=demo_bandit_raw,
                evidence_sha256=hashlib.sha256(demo_bandit_raw.encode("utf-8")).hexdigest()),
        Finding(scan_run_id=run2.id, tool="zap", severity="high", status="new",
                title="Path traversal khi tải file đính kèm", file_path="routes/upload.py",
                line_number=41, rule_id="cwe-22", fingerprint="fp-traversal", raw_output=demo_zap_raw,
                evidence_sha256=hashlib.sha256(demo_zap_raw.encode("utf-8")).hexdigest()),
    ])
    session.commit()

    run3_finished = now - timedelta(minutes=12)
    run3 = ScanRun(project_id=project.id, commit_hash="a3f9c1e", trigger="push", status="completed",
                    created_at=run3_finished - timedelta(seconds=32),
                    started_at=run3_finished - timedelta(seconds=32), finished_at=run3_finished)
    session.add(run3)
    session.commit()
    session.add_all([
        Finding(scan_run_id=run3.id, tool="semgrep", severity="critical", status="new",
                title="SQL Injection qua tham số truy vấn", file_path="routes/orders.py",
                line_number=88, rule_id="python.flask.security.injection.sql",
                fingerprint=demo_fingerprint("semgrep", "routes/orders.py", "python.flask.security.injection.sql",
                                             "SQL Injection qua tham số truy vấn", demo_sqli_raw), raw_output=demo_sqli_raw,
                evidence_sha256=hashlib.sha256(demo_sqli_raw.encode("utf-8")).hexdigest(),
                code_snippet=(
                    "86  query = \"SELECT * FROM orders WHERE id = \"\n"
                    "87  order_id = request.args.get('order_id')\n"
                    "88  query = query + order_id\n"
                    "89  cursor.execute(query)"
                ),
                ai_explanation=(
                    "Tham số order_id được nối trực tiếp vào câu lệnh SQL bằng "
                    "cộng chuỗi, cho phép chèn SQL tùy ý qua URL. Nên dùng "
                    "parameterized query thay vì string concatenation:\n\n"
                    "query = \"SELECT * FROM orders WHERE id = %s\"\n"
                    "cursor.execute(query, (order_id,))"
                )),
        Finding(scan_run_id=run3.id, tool="osv-scanner", severity="high", status="new",
                title="requests==2.19.1 dính CVE-2018-18074", file_path="requirements.txt",
                line_number=4, rule_id="CVE-2018-18074", fingerprint=demo_fingerprint(
                    "osv-scanner", "requirements.txt", "CVE-2018-18074", "requests==2.19.1 dính CVE-2018-18074", demo_osv_raw), raw_output=demo_osv_raw,
                evidence_sha256=hashlib.sha256(demo_osv_raw.encode("utf-8")).hexdigest(),
                code_snippet=(
                    "2  flask==2.3.0\n"
                    "3  sqlalchemy==2.0.0\n"
                    "4  requests==2.19.1\n"
                    "5  jinja2==3.1.0"
                ),
                ai_explanation=(
                    "Phiên bản requests==2.19.1 dính lỗ hổng lộ HTTP Authorization "
                    "header khi bị redirect từ https sang http cùng hostname. "
                    "Nâng cấp lên requests>=2.20.0 để vá lỗi này:\n\n"
                    "requests==2.31.0"
                )),
    ])
    session.commit()

    # Run 3 omits two fingerprints for diff examples.
