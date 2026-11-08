import json
from models import Base, ScanRun, Finding, FindingStatusLog
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def diff_latest_two_runs(session, project_id: int, scan_scope: str = "code",
                         scan_profile: str | None = None) -> dict:
    """
    So sánh 2 scan_run gần nhất của 1 project.
    Trả về dict: {"new": [...], "fixed": [...], "unchanged": [...]}
    Mỗi phần tử trong list là 1 object Finding.
    """
    query = (session.query(ScanRun).filter_by(project_id=project_id)
             .filter(ScanRun.status.in_(["completed", "partial", "stopped"]))
             .filter(ScanRun.scan_scope == scan_scope))

    # A changed-file scan is useful triage evidence, but absence from its
    # narrow scope never proves a finding in another file was fixed.
    if scan_scope == "code":
        query = query.filter(ScanRun.scan_mode == "full")

    # Compare DAST only within the same profile.
    if scan_scope == "dast" and scan_profile and scan_profile != "legacy":
        query = query.filter(ScanRun.scan_profile == scan_profile)
    # Never compare findings across repository generations.
    latest_observed = query.order_by(ScanRun.created_at.desc()).first()
    if latest_observed is None:
        return {
            "new": [], "fixed": [], "unchanged": [], "is_partial": False,
            # First scans have no comparable evidence.
            "comparison_status": "no_completed_run",
        }
    runs = (query.filter(ScanRun.repository_generation == latest_observed.repository_generation)
            .order_by(ScanRun.created_at.desc()).all())

    # Incomplete scans never mark older findings fixed.
    latest_observed = runs[0] if runs else None
    if latest_observed and latest_observed.status in {"partial", "stopped"}:
        previous_completed = next((run for run in runs[1:] if run.status == "completed"), None)
        latest_by_fp = {finding.fingerprint: finding for finding in latest_observed.findings}
        previous_by_fp = ({finding.fingerprint: finding for finding in previous_completed.findings}
                          if previous_completed else {})
        return {
            "new": [finding for fp, finding in latest_by_fp.items() if fp not in previous_by_fp],
            "fixed": [],
            "unchanged": [finding for fp, finding in latest_by_fp.items() if fp in previous_by_fp],
            "is_partial": True,
            "comparison_status": "incomplete",
        }

    completed_runs = [run for run in runs if run.status == "completed"]
    # Keep first-run findings separate from regressions.
    if len(completed_runs) < 2:
        first_run_findings = completed_runs[0].findings if completed_runs else []
        return {
            "new": first_run_findings,
            "fixed": [],
            "unchanged": [],
            "is_partial": False,
            # Preserve raw findings for compatible callers.
            "comparison_status": "first_completed_run",
        }

    latest_run, previous_run = completed_runs[0], completed_runs[1]

    if scan_scope == "dast":
        # Historic runs without a target snapshot are not comparable.
        fields = ("dast_target_snapshot", "dast_target_type", "dast_web_discovery", "dast_scan_preset")
        if (not latest_run.dast_target_snapshot or not previous_run.dast_target_snapshot or
                any(getattr(latest_run, field) != getattr(previous_run, field) for field in fields)):
            return {"new": [], "fixed": [], "unchanged": [], "is_partial": False,
                    "comparison_unavailable": True,
                    "comparison_status": "configuration_changed"}
        try:
            latest_auth = json.loads(latest_run.dast_preflight_json or "{}")
            previous_auth = json.loads(previous_run.dast_preflight_json or "{}")
        except (TypeError, ValueError):
            latest_auth, previous_auth = {}, {}
        if (not latest_auth.get("auth_mode") or not previous_auth.get("auth_mode") or
                any(latest_auth.get(field) != previous_auth.get(field)
                    for field in ("auth_mode", "auth_status", "auth_verify_url"))):
            return {"new": [], "fixed": [], "unchanged": [], "is_partial": False,
                    "comparison_unavailable": True,
                    "comparison_status": "configuration_changed"}

    latest_by_fp = {f.fingerprint: f for f in latest_run.findings}
    previous_by_fp = {f.fingerprint: f for f in previous_run.findings}

    new_findings = [
        f for fp, f in latest_by_fp.items() if fp not in previous_by_fp
    ]
    fixed_findings = [
        f for fp, f in previous_by_fp.items() if fp not in latest_by_fp
    ]
    # DAST absence is never proof of a fix.
    if scan_scope == "dast":
        fixed_findings = []
    unchanged_findings = [
        f for fp, f in latest_by_fp.items() if fp in previous_by_fp
    ]

    return {
        "new": new_findings,
        "fixed": fixed_findings,
        "unchanged": unchanged_findings,
        "is_partial": False,
        "comparison_status": "comparable",
    }


def apply_diff_to_status(session, project_id: int, changed_by_user_id: int | None = None,
                         scan_scope: str = "code", scan_profile: str | None = None):
    """
    Compatibility wrapper for callers that need scan-diff metrics.

    A scanner can only say a fingerprint was not observed in another run.  It
    cannot prove a human fix, especially when Baseline and Active DAST discover
    different routes.  Therefore this function deliberately does *not* change
    Finding.status.  Only the explicit owner/member workflow may set ``fixed``.
    """
    diff = diff_latest_two_runs(session, project_id, scan_scope, scan_profile)

    return diff


# Manual diff demo
if __name__ == "__main__":
    from models import User, Team, TeamMember, Project

    engine = create_engine("sqlite:///demo_diff.db", echo=False)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()

    # Seed data.
    user = User(name="DDung", email="ddung@test.com", password_hash="x")
    team = Team(name="Team Test")
    project = Project(team=team, name="demo-project", repo_url="https://github.com/x/y")
    session.add_all([user, team, project])
    session.commit()

    # Scan 1.
    run1 = ScanRun(project_id=project.id, commit_hash="aaa111", trigger="manual")
    session.add(run1)
    session.commit()

    finding_a = Finding(
        scan_run_id=run1.id, tool="bandit", severity="high", status="new",
        title="SQL Injection", file_path="app.py", line_number=10,
        rule_id="B608", fingerprint="fp-A",
    )
    finding_b = Finding(
        scan_run_id=run1.id, tool="semgrep", severity="medium", status="new",
        title="Insecure eval", file_path="utils.py", line_number=22,
        rule_id="python.eval", fingerprint="fp-B",
    )
    session.add_all([finding_a, finding_b])
    session.commit()

    # Scan 2.
    run2 = ScanRun(project_id=project.id, commit_hash="bbb222", trigger="push")
    session.add(run2)
    session.commit()

    finding_a2 = Finding(
        scan_run_id=run2.id, tool="bandit", severity="high", status="new",
        title="SQL Injection", file_path="app.py", line_number=10,
        rule_id="B608", fingerprint="fp-A",  # fingerprint giống hệt lần trước
    )
    finding_c = Finding(
        scan_run_id=run2.id, tool="zap", severity="critical", status="new",
        title="Path Traversal", file_path="webapp/app.py", line_number=67,
        rule_id="cwe-22", fingerprint="fp-C",  # fingerprint mới, chưa từng thấy
    )
    session.add_all([finding_a2, finding_c])
    session.commit()

    # Run comparison.
    result = apply_diff_to_status(session, project.id, changed_by_user_id=user.id)

    print("=== KẾT QUẢ DIFF ===")
    print("New:      ", [f.title for f in result["new"]])
    print("Fixed:    ", [f.title for f in result["fixed"]])
    print("Unchanged:", [f.title for f in result["unchanged"]])

    print("\n=== STATUS TRONG DB SAU KHI DIFF ===")
    for f in session.query(Finding).all():
        print(f"  run={f.scan_run_id} | {f.title} | status={f.status}")
