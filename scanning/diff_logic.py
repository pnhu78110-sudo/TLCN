from models import Base, ScanRun, Finding
from sqlalchemy import create_engine, and_, or_
from sqlalchemy.orm import sessionmaker
from services.finding_verification import _same_dast_configuration
from scanning.code_scope import code_comparison_scope


def diff_latest_two_runs(session, project_id: int, scan_scope: str = "code",
                         scan_profile: str | None = None, *, through_run: ScanRun | None = None) -> dict:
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
    if through_run is not None:
        query = query.filter(
            ScanRun.repository_generation == through_run.repository_generation,
            or_(ScanRun.created_at < through_run.created_at,
                and_(ScanRun.created_at == through_run.created_at, ScanRun.id <= through_run.id)),
        )
    # Never compare findings across repository generations.
    latest_observed = query.order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).first()
    if latest_observed is None:
        return {
            "new": [], "fixed": [], "unchanged": [], "is_partial": False,
            # First scans have no comparable evidence.
            "comparison_status": "no_completed_run",
        }
    runs = (query.filter(ScanRun.repository_generation == latest_observed.repository_generation)
            .order_by(ScanRun.created_at.desc(), ScanRun.id.desc()).all())
    if scan_scope == "dast" and latest_observed.scan_profile == "active":
        from dast.saved_evidence_view import is_discovery_only_active

        discovery_only = is_discovery_only_active(latest_observed)
        runs = [run for run in runs if is_discovery_only_active(run) == discovery_only]

    # Incomplete scans never mark older findings fixed.
    latest_observed = runs[0] if runs else None
    if latest_observed and latest_observed.status in {"partial", "stopped"}:
        previous_completed = next((run for run in runs[1:] if run.status == "completed"), None)
        if scan_scope == "dast" and (not previous_completed or not latest_observed.dast_target_snapshot
                                     or not _same_dast_configuration(previous_completed, latest_observed)):
            return {"new": [], "fixed": [], "unchanged": [], "is_partial": True,
                    "comparison_status": "incomplete"}
        if (scan_scope == "code" and previous_completed
                and code_comparison_scope(previous_completed) != code_comparison_scope(latest_observed)):
            return {"new": [], "fixed": [], "unchanged": [], "is_partial": True,
                    "comparison_status": "incomplete"}
        latest_by_fp = {finding.fingerprint: finding for finding in latest_observed.findings}
        previous_by_fp = ({finding.fingerprint: finding for finding in previous_completed.findings}
                          if previous_completed else {})
        if scan_scope == "code" and previous_completed:
            from scanning.fingerprints import stored_sast_fingerprint
            previous_bases = {stored_sast_fingerprint(item) for item in previous_completed.findings}
            return {
                "new": [item for fp, item in latest_by_fp.items() if fp not in previous_by_fp
                        and (not stored_sast_fingerprint(item) or stored_sast_fingerprint(item) not in previous_bases)],
                "fixed": [],
                "unchanged": [item for fp, item in latest_by_fp.items() if fp in previous_by_fp],
                "is_partial": True,
                "comparison_status": "incomplete",
            }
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

    if scan_scope == "dast" and (not latest_run.dast_target_snapshot
                                 or not _same_dast_configuration(previous_run, latest_run)):
        return {"new": [], "fixed": [], "unchanged": [], "is_partial": False,
                "comparison_unavailable": True, "comparison_status": "configuration_changed"}

    if scan_scope == "code" and code_comparison_scope(previous_run) != code_comparison_scope(latest_run):
        return {"new": [], "fixed": [], "unchanged": [], "is_partial": False,
                "comparison_unavailable": True, "comparison_status": "configuration_changed"}

    latest_by_fp = {f.fingerprint: f for f in latest_run.findings}
    previous_by_fp = {f.fingerprint: f for f in previous_run.findings}

    if scan_scope == "code":
        from scanning.fingerprints import stored_sast_fingerprint
        latest_bases = {stored_sast_fingerprint(f) for f in latest_run.findings}
        previous_bases = {stored_sast_fingerprint(f) for f in previous_run.findings}
        latest_counts, previous_counts = {}, {}
        for item in latest_run.findings:
            base = stored_sast_fingerprint(item)
            if base:
                latest_counts[base] = latest_counts.get(base, 0) + 1
        for item in previous_run.findings:
            base = stored_sast_fingerprint(item)
            if base:
                previous_counts[base] = previous_counts.get(base, 0) + 1
        same_commit = bool(latest_run.commit_hash and latest_run.commit_hash == previous_run.commit_hash)
        ambiguous = {base for base in latest_bases & previous_bases if base and
                     not same_commit and (latest_counts[base] > 1 or previous_counts[base] > 1)}
        collision_fingerprints = set()
        if same_commit:
            for findings in (latest_run.findings, previous_run.findings):
                positions = {}
                for item in findings:
                    if item.tool in {'bandit', 'semgrep'} and item.fingerprint:
                        positions.setdefault(item.fingerprint, set()).add(
                            (item.tool, item.file_path, item.line_number, item.rule_id))
                collision_fingerprints.update(fp for fp, locations in positions.items() if len(locations) > 1)
        def occurrence(item):
            if not item.file_path or item.line_number is None:
                return None
            return (item.tool, item.fingerprint, item.file_path, item.line_number, item.rule_id)
        old_occurrences = {occurrence(item) for item in previous_run.findings
                           if item.fingerprint in collision_fingerprints and occurrence(item)}
        collision_matches = [item for item in latest_run.findings
                             if item.fingerprint in collision_fingerprints and occurrence(item) in old_occurrences]
        collision_unmatched = [item for item in latest_run.findings
                               if item.fingerprint in collision_fingerprints and item not in collision_matches]
        # A changed rank among identical snippets cannot establish new/fixed.
        new_findings = [f for fp, f in latest_by_fp.items()
                        if fp not in collision_fingerprints and fp not in previous_by_fp and
                        (not stored_sast_fingerprint(f) or stored_sast_fingerprint(f) not in previous_bases)]
        fixed_findings = [f for fp, f in previous_by_fp.items()
                          if fp not in collision_fingerprints and fp not in latest_by_fp and
                          (not stored_sast_fingerprint(f) or stored_sast_fingerprint(f) not in latest_bases)]
        unchanged_findings = [f for fp, f in latest_by_fp.items()
                              if fp not in collision_fingerprints and stored_sast_fingerprint(f) not in ambiguous and
                              (fp in previous_by_fp or
                               (stored_sast_fingerprint(f) and stored_sast_fingerprint(f) in previous_bases))]
        return {"new": new_findings, "fixed": fixed_findings, "unchanged": unchanged_findings + collision_matches,
                "ambiguous_count": sum(1 for item in latest_run.findings
                                       if stored_sast_fingerprint(item) in ambiguous) + len(collision_unmatched),
                "is_partial": False, "comparison_status": "comparable"}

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
    from models import User, Team, Project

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
