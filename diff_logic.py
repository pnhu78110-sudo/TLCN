from models import Base, ScanRun, Finding, FindingStatusLog
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker


def diff_latest_two_runs(session, project_id: int, scan_scope: str = "code") -> dict:
    """
    So sánh 2 scan_run gần nhất của 1 project.
    Trả về dict: {"new": [...], "fixed": [...], "unchanged": [...]}
    Mỗi phần tử trong list là 1 object Finding.
    """
    runs = (
        session.query(ScanRun)
        .filter_by(project_id=project_id)
        .filter(ScanRun.status == "completed")
        .filter(ScanRun.scan_scope == scan_scope)
        .order_by(ScanRun.created_at.desc())
        .limit(2)
        .all()
    )

    # Chưa đủ 2 lần quét để so sánh -> toàn bộ finding của lần quét duy nhất (nếu có)
    # đều tính là "new"
    if len(runs) < 2:
        first_run_findings = runs[0].findings if runs else []
        return {"new": first_run_findings, "fixed": [], "unchanged": []}

    latest_run, previous_run = runs[0], runs[1]

    latest_by_fp = {f.fingerprint: f for f in latest_run.findings}
    previous_by_fp = {f.fingerprint: f for f in previous_run.findings}

    new_findings = [
        f for fp, f in latest_by_fp.items() if fp not in previous_by_fp
    ]
    fixed_findings = [
        f for fp, f in previous_by_fp.items() if fp not in latest_by_fp
    ]
    unchanged_findings = [
        f for fp, f in latest_by_fp.items() if fp in previous_by_fp
    ]

    return {
        "new": new_findings,
        "fixed": fixed_findings,
        "unchanged": unchanged_findings,
    }


def apply_diff_to_status(session, project_id: int, changed_by_user_id: int | None = None,
                         scan_scope: str = "code"):
    """
    Gọi sau diff_latest_two_runs(): tự động cập nhật status + ghi log cho
    những finding được coi là "đã fix" (biến mất ở lần quét mới nhất).

    Finding "fixed" ở đây chỉ áp dụng cho finding của LẦN QUÉT TRƯỚC (previous_run),
    vì finding của lần mới nhất không có trong DB nữa để mà update.
    Thực tế: finding cũ trong DB (record cũ, scan_run_id = previous_run.id) được
    đánh dấu status = "fixed", còn record ở latest_run vẫn giữ nguyên vì nó không
    còn tồn tại (không được ghi lại) -> đây là lý do "fixed" nghĩa là "không xuất
    hiện lại", không phải xoá record cũ.
    """
    diff = diff_latest_two_runs(session, project_id, scan_scope)

    for finding in diff["fixed"]:
        if finding.status == "fixed":
            continue  # đã đánh dấu rồi, tránh ghi log trùng

        old_status = finding.status
        finding.status = "fixed"

        log_entry = FindingStatusLog(
            finding_id=finding.id,
            changed_by=changed_by_user_id,
            old_status=old_status,
            new_status="fixed",
            note="Tự động đánh dấu đã fix vì không còn xuất hiện ở lần quét mới nhất",
        )
        session.add(log_entry)

    session.commit()
    return diff


# ---------------------------------------------------------------------------
# Demo nhanh: tạo dữ liệu giả, chạy thử diff logic để kiểm tra đúng chưa
# ---------------------------------------------------------------------------
if __name__ == "__main__":
    from models import User, Team, TeamMember, Project

    engine = create_engine("sqlite:///demo_diff.db", echo=False)
    Base.metadata.create_all(engine)
    Session = sessionmaker(bind=engine)
    session = Session()

    # --- seed dữ liệu tối thiểu ---
    user = User(name="DDung", email="ddung@test.com", password_hash="x")
    team = Team(name="Team Test")
    project = Project(team=team, name="demo-project", repo_url="https://github.com/x/y")
    session.add_all([user, team, project])
    session.commit()

    # --- lần quét #1: có 2 finding (A, B) ---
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

    # --- lần quét #2: A vẫn còn, B đã fix (biến mất), C mới xuất hiện ---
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

    # --- chạy diff ---
    result = apply_diff_to_status(session, project.id, changed_by_user_id=user.id)

    print("=== KẾT QUẢ DIFF ===")
    print("New:      ", [f.title for f in result["new"]])
    print("Fixed:    ", [f.title for f in result["fixed"]])
    print("Unchanged:", [f.title for f in result["unchanged"]])

    print("\n=== STATUS TRONG DB SAU KHI DIFF ===")
    for f in session.query(Finding).all():
        print(f"  run={f.scan_run_id} | {f.title} | status={f.status}")
