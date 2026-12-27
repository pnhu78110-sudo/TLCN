"""Regression tests for SentriAI workflow behavior."""

from security_core_support import (
    AuditLog,
    Base,
    Finding,
    FindingComment,
    FindingStatusLog,
    Notification,
    Project,
    ScanRun,
    ScanToolRun,
    SessionLocal,
    SimpleNamespace,
    Team,
    TeamMember,
    User,
    ZoneInfo,
    _assignment_due_from_form,
    _manual_fixed_reappearance,
    app,
    apply_diff_to_status,
    compare_dast_profiles,
    create_engine,
    datetime,
    diff_latest_two_runs,
    hash_password,
    importlib,
    json,
    migrate_schema,
    pytest,
    rate_limiter,
    re,
    session_csrf,
    sessionmaker,
    text,
    timedelta,
    timezone,
)


def test_assignment_due_date_defaults_to_end_of_day_and_accepts_optional_time():
    vietnam = ZoneInfo("Asia/Ho_Chi_Minh")
    date_value = (datetime.now(vietnam) + timedelta(days=2)).date().isoformat()
    end_of_day = _assignment_due_from_form(date_value)
    custom_time = _assignment_due_from_form(date_value, "09:30")
    assert end_of_day.replace(tzinfo=timezone.utc).astimezone(vietnam).strftime("%H:%M") == "23:59"
    assert custom_time.replace(tzinfo=timezone.utc).astimezone(vietnam).strftime("%H:%M") == "09:30"


def test_project_settings_do_not_modify_legacy_sla_or_assignment_deadlines():
    """Retired SLA fields stay untouched; the assignee deadline remains intact."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="SLA Owner", email="sla.owner@example.test",
        password_hash=hash_password("owner-pass"), is_email_verified=1,
    )
    team = Team(name="SLA Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(
        team_id=team.id, name="SLA Project", repo_url="https://github.com/example/sla",
        sla_critical_hours=24, sla_high_hours=24, sla_medium_hours=24,
    )
    db.add(project)
    db.flush()
    detected_at = datetime.now(timezone.utc).replace(microsecond=0) - timedelta(hours=2)
    run = ScanRun(
        project_id=project.id, repository_generation=project.repository_generation,
        scan_scope="code", status="completed", created_at=detected_at,
    )
    db.add(run)
    db.flush()
    findings = [
        Finding(
            scan_run_id=run.id, tool="semgrep", severity=severity,
            title=f"SLA refresh {severity}", fingerprint=f"sla-refresh-{severity}",
            raw_output=json.dumps({"severity": severity.upper()}),
            created_at=detected_at,
            due_at=(detected_at + timedelta(hours=24)) if severity != "low" else None,
            assignment_due_at=detected_at + timedelta(hours=72),
        )
        for severity in ("critical", "high", "medium", "low")
    ]
    db.add_all(findings)
    db.commit()
    project_id = project.id
    finding_ids = {finding.severity: finding.id for finding in findings}
    SessionLocal.remove()

    client = app.test_client()
    token = session_csrf(client)
    assert client.post("/login", data={
        "email": "sla.owner@example.test", "password": "owner-pass", "_csrf_token": token,
    }).status_code == 302
    settings_page = client.get(f"/project/{project_id}/settings").get_data(as_text=True)
    assert "sla_critical_hours" not in settings_page and "Thời hạn xử lý (SLA)" not in settings_page
    token = session_csrf(client)
    response = client.post(f"/project/{project_id}/settings", data={
        "name": "SLA Project",
            "repo_url": "https://github.com/example/sla",
        "sla_critical_hours": "200",
        "sla_high_hours": "400",
        "sla_medium_hours": "800",
        "block_release_severity": "critical",
        "code_scan_include_paths": "",
        "code_scan_exclude_paths": "",
        "_csrf_token": token,
    })
    assert response.status_code == 302

    overview = client.get(f"/project/{project_id}").get_data(as_text=True)
    detail = client.get(f"/project/{project_id}/findings/{finding_ids['high']}").get_data(as_text=True)
    assert "Quá hạn SLA" not in overview and "SLA / RELEASE" not in overview
    assert "Hạn SLA" not in detail and "Hạn hoàn thành" in detail

    db = SessionLocal()
    for severity in ("critical", "high", "medium"):
        refreshed = db.get(Finding, finding_ids[severity])
        expected_due = detected_at + timedelta(hours=24)
        actual_due = refreshed.due_at.replace(tzinfo=timezone.utc)
        assert abs((actual_due - expected_due).total_seconds()) < 1
        assert refreshed.assignment_due_at.replace(tzinfo=timezone.utc) == detected_at + timedelta(hours=72)
    assert db.get(Finding, finding_ids["low"]).due_at is None
    assert db.get(Project, project_id).sla_critical_hours == 24
    SessionLocal.remove()


def test_comment_notifications_are_targeted_and_scoped_to_selected_project():
    db = SessionLocal()
    owner = User(name="Notice Owner", email="notice.owner@example.test", password_hash=hash_password("owner-pass"), is_email_verified=1)
    member = User(name="Notice Member", email="notice.member@example.test", password_hash=hash_password("member-pass"), is_email_verified=1)
    observer = User(name="Notice Other", email="notice.other@example.test", password_hash=hash_password("other-pass"), is_email_verified=1)
    team = Team(name="Notice Team")
    db.add_all([owner, member, observer, team]); db.flush()
    db.add_all([TeamMember(team_id=team.id, user_id=owner.id, role="owner"),
                TeamMember(team_id=team.id, user_id=member.id, role="member"),
                TeamMember(team_id=team.id, user_id=observer.id, role="member")])
    project = Project(team_id=team.id, name="Notice Main", repo_url="https://example.test/main")
    other_project = Project(team_id=team.id, name="Notice Other Project", repo_url="https://example.test/other")
    db.add_all([project, other_project]); db.flush()
    db.add_all([
        Notification(project_id=other_project.id, user_id=owner.id, message="Other project notice A"),
        Notification(project_id=other_project.id, user_id=owner.id, message="Other project notice B"),
        Notification(project_id=other_project.id, user_id=observer.id, message="Observer-only notice"),
    ])
    run = ScanRun(project_id=project.id, scan_scope="code", status="completed")
    db.add(run); db.flush()
    finding = Finding(scan_run_id=run.id, tool="bandit", severity="high", title="Notice finding",
                      fingerprint="notice-finding", assignee_user_id=member.id,
                      raw_output=json.dumps({"issue_severity": "HIGH"}))
    db.add(finding); db.commit()
    team_id, project_id, other_id, finding_id, run_id = team.id, project.id, other_project.id, finding.id, run.id
    owner_id, member_id, observer_id = owner.id, member.id, observer.id
    SessionLocal.remove()

    member_client = app.test_client()
    token = session_csrf(member_client)
    with member_client.session_transaction() as auth_session:
        auth_session["_user_id"] = str(member_id)
        auth_session["_fresh"] = True
    for content in ("Đã kiểm tra", "Đang xử lý tiếp"):
        response = member_client.post(f"/project/{project_id}/findings/{finding_id}/comment",
                                      data={"content": content, "_csrf_token": token})
        assert response.status_code == 302
    db = SessionLocal()
    notices = db.query(Notification).filter_by(finding_id=finding_id, kind="finding_comment").all()
    assert len(notices) == 1 and notices[0].user_id == owner_id
    assert "Đang xử lý tiếp" not in notices[0].message
    SessionLocal.remove()

    owner_client = app.test_client()
    owner_token = session_csrf(owner_client)
    with owner_client.session_transaction() as auth_session:
        auth_session["_user_id"] = str(owner_id)
        auth_session["_fresh"] = True
    def page(client, project_id, path="/notifications"):
        response = client.get(f"/project/{project_id}{path}")
        assert response.status_code == 200
        return response.get_data(as_text=True)

    main_body = page(owner_client, project_id)
    assert "Notice finding" in main_body and "Other project notice" not in main_body
    assert '<span class="notification-badge">1</span>' in main_body
    other_body = page(owner_client, other_id)
    assert "Other project notice A" in other_body and "Other project notice B" in other_body
    assert "Notice finding" not in other_body and "Observer-only notice" not in other_body
    assert '<span class="notification-badge">2</span>' in page(owner_client, other_id, path="")
    assert '<span class="notification-badge">1</span>' in page(owner_client, project_id, path="")
    observer_client = app.test_client()
    session_csrf(observer_client)
    with observer_client.session_transaction() as auth_session:
        auth_session["_user_id"] = str(observer_id)
        auth_session["_fresh"] = True
    assert "Notice finding" not in page(observer_client, project_id)
    assert '<span class="notification-badge">' not in page(observer_client, project_id)
    response = owner_client.post(f"/project/{other_id}/notifications/read-all", data={"_csrf_token": owner_token})
    assert response.status_code == 302
    assert response.location.endswith(f"/project/{other_id}/notifications")
    other_body = page(owner_client, other_id)
    assert "Other project notice A" in other_body  # Keep read notifications in history.
    assert '<span class="notification-badge">' not in other_body
    assert '<span class="notification-badge">1</span>' in page(observer_client, other_id)
    assert '<span class="notification-badge">1</span>' in page(owner_client, project_id)

    response = owner_client.post(f"/project/{project_id}/notifications/read-all", data={"_csrf_token": owner_token})
    assert response.status_code == 302
    assert '<span class="notification-badge">' not in page(owner_client, project_id)
    owner_client.post(f"/project/{project_id}/findings/{finding_id}/comment",
                      data={"content": "Đã xem", "_csrf_token": owner_token})
    db = SessionLocal()
    try:
        notice = db.query(Notification).filter_by(finding_id=finding_id, user_id=owner_id, is_read=1).one()
        assert notice.read_at is not None
        other_notices = db.query(Notification).filter_by(project_id=other_id, user_id=owner_id).all()
        assert len(other_notices) == 2 and all(item.is_read and item.read_at for item in other_notices)
        assert db.query(Notification).filter_by(finding_id=finding_id, user_id=member_id, kind="finding_comment").count() == 1
        assert db.query(Notification).filter_by(finding_id=finding_id, user_id=observer_id).count() == 0
    finally:
        db.query(Notification).filter(Notification.project_id.in_([project_id, other_id])).delete(synchronize_session=False)
        db.query(FindingComment).filter_by(finding_id=finding_id).delete()
        db.query(Finding).filter_by(id=finding_id).delete()
        db.query(ScanRun).filter_by(id=run_id).delete()
        db.query(Project).filter(Project.id.in_([project_id, other_id])).delete(synchronize_session=False)
        db.query(TeamMember).filter_by(team_id=team_id).delete()
        db.query(Team).filter_by(id=team_id).delete()
        db.query(User).filter(User.id.in_([owner_id, member_id, observer_id])).delete(synchronize_session=False)
        db.commit()
        SessionLocal.remove()


def test_assignment_requires_acceptance_then_owner_verification():
    """A finding cannot become fixed before assignee evidence and owner review."""
    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(
        name="Workflow Owner", email="workflow.owner@example.test",
        password_hash=hash_password("owner-pass"), is_email_verified=1,
    )
    team = Team(name="Workflow Team")
    db.add_all([owner, team])
    db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    project = Project(team_id=team.id, name="Workflow Project", repo_url="https://example.test/workflow")
    db.add(project)
    db.flush()
    owner_id, team_id, project_id = owner.id, team.id, project.id
    repository_generation = project.repository_generation
    member = User(
        name="Assignment Member", email="assignment.member@example.test",
        password_hash=hash_password("member-pass"), is_email_verified=1,
    )
    db.add(member)
    db.flush()
    db.add(TeamMember(team_id=team_id, user_id=member.id, role="member"))
    run = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope="code", scan_mode="changed", status="completed", created_at=datetime.now(timezone.utc) - timedelta(minutes=2),
    )
    db.add(run)
    db.flush()
    finding = Finding(
        scan_run_id=run.id, tool="bandit", severity="high", title="Assignment workflow test",
        file_path="app.py", fingerprint="assignment-workflow-test", raw_output=json.dumps({"issue_severity": "HIGH"}),
    )
    db.add(finding)
    db.commit()
    member_id, run_id, finding_id = member.id, run.id, finding.id
    SessionLocal.remove()

    owner_client = app.test_client()
    owner_token = session_csrf(owner_client)
    assert owner_client.post("/login", data={
        "email": "workflow.owner@example.test", "password": "owner-pass", "_csrf_token": owner_token,
    }).status_code == 302
    owner_token = session_csrf(owner_client)
    due_value = (datetime.now() + timedelta(days=2)).strftime("%Y-%m-%d")
    assigned = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/assign",
        data={"assignee_user_id": member_id, "assignment_due_at": due_value,
              "assignment_note": "Xử lý ở môi trường demo.", "_csrf_token": owner_token},
    )
    assert assigned.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "assigned"
    assert db.get(Finding, finding_id).assignment_due_at is not None
    SessionLocal.remove()

    member_client = app.test_client()
    member_token = session_csrf(member_client)
    assert member_client.post("/login", data={
        "email": "assignment.member@example.test", "password": "member-pass", "_csrf_token": member_token,
    }).status_code == 302
    member_token = session_csrf(member_client)
    accepted = member_client.post(
        f"/project/{project_id}/findings/{finding_id}/assignment/accept",
        data={"_csrf_token": member_token},
    )
    assert accepted.status_code == 302
    submitted = member_client.post(
        f"/project/{project_id}/findings/{finding_id}/submit-verification",
        data={"verification_note": "Đã sửa, chạy test và quét lại ở môi trường thử nghiệm.",
              "_csrf_token": member_token},
    )
    assert submitted.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "pending_verification"
    assert db.query(FindingComment).filter_by(finding_id=finding_id).count() == 1
    assert db.query(Notification).filter_by(finding_id=finding_id, user_id=owner_id).count() >= 1
    SessionLocal.remove()
    detail = owner_client.get(f"/project/{project_id}/findings/{finding_id}")
    assert detail.status_code == 200
    assert "Chưa có lượt quét hoàn tất mới" in detail.get_data(as_text=True)

    blocked = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đã review thay đổi và đối chiếu kết quả kiểm thử.",
              "_csrf_token": owner_token},
    )
    assert blocked.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "pending_verification"
    detected_rescan = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope="code", scan_mode="full", status="completed",
        created_at=datetime.now(timezone.utc) + timedelta(seconds=30),
    )
    db.add(detected_rescan)
    db.flush()
    db.add(ScanToolRun(scan_run_id=detected_rescan.id, tool="bandit", status="completed"))
    db.add(Finding(
        scan_run_id=detected_rescan.id, tool="bandit", severity="high", title="Assignment workflow test",
        fingerprint="assignment-workflow-test", raw_output=json.dumps({"issue_severity": "HIGH"}),
    ))
    db.commit()
    detected_rescan_id = detected_rescan.id
    SessionLocal.remove()

    still_present = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đối chiếu lượt quét lại.", "_csrf_token": owner_token},
    )
    assert still_present.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == "in_progress"
    SessionLocal.remove()
    resubmitted = member_client.post(
        f"/project/{project_id}/findings/{finding_id}/submit-verification",
        data={"verification_note": "Đã sửa lần hai và yêu cầu quét lại.", "_csrf_token": member_token},
    )
    assert resubmitted.status_code == 302

    db = SessionLocal()
    clean_rescan = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope="code", scan_mode="full", status="completed",
        code_coverage_json=json.dumps({"files": [{"path": "app.py", "status": {"bandit": "tool ghi nhận file"}}]}),
        created_at=datetime.now(timezone.utc) + timedelta(minutes=1),
    )
    db.add(clean_rescan)
    db.flush()
    db.add(ScanToolRun(scan_run_id=clean_rescan.id, tool="bandit", status="completed"))
    db.commit()
    clean_rescan_id = clean_rescan.id
    first_clean_rescan_id = clean_rescan.id
    changed_again = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope='code', scan_mode='changed', status='completed',
        created_at=datetime.now(timezone.utc) + timedelta(seconds=90),
    )
    db.add(changed_again); db.flush()
    db.add(Finding(scan_run_id=changed_again.id, tool='bandit', severity='high', status='new',
                   title='Assignment workflow test', file_path='app.py', fingerprint='assignment-workflow-test',
                   raw_output=json.dumps({'issue_severity': 'HIGH'})))
    db.commit(); changed_again_id = changed_again.id
    SessionLocal.remove()

    blocked_by_change = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đối chiếu lượt quét lại.", "_csrf_token": owner_token},
    )
    assert blocked_by_change.status_code == 302
    db = SessionLocal()
    assert db.get(Finding, finding_id).status == 'in_progress'
    SessionLocal.remove()
    fixed_list_before = owner_client.get(f"/project/{project_id}/findings?scope=code&status=fixed").get_data(as_text=True)
    assert 'Assignment workflow test' not in fixed_list_before
    report_before = owner_client.get(f"/project/{project_id}/reports/markdown").get_data(as_text=True)
    assert 'Đã xác minh khắc phục: 0.' in report_before
    owner_overview = owner_client.get(f"/project/{project_id}").get_data(as_text=True)
    assert re.search(r'ĐÃ XÁC MINH KHẮC PHỤC · TẤT CẢ LƯỢT QUÉT</div><strong[^>]*>(\d+)</strong>', owner_overview).group(1) == '0'
    assert member_client.post(
        f"/project/{project_id}/findings/{finding_id}/submit-verification",
        data={"verification_note": "Đã xử lý lại và yêu cầu quét toàn bộ.", "_csrf_token": member_token},
    ).status_code == 302
    db = SessionLocal()
    clean_rescan = ScanRun(
        project_id=project_id, repository_generation=repository_generation,
        scan_scope='code', scan_mode='full', status='completed', code_coverage_json=json.dumps(
            {'files': [{'path': 'app.py', 'status': {'bandit': 'tool ghi nhận file'}}]}),
        created_at=datetime.now(timezone.utc) + timedelta(minutes=2),
    )
    db.add(clean_rescan); db.flush()
    db.add(ScanToolRun(scan_run_id=clean_rescan.id, tool='bandit', status='completed'))
    db.commit(); clean_rescan_id = clean_rescan.id; SessionLocal.remove()

    verified = owner_client.post(
        f"/project/{project_id}/findings/{finding_id}/status",
        data={"status": "fixed", "reason": "Đã review thay đổi và đối chiếu lượt quét lại.",
              "_csrf_token": owner_token},
    )
    assert verified.status_code == 302
    db = SessionLocal()
    try:
        assert db.get(Finding, finding_id).status == "fixed"
        fixed_log = (db.query(FindingStatusLog).filter_by(finding_id=finding_id, new_status="fixed")
                     .order_by(FindingStatusLog.id.desc()).first())
        assert fixed_log.verification_run_id == clean_rescan_id
        fixed_log_id = fixed_log.id
        assert db.query(FindingStatusLog).filter_by(finding_id=finding_id).count() >= 3
        assert db.query(Notification).filter_by(finding_id=finding_id, user_id=member_id).count() >= 1
        SessionLocal.remove()
        count_pattern = r'ĐÃ XÁC MINH KHẮC PHỤC · TẤT CẢ LƯỢT QUÉT</div><strong[^>]*>(\d+)</strong>'
        overview = owner_client.get(f"/project/{project_id}").get_data(as_text=True)
        assert re.search(count_pattern, overview).group(1) == "1"
        fixed_list = owner_client.get(f"/project/{project_id}/findings?scope=code&status=fixed").get_data(as_text=True)
        assert 'Assignment workflow test' in fixed_list
        report = owner_client.get(f"/project/{project_id}/reports").get_data(as_text=True)
        assert 'Đã xác minh khắc phục trong phạm vi báo cáo: <b>1</b>' in report
        markdown = owner_client.get(f"/project/{project_id}/reports/markdown").get_data(as_text=True)
        assert 'Đã xác minh khắc phục: 1.' in markdown
        changed_report = owner_client.get(f"/project/{project_id}/reports/markdown?run_id={run_id}").get_data(as_text=True)
        assert 'Đã xác minh khắc phục trong phạm vi báo cáo: **1**' in changed_report
        full_report = owner_client.get(f"/project/{project_id}/reports/markdown?run_id={clean_rescan_id}").get_data(as_text=True)
        assert 'Đã xác minh khắc phục trong phạm vi báo cáo: **0**' in full_report
        from io import BytesIO
        from docx import Document
        exported = owner_client.get(f"/project/{project_id}/reports/docx")
        document = Document(BytesIO(exported.data))
        assert 'Đã xác minh khắc phục: 1.' in '\n'.join(p.text for p in document.paragraphs)
        if importlib.util.find_spec('pypdf'):
            from pypdf import PdfReader
            pdf = owner_client.get(f"/project/{project_id}/reports/pdf")
            pdf_text = '\n'.join(page.extract_text() or '' for page in PdfReader(BytesIO(pdf.data)).pages)
            assert 'Đã xác minh khắc phục: 1.' in pdf_text
        db = SessionLocal()
        reappeared_run = ScanRun(project_id=project_id, repository_generation=repository_generation,
                                 scan_scope='code', scan_mode='changed', status='completed',
                                 created_at=datetime.now(timezone.utc) + timedelta(minutes=3))
        db.add(reappeared_run); db.flush()
        db.add(Finding(scan_run_id=reappeared_run.id, tool='bandit', severity='high', status='new',
                       title='Assignment workflow test', file_path='app.py', fingerprint='assignment-workflow-test',
                       raw_output=json.dumps({'issue_severity': 'HIGH'})))
        db.commit(); reappeared_id = reappeared_run.id; SessionLocal.remove()
        overview_again = owner_client.get(f"/project/{project_id}").get_data(as_text=True)
        assert re.search(count_pattern, overview_again).group(1) == '0'
        fixed_again = owner_client.get(f"/project/{project_id}/findings?scope=code&status=fixed").get_data(as_text=True)
        assert 'Assignment workflow test' not in fixed_again
        report_again = owner_client.get(f"/project/{project_id}/reports/markdown").get_data(as_text=True)
        assert 'Đã xác minh khắc phục: 0.' in report_again
        db = SessionLocal(); db.delete(db.get(ScanRun, reappeared_id)); db.commit(); SessionLocal.remove()
        assert 'Liên kết xác minh dùng lượt này cũng sẽ bị gỡ' in overview
        assert 'phát hiện, bằng chứng và danh sách endpoint' in overview

        db = SessionLocal()
        repeat = ScanRun(project_id=project_id, repository_generation=repository_generation,
                         scan_scope="code", scan_mode="full", status="completed",
                         created_at=datetime.now(timezone.utc) + timedelta(minutes=2))
        db.add(repeat); db.flush()
        repeat_id = repeat.id
        db.add(Finding(scan_run_id=repeat_id, tool="bandit", severity="high", title="Assignment workflow test",
                       fingerprint="assignment-workflow-test", raw_output=json.dumps({"issue_severity": "HIGH"})))
        db.commit()
        SessionLocal.remove()
        overview = owner_client.get(f"/project/{project_id}").get_data(as_text=True)
        assert re.search(count_pattern, overview).group(1) == "0"

        db = SessionLocal()
        db.query(Finding).filter_by(scan_run_id=repeat_id).delete()
        db.query(ScanRun).filter_by(id=repeat_id).delete()
        db.commit()
        SessionLocal.remove()
        deleted = owner_client.post(f"/project/{project_id}/scan-runs/{clean_rescan_id}/delete",
                                    data={"_csrf_token": owner_token})
        assert deleted.status_code == 302
        db = SessionLocal()
        assert db.get(Finding, finding_id).status == "pending_verification"
        assert db.get(FindingStatusLog, fixed_log_id).verification_run_id is None
        latest_log = (db.query(FindingStatusLog).filter_by(finding_id=finding_id)
                      .order_by(FindingStatusLog.id.desc()).first())
        assert (latest_log.old_status, latest_log.new_status) == ("fixed", "pending_verification")
        SessionLocal.remove()
        overview = owner_client.get(f"/project/{project_id}").get_data(as_text=True)
        assert re.search(count_pattern, overview).group(1) == "0"
        db = SessionLocal()
    finally:
        db.query(Notification).filter_by(finding_id=finding_id).delete()
        db.query(FindingComment).filter_by(finding_id=finding_id).delete()
        db.query(FindingStatusLog).filter_by(finding_id=finding_id).delete()
        run_ids = [run_id, detected_rescan_id, clean_rescan_id, first_clean_rescan_id, changed_again_id]
        db.query(Finding).filter(Finding.scan_run_id.in_(run_ids)).delete()
        db.query(ScanToolRun).filter(ScanToolRun.scan_run_id.in_(run_ids)).delete()
        db.query(ScanRun).filter(ScanRun.id.in_(run_ids)).delete()
        db.query(AuditLog).filter_by(project_id=project_id).delete()
        db.query(TeamMember).filter_by(team_id=team_id, user_id=member_id).delete()
        db.query(TeamMember).filter_by(team_id=team_id, user_id=owner_id).delete()
        db.query(Project).filter_by(id=project_id).delete()
        db.query(Team).filter_by(id=team_id).delete()
        db.query(User).filter_by(id=member_id).delete()
        db.query(User).filter_by(id=owner_id).delete()
        db.commit()
        db.close()


def test_finding_migration_adds_separate_assignment_deadline():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("""CREATE TABLE findings (
            id INTEGER PRIMARY KEY, status VARCHAR(20), severity VARCHAR(20),
            tool VARCHAR(30), raw_output TEXT
        )"""))
    migrate_schema(engine)
    with engine.connect() as connection:
        columns = {row[1] for row in connection.execute(text("PRAGMA table_info(findings)"))}
    assert {"assignee_user_id", "assignment_due_at", "due_at", "evidence_sha256"} <= columns


def test_manual_fixed_reappearance_requires_same_repository_generation_and_completed_evidence():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    now = datetime.now(timezone.utc)
    user = User(name="Owner", email="owner@example.test", password_hash="x")
    project = Project(team=Team(name="team"), name="project", repo_url="unused", repository_generation=2)
    session.add_all([user, project]); session.flush()
    old_run = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                      scan_scope="code", scan_mode="changed", created_at=now)
    verified_run = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                           scan_scope="code", scan_mode="full", created_at=now + timedelta(seconds=30),
                           code_coverage_json=json.dumps({"files": [{"path": "app.py", "status": {"bandit": "tool ghi nhận file"}}]}))
    current_run = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                          scan_scope="code", scan_mode="changed", created_at=now + timedelta(minutes=2))
    session.add_all([old_run, verified_run, current_run]); session.flush()
    raw = json.dumps({"issue_severity": "HIGH"})
    prior = Finding(scan_run_id=old_run.id, tool="bandit", severity="high", status="fixed",
                    title="same", file_path="app.py", fingerprint="same-fingerprint", raw_output=raw)
    current = Finding(scan_run_id=current_run.id, tool="bandit", severity="high", status="new",
                      title="same", fingerprint="same-fingerprint", raw_output=raw)
    session.add_all([prior, current, ScanToolRun(scan_run_id=verified_run.id, tool="bandit", status="completed")]); session.flush()
    session.add(FindingStatusLog(finding_id=prior.id, changed_by=user.id, old_status="pending_verification",
                                 new_status="fixed", verification_run_id=verified_run.id,
                                 changed_at=now + timedelta(minutes=1)))
    session.commit()

    event = _manual_fixed_reappearance(session, current)
    assert event is not None
    assert event["prior"].id == prior.id
    from services.fixed_statistics import confirmed_fix_counts
    assert confirmed_fix_counts(session, project, lambda values: [[value] for value in values]) == (0, 0)

    # Ignore matching fingerprints from old repositories.
    current_run.repository_generation = 3
    session.commit()
    assert _manual_fixed_reappearance(session, current) is None


def test_diff_does_not_invent_fixed_or_new_when_identical_occurrences_shift():
    from scanning.fingerprints import sast_occurrence_fingerprints
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    db = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    db.add(project); db.flush()
    now = datetime.now(timezone.utc)
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="full",
                       commit_hash="old", created_at=now - timedelta(minutes=1))
    latest = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="full",
                     commit_hash="new", created_at=now)
    db.add_all([previous, latest]); db.flush()
    def item(line):
        return {"tool": "semgrep", "file_path": "a.py", "rule_id": "rule", "title": "test",
                "line_number": line, "raw": {"check_id": "rule", "start": {"line": line, "col": 1},
                "end": {"line": line, "col": 5}, "extra": {"lines": "same", "severity": "ERROR"}}}
    old_items = [item(1), item(2)]
    for raw_item, fingerprint in zip(old_items, sast_occurrence_fingerprints(old_items)):
        db.add(Finding(scan_run_id=previous.id, tool="semgrep", severity="high", status="new",
                       title="test", file_path="a.py", rule_id="rule", fingerprint=fingerprint,
                       raw_output=json.dumps(raw_item["raw"])))
    new_item = item(2)
    db.add(Finding(scan_run_id=latest.id, tool="semgrep", severity="high", status="new",
                   title="test", file_path="a.py", rule_id="rule",
                   fingerprint=sast_occurrence_fingerprints([new_item])[0], raw_output=json.dumps(new_item["raw"])))
    db.commit()
    result = diff_latest_two_runs(db, project.id)
    assert result["new"] == result["fixed"] == result["unchanged"] == []
    assert result["ambiguous_count"] == 1


def test_diff_retains_legacy_same_fingerprint_occurrences_on_the_same_commit():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with sessionmaker(bind=engine)() as db:
        project = Project(team=Team(name='team'), name='project', repo_url='unused')
        db.add(project); db.flush()
        now = datetime.now(timezone.utc)
        old = ScanRun(project_id=project.id, status='completed', scan_scope='code', scan_mode='full',
                      commit_hash='same', created_at=now - timedelta(minutes=1))
        new = ScanRun(project_id=project.id, status='completed', scan_scope='code', scan_mode='full',
                      commit_hash='same', created_at=now)
        db.add_all([old, new]); db.flush()
        def add(run, line):
            item = Finding(scan_run_id=run.id, tool='semgrep', severity='high', status='new', title='same',
                           file_path='a.py', line_number=line, rule_id='rule', fingerprint='legacy-collision',
                           raw_output=json.dumps({'extra': {'severity': 'ERROR', 'lines': 'same'}}))
            db.add(item)
            return item
        for line in (10, 20):
            add(old, line)
            add(new, line)
        unmatched = add(new, 30)
        db.flush()
        result = diff_latest_two_runs(db, project.id)
        assert {item.line_number for item in result['unchanged']} == {10, 20}
        assert result['new'] == result['fixed'] == []
        assert result['ambiguous_count'] == 1
        assert unmatched not in result['unchanged']


def test_diff_ignores_previous_repository_generation():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused", repository_generation=2)
    session.add(project); session.flush()
    old_run = ScanRun(project_id=project.id, repository_generation=1, status="completed")
    current_run = ScanRun(project_id=project.id, repository_generation=2, status="completed")
    session.add_all([old_run, current_run]); session.flush()
    old_run.created_at = datetime.now(timezone.utc)
    current_run.created_at = old_run.created_at + timedelta(seconds=1)
    session.add_all([
        Finding(scan_run_id=old_run.id, tool="bandit", severity="high", status="new", title="old", fingerprint="same"),
        Finding(scan_run_id=current_run.id, tool="bandit", severity="high", status="new", title="current", fingerprint="same"),
    ])
    session.commit()

    result = diff_latest_two_runs(session, project.id)
    assert [finding.title for finding in result["new"]] == ["current"]
    assert result["unchanged"] == []
    assert result["comparison_status"] == "first_completed_run"


def test_diff_never_marks_missing_finding_fixed_automatically():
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
    assert result["comparison_status"] == "comparable"
    apply_diff_to_status(session, project.id, user.id)
    assert session.get(Finding, old.id).status == "new"


def test_dast_profiles_are_compared_independently():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    baseline = ScanRun(project_id=project.id, trigger="manual", status="completed",
                       scan_scope="dast", scan_profile="baseline")
    active = ScanRun(project_id=project.id, trigger="manual", status="completed",
                     scan_scope="dast", scan_profile="active")
    session.add_all([baseline, active]); session.commit()
    session.add(Finding(scan_run_id=baseline.id, tool="zap", severity="medium",
                        status="new", title="Only baseline", fingerprint="baseline-only"))
    session.add(Finding(scan_run_id=active.id, tool="zap", severity="medium",
                        status="new", title="Only active", fingerprint="active-only"))
    session.commit()

    active_diff = diff_latest_two_runs(session, project.id, "dast", "active")
    baseline_diff = diff_latest_two_runs(session, project.id, "dast", "baseline")
    assert [finding.fingerprint for finding in active_diff["new"]] == ["active-only"]
    assert [finding.fingerprint for finding in baseline_diff["new"]] == ["baseline-only"]
    assert active_diff["fixed"] == []
    assert baseline_diff["fixed"] == []


def test_baseline_active_profile_comparison_is_not_a_fix_diff():
    baseline = [
        SimpleNamespace(id=1, fingerprint="shared", severity="medium", title="Shared"),
        SimpleNamespace(id=2, fingerprint="baseline-only", severity="low", title="Baseline only"),
        SimpleNamespace(fingerprint=None, severity="informational"),
    ]
    active = [
        SimpleNamespace(id=3, fingerprint="shared", severity="medium", title="Shared"),
        SimpleNamespace(id=4, fingerprint="active-only", severity="high", title="Active only"),
    ]

    result = compare_dast_profiles(baseline, active)

    assert result["shared"] == 1
    assert result["baseline_only_total"] == 1
    assert result["active_only_total"] == 1
    assert result["active_only_counts"]["security"] == 1
    assert result["baseline_without_fingerprint"] == 1
    assert [finding.title for finding in result["baseline_only_findings"]] == ["Baseline only"]
    assert [finding.title for finding in result["active_only_findings"]] == ["Active only"]


@pytest.mark.parametrize("incomplete_status", ["partial", "stopped"])
def test_partial_scan_never_declares_missing_finding_fixed(incomplete_status):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    project = Project(team=team, name="Project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    completed = ScanRun(project_id=project.id, trigger="manual", status="completed", created_at=now)
    partial = ScanRun(project_id=project.id, trigger="manual", status=incomplete_status, created_at=now + timedelta(seconds=1))
    session.add_all([completed, partial]); session.commit()
    old = Finding(scan_run_id=completed.id, tool="bandit", severity="high", status="new", title="Old", fingerprint="old")
    session.add(old); session.commit()
    result = diff_latest_two_runs(session, project.id)
    assert result["is_partial"] is True
    assert result["fixed"] == []
    apply_diff_to_status(session, project.id)
    assert session.get(Finding, old.id).status == "new"


def test_changed_file_scan_does_not_change_project_wide_new_fixed_comparison():
    """Absence from a narrow scan can never make a full-scope finding fixed."""
    db_session = SessionLocal()
    team = Team(name="Incremental comparison team")
    project = Project(team=team, name="Incremental comparison project",
                      repo_url="https://github.com/example/incremental.git")
    db_session.add_all([team, project])
    db_session.commit()
    project_id = project.id
    baseline = ScanRun(
        project_id=project_id, status="completed", scan_scope="code", scan_profile="code",
        scan_mode="full", repository_generation=project.repository_generation,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=3),
    )
    narrow = ScanRun(
        project_id=project_id, status="completed", scan_scope="code", scan_profile="code",
        scan_mode="changed", repository_generation=project.repository_generation,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=2),
    )
    current = ScanRun(
        project_id=project_id, status="completed", scan_scope="code", scan_profile="code",
        scan_mode="full", repository_generation=project.repository_generation,
        created_at=datetime.now(timezone.utc) - timedelta(minutes=1),
    )
    db_session.add_all([baseline, narrow, current])
    db_session.flush()
    db_session.add_all([
        Finding(scan_run_id=baseline.id, tool="semgrep", severity="high", title="Known issue",
                file_path="src/app.py", rule_id="test.rule", fingerprint="incremental-known"),
        Finding(scan_run_id=current.id, tool="semgrep", severity="high", title="Known issue",
                file_path="src/app.py", rule_id="test.rule", fingerprint="incremental-known"),
    ])
    db_session.commit()

    comparison = diff_latest_two_runs(db_session, project_id, "code", "code")
    assert comparison["comparison_status"] == "comparable"
    assert [finding.fingerprint for finding in comparison["unchanged"]] == ["incremental-known"]
    assert not comparison["new"]
    assert not comparison["fixed"]
    SessionLocal.remove()


def test_csp_configuration_owner_review_requires_evidence_and_run_binding():
    from dast.passive_receipt import _exact_key, _exact_digest
    from services.fixed_statistics import confirmed_fix_findings, covered_dast_fix_groups
    from services.finding_verification import rescan_verification_state

    rate_limiter._events.clear()
    db = SessionLocal()
    team = Team(name="CSP team")
    owner = User(name="Reviewer", email="review-csp@example.test", password_hash=hash_password("test-pass"), is_email_verified=1)
    member = User(name="Member", email="member-csp@example.test", password_hash=hash_password("test-pass"), is_email_verified=1)
    db.add_all([owner, member, team])
    db.flush()
    root = "http://example.test"
    project = Project(team_id=team.id, name="CSP", repo_url="https://example.test/demo", dast_target_url=root)
    db.add_all([project, TeamMember(team_id=team.id, user_id=owner.id, role="owner"),
                TeamMember(team_id=team.id, user_id=member.id, role="member")])
    db.flush()
    urls = [root + "/", root + "/missing", root + "/unobserved"]
    salt = "a" * 64
    good, missing, _ = [_exact_digest(_exact_key(salt), "GET", url) for url in urls]
    proof = {"salt": salt, "ok": [good], "errors": {missing: [404, True]}}
    identity = {"auth_identity_key": "fixture-key", "auth_context_kind": "public"}
    data = dict(identity, urls=urls[:2],
                passive_receipt={"source": "zap_passive_script_callback", "url_indexes": [0, 1], "exact_v1": proof},
                requests={"source": "zap_har_before_active", "items": [
                    {"method": "GET", "url": url, "http_statuses": [code]} for url, code in zip(urls, (200, 404))]})
    common = dict(project_id=project.id, scan_scope="dast", scan_profile="baseline", status="completed",
                  dast_target_snapshot=root, dast_preflight_json=json.dumps({"auth_mode": "none", "auth_status": "not_required"}))
    source = ScanRun(**common, created_at=datetime.now(timezone.utc)-timedelta(minutes=3), dast_discovery_json=json.dumps(identity))
    scan = ScanRun(**common, created_at=datetime.now(timezone.utc), dast_discovery_json=json.dumps(data))
    db.add_all([source, scan])
    db.flush()
    raw = {"alert": {"alertRef": "10038-1", "riskcode": "2"},
           "related_instances": [{"method": "GET", "uri": url} for url in urls]}
    finding = Finding(scan_run_id=source.id, tool="zap", severity="medium", title="Missing CSP", rule_id="10038",
                      file_path=urls[0], fingerprint="csp-fp", raw_output=json.dumps(raw), status="pending_verification")
    db.add_all([finding, ScanToolRun(scan_run_id=scan.id, tool="zap", status="completed")])
    db.flush()
    def check():
        return rescan_verification_state(db, finding)
    assert check()["csp_review"]["unmatched"] == 2 and not check()["can_verify"]
    for override in ({"errors": {missing: [404, False]}}, {"csp_missing_2xx": [good]}, {"ok": []}):
        data["passive_receipt"]["exact_v1"] = dict(proof, **override)
        scan.dast_discovery_json = json.dumps(data)
        assert not check().get("csp_review")
    data["passive_receipt"]["exact_v1"] = proof
    scan.dast_discovery_json = json.dumps(data)
    scan.status = "partial"
    assert not check().get("csp_review")
    scan.status = "completed"
    finding.raw_output = json.dumps(dict(raw, related_instances_truncated=True))
    assert not check().get("csp_review")
    finding.raw_output = json.dumps(raw)
    db.commit()
    project_id, fid, run_id = project.id, finding.id, scan.id
    SessionLocal.remove()
    path = f"/project/{project_id}/findings/{fid}"
    fields = dict(status="fixed", reason="Checked middleware and root 200.", csp_review_run=str(run_id), csp_review_confirm="1")
    for email in ("member-csp@example.test", "review-csp@example.test"):
        client = app.test_client()
        client.post("/login", data={"email": email, "password": "test-pass", "_csrf_token": session_csrf(client)})
        fields["_csrf_token"] = session_csrf(client)
        if email.startswith("member"):
            assert client.post(path+"/status", data=fields).status_code == 403
            continue
        assert "csp_review_confirm" in client.get(path).get_data(as_text=True)
        for override in ({"csp_review_confirm": ""}, {"csp_review_run": "0"}, {"reason": ""}):
            client.post(path+"/status", data=dict(fields, **override))
            assert SessionLocal().get(Finding, fid).status == "pending_verification"
            SessionLocal.remove()
        assert client.post(path+"/status", data=fields).status_code == 302
    db = SessionLocal()
    finding = db.get(Finding, fid)
    assert finding.status == "fixed" and "2/3" in finding.status_log[-1].note
    verified = {}
    assert confirmed_fix_findings(db, db.get(Project, project_id), lambda rows: [rows] if rows else [],
                                  verified_dast_runs=verified) == [finding]
    assert covered_dast_fix_groups([[finding]], verified) == {fid: finding}
    SessionLocal.remove()
