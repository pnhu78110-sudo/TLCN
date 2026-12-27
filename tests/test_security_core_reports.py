"""Regression tests for SentriAI reports behavior."""

from security_core_support import (
    AuditLog,
    Base,
    DastEndpointInventory,
    Finding,
    FindingStatusLog,
    Notification,
    Path,
    PendingCodeChange,
    Project,
    ScanRun,
    ScanToolRun,
    SessionLocal,
    SimpleNamespace,
    Team,
    TeamMember,
    User,
    _dast_scope_regex,
    _get_api_auth_header,
    _next_project_scan_display_order,
    _not_applicable,
    _queue_scan,
    _write_client_spider_plan,
    app,
    assign_project_scan_numbers,
    build_project_report_data,
    create_engine,
    datetime,
    hash_password,
    hashlib,
    hmac,
    importlib,
    json,
    migrate_schema,
    project_report_markdown,
    project_report_pdf,
    pytest,
    rate_limiter,
    re,
    run_full_scan,
    session_csrf,
    sessionmaker,
    subprocess,
    text,
    timedelta,
    timezone,
)


def test_owner_navigation_and_report_exports_share_the_live_data_flow(monkeypatch):
    from routes import report_routes

    utc_time = datetime(2026, 12, 31, 17, 15, tzinfo=timezone.utc)
    monkeypatch.setattr(report_routes, "datetime", SimpleNamespace(now=utc_time.astimezone))
    """Smoke-test the owner journey most likely to drift during route refactors."""
    rate_limiter._events.clear()
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={
        "email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token,
    })
    assert login.status_code == 302

    db_session = SessionLocal()
    repo = db_session.get(Project, 1).repo_url.rstrip("/").rsplit("/", 1)[-1].removesuffix(".git")
    download_name = f"SentriAI_Report_{repo}_01-01-2027"
    finding = db_session.query(Finding).join(ScanRun).filter(ScanRun.project_id == 1).first()
    scan_run = db_session.query(ScanRun).filter_by(project_id=1).first()
    assert finding and scan_run
    finding_id, scan_run_id = finding.id, scan_run.id
    scan_number = assign_project_scan_numbers(db_session, 1)[scan_run_id]
    SessionLocal.remove()

    pages = [
        "/project/1",
        f"/project/1?scan_detail={scan_run_id}",
        "/project/1/findings",
        f"/project/1/findings/{finding_id}",
        "/project/1/notifications",
        "/project/1/assistant",
        "/project/1/dast-inventory",
        "/project/1/settings",
        "/project/1/reports",
    ]
    for url in pages:
        response = client.get(url)
        assert response.status_code == 200, url

    markdown = client.get("/project/1/reports/markdown")
    assert markdown.status_code == 200
    assert markdown.mimetype == "text/markdown"
    assert "Hiện trạng bảo mật" in markdown.get_data(as_text=True)

    pdf = client.get("/project/1/reports/pdf")
    assert pdf.status_code == 200
    assert pdf.mimetype == "application/pdf"
    assert pdf.data.startswith(b"%PDF")

    from io import BytesIO
    from docx import Document
    docx = client.get("/project/1/reports/docx")
    assert docx.status_code == 200
    assert docx.mimetype == "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
    document = Document(BytesIO(docx.data))
    assert any("Hiện trạng bảo mật" in paragraph.text for paragraph in document.paragraphs)
    assert document.tables
    for response, extension in ((markdown, "md"), (pdf, "pdf"), (docx, "docx")):
        assert response.headers["Content-Disposition"] == f'attachment; filename="{download_name}.{extension}"'

    selected_report = client.get(f"/project/1/reports?run_id={scan_run_id}")
    assert selected_report.status_code == 200
    assert "Báo cáo theo lượt quét" in selected_report.get_data(as_text=True)
    selected_markdown = client.get(f"/project/1/reports/markdown?run_id={scan_run_id}")
    assert selected_markdown.status_code == 200
    assert "Nguồn số liệu: evidence của đúng lượt quét đã chọn." in selected_markdown.get_data(as_text=True)
    selected_pdf = client.get(f"/project/1/reports/pdf?run_id={scan_run_id}")
    assert selected_pdf.status_code == 200
    assert selected_pdf.data.startswith(b"%PDF")
    selected_docx = client.get(f"/project/1/reports/docx?run_id={scan_run_id}")
    assert selected_docx.status_code == 200
    assert any("Báo cáo theo lượt quét" in p.text for p in Document(BytesIO(selected_docx.data)).paragraphs)
    for response, extension in ((selected_markdown, "md"), (selected_pdf, "pdf"), (selected_docx, "docx")):
        expected = f"{download_name}_Code_{scan_number}.{extension}"
        assert response.headers["Content-Disposition"] == f'attachment; filename="{expected}"'
    report_page = selected_report.get_data(as_text=True)
    assert "reports/docx?run_id=" in report_page and "reports/pdf?run_id=" in report_page
    assert "reports/markdown?run_id=" in report_page
    assert client.get("/project/1/reports?run_id=not-a-number").status_code == 400
    assert client.get("/project/1/reports?run_id=0").status_code == 400


@pytest.mark.parametrize(("repo_url", "scope", "profile", "incremental", "suffix"), [
    ("https://github.com/team/My-Repo.git/", "dast", "baseline", False, "My-Repo_01-01-2027_Baseline_7"),
    ("git@github.com:team/other.git", "dast", "active", False, "other_01-01-2027_Active_7"),
    ("https://github.com/team/change.GIT", "code", "code", True, "change_01-01-2027_Code-Changed_7"),
    ("https://token:password@github.com/owner/legacy.git?token=secret", "dast", "legacy", False,
     "legacy_01-01-2027_Legacy_7"),
    ("https://github.com/", "code", "code", False, "project-19_01-01-2027_Code_7"),
])
def test_selected_report_filename_uses_repository_and_vietnam_date(monkeypatch, repo_url, scope, profile,
                                                                  incremental, suffix):
    from routes import report_routes

    utc_time = datetime(2026, 12, 31, 17, 15, tzinfo=timezone.utc)
    monkeypatch.setattr(report_routes, "datetime", SimpleNamespace(now=utc_time.astimezone))
    project = SimpleNamespace(id=19, repo_url=repo_url)
    selected = SimpleNamespace(scan_scope=scope, scan_profile=profile, display_number=7)
    data = {"selected_run": selected, "is_incremental": incremental}
    assert report_routes._report_filename(project, data, "pdf") == f"SentriAI_Report_{suffix}.pdf"


def test_osv_fixed_versions_share_one_count_across_dashboard_list_and_reports():
    from io import BytesIO
    from docx import Document

    rate_limiter._events.clear()
    db = SessionLocal()
    owner = User(name='OSV owner', email='osv-workflow@example.test',
                 password_hash=hash_password('owner-pass'), is_email_verified=1)
    team = Team(name='OSV workflow')
    db.add_all([owner, team]); db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role='owner'))
    project = Project(team_id=team.id, name='OSV workflow', repo_url='https://github.com/test/test')
    db.add(project); db.flush()
    project_id, owner_id, team_id = project.id, owner.id, team.id
    now = datetime.now(timezone.utc)
    sources = [ScanRun(project_id=project_id, repository_generation=project.repository_generation,
                       scan_scope='code', scan_mode=mode, status='completed', created_at=now + timedelta(seconds=i))
               for i, mode in enumerate(['full', 'changed'])]
    full = ScanRun(project_id=project_id, repository_generation=project.repository_generation,
                   scan_scope='code', scan_mode='full', status='completed',
                   created_at=now + timedelta(minutes=1), code_coverage_json=json.dumps({
                       'tool_summaries': {'osv-scanner': {'checked_sources': ['requirements.txt']}}}))
    db.add_all([*sources, full]); db.flush()
    records = [Finding(scan_run_id=run.id, tool='osv-scanner', severity='high', status='fixed',
                       title='OSV shared advisory', file_path='requirements.txt', rule_id='CVE-2020-1234',
                       fingerprint=f'osv-version-{version}', raw_output=json.dumps({
                           'package': {'name': 'flask', 'version': version, 'ecosystem': 'PyPI'},
                           'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234']}]}))
               for run, version in zip(sources, ['1.0', '2.0'])]
    db.add_all([*records, ScanToolRun(scan_run_id=full.id, tool='osv-scanner', status='completed')]); db.flush()
    db.add_all([FindingStatusLog(finding_id=item.id, changed_by=owner_id, old_status='pending_verification',
                                new_status='fixed', verification_run_id=full.id) for item in records])
    db.commit(); source_ids = [run.id for run in sources]; SessionLocal.remove()
    client = app.test_client(); token = session_csrf(client)
    try:
        assert client.post('/login', data={'email': 'osv-workflow@example.test', 'password': 'owner-pass',
                                           '_csrf_token': token}).status_code == 302
        overview = client.get(f'/project/{project_id}').get_data(as_text=True)
        pattern = r'ĐÃ XÁC MINH KHẮC PHỤC · TẤT CẢ LƯỢT QUÉT</div><strong[^>]*>(\d+)</strong>'
        assert re.search(pattern, overview).group(1) == '1'
        listing = client.get(f'/project/{project_id}/findings?scope=code&status=fixed').get_data(as_text=True)
        assert listing.count('OSV shared advisory') == 1
        page = client.get(f'/project/{project_id}/reports').get_data(as_text=True)
        assert 'Đã xác minh khắc phục trong phạm vi báo cáo: <b>1</b>' in page
        md = client.get(f'/project/{project_id}/reports/markdown').get_data(as_text=True)
        assert 'Đã xác minh khắc phục: 1.' in md
        for source_id in source_ids:
            scoped = client.get(f'/project/{project_id}/reports/markdown?run_id={source_id}').get_data(as_text=True)
            assert 'Đã xác minh khắc phục trong phạm vi báo cáo: **1**' in scoped
        docx = client.get(f'/project/{project_id}/reports/docx')
        assert 'Đã xác minh khắc phục: 1.' in '\n'.join(
            paragraph.text for paragraph in Document(BytesIO(docx.data)).paragraphs)
        if importlib.util.find_spec('pypdf'):
            from pypdf import PdfReader
            pdf = client.get(f'/project/{project_id}/reports/pdf')
            assert 'Đã xác minh khắc phục: 1.' in '\n'.join(
                page.extract_text() or '' for page in PdfReader(BytesIO(pdf.data)).pages)
    finally:
        db = SessionLocal()
        run_ids = [run.id for run in db.query(ScanRun).filter_by(project_id=project_id).all()]
        finding_ids = [item.id for item in db.query(Finding).filter(Finding.scan_run_id.in_(run_ids)).all()]
        db.query(FindingStatusLog).filter(FindingStatusLog.finding_id.in_(finding_ids)).delete(synchronize_session=False)
        db.query(Finding).filter(Finding.scan_run_id.in_(run_ids)).delete(synchronize_session=False)
        db.query(ScanToolRun).filter(ScanToolRun.scan_run_id.in_(run_ids)).delete(synchronize_session=False)
        db.query(ScanRun).filter(ScanRun.id.in_(run_ids)).delete(synchronize_session=False)
        db.query(AuditLog).filter_by(project_id=project_id).delete()
        db.query(TeamMember).filter_by(team_id=team_id).delete()
        db.query(Project).filter_by(id=project_id).delete()
        db.query(Team).filter_by(id=team_id).delete()
        db.query(User).filter_by(id=owner_id).delete()
        db.commit(); SessionLocal.remove()


def test_scan_display_number_starts_at_one_for_each_project():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Team")
    first = Project(team=team, name="First", repo_url="https://github.com/example/first")
    second = Project(team=team, name="Second", repo_url="https://github.com/example/second")
    session.add_all([team, first, second]); session.commit()
    session.add_all([
        ScanRun(project_id=first.id, trigger="manual", created_at=datetime(2026, 1, 1, tzinfo=timezone.utc)),
        ScanRun(project_id=second.id, trigger="manual", created_at=datetime(2026, 1, 2, tzinfo=timezone.utc)),
        ScanRun(project_id=first.id, trigger="manual", created_at=datetime(2026, 1, 3, tzinfo=timezone.utc)),
    ])
    session.commit()
    first_runs = session.query(ScanRun).filter_by(project_id=first.id).order_by(ScanRun.created_at).all()
    second_run = session.query(ScanRun).filter_by(project_id=second.id).one()
    assign_project_scan_numbers(session, first.id)
    assign_project_scan_numbers(session, second.id)
    assert [run.display_number for run in first_runs] == [1, 2]
    assert second_run.display_number == 1


def test_scan_display_number_compacts_after_deletion_without_rewriting_history():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Team"), name="Project", repo_url="https://github.com/example/repo")
    session.add(project); session.commit()

    first = _queue_scan(session, project.id, None, "manual")
    second = _queue_scan(session, project.id, None, "manual")
    third = _queue_scan(session, project.id, None, "manual")
    assert [first.display_order, second.display_order, third.display_order] == [1, 2, 3]

    session.delete(second); session.commit()
    assert third.display_number == 2
    assert third.display_order == 3
    assert _next_project_scan_display_order(session, project.id) == 3
    replacement = _queue_scan(session, project.id, None, "manual", scan_scope="dast")
    numbers = assign_project_scan_numbers(session, project.id)
    assert numbers == {first.id: 1, third.id: 2, replacement.id: 3}
    assert replacement.display_number == 3
    assert third.display_label_for(replacement.id) == "#3"
    assert third.display_label_for(second.id) == f"ID {second.id}"


@pytest.mark.parametrize("deleted_position", [1, 7, 12, None])
def test_scan_numbering_across_history_and_project_views(deleted_position, monkeypatch):
    from io import BytesIO
    from docx import Document

    monkeypatch.setattr("routes.overview_routes.docker_runtime_status", lambda: {"available": False})
    db = SessionLocal()
    label = "reset" if deleted_position is None else str(deleted_position)
    owner = User(name="Fixture owner", email=f"numbers-{label}@example.test", password_hash="fixture")
    team = Team(name="Scan numbering fixture")
    project = Project(team=team, name="Scan numbering fixture", repo_url="https://github.com/example/numbering",
                      dast_target_url="http://example.test", dast_enabled=1)
    db.add_all([owner, project]); db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    base = datetime(2026, 1, 1, tzinfo=timezone.utc)
    runs = [ScanRun(project_id=project.id, status="completed",
                    scan_scope="dast" if index % 2 == 0 else "code",
                    scan_profile="active" if index % 2 == 0 else "code",
                    dast_target_snapshot=project.dast_target_url if index % 2 == 0 else None,
                    created_at=base + timedelta(minutes=index // 2),
                    display_order=100 + index)
            for index in range(1, 13)]
    paths = [{"method": "GET", "url": project.dast_target_url + "/fixture", "http_statuses": [200]}]
    dast_snapshot = json.dumps({
        "urls": [paths[0]["url"]], "requests": {"items": paths}, "origins": [{"origin": project.dast_target_url}],
        "auth_context_kind": "public", "scan_guidance": {"code_commit_hash": "a" * 40},
        "scan_metadata": {"zap_version": "2.16.1", "target_type": "auto",
                          "active_settings": {"maxRuleDurationInMins": 1,
                                              "defaultStrength": "Medium", "defaultThreshold": "Medium"}},
        "active_routes": {"context_key": "public", "mode": "incremental", "discovery_isolated": True,
                          "receipt_available": True, "route_evidence_version": 2,
                          "evidence": "zap_har_after_active_marker", "planned": paths, "attempted": paths},
    })
    for run in runs[1::2]:
        run.dast_discovery_json = dast_snapshot
        run.dast_scan_preset = "demo"
    db.add_all(runs); db.flush()
    finding = Finding(scan_run_id=runs[4].id, tool="bandit", severity="low", title="Fixture finding",
                      fingerprint="fixture-fingerprint", rule_id="B101", file_path="main.py", line_number=10,
                      raw_output=json.dumps({"issue_severity": "LOW"}))
    db.add(finding); db.flush()
    historic_note = ("Không xác minh đã sửa: Lượt quét #109 vẫn quan sát finding cùng fingerprint. "
                     "Hệ thống sẽ đưa finding về Đang xử lý, không cho xác minh đã sửa.")
    verified = FindingStatusLog(finding_id=finding.id, old_status="pending_verification", new_status="fixed",
                                changed_by=owner.id, note="Đã đối chiếu", verification_run_id=runs[8].id)
    rejected = FindingStatusLog(finding_id=finding.id, old_status="pending_verification", new_status="in_progress",
                                changed_by=owner.id, note=historic_note)
    db.add_all([verified, rejected, Notification(project_id=project.id, user_id=owner.id, finding_id=finding.id,
                                               message="Fixture assignment")])
    db.commit()
    project_id, owner_id, finding_id = project.id, owner.id, finding.id
    verified_id, rejected_id = verified.id, rejected.id
    run_ids = [run.id for run in runs]
    SessionLocal.remove()

    client = app.test_client()
    with client.session_transaction() as login:
        login.update({"_user_id": str(owner_id), "_fresh": True, "_csrf_token": "numbering-fixture"})
    project_url = f"/project/{project_id}"

    def history_numbers(page=1):
        html = client.get(project_url + f"?history_page={page}").get_data(as_text=True)
        section = html.partition('id="scan-history"')[2].partition("</table>")[0]
        return [int(number) for number in re.findall(r'<td class="mono"><b>#(\d+)</b>', section)]

    assert history_numbers() == list(range(12, 2, -1))
    assert history_numbers(2) == [2, 1]
    before_export = client.get(f"{project_url}/reports/markdown?run_id={run_ids[10]}")
    assert before_export.status_code == 200
    assert "Lượt #11" in before_export.get_data(as_text=True)
    path = ("/scan-history/delete" if deleted_position is None
            else f"/scan-runs/{run_ids[deleted_position - 1]}/delete")
    response = client.post(project_url + path, data={"_csrf_token": "numbering-fixture"})
    assert response.status_code == 302

    db = SessionLocal()
    retained = [run_id for index, run_id in enumerate(run_ids, start=1)
                if deleted_position is not None and index != deleted_position]
    expected = {run_id: pos for pos, run_id in enumerate(retained, start=1)}
    assert assign_project_scan_numbers(db, project_id) == expected
    if retained:
        assert db.get(Finding, finding_id).scan_run_id == run_ids[4]
        assert db.get(Finding, finding_id).fingerprint == "fixture-fingerprint"
        assert db.get(FindingStatusLog, verified_id).verification_run_id == run_ids[8]
        assert db.get(FindingStatusLog, rejected_id).note == historic_note
        assert db.get(ScanRun, run_ids[9]).dast_discovery_json == dast_snapshot
    SessionLocal.remove()
    assert history_numbers() == list(range(len(retained), max(0, len(retained) - 10), -1))
    if retained:
        assert history_numbers(2) == [1]
        finding_page = client.get(f"{project_url}/findings/{finding_id}").get_data(as_text=True)
        assert f"PHÁT HIỆN BẢO MẬT · LƯỢT #{expected[run_ids[4]]}" in finding_page
        assert f'scan_detail={run_ids[8]}">Lượt đối chiếu #{expected[run_ids[8]]}</a>' in finding_page
        assert "#109" not in finding_page
        notice = client.get(f"{project_url}/notifications").get_data(as_text=True)
        assert f"Lượt ghi nhận #{expected[run_ids[4]]}" in notice
        filtered = client.get(f"{project_url}/findings?run_id={run_ids[4]}&severity=low").get_data(as_text=True)
        assert f"<p>Lượt #{expected[run_ids[4]]}</p>" in filtered

        dashboard = client.get(project_url).get_data(as_text=True)
        active_id = run_ids[9] if deleted_position == 12 else run_ids[11]
        assert f'scan_detail={active_id}">lượt #{expected[active_id]}</a>' in dashboard
        assert f"Lượt #{expected[run_ids[10]]} · Bandit, Semgrep, OSV-Scanner" in dashboard
        inventory = "".join(client.get(project_url + view).get_data(as_text=True) for view in (
            "/dast-inventory", "/dast-inventory?inventory_panel=requests", "/dast-inventory?inventory_panel=legacy",
            "/dast-inventory?inventory_panel=history",
        ))
        assert f'scan_detail={active_id}">#{expected[active_id]}</a>' in inventory
        detail = client.get(f"{project_url}?scan_detail={run_ids[4]}").get_data(as_text=True)
        assert f"CHI TIẾT LẦN QUÉT #{expected[run_ids[4]]}" in detail

        for run_id, profile in [(run_ids[10], "Code"), (active_id, "Active")]:
            number = expected[run_id]
            report = client.get(f"{project_url}/reports?run_id={run_id}").get_data(as_text=True)
            assert f"Báo cáo theo lượt quét #{number}" in report
            for route, extension in (("markdown", "md"), ("docx", "docx"), ("pdf", "pdf")):
                export = client.get(f"{project_url}/reports/{route}?run_id={run_id}")
                assert export.status_code == 200
                assert export.headers["Content-Disposition"].endswith(f"_{profile}_{number}.{extension}\"")
                if extension == "md":
                    text_content = export.get_data(as_text=True)
                elif extension == "docx":
                    doc = Document(BytesIO(export.data))
                    text_content = "\n".join(item.text for item in doc.paragraphs)
                elif importlib.util.find_spec("pypdf"):
                    from pypdf import PdfReader
                    text_content = "\n".join(page.extract_text() for page in PdfReader(BytesIO(export.data)).pages)
                else:
                    assert export.data.startswith(b"%PDF")
                    continue
                assert set(re.findall(r"Lượt\s+#(\d+)", text_content)) == {str(number)}
        assert "Lượt #11" in before_export.get_data(as_text=True)
        consolidated = client.get(project_url + "/reports/markdown").get_data(as_text=True)
        assert f"| #{expected[active_id]} |" in consolidated
        assert "| #12 |" not in consolidated

    db = SessionLocal()
    newest = _queue_scan(db, project_id, None, "manual")
    assert newest.display_number == len(retained) + 1
    SessionLocal.remove()
    assert history_numbers()[0] == len(retained) + 1


def test_api_jwt_auth_reports_rejected_test_account(monkeypatch):
    class RejectedResponse:
        status_code = 401

    monkeypatch.setattr("scanning.pipeline.requests.post", lambda *_args, **_kwargs: RejectedResponse())
    with pytest.raises(Exception, match="HTTP 401"):
        _get_api_auth_header({
            "login_url": "http://localhost:3000/rest/user/login",
            "username": "test@example.org", "password": "wrong",
            "username_field": "email", "password_field": "password",
            "token_path": "authentication.token",
            "header_name": "Authorization", "header_prefix": "Bearer ",
        })


def test_scan_run_migration_adds_and_backfills_display_order():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("""CREATE TABLE scan_runs (
            id INTEGER PRIMARY KEY, project_id INTEGER, created_at DATETIME
        )"""))
        connection.execute(text("""INSERT INTO scan_runs (id, project_id, created_at)
            VALUES (10, 1, '2026-01-01'), (11, 2, '2026-01-01'), (12, 1, '2026-01-02')"""))
    migrate_schema(engine)
    with engine.connect() as connection:
        rows = connection.execute(text("""
            SELECT id, display_order FROM scan_runs ORDER BY id
        """)).all()
    assert rows == [(10, 1), (11, 1), (12, 2)]


def test_combined_report_keeps_each_scan_stream_and_exports_cleanly():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    team = Team(name="Report team")
    project = Project(team=team, name="Report project", repo_url="https://github.com/example/repo")
    session.add_all([team, project]); session.commit()
    now = datetime.now(timezone.utc)
    code = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="code",
                   scan_profile="code", created_at=now)
    baseline = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="dast",
                       scan_profile="baseline", created_at=now + timedelta(seconds=1))
    active = ScanRun(project_id=project.id, trigger="manual", status="completed", scan_scope="dast",
                     scan_profile="active", created_at=now + timedelta(seconds=2))
    session.add_all([code, baseline, active]); session.commit()
    session.add_all([
        Finding(scan_run_id=code.id, tool="semgrep", severity="high", status="new", title="Code issue", fingerprint="report-code",
                raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=baseline.id, tool="zap", severity="medium", status="new", title="Baseline issue", fingerprint="report-baseline",
                raw_output=json.dumps({"alert": {"riskcode": "2"}})),
        Finding(scan_run_id=active.id, tool="zap", severity="low", status="fixed", title="Active issue", fingerprint="report-active",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=code.id, tool="semgrep", severity="critical", status="new", title="Legacy row without raw output", fingerprint="report-legacy"),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")
    assert data["total_findings"] == 3
    assert data["unverified_finding_count"] == 1
    assert len(data["latest_dast_runs"]) == 2
    markdown = project_report_markdown(project, data)
    assert "## 1. Thông tin dự án và lượt quét" in markdown
    assert "## 2. Tổng quan kết quả" in markdown and "Hiện trạng bảo mật" in markdown
    assert markdown.count("\n## ") == 7
    assert "Code Scan · Toàn bộ" in markdown
    assert "DAST Baseline" in markdown
    assert "DAST Active" in markdown
    assert markdown.count("Lịch sử lượt quét") == 1
    assert markdown.count("· Nguồn tổng hợp") == 3
    assert "Tiến độ DAST lượt" not in markdown
    assert "Đã loại 1 bản ghi thiếu raw output scanner" in markdown

    pdf = project_report_pdf(project, data)
    assert pdf.startswith(b"%PDF")


def test_consolidated_report_matches_current_views_and_all_exports():
    from io import BytesIO
    from docx import Document

    db = SessionLocal()
    owner = User(name="Report Owner", email="consolidated.owner@example.test",
                 password_hash=hash_password("report-pass"), is_email_verified=1)
    team = Team(name="Consolidated Report")
    target = "http://example.test"
    backend = "http://example.test:8080"
    project = Project(team=team, name="Report scope", repo_url="https://github.com/example/report",
                      repository_generation=2, dast_target_url=target, dast_extra_origin=backend)
    db.add_all([owner, project]); db.flush()
    db.add(TeamMember(team_id=team.id, user_id=owner.id, role="owner"))
    now = datetime.now(timezone.utc)

    def scan(offset, scope="code", generation=2, status="completed", mode="full", profile="code", snapshot=None, url=target):
        run = ScanRun(project_id=project.id, repository_generation=generation, scan_scope=scope,
                      scan_mode=mode, scan_profile=profile, status=status, created_at=now + timedelta(seconds=offset),
                      dast_target_snapshot=url if scope == "dast" else None,
                      dast_discovery_json=json.dumps(snapshot) if snapshot else None)
        db.add(run)
        return run

    versions = {"file": "docs/api.yaml", "version": "3.1.0", "valid": True,
                "operation_count": 3, "duplicate_operations": 1}
    api = {"source_url": backend + "/openapi.json", "version": "3.1.0", "status": "candidate",
           "operation_count": 2, "duplicate_operations": 0}
    get_catalog = {"method": "GET", "url": target + "/catalog"}
    base_snapshot = {
        "urls": [target, target + "/", target + "/catalog"], "total": 3,
        "requests": {"total": 90, "items": [get_catalog, {"method": "POST", "url": target + "/catalog"}]},
        "auth_context_kind": "public", "openapi_sources": [api],
        "openapi_import_attempted": True, "openapi_job": {"job_finished": True},
    }
    old_repo = scan(1, generation=1)
    old_code = scan(2)
    old_baseline = scan(3, "dast", profile="baseline", snapshot=base_snapshot)
    old_target = scan(4, "dast", profile="baseline", url="http://other.example.test")
    code = scan(5)
    code.code_coverage_json = json.dumps({"routes": {"api_documents": {"documents": [versions]}}})
    changed = scan(6, mode="changed")
    baseline = scan(7, "dast", profile="baseline", snapshot=base_snapshot)
    auth = scan(8, "dast", profile="baseline",
                snapshot={**base_snapshot, "auth_context_kind": "authenticated", "auth_identity_key": "test-profile"})
    active = scan(9, "dast", profile="active", snapshot={
        **base_snapshot, "urls": [target + "/catalog", target + "/shop", backend + "/catalog"],
        "requests": {"total": 140, "items": [get_catalog, {"method": "GET", "url": target + "/shop"},
                                               {"method": "GET", "url": backend + "/catalog"}]},
        "active_routes": {"discovery_isolated": True, "receipt_available": True,
                          "evidence": "zap_har_after_active_marker", "route_evidence_version": 2,
                          "planned": [get_catalog], "attempted": [get_catalog, {"method": "GET", "url": target + "/probe-only"}]},
    })
    failed = scan(10, "dast", status="failed", profile="active")
    db.flush()

    def report_finding(run, title, fingerprint, *, zap=False, severity="high", rule=None, status="new"):
        item = Finding(scan_run_id=run.id, tool="zap" if zap else "semgrep", severity=severity, status=status,
                       title=title, fingerprint=fingerprint, rule_id=rule, line_number=None if zap else 12,
                       file_path=target + "/catalog" if zap else "app.py",
                       raw_output=json.dumps({"alert": {"riskcode": "2"}} if zap else {"extra": {"severity": "ERROR"}}))
        db.add(item)
        return item

    report_finding(old_repo, "Old repository finding", "old-repo")
    report_finding(old_code, "Historic Code evidence", "same-code")
    report_finding(code, "Current code issue", "same-code")
    report_finding(changed, "Changed-only finding", "changed-only")
    report_finding(old_target, "Old target finding", "old-target", zap=True, severity="medium")
    report_finding(old_baseline, "Historical-only finding", "removed", zap=True, severity="medium")
    title = "Missing Anti-clickjacking Header"
    header_findings = [report_finding(run, title, f"headers-{run.id}", zap=True, severity="medium", rule="10020")
                       for run in (old_baseline, baseline, auth, active)]
    report_finding(active, "Current Active issue", "active-only", zap=True, severity="medium")
    report_finding(failed, "Failed-run finding", "failed", zap=True, severity="medium")
    db.add_all([
        DastEndpointInventory(project_id=project.id, repository_generation=2, origin_scope=scope, target_key=origin,
                              method="GET", path="/catalog", source_dast=1, observed_by_zap=1)
        for scope, origin in (("target", target), ("extra", backend))
    ])
    db.commit()
    project_id, active_id, owner_id = project.id, active.id, owner.id
    receipt_ids = [item.id for item in header_findings]
    failed_id, old_repo_id = failed.id, old_repo.id
    data = build_project_report_data(db, project_id)
    assert data["total_findings"] == data["open_finding_count"] == 3
    assert not data["dast_progress"] and not data["dast_route_summaries"]
    sections = {section["title"]: section for section in data["sections"]}
    assert sections["Tổng hợp DAST"]["rows"][-1]["values"] == ["Tổng", 4, 4, 1]
    assert len(sections["Danh sách endpoint DAST"]["rows"]) == 2
    assert len(sections["Tài liệu API"]["rows"]) == 2
    assert len(sections["Lịch sử lượt quét"]["rows"]) == 10
    assert len(data["recent_runs"]) == 8
    assert {run.id for run in data["recent_runs"]}.isdisjoint({failed_id, old_repo_id})
    SessionLocal.remove()

    client = app.test_client()
    with client.session_transaction() as auth_session:
        auth_session["_user_id"] = str(owner_id)
        auth_session["_fresh"] = True
    base = f"/project/{project_id}"
    overview = client.get(base).get_data(as_text=True)
    assert re.search(r"PHÁT HIỆN CẦN XỬ LÝ[^<]*</div><strong[^>]*>(\d+)", overview).group(1) == "3"
    assert ">Kết quả quét: 1</h2>" in overview
    assert "<th>Kết quả quét</th>" in overview
    findings = client.get(base + "/findings?scope=all").get_data(as_text=True)
    assert "3 finding · 5 bản ghi" in findings

    responses = {name: client.get(base + path) for name, path in (
        ("html", "/reports"), ("md", "/reports/markdown"), ("docx", "/reports/docx"), ("pdf", "/reports/pdf"))}
    assert all(response.status_code == 200 for response in responses.values())
    html = responses["html"].get_data(as_text=True)
    assert '<h2>Báo cáo bảo mật</h2>' in html
    assert html.count('class="donut-layout"') == 2
    assert '<div class="l">Kết quả quét</div>' in html
    assert "Xem danh sách phát hiện" in html
    assert f"/reports?run_id={active_id}" in html
    assert "Tải báo cáo" in html and "Word (.docx)" in html
    assert "Hiện trạng bảo mật" not in html and "Cặp phương thức–URL khám phá" not in html
    doc = Document(BytesIO(responses["docx"].data))
    docx = "\n".join([p.text for p in doc.paragraphs] + [c.text for t in doc.tables for r in t.rows for c in r.cells])
    markdown = responses["md"].get_data(as_text=True)
    contents = [markdown, docx]
    for receipt_id in receipt_ids:
        assert f": #{receipt_id}" in markdown
    assert responses["pdf"].data.startswith(b"%PDF")
    if importlib.util.find_spec("pypdf"):
        from pypdf import PdfReader
        contents.append("\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(responses["pdf"].data)).pages))
    for content in contents:
        content = " ".join(content.split())
        assert content.count(title) == 1
        assert "Kết quả quét: 3 · Cần xử lý: 3" in content
        assert "docs/api.yaml" in content and "openapi.json" in content
        assert all(label not in content for label in ("Historical-only finding", "Old repository finding",
                   "Changed-only finding", "Old target finding", "Failed-run finding", "probe-only", "Tiến độ DAST lượt"))
    assert "| Tổng | 4 | 4 | 1 |" in markdown
    selected = client.get(base + f"/reports/markdown?run_id={active_id}").get_data(as_text=True)
    assert "Tiến độ DAST lượt" in selected and "Current code issue" not in selected
    assert "Báo cáo theo lượt quét" in selected
    assert "- Kết quả quét: **2**" in selected


def test_dast_informational_presentation_keeps_evidence_and_risks_consistent():
    from io import BytesIO
    from docx import Document

    db = SessionLocal()
    owner = User(name="Presentation Owner", email="dast.presentation@example.test",
                 password_hash=hash_password("test-pass"), is_email_verified=1)
    target = "http://presentation.example.test/"
    project = Project(team=Team(name="DAST presentation"), name="DAST presentation",
                      repo_url="https://github.com/example/presentation", dast_target_url=target)
    db.add_all([owner, project])
    db.flush()
    db.add(TeamMember(team_id=project.team_id, user_id=owner.id, role="owner"))
    run = ScanRun(project_id=project.id, repository_generation=project.repository_generation,
                  scan_scope="dast", scan_profile="active", dast_scan_preset="deep",
                  status="completed", dast_target_snapshot=target, dast_discovery_json=json.dumps({
                      "urls": [target], "auth_context_kind": "public",
                      "active_routes": {"mode": "full_scope", "receipt_available": True,
                                        "evidence": "zap_har_after_active_marker",
                                            "attempted": [{"method": "GET", "url": target},
                                                          {"method": "GET", "url": target + "probe-only"}]},
                  }))
    db.add(run)
    db.flush()

    def add(rule, path, severity, title, evidence="", context="", extra_path=None):
        url = target + path
        riskcode = {"medium": "2", "low": "1", "informational": "0"}[severity]
        # The same sourceid is deliberately present on Active and Passive rules.
        instance = {"method": "GET", "uri": url, "evidence": evidence, "otherinfo": context}
        raw = {"alert": {"pluginid": rule, "riskcode": riskcode, "sourceid": "1"}, "instance": instance}
        if extra_path:
            raw.update(related_instances=[instance, {**instance, "uri": target + extra_path}],
                       related_instance_count=2,
                       aggregation={"kind": "semantic_alert", "affected_url_count": 2})
        raw_output = json.dumps(raw)
        finding = Finding(scan_run_id=run.id, tool="zap", rule_id=rule, severity=severity, status="new",
                          title=title, file_path=url, fingerprint=path, raw_output=raw_output,
                          evidence_sha256=hashlib.sha256(raw_output.encode()).hexdigest())
        db.add(finding)
        return finding

    add("10038", "header", "medium", "CSP fixture")
    disclosed = add("90022", "error-one", "low", "Error disclosure fixture", "error", extra_path="error-two")
    for index in range(51):
        add("10027", f"comment/{index}", "informational", "Suspicious comment fixture",
            "sentriai_sensitive_canary", "First pattern")
    add("10027", "other-comment", "informational", "Suspicious comment fixture",
        "sentriai_sensitive_canary", "Second pattern")
    marker = add("10104", "indicator", "informational", "User Agent fixture", extra_path="mark-two?token=canary")
    db.commit()
    project_id, run_id, owner_id = project.id, run.id, owner.id
    risk_id, marker_id = disclosed.id, marker.id
    before = [(item.id, item.fingerprint, item.evidence_sha256, item.raw_output, item.status)
              for item in db.query(Finding).filter_by(scan_run_id=run_id).order_by(Finding.id)]
    SessionLocal.remove()
    client = app.test_client()
    with client.session_transaction() as state:
        state["_user_id"] = str(owner_id)
        state["_fresh"] = True
    base = f"/project/{project_id}"
    detail_url = f"{base}?scan_detail={run_id}"
    overview = client.get(detail_url).get_data(as_text=True)
    assert overview.count("data-result-metric") == 4 and "data-result-tab=" not in overview
    assert "Cặp có bằng chứng Active</span><strong>2</strong>" in overview
    assert "Rủi ro bảo mật</span><strong>2</strong>" in overview
    assert 'data-dast-summary-card' not in overview and 'data-result-finding' not in overview
    assert 'Rủi ro cần xử lý' not in overview and 'sentriai_sensitive_canary' not in overview
    assert f'href="{base}/findings?scope=dast&amp;run_id={run_id}"' in overview
    assert f'href="{base}/dast-inventory"' in overview
    for suffix in ("", "&result_tab=technical", "&result_tab=findings", "&dast_tab=summary"):
        detail = client.get(detail_url + suffix).get_data(as_text=True)
        assert "dast_tab=active" in detail and "data-table-row" not in detail
        assert "data-result-finding" not in detail and "Tổng finding" not in detail
        assert "Thông tin lượt quét" in detail and 'id="discovery-runtime"' in detail
    active_detail = client.get(detail_url + "&dast_tab=active").get_data(as_text=True)
    assert active_detail.count('data-table-state="current"') == 2
    assert 'probe-only' in active_detail and 'Quy tắc kiểm thử ZAP' not in active_detail
    assert 'Mục tiêu dự kiến kiểm thử' not in active_detail and 'Rule hết giờ' not in active_detail
    assert "Finding từ Passive</dt><dd>54</dd>" in detail
    assert "Finding từ Active</dt><dd>1</dd>" in detail
    assert "Cặp có bằng chứng Active</span><strong>2</strong>" in detail
    assert "URL đại diện" not in detail and "URL thành viên" not in detail
    assert "chữ ký nội dung lỗi ứng dụng" in client.get(f"{base}/findings/{risk_id}").get_data(as_text=True)
    member_detail = client.get(f"{base}/findings/{marker_id}").get_data(as_text=True)
    assert "mark-two" in member_detail and "token=canary" not in member_detail

    overview = client.get(base).get_data(as_text=True)
    active_cards = overview.split('data-dast-result="active"', 1)[1].split("</section>", 1)[0]
    assert '<div class="n">53</div>' in active_cards
    assert '<div class="n">2</div>' in active_cards
    history = overview.partition('id="scan-history"')[2].partition("</table>")[0]
    assert "<th>Kết quả quét</th>" in history
    result = re.search(r"<td>\s*2 rủi ro bảo mật<br>\s*<span[^>]*>53 thông tin bổ sung</span>\s*</td>", history)
    assert result and "Xem chi tiết lượt quét" in history
    assert not any(label in history for label in ("finding chuẩn hoá", "alert thô từ tool",
                                                  "URL đại diện", "URL thành viên", "Xem evidence"))
    listings = client.get(f"{base}/findings?run_id={run_id}").get_data(as_text=True)
    assert "55 finding" in listings and "53 finding · 54 vị trí" in listings
    assert listings.count('class="finding-row"') == 2
    samples = re.findall(r'href="([^"]*/findings/\d+)">Mẫu bằng chứng #\d+', listings)
    assert len(set(samples)) == 3
    assert all(client.get(path).status_code == 200 for path in samples)
    group_path = re.search(r'href="([^"]*info_group=[a-f0-9]{64})"', listings).group(1).replace("&amp;", "&")
    first_page = client.get(group_path).get_data(as_text=True)
    assert first_page.count('class="finding-row"') == 50 and "Trang 1 / 2" in first_page
    second_page = client.get(group_path + "&info_page=2").get_data(as_text=True)
    assert second_page.count('class="finding-row"') == 1 and "Trang 2 / 2" in second_page
    assert client.get(group_path + "&info_page=3").status_code == 404
    assert "sentriai_sensitive_canary" not in first_page

    web = client.get(base + "/reports").get_data(as_text=True)
    assert "Nhóm cảnh báo Informational" in web and "53 finding · 54 vị trí" in web
    markdown = client.get(base + "/reports/markdown").get_data(as_text=True)
    word = Document(BytesIO(client.get(base + "/reports/docx").data))
    word_text = "\n".join([p.text for p in word.paragraphs]
                          + [c.text for t in word.tables for r in t.rows for c in r.cells])
    pdf_bytes = client.get(base + "/reports/pdf").data
    assert pdf_bytes.startswith(b"%PDF")
    contents = [markdown, word_text]
    if importlib.util.find_spec("pypdf"):
        from pypdf import PdfReader
        contents.append("\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(pdf_bytes)).pages))
    for content in contents:
        content = " ".join(content.split())
        assert "Nhóm cảnh báo Informational" in content and "53 finding · 54 vị trí" in content
        assert content.count("Suspicious comment fixture") == 2
        assert "sentriai_sensitive_canary" not in content
    csrf = session_csrf(client)
    def preview(question):
        response = client.post(base + "/assistant/preview", json={"action": "chat", "question": question},
                               headers={"X-CSRF-Token": csrf})
        assert response.status_code == 200
        return response.get_json()["content"]
    general = preview("Ưu tiên rủi ro nào?")
    assert "10038" in general and "90022" in general and "10027" not in general
    explicit = preview("Giải thích quy tắc 10027")
    assert explicit.count("10027") == 1 and "10104" not in explicit and "sentriai_sensitive_canary" not in explicit
    db = SessionLocal()
    after = [(item.id, item.fingerprint, item.evidence_sha256, item.raw_output, item.status)
             for item in db.query(Finding).filter_by(scan_run_id=run_id).order_by(Finding.id)]
    assert before == after
    SessionLocal.remove()


def test_dast_report_inventory_uses_current_scope_and_selected_run_stays_isolated():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    target = "http://example.test"
    project = Project(team=Team(name="Inventory report"), name="Inventory", repo_url="unused",
                      repository_generation=1, dast_target_url=target)
    session.add(project); session.flush()
    dast = ScanRun(project_id=project.id, repository_generation=1, status="completed",
                   scan_scope="dast", scan_profile="baseline", dast_target_snapshot=target,
                   dast_discovery_json=json.dumps({"requests": {"items": [
                       {"method": "GET", "url": target + "/orders", "http_statuses": [200]},
                   ]}, "auth_context_kind": "public"}))
    code = ScanRun(project_id=project.id, repository_generation=1, status="completed", scan_scope="code",
                   scan_profile="code", scan_mode="changed", code_scan_include_paths="app.py")
    session.add_all([dast, code]); session.flush()
    session.add_all([
        DastEndpointInventory(project_id=project.id, repository_generation=1, origin_scope="target",
                              target_key=target, method="GET", path="/orders", source_dast=1, observed_by_zap=1),
        DastEndpointInventory(project_id=project.id, repository_generation=1, origin_scope="target",
                              target_key="http://old.example.test", method="GET", path="/old"),
        DastEndpointInventory(project_id=project.id, repository_generation=2, origin_scope="target",
                              target_key=target, method="GET", path="/old-generation"),
    ])
    session.commit()
    report = build_project_report_data(session, project.id, "all")
    assert [row["path"] for row in report["dast_inventory_rows"]] == ["/orders"]
    assert report["dast_inventory_rows"][0]["context"] == "Không dùng tài khoản"
    markdown = project_report_markdown(project, report)
    assert "Danh sách endpoint DAST" in markdown and "/orders" in markdown
    assert "/old-generation" not in markdown and "http://old.example.test" not in markdown
    assert project_report_pdf(project, report).startswith(b"%PDF")
    changed = build_project_report_data(session, project.id, "all", code.id)
    assert changed["dast_inventory_rows"] == [] and changed["dast_route_summaries"] == []


def test_report_shows_saved_scan_context_and_empty_results_in_both_formats():
    from io import BytesIO

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Report details"), name="project", repo_url="https://github.com/example/repo",
                      dast_target_url="http://example.test")
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    code = ScanRun(project_id=project.id, status="partial", scan_scope="code", scan_mode="full",
                   commit_hash="a" * 40, started_at=now, finished_at=now + timedelta(seconds=13),
                   code_coverage_json=json.dumps({"total": 2, "counts": {"bandit": {"tool ghi nhận file": 2}}}))
    baseline = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
        dast_target_snapshot="http://example.test", dast_scan_preset="fast",
        started_at=now, finished_at=now + timedelta(seconds=20),
        dast_discovery_json=json.dumps({"total": 2, "urls": ["http://example.test/a", "http://example.test/b"],
            "auth_context_key": "context", "requests": {"total": 1, "items": [{"method": "GET", "url": "http://example.test/a"}]},
            "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]}}))
    session.add_all([code, baseline]); session.flush()
    session.add_all([ScanToolRun(scan_run_id=code.id, tool="bandit", status="completed"),
                     ScanToolRun(scan_run_id=code.id, tool="semgrep", status="failed"),
                     ScanToolRun(scan_run_id=baseline.id, tool="zap", status="completed", finding_count=0)])
    session.commit()
    data = build_project_report_data(session, project.id, "all")
    markdown = project_report_markdown(project, data)
    for text in ("Code Scan · Toàn bộ · aaaaaaaa", "http://example.test/", "Hoàn tất một phần",
                 "| Tổng | 2 | 1 | Chưa lưu |", "Không có phát hiện hợp lệ trong nguồn đã chọn"):
        assert text in markdown
    selected_data = build_project_report_data(session, project.id, scan_run_id=baseline.id)
    selected = project_report_markdown(project, selected_data)
    assert "Tiến độ DAST lượt" in selected
    assert "có biên nhận phân tích thụ động: 1" in selected
    assert "Target: http://example.test/" in selected
    assert "DAST Baseline · Active" not in selected
    PdfReader = pytest.importorskip("pypdf").PdfReader
    pdf_text = "\n".join(page.extract_text() or "" for page in PdfReader(BytesIO(project_report_pdf(project, data))).pages)
    for text in ("http://example.test/", "Tổng hợp DAST", "Lịch sử lượt quét",
                 "Không có phát hiện hợp lệ trong nguồn đã chọn"):
        assert text in pdf_text
    selected_pdf_text = "\n".join(
        page.extract_text() or "" for page in PdfReader(BytesIO(project_report_pdf(project, selected_data))).pages
    )
    assert "DAST Baseline" in selected_pdf_text
    assert "DAST Baseline · Active" not in selected_pdf_text


def test_report_label_keeps_the_preset_for_active_history_only():
    from dast.dast_config import dast_preset_label
    from services.consolidated_report import scan_label

    common = dict(scan_scope="dast", dast_scan_preset="balanced", dast_discovery_json=None)
    baseline = SimpleNamespace(scan_profile="baseline", **common)
    active = SimpleNamespace(scan_profile="active", **common)
    assert scan_label(baseline) == "DAST Baseline"
    assert dast_preset_label("balanced") in scan_label(active)
    assert scan_label(active, include_preset=False) == "DAST Active"


def test_markdown_report_escapes_active_request_values():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Escaped report"), name="project <script>alert(1)</script>", repo_url="unused")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
        dast_discovery_json=json.dumps({"requests": {"items": [{"method": "GET", "url": "http://example.test/search"}]}, "active_routes": {
            "receipt_available": True, "evidence": "zap_har_after_active_marker", "attempted": [{
                "method": "GET", "url": "http://example.test/search", "request_values": {
                    "samples": [{"location": "query", "value": "<script>alert(2)</script>"}],
                    "masked_count": 0, "truncated": False}}]}}))
    session.add(run); session.commit()
    markdown = project_report_markdown(project, build_project_report_data(session, project.id, "all", run.id))
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in markdown
    assert "<script>" not in markdown and "alert(2)" not in markdown
    assert "query" in markdown


def test_changed_file_report_exports_only_the_selected_commit_evidence():
    """A narrow push report must not silently mix global Code Scan or DAST data."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Changed report team"), name="Changed report",
                      repo_url="https://github.com/example/changed-report")
    session.add(project)
    session.flush()
    now = datetime.now(timezone.utc)
    full_run = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_profile="code",
                       scan_mode="full", created_at=now)
    changed_run = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_profile="code",
                          scan_mode="changed", code_scan_include_paths="src/new.py\n.env.example",
                          created_at=now + timedelta(seconds=1))
    dast_run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
                       created_at=now + timedelta(seconds=2))
    session.add_all([full_run, changed_run, dast_run])
    session.flush()
    session.add_all([
        Finding(scan_run_id=full_run.id, tool="semgrep", severity="high", title="Older full issue",
                fingerprint="report-full", raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=changed_run.id, tool="semgrep", severity="medium", title="New pushed issue",
                file_path="src/new.py", fingerprint="report-changed",
                raw_output=json.dumps({"extra": {"severity": "WARNING"}})),
        Finding(scan_run_id=dast_run.id, tool="zap", severity="low", title="Unrelated DAST issue",
                fingerprint="report-dast", raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all", changed_run.id)
    assert data["report_mode"] == "selected_run"
    assert data["is_incremental"] is True
    assert data["selected_run"].id == changed_run.id
    assert data["latest_code_run"].id == changed_run.id
    assert data["latest_dast_runs"] == []
    assert [run.id for run in data["recent_runs"]] == [changed_run.id]
    assert [finding.title for finding in data["latest_findings"]] == ["New pushed issue"]
    assert "Older full issue" not in project_report_markdown(project, data)
    markdown = project_report_markdown(project, data)
    assert "# Báo cáo Code Scan phần thay đổi" in markdown
    assert "src/new.py, .env.example" in markdown
    assert "Unrelated DAST issue" not in markdown
    pdf = project_report_pdf(project, data)
    assert pdf.startswith(b"%PDF")
    from io import BytesIO
    from docx import Document
    from app import project_report_docx
    document = Document(BytesIO(project_report_docx(project, data)))
    document_text = "\n".join([p.text for p in document.paragraphs] +
                               [cell.text for table in document.tables for row in table.rows for cell in row.cells])
    assert "New pushed issue" in document_text
    assert "src/new.py" in document_text
    assert "Older full issue" not in document_text and "Unrelated DAST issue" not in document_text


def test_report_history_keeps_real_runs_instead_of_a_synthetic_trend():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Report history"), name="project", repo_url="unused")
    session.add(project); session.flush()
    code = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_profile="code")
    dast = ScanRun(project_id=project.id, status="partial", scan_scope="dast", scan_profile="baseline")
    session.add_all([code, dast]); session.flush()
    session.add_all([
        Finding(scan_run_id=code.id, tool="semgrep", severity="medium", title="Code", fingerprint="report-history-code",
                raw_output=json.dumps({"extra": {"severity": "WARNING"}})),
        Finding(scan_run_id=dast.id, tool="zap", severity="low", title="DAST", fingerprint="report-history-dast",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")
    assert "trend" not in data
    assert [run.id for run in data["recent_runs"]] == [dast.id, code.id]
    assert data["recent_run_counts"][dast.id] == 1
    assert data["recent_run_evidence_counts"][code.id] == 1
    markdown = project_report_markdown(project, data)
    assert "DAST Baseline" in markdown
    assert "Hoàn tất một phần" in markdown


def test_combined_report_deduplicates_dast_evidence_and_ignores_old_repository_generation():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Report team"), name="Report project", repo_url="unused",
                      repository_generation=2)
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    stale_code = ScanRun(project_id=project.id, repository_generation=1, status="completed",
                         scan_scope="code", scan_profile="code", created_at=now)
    code = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                   scan_scope="code", scan_profile="code", created_at=now + timedelta(seconds=1))
    baseline = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                       scan_scope="dast", scan_profile="baseline", created_at=now + timedelta(seconds=2))
    active = ScanRun(project_id=project.id, repository_generation=2, status="completed",
                     scan_scope="dast", scan_profile="active", created_at=now + timedelta(seconds=3))
    session.add_all([stale_code, code, baseline, active]); session.flush()
    session.add_all([
        Finding(scan_run_id=stale_code.id, tool="semgrep", severity="high", title="Old repo row",
                fingerprint="old", raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=code.id, tool="semgrep", severity="high", title="Current repo row",
                fingerprint="current", raw_output=json.dumps({"extra": {"severity": "ERROR"}})),
        Finding(scan_run_id=baseline.id, tool="zap", severity="low",
                title='X-Content-Type-Options Header Missing', file_path="http://example.test/a",
                rule_id="10021", fingerprint="old-style-path-a",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=active.id, tool="zap", severity="low",
                title='X-Content-Type-Options Header Missing', file_path="http://example.test/b",
                rule_id="10021", fingerprint="old-style-path-b",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert data["total_findings"] == 2
    assert data["deduplicated_dast_evidence_count"] == 1
    assert {finding.title for finding in data["latest_findings"]} == {
        "Current repo row", 'X-Content-Type-Options Header Missing',
    }
    assert {run.id for run in data["latest_dast_runs"]} == {baseline.id, active.id}


def test_consolidated_report_never_mixes_dast_targets():
    """The current project target defines the DAST evidence shown together."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Target isolation"), name="project", repo_url="unused",
                      dast_target_url="https://current.example")
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    current = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                      scan_profile="active", dast_target_snapshot="https://current.example",
                      created_at=now)
    stale = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                    scan_profile="baseline", dast_target_snapshot="https://old.example",
                    created_at=now + timedelta(seconds=1))
    session.add_all([current, stale]); session.flush()
    session.add_all([
        Finding(scan_run_id=current.id, tool="zap", severity="low", title="Current target alert",
                fingerprint="current-target", raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=stale.id, tool="zap", severity="high", title="Stale target alert",
                fingerprint="stale-target", raw_output=json.dumps({"alert": {"riskcode": "3"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert [run.id for run in data["latest_dast_runs"]] == [current.id]
    assert [finding.title for finding in data["latest_findings"]] == ["Current target alert"]


def test_report_keeps_dast_evidence_count_separate_from_normalized_findings_per_run():
    """A repeated response-header alert is evidence twice, not two risks.

    This guards the values rendered by reports.html: the per-run label must
    never call both figures "findings" just because the raw ZAP report has
    multiple URL instances for one origin-wide configuration issue.
    """
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Per-run DAST report"), name="project", repo_url="unused")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                  scan_profile="active", created_at=datetime.now(timezone.utc))
    session.add(run); session.flush()
    session.add_all([
        Finding(scan_run_id=run.id, tool="zap", severity="low",
                title="X-Content-Type-Options Header Missing", rule_id="10021",
                file_path="http://example.test/products",
                fingerprint="header-products",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
        Finding(scan_run_id=run.id, tool="zap", severity="low",
                title="X-Content-Type-Options Header Missing", rule_id="10021",
                file_path="http://example.test/orders",
                fingerprint="header-orders",
                raw_output=json.dumps({"alert": {"riskcode": "1"}})),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert data["finding_count_by_run"][run.id] == 1
    assert data["evidence_count_by_run"][run.id] == 2
    assert data["total_findings"] == 1
    assert data["deduplicated_dast_evidence_count"] == 1


def test_report_semantically_groups_historic_cookie_instances_with_same_cookie_name():
    """Older runs are summarized safely without rewriting their evidence rows."""
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Historic DAST report"), name="project", repo_url="unused")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                  scan_profile="baseline", created_at=datetime.now(timezone.utc))
    session.add(run); session.flush()
    raw = {"alert": {"riskcode": "1"}, "instance": {"method": "GET", "param": "PHPSESSID"}}
    session.add_all([
        Finding(scan_run_id=run.id, tool="zap", severity="low", title="Cookie No HttpOnly Flag",
                rule_id="10010", file_path="http://example.test/a", fingerprint="legacy-a",
                raw_output=json.dumps(raw)),
        Finding(scan_run_id=run.id, tool="zap", severity="low", title="Cookie No HttpOnly Flag",
                rule_id="10010", file_path="http://example.test/b", fingerprint="legacy-b",
                raw_output=json.dumps(raw)),
    ])
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert data["evidence_count_by_run"][run.id] == 2
    assert data["finding_count_by_run"][run.id] == 1
    assert data["total_findings"] == 1


def test_three_local_pushes_scan_exact_commits_and_export_selected_reports(tmp_path, monkeypatch):
    from io import BytesIO
    PdfReader = pytest.importorskip("pypdf").PdfReader

    origin, work = tmp_path / "origin.git", tmp_path / "work"
    def git(*args, cwd=None):
        return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True,
                              text=True, encoding="utf-8").stdout.strip()
    git("init", "--bare", "--initial-branch=main", str(origin))
    git("clone", str(origin), str(work))
    commits = []
    for index in range(3):
        (work / f"test_{index}.py").write_text("assert False\n", encoding="utf-8")
        git("add", f"test_{index}.py", cwd=work)
        git("-c", "user.name=Test", "-c", "user.email=test@example.test", "commit", "-m", f"commit-{index}", cwd=work)
        git("push", "origin", "main", cwd=work)
        commits.append(git("rev-parse", "HEAD", cwd=work))

    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    project = Project(code_scan_include_tests=1, team=team, name="Local multi-push", repo_url="https://github.com/example/multi-push",
                      webhook_enabled=1, webhook_secret="local-test-secret")
    session.add(project); session.commit()
    project_id = project.id
    SessionLocal.remove()
    monkeypatch.setattr("app.dispatch_scan_job", lambda *_: None)
    monkeypatch.setattr("scanning.pipeline.normalize_repository_url", lambda _: origin.as_uri())
    monkeypatch.setattr("scanning.pipeline.run_semgrep", lambda *_: _not_applicable("Kiểm thử cục bộ"))
    monkeypatch.setattr("scanning.pipeline.run_osv_scanner", lambda *_: _not_applicable("Kiểm thử cục bộ"))
    client = app.test_client()
    pending_ids = []
    for index, commit in enumerate(commits):
        payload = {"before": commits[index - 1] if index else "0" * 40, "after": commit,
                   "ref": "refs/heads/main", "repository": {"clone_url": "https://github.com/example/multi-push",
                                                               "default_branch": "main"},
                   "commits": [{"added": [f"test_{index}.py"], "modified": [], "removed": []}]}
        raw = json.dumps(payload).encode()
        signature = "sha256=" + hmac.new(b"local-test-secret", raw, hashlib.sha256).hexdigest()
        response = client.post(f"/webhook/{project_id}", data=raw, content_type="application/json", headers={
            "X-Hub-Signature-256": signature, "X-GitHub-Event": "push", "X-GitHub-Delivery": f"local-{index}"})
        assert response.status_code == 202
        pending_ids.append(response.json["pending_change_id"])
    assert SessionLocal().query(ScanRun).filter_by(project_id=project_id).count() == 0
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    run_ids = []
    for index, pending_id in enumerate(pending_ids):
        token = session_csrf(client)
        response = client.post(f"/project/{project_id}/pending-changes/{pending_id}/scan", data={
            "_csrf_token": token, "scan_mode": "changed", "selected_paths": f"test_{index}.py"})
        assert response.status_code == 302
        session = SessionLocal()
        pending = session.get(PendingCodeChange, pending_id)
        run = session.get(ScanRun, pending.scan_run_id)
        assert run.commit_hash == commits[index] and run.code_scan_include_paths == f"test_{index}.py"
        run = run_full_scan(session, session.get(Project, project_id), scan_run=run, scan_scope="code")
        assert run.status == "completed"
        assert any(finding.tool == "bandit" and finding.file_path.endswith(f"test_{index}.py") for finding in run.findings)
        run_ids.append(run.id)
        pending.status = "scanned"; session.commit()
    for index, run_id in enumerate(run_ids):
        md = client.get(f"/project/{project_id}/reports/markdown?run_id={run_id}")
        pdf = client.get(f"/project/{project_id}/reports/pdf?run_id={run_id}")
        assert md.status_code == pdf.status_code == 200
        md_text = md.get_data(as_text=True)
        pdf_text = "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf.data)).pages)
        assert commits[index] in md_text and commits[index] in pdf_text
        assert f"test_{index}.py" in md_text and f"test_{index}.py" in pdf_text
        for other in set(commits) - {commits[index]}:
            assert other not in md_text and other not in pdf_text
        for other_index in set(range(3)) - {index}:
            assert f"test_{other_index}.py" not in md_text and f"test_{other_index}.py" not in pdf_text


def test_scan_history_paginates_and_old_detail_remains_accessible():
    app.test_client().get("/")
    db = SessionLocal()
    owner = db.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = db.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    project = Project(team=team, name="History pagination", repo_url="https://github.com/example/history")
    db.add(project)
    db.flush()
    for index in range(12):
        db.add(ScanRun(project_id=project.id, scan_scope="code", scan_mode="full", scan_profile="code",
                       status="completed", created_at=datetime.now(timezone.utc) + timedelta(seconds=index)))
    db.commit()
    project_id = project.id
    oldest = db.query(ScanRun).filter_by(project_id=project_id).order_by(ScanRun.created_at).first().id
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    first = client.get(f"/project/{project_id}").get_data(as_text=True)
    second = client.get(f"/project/{project_id}?history_page=2").get_data(as_text=True)
    assert "Trang 1 / 2" in first and "Trang 2 / 2" in second
    assert f"scan_detail={oldest}" not in first and f"scan_detail={oldest}" in second
    assert client.get(f"/project/{project_id}?scan_detail={oldest}").status_code == 200


def test_client_spider_plan_is_bounded_and_generates_json_report(tmp_path):
    plan_path = _write_client_spider_plan(str(tmp_path), "https://example.org", 2, 4)
    plan = json.loads(Path(plan_path).read_text(encoding="utf-8"))
    jobs = {job["type"]: job for job in plan["jobs"]}
    assert jobs["spiderClient"]["parameters"]["maxDuration"] == 2
    assert jobs["activeScan"]["parameters"]["maxScanDurationInMins"] == 4
    assert jobs["report"]["parameters"]["reportFile"] == "report.json"
    assert plan["env"]["contexts"][0]["includePaths"] == [_dast_scope_regex("https://example.org")]
