"""Regression tests for SentriAI dast views behavior."""

from security_core_support import (
    Base,
    DastEndpointInventory,
    Finding,
    Project,
    ScanRun,
    ScanToolRun,
    SessionLocal,
    SimpleNamespace,
    Team,
    TeamMember,
    User,
    app,
    assign_project_scan_numbers,
    build_project_report_data,
    create_engine,
    datetime,
    encrypt_secret,
    hash_password,
    importlib,
    is_scanner_diagnostic,
    json,
    project_report_markdown,
    project_report_pdf,
    pytest,
    re,
    session_csrf,
    sessionmaker,
    time,
    timedelta,
    timezone,
    unverified_target_finding_count,
)


def test_dast_inventory_page_shows_only_the_current_project_repository_generation():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    login = client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    assert login.status_code == 302

    db = SessionLocal()
    project = db.get(Project, 1)
    current = DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation,
        origin_scope="target", target_key="http://scan.test", method="GET", path="/safe-current",
        source_dast=1, observed_by_zap=1, seed_eligible=1,
    )
    stale = DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation + 1,
        origin_scope="target", target_key="http://scan.test", method="GET", path="/other-repository",
        source_dast=1, observed_by_zap=1, seed_eligible=1,
    )
    db.add_all([current, stale]); db.commit()
    try:
        response = client.get("/project/1/dast-inventory")
        body = response.get_data(as_text=True)
        assert response.status_code == 200
        assert "Endpoint inventory" in body
        assert "/safe-current" in body
        assert "/other-repository" not in body
        assert "ZAP request" in body
        assert "ZAP đã ghi nhận" in body
        assert "Tất cả trạng thái ZAP" in body
    finally:
        db.delete(current); db.delete(stale); db.commit(); db.close()


def test_dast_inventory_combines_exact_passive_with_normalized_active_evidence():
    client = app.test_client(); client.get("/")
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234",
                                "_csrf_token": session_csrf(client)})
    db = SessionLocal()
    project = Project(team_id=1, name="Evidence inventory", repo_url="https://github.com/example/inventory",
                      dast_target_url="http://example.test", dast_enabled=1, dast_authorized=1)
    db.add(project); db.flush()
    target = "http://example.test"
    baseline = ScanRun(project_id=project.id, scan_scope="dast", scan_profile="baseline", status="completed",
        dast_target_snapshot=target, dast_discovery_json=json.dumps({
            "urls": [target + "/items/1", target + "/items/2"],
            "auth_context_kind": "public", "auth_context_key": "same",
            "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]},
            "requests": {"items": [{"method": "GET", "url": target + "/items/{value}"}]}}))
    active = ScanRun(project_id=project.id, scan_scope="dast", scan_profile="active", status="completed",
        dast_target_snapshot=target, dast_discovery_json=json.dumps({"urls": [], "auth_context_kind": "public",
            "auth_context_key": "same", "requests": {"items": []}, "active_routes": {
                "context_key": "same", "receipt_available": True, "evidence": "zap_har_after_active_marker",
                "attempted": [{"method": "GET", "url": target + "/items/{value}"}]}}))
    db.add_all([baseline, active]); db.commit(); project_id = project.id
    SessionLocal.remove()
    body = client.get(f"/project/{project_id}/dast-inventory").get_data(as_text=True)
    assert "BẰNG CHỨNG KHÁM PHÁ" in body and "LẦN GỬI ACTIVE GẦN NHẤT" in body
    def row(path):
        match = re.search(r'<tr data-search="[^"]*' + re.escape(path) + r'[^"]*".*?</tr>', body, re.S)
        assert match, path
        return match.group(0)
    first, second, normalized = row("/items/1"), row("/items/2"), row("/items/{value}")
    assert "Đã ghi nhận · lượt" in first and "Đã ghi nhận · lượt" not in second
    assert "Đã gửi ở lượt" not in first and "Đã gửi ở lượt" not in second
    assert "Đã gửi ở lượt" not in normalized


def test_overview_renders_new_inventory_and_openapi_evidence():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    code = db.query(ScanRun).filter_by(project_id=1, scan_scope="code").order_by(ScanRun.created_at.desc()).first()
    original = code.code_coverage_json
    # Route priority requires verifiable Semgrep evidence.
    next(finding for finding in code.findings if finding.tool == "semgrep").raw_output = json.dumps({"extra": {"severity": "CRITICAL"}})
    code.code_coverage_json = json.dumps({"total": 3, "truncated": False, "excludes": [],
        "counts": {"bandit": {"tool ghi nhận file": 1}},
        "files": [{"path": "routes/orders.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "lỗi phân tích/đọc", "osv-scanner": "chưa xác định"}},
                  {"path": "package-lock.json", "status": {"bandit": "ngoài phạm vi SAST đã chọn", "semgrep": "tool bỏ qua: ignored", "osv-scanner": "nguồn có finding được OSV ghi nhận"}},
                  {"path": "broken.py", "status": {"bandit": "lỗi phân tích/đọc", "semgrep": "chưa xác định (thiếu dữ liệu tool)", "osv-scanner": "chưa xác định"}, "error_details": {"bandit": ["syntax error <parser>"]}}],
        "routes": {"items": [
            {"framework": "NestJS", "method": "GET", "path": "/api/orders", "file": "routes/orders.py", "line": 1, "note": "prefix", "mount_unknown": False},
            {"framework": "NestJS", "method": "GET", "path": "/api/units", "file": "routes/units.py", "line": 2, "note": "prefix", "mount_unknown": False},
            {"framework": "NestJS", "method": "GET", "path": "/api/orders/:id", "file": "routes/orders.py", "line": 3, "note": "route động", "mount_unknown": False}], "notice": "ước lượng", "truncated": True}})
    run = ScanRun(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
        dast_preflight_json=json.dumps({"checks": {"target": {"reachable": True, "http_status": 200}},
            "auth_status": "unverified", "auth_diagnostic": {"verified": False,
                "reason": "authenticated_http_status", "http_status": 401}}),
        dast_discovery_json=json.dumps({"total": 1, "urls": ["http://localhost/api/orders"], "truncated": False,
            "strategy": "automatic", "origins": [], "requests": {"items": [{"method": "GET", "url": "http://localhost/api/units"}], "total": 1, "truncated": False},
            "openapi_import_attempted": True, "openapi_version": "3.1.0",
            "openapi_job": {"job_finished": True, "reported_url_count": 1}}))
    db.add(run); db.commit()
    try:
        response = client.get("/project/1")
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert "Xem chi tiết lượt quét" in body
        assert "ZAP báo job đã kết thúc" not in body
        assert "Critical · ZAP tối đa High" not in body
        assert '<div class="l">Critical</div>' in body
        assert "Chưa xác định" in body
        body = client.get(f"/project/1?scan_detail={run.id}&dast_tab=active").get_data(as_text=True)
        assert "Đối chiếu route tĩnh" not in body
        assert "3 route trích từ Code Scan" not in body
        assert "Cặp có bằng chứng Active" in body
        assert "Trạng thái Active" in body
        assert "KẾT QUẢ THEO ROUTE" not in body
        assert "LỊCH SỬ ACTIVE THEO ROUTE" not in body
        assert "Cảnh báo gốc từ ZAP" not in body
        body = client.get(f"/project/1?scan_detail={run.id}&dast_tab=summary").get_data(as_text=True)
        assert "Cảnh báo gốc từ ZAP" not in body
        assert "Chi tiết tổng hợp dữ liệu" not in body and "Thông tin lượt quét" in body
        assert body.count("data-result-metric") == 4
        sources = client.get(f"/project/1?scan_detail={run.id}&dast_tab=sources").get_data(as_text=True)
        assert "ZAP báo job đã kết thúc" in sources
        markdown = client.get(f"/project/1/reports/markdown?run_id={run.id}")
        assert markdown.status_code == 200
        assert "/api/units" in markdown.get_data(as_text=True)
        pdf = client.get(f"/project/1/reports/pdf?run_id={run.id}")
        assert pdf.status_code == 200 and pdf.data.startswith(b"%PDF")
        code_home = client.get(f"/project/1?scan_detail={code.id}").get_data(as_text=True)
        assert code_home.count("data-result-metric") == 4
        assert "data-inventory-tool=" not in code_home and "data-scan-table" not in code_home
        code_body = "".join(client.get(
            f"/project/1?scan_detail={code.id}&result_tab=technical&code_section={part}"
        ).get_data(as_text=True) for part in ("scope", "routes", "files"))
        assert "Kiểm kê 3 file" in code_body
        assert "Route ghi nhận trong lượt quét · 3" in code_body
        assert "Baseline và Active" in code_body
        assert 'data-table-state="excluded"' in code_body
        assert "Đường dẫn cần giá trị tham số." in code_body
        assert "/api/orders/:id" in code_body and "routes/units.py:2" in code_body
        assert "Danh sách route được lưu chưa đầy đủ." in code_body
        assert "CÒN LẠI ĐỂ ĐỐI CHIẾU SAST" not in code_body
        assert 'data-inventory-tool="bandit"' in code_body
        assert 'data-inventory-tool="semgrep"' in code_body
        assert 'data-inventory-tool="osv-scanner"' in code_body
        assert 'data-inventory-bandit="recorded"' in code_body
        assert 'data-inventory-semgrep="unknown"' in code_body
        assert 'data-inventory-osv-scanner="unknown"' in code_body
        assert 'data-inventory-bandit="not_scanned" data-inventory-semgrep="not_scanned" data-inventory-osv-scanner="recorded"' in code_body
        assert 'data-inventory-bandit="error" data-inventory-semgrep="unknown"' in code_body
        assert "Chi tiết từ bandit:" in code_body
        assert "syntax error &lt;parser&gt;" in code_body
        assert "Không có chi tiết lỗi được lưu cho lượt quét này." in code_body
        assert "Lượt quét này chưa lưu thống kê file loại trừ" in code_body
        assert "Lượt cũ chưa đếm trước khi quét" in code_body

        db = SessionLocal()
        code = db.get(ScanRun, code.id)
        code.code_coverage_json = json.dumps({"total": 3, "truncated": False, "excludes": ["node_modules"],
            "counts": {}, "initial_repository": {"total": 4, "incomplete": False, "walk_error_count": 0},
            "sast_scope_summary": {"default_excluded": 1, "outside_scope": 1,
                "eligible": 1, "walk_incomplete": False, "walk_error_count": 0,
                "default_excluded_dirs": ["node_modules"]},
            "files": [
                {"path": "src/app.py", "status": {"bandit": "tool ghi nhận file", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}, "sast_scope_group": "eligible"},
                {"path": "node_modules/dep.py", "status": {"bandit": "chưa xác định", "semgrep": "chưa xác định", "osv-scanner": "nguồn có finding được OSV ghi nhận"}, "sast_scope_group": "default_excluded", "sast_excluded_dir": "node_modules"},
                {"path": "other.py", "status": {"bandit": "ngoài phạm vi SAST đã chọn", "semgrep": "chưa xác định", "osv-scanner": "chưa xác định"}, "sast_scope_group": "outside_scope"}]})
        db.commit()
        code_home = client.get(f"/project/1?scan_detail={code.id}").get_data(as_text=True)
        assert code_home.count("data-result-metric") == 4
        assert "data-inventory-tool=" not in code_home and "data-scan-table" not in code_home
        code_body = "".join(client.get(
            f"/project/1?scan_detail={code.id}&result_tab=technical&code_section={part}"
        ).get_data(as_text=True) for part in ("scope", "routes", "files"))
        assert "Phạm vi tệp mã nguồn" in code_body
        assert "TỔNG FILE REPO BAN ĐẦU" in code_body
        assert "Lượt này chưa lưu danh sách route." in code_body
        assert "<strong>4</strong>" in code_body
        assert "Số ban đầu và số sau quét được đếm ở hai thời điểm" in code_body
        assert 'data-inventory-mode="unrecorded"' not in code_body
        excluded = code_body.split('NGOÀI PHẠM VI', 1)[1]
        assert "node_modules/dep.py" in excluded and "other.py" in excluded
        assert "Thuộc thư mục loại trừ: node_modules" in excluded
    finally:
        db = SessionLocal()
        code = db.get(ScanRun, code.id)
        run = db.get(ScanRun, run.id)
        db.delete(run)
        code.code_coverage_json = original
        db.commit()


def test_overview_compares_completed_dast_and_separates_information():
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    common = dict(project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="active",
                  dast_scan_preset="fast", dast_target_type="auto", dast_target_snapshot="https://repro.example")
    before = ScanRun(**common, created_at=datetime.now(timezone.utc) - timedelta(minutes=1))
    baseline = ScanRun(
        project_id=1, trigger="manual", status="completed", scan_scope="dast", scan_profile="baseline",
        dast_scan_preset="fast", dast_target_type="auto", dast_target_snapshot="https://repro.example",
        created_at=datetime.now(timezone.utc) - timedelta(seconds=30),
        dast_discovery_json=json.dumps({"total": 3, "urls": ["https://repro.example/shop", "https://repro.example/orders", "https://repro.example/static/app.js"], "origins": [],
            "auth_context_key": "same-context",
            "new_request_comparison": {"new_count": 0, "basis": "same_auth_context_saved_requests"},
            "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]},
            "scan_guidance": {"total": 2, "from_code_routes": 2}, "requests": {"items": [
                {"method": "GET", "url": "https://repro.example/shop", "http_statuses": [200]},
                {"method": "POST", "url": "https://repro.example/orders", "http_statuses": [200]},
                {"method": "GET", "url": "https://repro.example/missing", "http_statuses": [404]},
            ]}}),
    )
    after = ScanRun(**common, created_at=datetime.now(timezone.utc), dast_discovery_json=json.dumps({
        "total": 0, "urls": [], "truncated": False,
        "auth_context_key": "same-context", "requests": {"items": [
            {"method": "GET", "url": "https://repro.example/shop"}], "truncated": False},
        "active_routes": {"context_key": "same-context", "receipt_available": True,
            "evidence": "zap_har_after_active_marker", "eligible_total": 1, "planned_total": 1,
            "planned": [{"method": "GET", "url": "https://repro.example/shop"}],
            "attempted": [{"method": "GET", "url": "https://repro.example/shop"}]},
        "scan_guidance": {"total": 1, "seed_routes": [{"method": "GET", "path": "/shop"}]},
        "scan_metadata": {"zap_version": "2.16.1", "image": "zap:stable", "profile": "active",
                          "preset": "fast", "target_type": "auto", "auth_mode": "none",
                          "spider_budget_minutes": 1, "active_budget_minutes": 2,
                          "automation_jobs": ["activeScan"], "active_settings": None}}))
    for run in (before, baseline, after):
        run.dast_preflight_json = json.dumps({"auth_mode": "none", "auth_status": "not_configured"})
        discovery = json.loads(run.dast_discovery_json or "{}")
        discovery["auth_identity_key"] = "public-scope"
        run.dast_discovery_json = json.dumps(discovery)
    before.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                               raw_output=json.dumps({"alert": {"riskcode": "2"}}))]
    baseline.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                                 raw_output=json.dumps({"alert": {"riskcode": "2"}, "instance": {
                                     "method": "GET", "uri": "https://repro.example/shop"}}))]
    after.findings = [Finding(tool="zap", severity="medium", status="new", title="Security alert", fingerprint="shared",
                              raw_output=json.dumps({"alert": {"riskcode": "2"}})),
                      Finding(tool="zap", severity="informational", status="new", title="Info alert", fingerprint="info",
                              raw_output=json.dumps({"alert": {"riskcode": "0"}}))]
    db.add_all([before, baseline, after]); db.commit()
    try:
        before_display_number = assign_project_scan_numbers(db, 1)[before.id]
        baseline_display_number = assign_project_scan_numbers(db, 1)[baseline.id]
        body = client.get("/project/1").get_data(as_text=True)
        assert re.search(r"1 rủi ro bảo mật<br>\s*<span[^>]*>1 thông tin bổ sung</span>", body)
        assert "Thông tin đối chiếu cấu hình ZAP" not in body
        home = client.get(f"/project/1?scan_detail={baseline.id}").get_data(as_text=True)
        assert home.count("data-result-metric") == 4
        assert "Cặp có bằng chứng Active</span><strong>—</strong>" in home and "dast-url-comparison-table" not in home
        baseline_body = client.get(f"/project/1?scan_detail={baseline.id}&dast_tab=urls").get_data(as_text=True)
        summary = client.get(f"/project/1?scan_detail={baseline.id}&dast_tab=summary").get_data(as_text=True)
        assert 'id="discovery-urls"' in baseline_body and 'data-result-tab=' not in baseline_body
        assert 'id="discovery-runtime"' in summary and 'id="discovery-active-tab"' in baseline_body
        assert summary.count("data-result-metric") == 4
        baseline_active = client.get(f"/project/1?scan_detail={baseline.id}&dast_tab=active").get_data(as_text=True)
        assert "Không áp dụng cho Baseline" in baseline_active and "data-table-row" not in baseline_active
        assert baseline_body.count('id="dast-url-comparison-table"') == 1
        assert 'name="dast_origin"' in baseline_body and 'name="dast_table" value="urls"' in baseline_body
        assert "URL GET được chọn cho lượt quét" not in baseline_body
        assert "https://repro.example/shop" in baseline_body and "https://repro.example/orders" in baseline_body
        assert "Điều kiện Active" in baseline_body
        assert "Tài nguyên tĩnh không được chọn làm điểm bắt đầu GET." in baseline_body
        assert "Request ghi nhận: GET · HTTP 200" in baseline_body
        assert f"/project/1/findings/{baseline.findings[0].id}" in baseline_body
        body = client.get(f"/project/1?scan_detail={after.id}&dast_tab=active").get_data(as_text=True)
        assert "DANH SÁCH DẪN ĐƯỜNG" not in body
        assert "Trạng thái Active" in body and 'data-table-state="current"' in body
        assert ">Đã gửi</span>" in body and f"<dd>#{assign_project_scan_numbers(db, 1)[after.id]}</dd>" in body
        assert f"ZAP · #{baseline_display_number}" not in body
        assert "HTTP khám phá:" not in body and 'colspan="5"' in body
        assert "So sánh Baseline" not in body
        assert "<td>Info alert</td><td>informational</td>" not in body
        changes = client.get(f"/project/1?scan_detail={after.id}&dast_table=changes").get_data(as_text=True)
        assert f"Thay đổi so với lượt #{before_display_number} cùng chế độ quét" in changes
        assert "<td>Info alert</td><td>informational</td>" in changes
        assert "Phiên bản ZAP từ báo cáo" not in body
        body = client.get(f"/project/1?scan_detail={after.id}&dast_tab=runtime").get_data(as_text=True)
        assert "OWASP ZAP 2.16.1" in body
        assert "Trạng thái khắc phục được theo dõi trong quy trình xác minh" not in changes
        assert "Chưa lưu mức hoàn thành theo từng rule/request" not in body
        finding_body = client.get(f"/project/1/findings?scope=dast&run_id={after.id}").get_data(as_text=True)
        assert "CĂN CỨ MỨC ĐỘ" not in finding_body
        assert "ĐỐI CHIẾU" not in finding_body
        detail_body = client.get(
            f"/project/1/findings/{after.findings[0].id}"
        ).get_data(as_text=True)
        assert "Cách xác định" in detail_body
        assert "alert.riskcode = 2" in detail_body
        assert "2 → Medium" in detail_body
    finally:
        db.delete(after); db.delete(baseline); db.delete(before); db.commit(); db.close()


def test_dashboard_dast_new_count_uses_only_the_latest_compatible_stream():
    """An older Baseline discovery must not look new after a later Active scan."""
    client = app.test_client()
    client.get("/")
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    db = SessionLocal()
    project = db.get(Project, 1)
    original_target = project.dast_target_url
    target = "https://strict-diff.example"
    now = datetime.now(timezone.utc) + timedelta(hours=1)
    common = dict(
        project_id=project.id, repository_generation=project.repository_generation,
        trigger="manual", status="completed", scan_scope="dast",
        dast_scan_preset="balanced", dast_target_type="auto", dast_web_discovery="traditional",
        dast_target_snapshot=target,
        dast_preflight_json=json.dumps({"auth_mode": "none", "auth_status": "not_required", "auth_verify_url": ""}),
        dast_discovery_json=json.dumps({"auth_identity_key": "test-public-scope"}),
    )
    baseline_before = ScanRun(**common, scan_profile="baseline", created_at=now)
    baseline_after = ScanRun(**common, scan_profile="baseline", created_at=now + timedelta(minutes=1))
    active_before = ScanRun(**common, scan_profile="active", created_at=now + timedelta(minutes=2))
    active_after = ScanRun(**common, scan_profile="active", created_at=now + timedelta(minutes=3))
    db.add_all([baseline_before, baseline_after, active_before, active_after])
    db.flush()

    def zap_finding(run, fingerprint, title):
        return Finding(
            scan_run_id=run.id, tool="zap", severity="medium", status="new",
            fingerprint=fingerprint, title=title, file_path=f"{target}/endpoint",
            raw_output=json.dumps({"alert": {"riskcode": "2"}}),
        )

    db.add_all([
        zap_finding(baseline_before, "shared", "Shared alert"),
        zap_finding(baseline_after, "shared", "Shared alert"),
        zap_finding(baseline_after, "baseline-only", "Baseline-only older alert"),
        zap_finding(active_before, "shared", "Shared alert"),
        zap_finding(active_after, "shared", "Shared alert"),
        zap_finding(active_after, "active-new", "Active latest alert"),
    ])
    project.dast_target_url = target
    db.commit()
    try:
        body = client.get("/project/1").get_data(as_text=True)
        assert "PHÁT HIỆN THÊM · LƯỢT MỚI NHẤT" not in body
        assert "RỦI RO MỚI · ALL SCANS" not in body

        changed = client.get("/project/1/findings?scope=all&change=new").get_data(as_text=True)
        assert "Active latest alert" in changed
        assert "Baseline-only older alert" not in changed
        assert "Mới phát hiện trên target" not in changed
    finally:
        db.query(Finding).filter(Finding.scan_run_id.in_([
            baseline_before.id, baseline_after.id, active_before.id, active_after.id,
        ])).delete(synchronize_session=False)
        db.query(ScanRun).filter(ScanRun.id.in_([
            baseline_before.id, baseline_after.id, active_before.id, active_after.id,
        ])).delete(synchronize_session=False)
        project = db.get(Project, 1)
        project.dast_target_url = original_target
        db.commit()
        db.close()


def test_dast_results_keep_saved_auth_context_across_settings_changes():
    from uuid import uuid4
    from scanning.pipeline import _dast_auth_context_key, normalize_dast_target
    from app import report_service
    unique = uuid4().hex
    db = SessionLocal()
    user = User(name='fixture', email=f'{unique}@example.test', password_hash='fixture', is_email_verified=1)
    team = Team(name='fixture')
    db.add_all([user, team]); db.flush()
    db.add(TeamMember(user_id=user.id, team_id=team.id, role='owner'))
    target, backend = 'http://localhost:3000', 'http://localhost:8000'
    auth = {'mode': 'api_jwt', 'username': 'fixture-user', 'login_url': backend + '/api/login',
            'verify_url': backend + '/private', 'header_name': 'Authorization'}
    project = Project(team_id=team.id, name='fixture', repo_url='https://github.com/fixture/repo',
                      dast_target_url=target, dast_extra_origin=backend, dast_enabled=1, dast_authorized=1,
                      dast_auth_enabled=1, dast_auth_mode='api_jwt', dast_auth_login_url=auth['login_url'],
                      dast_auth_verify_url=auth['verify_url'], dast_auth_username_enc=encrypt_secret(auth['username']),
                      dast_auth_header_name='Authorization')
    db.add(project); db.flush()
    key = _dast_auth_context_key(project.id, auth, None, normalize_dast_target(target), normalize_dast_target(backend), None)
    now = datetime.now(timezone.utc)
    def scan(profile, key_value, minute):
        return ScanRun(project_id=project.id, repository_generation=project.repository_generation, status='completed',
                       scan_scope='dast', scan_profile=profile, dast_target_snapshot=target,
                       dast_discovery_json=json.dumps({'auth_identity_key': key_value,
                                                     'api_jwt_runtime_checks': 'before_and_after_scan'}),
                       created_at=now + timedelta(minutes=minute))
    valid, other = scan('baseline', key, 0), scan('active', 'other-context', 1)
    public = scan('baseline', 'public-key', 2)
    public.dast_discovery_json = json.dumps({'auth_context_kind': 'public'})
    second_account = scan('baseline', 'second-account', 3)
    other_target = scan('baseline', 'different-target', 4)
    other_target.dast_target_snapshot = 'https://other-target.example.test'
    older_public = scan('baseline', 'old-public', -1)
    older_public.dast_discovery_json = public.dast_discovery_json
    db.add_all([valid, other, public, older_public, second_account, other_target]); db.flush()
    db.add_all([Finding(scan_run_id=valid.id, tool='zap', severity='medium', title='Missing Anti-clickjacking Header',
                        rule_id='10020', fingerprint='current-fixture', file_path=target + '/a',
                        raw_output=json.dumps({'alert': {'riskcode': '2'}})),
                Finding(scan_run_id=other.id, tool='zap', severity='medium', title='Other context fixture',
                        fingerprint='other-fixture', file_path=backend + '/a',
                        raw_output=json.dumps({'alert': {'riskcode': '2'}}))])
    db.commit()
    public.findings = [Finding(tool='zap', severity='medium', title='Missing Anti-clickjacking Header',
                               rule_id='10020', fingerprint='current-fixture', file_path=target + '/a',
                               raw_output=json.dumps({'alert': {'riskcode': '2'}}))]
    other_target.findings = [Finding(tool='zap', severity='medium', title='Other target fixture',
                                     fingerprint='other-target', file_path=other_target.dast_target_snapshot + '/a',
                                     raw_output=json.dumps({'alert': {'riskcode': '2'}}))]
    db.commit()
    project_id, user_id = project.id, user.id
    expected_ids = {valid.id, other.id, public.id, second_account.id}
    old_snapshot_id = older_public.id
    expected_titles = {'Missing Anti-clickjacking Header', 'Other context fixture'}
    for enabled in (1, 0):
        project.dast_auth_enabled = enabled
        db.commit()
        for scope in ('all', 'dast'):
            data = report_service.build_data(db, project_id, scope)
            assert {run.id for run in data['latest_dast_runs']} == expected_ids
            assert len(data['latest_findings']) == 2
            assert {item.title for item in data['latest_findings']} == expected_titles
    data = report_service.build_data(db, project_id, 'dast', old_snapshot_id)
    assert [run.id for run in data['latest_dast_runs']] == [old_snapshot_id]
    data = report_service.build_data(db, project_id, 'all')
    from app import format_vietnam_time
    timestamps = [format_vietnam_time(run.created_at) for run in data['latest_dast_runs']]
    representative_id = next(item.id for item in data['latest_findings']
                             if item.rule_id == '10020')
    matching_ids = [valid.findings[0].id, public.findings[0].id]
    SessionLocal.remove()
    client = app.test_client(); client.get('/login')
    with client.session_transaction() as flask_session:
        flask_session['_user_id'] = str(user_id); flask_session['_fresh'] = True
    for url in (f'/project/{project_id}', f'/project/{project_id}/findings?scope=all',
                f'/project/{project_id}/findings?scope=dast'):
        response = client.get(url)
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        if '/findings' in url:
            assert 'Không đăng nhập' in body and 'Có đăng nhập' in body
            assert all(stamp in body for stamp in timestamps)
            assert all(title in body for title in expected_titles)
            assert '2 finding · 3 bản ghi' in body
            assert body.count('class="finding-row"') == 2
            assert '2 lần ghi nhận' in body
        else:
            assert body.count('data-dast-result=') == 2
            assert 'Baseline gần nhất' in body and 'Active gần nhất' in body
            assert f'scan_detail={second_account.id}' in body and f'scan_detail={other.id}' in body
    detail = client.get(f'/project/{project_id}/findings/{representative_id}').get_data(as_text=True)
    assert 'Lịch sử ghi nhận · 2 bản ghi' in detail
    assert all(f'/findings/{item_id}/evidence-receipt' in detail for item_id in matching_ids)
    for suffix in ('/reports', '/reports/markdown'):
        response = client.get(f'/project/{project_id}{suffix}')
        assert response.status_code == 200
        body = response.get_data(as_text=True)
        assert 'Không đăng nhập' in body and 'Có đăng nhập' in body
        assert all(stamp in body for stamp in timestamps)

    from io import BytesIO
    from docx import Document
    docx_response = client.get(f'/project/{project_id}/reports/docx')
    assert docx_response.status_code == 200
    document = Document(BytesIO(docx_response.data))
    word = '\n'.join([p.text for p in document.paragraphs] +
                     [cell.text for table in document.tables for row in table.rows for cell in row.cells])
    assert 'Không đăng nhập' in word and 'Có đăng nhập' in word
    assert all(stamp in word for stamp in timestamps)
    if importlib.util.find_spec('pypdf'):
        from pypdf import PdfReader
        pdf_response = client.get(f'/project/{project_id}/reports/pdf')
        assert pdf_response.status_code == 200
        pdf = '\n'.join(page.extract_text() or '' for page in PdfReader(BytesIO(pdf_response.data)).pages)
        assert 'Không đăng nhập' in pdf and 'Có đăng nhập' in pdf
        assert all(stamp in " ".join(pdf.split()) for stamp in timestamps)


def test_zap_tool_version_alert_excluded_from_target_results_but_preserved():
    from io import BytesIO
    from docx import Document
    from app import evidence_backed_findings, project_report_docx

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Scanner warning"), name="target", repo_url="unused")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline")
    session.add(run); session.flush()
    diagnostic = Finding(scan_run_id=run.id, tool="zap", severity="low", title="ZAP is Out of Date",
                         rule_id="10116", fingerprint="scanner-version",
                         raw_output=json.dumps({"alert": {"pluginid": "10116", "riskcode": "1"}}))
    target = Finding(scan_run_id=run.id, tool="zap", severity="medium", title="Missing Anti-clickjacking Header",
                     rule_id="10020", fingerprint="target-header",
                     raw_output=json.dumps({"alert": {"pluginid": "10020", "riskcode": "2"}}))
    informational = Finding(scan_run_id=run.id, tool="zap", severity="informational", title="Modern Web Application",
                            rule_id="10109", fingerprint="target-technology",
                            raw_output=json.dumps({"alert": {"pluginid": "10109", "riskcode": "0"}}))
    session.add_all([diagnostic, target, informational]); session.commit()

    assert is_scanner_diagnostic(diagnostic)
    assert not is_scanner_diagnostic(informational)
    assert {f.title for f in evidence_backed_findings(run.findings)} == {target.title, informational.title}
    assert unverified_target_finding_count(run.findings) == 0
    data = build_project_report_data(session, project.id, scan_run_id=run.id)
    assert data["total_findings"] == 2 and data["unverified_finding_count"] == 0
    assert "ZAP is Out of Date" not in project_report_markdown(project, data)
    docx = Document(BytesIO(project_report_docx(project, data)))
    docx_text = " ".join(p.text for p in docx.paragraphs) + " ".join(c.text for t in docx.tables for r in t.rows for c in r.cells)
    assert "ZAP is Out of Date" not in docx_text
    pdf = project_report_pdf(project, data)
    assert pdf.startswith(b"%PDF")
    if importlib.util.find_spec("pypdf"):
        from pypdf import PdfReader
        pdf_text = " ".join(page.extract_text() or "" for page in PdfReader(BytesIO(pdf)).pages)
        assert "ZAP is Out of Date" not in pdf_text
        assert "Missing Anti-clickjacking Header" in pdf_text
    assert session.get(Finding, diagnostic.id).raw_output == diagnostic.raw_output


def test_scanner_diagnostic_requires_zap_rule_and_non_conflicting_raw_id():
    def item(tool, rule_id, raw):
        return SimpleNamespace(tool=tool, rule_id=rule_id, raw_output=json.dumps(raw))
    assert is_scanner_diagnostic(item("zap", "10116", {"alert": {"pluginid": "10116", "riskcode": "1"}}))
    assert not is_scanner_diagnostic(item("zap", "10116", {"alert": {"pluginid": "10020", "riskcode": "1"}}))
    assert not is_scanner_diagnostic(item("semgrep", "10116", {"alert": {"pluginid": "10116", "riskcode": "1"}}))
    assert not is_scanner_diagnostic(item("zap", "10020", {"alert": {"pluginid": "10020", "riskcode": "2"}}))


def test_zap_tool_warning_is_separate_in_finding_page_and_scan_detail():
    db = SessionLocal()
    owner = User(name="Tool Alert Owner", email="tool.alert.owner@example.test",
                 password_hash=hash_password("ExamplePass!123"), is_email_verified=1)
    team = Team(name="Tool Alert Team")
    db.add_all([owner, team]); db.flush()
    db.add(TeamMember(user_id=owner.id, team_id=team.id, role="owner"))
    project = Project(team_id=team.id, name="Tool Alert Project", repo_url="https://github.com/example/test",
                      dast_target_url="http://example.test")
    db.add(project); db.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
                  dast_target_snapshot="http://example.test")
    db.add(run); db.flush()
    db.add_all([
        ScanToolRun(scan_run_id=run.id, tool="zap", status="completed", finding_count=2),
        Finding(scan_run_id=run.id, tool="zap", severity="low", title="ZAP is Out of Date",
                rule_id="10116", fingerprint="tool-diagnostic-ui",
                raw_output=json.dumps({"alert": {"pluginid": "10116", "riskcode": "1"}})),
        Finding(scan_run_id=run.id, tool="zap", severity="medium", title="Missing Anti-clickjacking Header",
                rule_id="10020", fingerprint="target-finding-ui",
                raw_output=json.dumps({"alert": {"pluginid": "10020", "riskcode": "2"}})),
    ])
    db.commit(); owner_id, project_id, run_id = owner.id, project.id, run.id
    SessionLocal.remove()
    client = app.test_client()
    with client.session_transaction() as session:
        session["_user_id"] = str(owner_id)
        session["_fresh"] = True
    page = client.get(f"/project/{project_id}/findings?scope=dast&run_id={run_id}")
    assert page.status_code == 200
    page_text = page.get_data(as_text=True)
    assert "Missing Anti-clickjacking Header" in page_text
    assert "ZAP is Out of Date" not in page_text
    assert "thiếu raw output scanner" not in page_text
    detail = client.get(f"/project/{project_id}?scan_detail={run_id}&dast_tab=runtime")
    assert detail.status_code == 200
    detail_text = detail.get_data(as_text=True)
    assert "Thông báo công cụ quét" not in detail_text and "ZAP is Out of Date" not in detail_text


def test_empty_stopped_dast_run_does_not_hide_previous_completed_profile_result():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="Stopped report"), name="project", repo_url="unused")
    session.add(project); session.flush()
    now = datetime.now(timezone.utc)
    completed = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                        scan_profile="active", created_at=now)
    stopped = ScanRun(project_id=project.id, status="stopped", scan_scope="dast",
                      scan_profile="active", created_at=now + timedelta(seconds=1))
    session.add_all([completed, stopped]); session.flush()
    session.add(Finding(scan_run_id=completed.id, tool="zap", severity="low", title="Header",
                        file_path="http://example.test/", fingerprint="active-header",
                        raw_output=json.dumps({"alert": {"riskcode": "1"}})))
    session.commit()

    data = build_project_report_data(session, project.id, "all")

    assert [run.id for run in data["latest_dast_runs"]] == [completed.id]
    assert data["total_findings"] == 1


def test_active_detail_only_renders_sending_run_and_omits_other_context():
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    project = Project(team=team, name="Active route history", repo_url="https://github.com/example/history")
    session.add(project); session.flush()
    def data(context, kind, *paths):
        requests = [{"method": "GET", "url": "http://example.test" + path} for path in paths]
        return json.dumps({"auth_context_key": context, "auth_context_kind": kind,
                           "requests": {"items": requests}, "active_routes": {
                               "context_key": context, "receipt_available": True,
                               "evidence": "zap_har_after_active_marker", "attempted": requests}})
    now = datetime.now(timezone.utc)
    old = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                  dast_target_snapshot="http://example.test",
                  dast_discovery_json=data("public", "public", "/shared", "/public-only"), created_at=now)
    same_context = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                           dast_target_snapshot="http://example.test",
                           dast_discovery_json=data("auth", "authenticated", "/earlier"),
                           created_at=now + timedelta(seconds=1))
    current = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                      dast_target_snapshot="http://example.test",
                      dast_discovery_json=data("auth", "authenticated", "/shared"),
                      created_at=now + timedelta(seconds=2))
    session.add_all([old, same_context, current]); session.commit()
    project_id, current_id = project.id, current.id
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    response = client.get(f"/project/{project_id}?scan_detail={current_id}&dast_tab=active")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    active_table = html.split('id="discovery-active"', 1)[1].split("</section>", 1)[0]
    options = active_table.split('name="dast_state"', 1)[1].split("</select>", 1)[0]
    assert re.findall(r'<option value="([^"]+)"', options) == ["all", "current", "missing"]
    rows = re.findall(r'<tr data-table-row data-table-state="([^"]+)">([\s\S]*?)</tr>', active_table)
    assert any(state == "current" and "/shared" in row for state, row in rows)
    assert all("/earlier" not in row and "/public-only" not in row for _, row in rows)
    assert "ngữ cảnh khác" not in active_table
    assert ">Đã gửi</span>" in active_table and "<dd>#3</dd>" in active_table
    assert 'value="previous"' not in active_table and "Đã gửi ở lượt" not in active_table


@pytest.mark.parametrize('profile', ['baseline', 'active'])
def test_dast_url_comparison_renders_only_current_urls(profile):
    app.test_client().get('/')
    db = SessionLocal()
    owner = db.query(User).filter_by(email='ddung@student.edu.vn').one()
    team = db.query(TeamMember).filter_by(user_id=owner.id, role='owner').first().team
    target = 'http://example.test'
    project = Project(team=team, name='URL comparison', repo_url='https://github.com/example/comparison', dast_target_url=target)
    db.add(project); db.flush()
    now = datetime.now(timezone.utc)
    def discovery(urls):
        return json.dumps({'urls': [*urls, target, target + '/', 'http://example.test:8080/'],
                           'total': len(urls) + 3, 'origins': [],
                           'url_groups': [{'group': target + '/', 'indices': [len(urls), len(urls) + 1]}],
                           'requests': {'items': [
                               {'method': 'GET', 'url': target + '/shared', 'http_statuses': [200]},
                               {'method': 'GET', 'url': target},
                               {'method': 'GET', 'url': target + '/', 'http_statuses': [200, 304]},
                               {'method': 'POST', 'url': target + '/', 'http_statuses': [405]},
                               {'method': 'GET', 'url': 'http://example.test:8080/', 'http_statuses': [404]},
                           ], 'total': 5},
                           'passive_receipt': {'source': 'zap_passive_script_callback', 'url_indexes': [0]},
                           'auth_context_key': 'same'})
    old = ScanRun(project_id=project.id, status='completed', scan_scope='dast', scan_profile=profile,
                  dast_target_snapshot=target, dast_discovery_json=discovery([target + '/shared?token=do-not-show',
                  target + '/reset/fake-secret-value', target + '/orders/1', target + '/prior-only']), created_at=now)
    current = ScanRun(project_id=project.id, status='completed', scan_scope='dast', scan_profile=profile,
                      dast_target_snapshot=target, dast_discovery_json=discovery([target + '/shared', target + '/new', target + '/orders/1', target + '/orders/2',
                      target + '/token/current-secret?session=private-value']),
                      created_at=now + timedelta(seconds=1))
    current.findings = [Finding(tool='zap', severity='medium', title='Demo alert', fingerprint=f'comparison-{profile}',
                        rule_id='10001', file_path=target + '/shared', raw_output=json.dumps({
                            'alert': {'riskcode': '2'}, 'instance': {'uri': target + '/shared', 'method': 'GET'}}))]
    db.add_all([old, current]); db.commit()
    project_id, current_id, finding_id = project.id, current.id, current.findings[0].id
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post('/login', data={'email': 'ddung@student.edu.vn', 'password': 'demo1234', '_csrf_token': token})
    response = client.get(f'/project/{project_id}?scan_detail={current_id}&dast_tab=urls')
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert '<option value="shared">Ghi nhận lại' in html and '<option value="new">Ghi nhận mới' in html
    assert '<option value="missing">Chưa ghi nhận lại' not in html
    assert 'Chưa ghi nhận lại' not in html
    url_table = html.split('id="dast-url-comparison-table"', 1)[1].split('</table>', 1)[0]
    assert '/prior-only' not in url_table and 'data-table-comparison="missing"' not in url_table
    assert len(re.findall(r'<tr data-table-row', url_table)) == 7
    root_rows = re.findall(r'<tr data-table-row[^>]*>\s*<td class="scan-path">http://example\.test/</td>.*?</tr>', url_table, re.S)
    assert len(root_rows) == 1
    assert 'GET: 200, 304' in root_rows[0] and 'POST: 405' in root_rows[0]
    assert '(có /)' in root_rows[0] and '(không có /)' in root_rows[0]
    assert 'data-table-origin="http://example.test:8080"' in url_table
    assert 'Ghi nhận lại' in url_table and 'Ghi nhận mới' in url_table
    shared_rows = [row for row in re.findall(r'<tr[^>]*data-table-comparison="shared"[^>]*>.*?</tr>', html, re.S) if '/shared' in row]
    assert len(shared_rows) == 1 and 'HTTP 200' in shared_rows[0]
    assert 'Bằng chứng khám phá URL' in url_table
    assert f'{profile.capitalize()} #2 · Phân tích thụ động' in shared_rows[0]
    if profile == 'baseline':
        assert f'/project/{project_id}/findings/{finding_id}' in shared_rows[0]
    assert all(value not in html for value in ('fake-secret-value', 'do-not-show', 'current-secret', 'private-value'))
    assert 'URL 1' in html and 'URL 2' in html
    db = SessionLocal()
    outsider = User(name='Outside comparison', email=f'outside-{time.time_ns()}@example.test',
                    password_hash=hash_password('FakePass!123456'), is_email_verified=1)
    db.add(outsider); db.commit()
    outsider_id = outsider.id
    SessionLocal.remove()
    other = app.test_client()
    with other.session_transaction() as state:
        state['_user_id'] = str(outsider_id)
        state['_fresh'] = True
    for suffix in ('', '&result_tab=findings', '&result_tab=technical', '&dast_tab=urls'):
        assert other.get(f'/project/{project_id}?scan_detail={current_id}{suffix}').status_code in {403, 404}


def test_active_detail_does_not_claim_active_scan_when_only_discovery_ran():
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    project = Project(team=team, name="Discovery only", repo_url="https://github.com/example/discovery")
    session.add(project); session.flush()
    run = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                  dast_target_snapshot="http://example.test", dast_discovery_json=json.dumps({
                      "total": 1, "urls": ["http://example.test/"], "requests": {"items": [], "total": 0},
                      "active_routes": {"mode": "no_new_eligible_routes", "receipt_available": False},
                      "scan_metadata": {"automation_jobs": ["spider", "report"]}}))
    session.add(run); session.commit()
    project_id, run_id = project.id, run.id
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    response = client.get(f"/project/{project_id}?scan_detail={run_id}")
    assert response.status_code == 200
    detail = client.get(f"/project/{project_id}?scan_detail={run_id}&dast_tab=active")
    assert detail.status_code == 200 and "Chỉ khám phá" in detail.get_data(as_text=True)


def test_endpoint_inventory_keeps_unmatched_active_requests_separate_and_deduplicated():
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    target = "http://example.test"
    project = Project(team=team, name="Active probe evidence", repo_url="https://github.com/example/probe",
                      dast_target_url=target)
    session.add(project); session.flush()
    known = {"method": "GET", "url": target + "/known"}
    probe = {"method": "GET", "url": target + "/WEB-INF/test.xml", "http_statuses": [404], "rule_ids": [40018]}
    baseline = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="baseline",
                       dast_target_snapshot=target, dast_discovery_json=json.dumps({"urls": [known["url"]],
                                                                                  "requests": {"items": [known]}}))
    payload = {"urls": [known["url"]], "requests": {"items": [known]}, "active_routes": {
        "mode": "incremental", "route_evidence_version": 2, "planned": [known],
        "receipt_available": True, "evidence": "zap_har_after_active_marker",
        "attempted": [{**known, "rule_ids": [40019]}, probe]}}
    active = [ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                      dast_target_snapshot=target, dast_discovery_json=json.dumps(payload)) for _ in range(2)]
    legacy = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                     dast_target_snapshot=target, dast_discovery_json=json.dumps({
                         "urls": [target + "/old-uncertain"], "requests": {"items": []},
                         "active_routes": {"receipt_available": False}}))
    session.add_all([baseline, legacy, *active]); session.flush()
    for run, fp, title, rule in ((baseline, "same-alert", "Same alert", "10001"),
                                 (active[0], "same-alert", "Same alert", "10001"),
                                 (active[1], "other-alert", "Other alert", "10002")):
        session.add(Finding(scan_run_id=run.id, tool="zap", severity="low", title=title, fingerprint=fp,
                            file_path=known["url"], rule_id=rule,
                            raw_output=json.dumps({"alert": {"riskcode": "1"}, "instance": {
                                "method": "GET", "uri": known["url"]}})))
    session.commit()
    project_id, active_id = project.id, active[-1].id
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    response = client.get(f"/project/{project_id}/dast-inventory")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert "/WEB-INF/test.xml" not in html and "/old-uncertain" not in html
    probes = client.get(f"/project/{project_id}/dast-inventory?inventory_panel=requests").get_data(as_text=True)
    assert "URL chỉ ghi nhận từ yêu cầu Active · 1" in probes
    assert probes.count("/WEB-INF/test.xml") == 1 and "404" in probes
    legacy = client.get(f"/project/{project_id}/dast-inventory?inventory_panel=legacy").get_data(as_text=True)
    assert "URL lượt Active cũ cần đối chiếu nguồn · 1" in legacy
    assert legacy.count("/old-uncertain") == 1
    assert "/known" in html
    db = SessionLocal()
    record_id = db.query(DastEndpointInventory.id).filter_by(project_id=project_id, path="/known").scalar()
    SessionLocal.remove()
    assert record_id is not None
    assert "Phát hiện từng ghi nhận · 2" not in html
    opened = client.get(f"/project/{project_id}/dast-inventory?inventory_row={record_id}").get_data(as_text=True)
    assert "Phát hiện từng ghi nhận · 2" in opened
    assert "Rule gửi yêu cầu: 40019" in opened
    detail = client.get(f"/project/{project_id}?scan_detail={active_id}&dast_tab=active").get_data(as_text=True)
    assert "<span>40018</span>" in detail and "<span>40019</span>" in detail
    assert "Gửi yêu cầu Active" in detail and "Phản hồi HTTP Active" in detail
    assert "Mã Rule của cảnh báo ZAP" not in detail
    findings_page = client.get(f"/project/{project_id}/findings?scope=dast&run_id={active_id}")
    assert findings_page.status_code == 200 and "Other alert" in findings_page.get_data(as_text=True)
    persisted = SessionLocal().query(Finding).filter_by(scan_run_id=active_id, title="Other alert").one()
    assert persisted.rule_id == "10002"
    finding_page = client.get(f"/project/{project_id}/findings/{persisted.id}").get_data(as_text=True)
    assert "Mã Rule" in finding_page and "10002" in finding_page
    consolidated = client.get(f"/project/{project_id}/reports/markdown").get_data(as_text=True)
    assert consolidated.count("Same alert") == 1 and consolidated.count("Other alert") == 1
    assert "/WEB-INF/test.xml" not in consolidated and "Tiến độ DAST lượt" not in consolidated
    from io import BytesIO
    PdfReader = pytest.importorskip("pypdf").PdfReader
    consolidated_pdf = client.get(f"/project/{project_id}/reports/pdf")
    assert consolidated_pdf.status_code == 200
    pdf_text = "\n".join(page.extract_text() for page in PdfReader(BytesIO(consolidated_pdf.data)).pages)
    assert "Same alert" in pdf_text and "Other alert" in pdf_text
    markdown = client.get(f"/project/{project_id}/reports/markdown?run_id={active_id}").get_data(as_text=True)
    assert "URL kiểm thử ngoài danh sách lượt này" in markdown and "/WEB-INF/test.xml" in markdown
    pdf = client.get(f"/project/{project_id}/reports/pdf?run_id={active_id}")
    assert pdf.status_code == 200
    assert "/WEB-INF/test.xml" in "\n".join(page.extract_text() for page in PdfReader(BytesIO(pdf.data)).pages)


def test_endpoint_inventory_does_not_infer_backend_from_path_prefix():
    from dast.dast_endpoint_inventory import scope_key
    app.test_client().get("/")
    session = SessionLocal()
    owner = session.query(User).filter_by(email="ddung@student.edu.vn").one()
    team = session.query(TeamMember).filter_by(user_id=owner.id, role="owner").first().team
    target, backend = "http://frontend.example.test", "http://backend.example.test"
    project = Project(team=team, name="Origin evidence", repo_url="https://github.com/example/route-origin",
                      dast_target_url=target, dast_extra_origin=backend)
    session.add(project)
    session.flush()
    session.add_all([
        DastEndpointInventory(project_id=project.id, repository_generation=1, origin_scope="auto", target_key="",
                              method="GET", path="/api/unbound", source_code=1, seed_eligible=1),
        DastEndpointInventory(project_id=project.id, repository_generation=1, origin_scope="extra",
                              target_key=scope_key(backend), method="GET", path="/bound", source_openapi=1, seed_eligible=1),
        DastEndpointInventory(project_id=project.id, repository_generation=1, origin_scope="extra",
                              target_key=scope_key("http://previous-backend.example.test"), method="GET",
                              path="/previous", source_openapi=1, seed_eligible=1),
    ])
    probe = {"method": "GET", "url": backend + "/api/unbound", "http_statuses": [404]}
    session.add(ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                        dast_target_snapshot=target, dast_discovery_json=json.dumps({"urls": [], "requests": {"items": []},
                            "active_routes": {"mode": "incremental", "route_evidence_version": 2, "planned": [],
                                              "receipt_available": True, "evidence": "zap_har_after_active_marker",
                                              "attempted": [probe]}})))
    session.commit()
    project_id = project.id
    SessionLocal.remove()
    client = app.test_client()
    token = session_csrf(client)
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234", "_csrf_token": token})
    response = client.get(f"/project/{project_id}/dast-inventory")
    assert response.status_code == 200
    html = response.get_data(as_text=True)
    assert re.search(r'/api/unbound</span><div class="sub">Chưa xác định origin</div>', html)
    assert re.search(r'/previous</span><div class="sub">Chưa xác định origin</div>', html)
    assert re.search(r'/bound</span><div class="sub">Backend bổ sung</div>', html)
    probes = client.get(f"/project/{project_id}/dast-inventory?inventory_panel=requests").get_data(as_text=True)
    assert "URL chỉ ghi nhận từ yêu cầu Active · 1" in probes
    assert f"{backend}/api/unbound" in probes


def test_inventory_filter_and_pagination_are_applied_before_rendering():
    client = app.test_client()
    client.get("/")
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234",
                                "_csrf_token": session_csrf(client)})
    db = SessionLocal()
    project = Project(team_id=1, name="Inventory paging", repo_url="https://github.com/example/paging")
    db.add(project)
    db.flush()
    db.add_all(DastEndpointInventory(
        project_id=project.id, repository_generation=project.repository_generation,
        origin_scope="auto", target_key="", method="GET", path=f"/paging-{index:02}",
        source_code=1,
    ) for index in range(37))
    db.commit()
    project_id = project.id
    SessionLocal.remove()
    url = f"/project/{project_id}/dast-inventory"
    first = client.get(url)
    second = client.get(url + "?inventory_page=2")
    filtered = client.get(url + "?inventory_q=paging-36&inventory_source=code+scan")
    assert first.status_code == second.status_code == filtered.status_code == 200
    assert first.get_data(as_text=True).count('<tr data-search=') == 30
    assert second.get_data(as_text=True).count('<tr data-search=') == 7
    assert "/paging-36</span>" not in first.get_data(as_text=True)
    assert "/paging-36</span>" in second.get_data(as_text=True)
    assert filtered.get_data(as_text=True).count('<tr data-search=') == 1


def test_scan_status_poll_rejects_run_from_another_project():
    client = app.test_client()
    client.get("/")
    client.post("/login", data={"email": "ddung@student.edu.vn", "password": "demo1234",
                                "_csrf_token": session_csrf(client)})
    db = SessionLocal()
    allowed = Project(team_id=1, name="Polling allowed", repo_url="https://github.com/example/poll")
    other = Project(team=Team(name="Polling other"), name="Polling other",
                    repo_url="https://github.com/example/other")
    db.add_all([allowed, other])
    db.flush()
    own = ScanRun(project_id=allowed.id, status="running")
    foreign = ScanRun(project_id=other.id, status="running")
    db.add_all([own, foreign])
    db.commit()
    p1, p2, r1, r2 = allowed.id, other.id, own.id, foreign.id
    SessionLocal.remove()
    assert client.get(f"/project/{p1}/scan-runs/{r1}/status").json == {"status": "running"}
    progress = client.get(f"/project/{p1}/scan-runs/{r1}/status?progress=1")
    assert progress.json["status"] == "running" and progress.cache_control.no_store
    assert progress.json["phase"] == "Đang chuẩn bị"
    assert "dast_preflight_json" not in progress.json
    assert client.get(f"/project/{p1}/scan-runs/{r2}/status?progress=1").status_code == 404
    assert client.get(f"/project/{p2}/scan-runs/{r2}/status?progress=1").status_code in {403, 404}
    assert client.get(f"/project/{p1}/scan-runs/{r2}/status").status_code == 404
    assert client.get(f"/project/{p2}/scan-runs/{r2}/status").status_code in {403, 404}
