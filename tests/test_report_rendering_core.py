"""Regression checks for generating reports from saved evidence."""

from types import SimpleNamespace


def test_report_does_not_invent_zero_active_requests_without_receipt():
    from services.reporting import ReportService
    entry = {"run": SimpleNamespace(scan_profile="active"), "discovery": {},
             "progress": {"rows": [], "receipt_confirmed": False, "incomplete": True}}
    lines = ReportService.progress_lines(entry)
    assert "lượt này: chưa xác định" in lines[1]


def test_report_marks_baseline_404_as_deep_only():
    from services.reporting import ReportService
    entry = {"run": SimpleNamespace(scan_profile="baseline"), "discovery": {}, "progress": {"rows": [{
        "url": "http://example.test/missing", "active_eligible": False, "active_deep_only": True,
        "active_seed_reason": "GET gần nhất trả HTTP 404; có thể thử ở Chuyên sâu.",
        "get_http_statuses": [404], "passive_run_id": None,
    }]}}
    assert "Chỉ dùng ở chế độ Chuyên sâu" in ReportService.progress_rows(entry)[0][3]
    assert "chỉ chế độ Chuyên sâu: 1" in ReportService.progress_lines(entry)[1]


def test_report_excludes_comparison_only_rows_from_baseline_inventory():
    from services.reporting import ReportService
    entry = {"run": SimpleNamespace(scan_profile="baseline"), "discovery": {}, "progress": {"rows": [
        {"url": "http://example.test/current", "active_eligible": True, "passive_run_id": None,
         "active_seed_reason": "Có thể dùng"},
        {"url": "http://example.test/old", "comparison_only": True, "active_eligible": False,
         "passive_run_id": None, "active_seed_reason": "Chưa có dữ liệu ở lượt này"},
    ]}}
    assert "URL trong danh sách đến lượt này: 1" in ReportService.progress_lines(entry)[1]
    assert [row[1] for row in ReportService.progress_rows(entry)] == ["http://example.test/current"]


def test_word_report_preserves_table_rows_and_escaped_pipes(monkeypatch):
    from io import BytesIO
    from docx import Document
    from services.reporting import ReportService
    from services import report_rendering
    service = object.__new__(ReportService)

    def layout(*_args):
        yield "title", "Báo cáo"
        yield "table", (("Rule", "Vị trí"), [["rule|one", "file.py:1"], ["rule-two", "file.py:2"]], (50, 50))

    monkeypatch.setattr(report_rendering, "_layout", layout)
    assert r"rule\|one" in service.markdown(None, {})
    document = Document(BytesIO(service.docx(None, {})))
    assert len(document.tables) == 1
    assert [[cell.text for cell in row.cells] for row in document.tables[0].rows] == [
        ["Rule", "Vị trí"], ["rule|one", "file.py:1"], ["rule-two", "file.py:2"]]


def test_terminal_result_boundaries_and_all_export_formats():
    import json
    from datetime import datetime, timedelta, timezone
    from io import BytesIO
    from zipfile import ZipFile

    from docx import Document
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session

    from app import build_project_report_data, project_report_docx, project_report_markdown, project_report_pdf
    from models import Base, Finding, Project, ScanRun, ScanToolRun, Team
    from services.ai_policy import finding_snapshot_hash, minimal_finding_evidence

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    start = datetime.now(timezone.utc)
    target = "https://example.test/"
    with Session(engine) as session:
        project = Project(name="Exporter", team=Team(name="Report test"), repo_url="unused", dast_target_url=target)
        run = ScanRun(scan_scope="dast", scan_profile="active", status="partial", dast_target_snapshot=target,
                      started_at=start, finished_at=start + timedelta(seconds=33), dast_scan_preset="advanced")
        session.add(project)
        session.flush()
        run.project_id = project.id
        session.add(run)
        session.flush()
        session.add(ScanToolRun(scan_run_id=run.id, tool="zap", status="stopped"))
        item = Finding(scan_run_id=run.id, title="Header | sample", severity="low", status="new",
                       tool="zap", file_path=target + "test?x=hidden-query-value", rule_id="10021",
                       raw_output=json.dumps({"alert": {"pluginid": "10021", "riskcode": "1",
                           "solution": "Thêm tiêu đề phù hợp. Bearer hidden-test-value"},
                           "instance": {"method": "GET", "uri": target, "evidence": "omit-private"}}),
                       fingerprint="example")
        session.add(item)
        session.flush()
        digests = set()
        for state, label in (("partial", "Hoàn tất một phần"), ("stopped", "Đã dừng"),
                             ("cancelled", "Đã hủy"), ("failed", "Thất bại"), ("completed", "Hoàn tất")):
            run.status = state
            session.flush()
            digests.add(finding_snapshot_hash(item))
            data = build_project_report_data(session, project.id, "all", run.id)
            text = project_report_markdown(project, data)
            assert label in text and "33,00 giây" in text and "8 phút (cũ)" in text
            assert text.count("\n## ") == 7
            assert not any(s in text for s in ("hidden-query-value", "hidden-test-value", "omit-private"))
            if state in {"cancelled", "failed"}:
                assert "Header" not in text and not data["result_available"]
                assert data["recent_run_counts"].get(run.id) is None
                continue
            assert data["total_findings"] == data["open_finding_count"] == 1
            assert r"Header \| sample" in text and "Thêm tiêu đề phù hợp." in text
            ai = minimal_finding_evidence(item)["sources"][0]["content"]
            assert ("Kết quả một phần" in ai) == (state in {"partial", "stopped"})
            if state == "partial":
                assert "không đủ căn cứ xác minh" in text
                docx = project_report_docx(project, data)
                document = Document(BytesIO(docx))
                with ZipFile(BytesIO(docx)) as archive:
                    assert b" PAGE " in archive.read("word/footer1.xml")
                    assert b"hidden-" not in archive.read("word/document.xml")
                assert document.styles["Normal"].font.name == "Times New Roman"
                section = document.sections[0]
                for table in document.tables:
                    assert sum(c.width for c in table.columns) <= section.page_width - section.left_margin - section.right_margin
                assert project_report_pdf(project, data).startswith(b"%PDF")
        assert len(digests) == 5


def test_ambiguous_partial_without_receipts_is_not_a_zero_result():
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from app import build_project_report_data, project_report_markdown
    from models import Base, Project, ScanRun, Team

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as session:
        project = Project(team=Team(name="Preview"), name="Empty", repo_url="unused")
        session.add(project)
        session.flush()
        run = ScanRun(project_id=project.id, scan_scope="code", status="partial", scan_mode="full")
        session.add(run)
        session.flush()
        for selected in (None, run.id):
            data = build_project_report_data(session, project.id, "all", selected)
            text = project_report_markdown(project, data)
            assert "Chưa có kết quả đủ bằng chứng" in text
            assert "Kết quả quét: 0" not in text and "Kết quả quét: **0**" not in text
            assert not data["result_available"] and data["limited_runs"] == [run]


def test_repeated_display_paths_keep_multiplicity_and_scope():
    from services.report_rendering import _grouped_paths
    rows = [
        ("GET", "https://a.example/test?secret=value", "lượt 1"),
        ("GET", "https://a.example/test?secret=other", "lượt 1"),
        ("GET", "https://b.example/test", "lượt 1"),
        ("POST", "https://a.example/test", "lượt 1"),
        ("GET", "https://a.example/test", "lượt 2"),
    ]
    result = list(_grouped_paths(rows, 1))
    assert len(result) == 4 and result[0][1] == "/test (2 dòng)"
    assert [value for _, value in result[1:]] == ["/test"] * 3
    assert "secret" not in str(result)
