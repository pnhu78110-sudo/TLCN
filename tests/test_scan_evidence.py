import hashlib
import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from dast.dast_preflight import _OPENAPI_PROBE
from repository.route_inventory import collect_route_candidates, compare_routes, rank_route_guidance
from scanning.scan_inventory import build_inventory, scanner_evidence, initial_repository_count
from scanning.fingerprints import sast_fingerprint
from scanning.severity_evidence import (normalized_scanner_severity, osv_severity,
                                        finding_admission_evidence, severity_evidence, scanner_evidence_receipt,
                                        scanner_evidence_state)
from scanning.pipeline import (_zap_openapi_import_summary, ScannerError, _scanner_result_list,
                      run_bandit, run_osv_scanner, run_semgrep)


def test_repeated_sast_snippets_preserve_distinct_locations():
    from scanning.fingerprints import sast_occurrence_fingerprints
    def finding(line):
        return {"tool": "semgrep", "file_path": "app.py", "rule_id": "rule",
                "raw": {"start": {"line": line, "col": 1}, "end": {"line": line, "col": 5},
                        "extra": {"lines": "danger()"}}}
    first = sast_occurrence_fingerprints([finding(4), finding(9), finding(9)])
    moved = sast_occurrence_fingerprints([finding(8), finding(13)])
    assert first[0] != first[1] and first[1] == first[2]
    assert first[:2] == moved


def test_sast_fingerprint_survives_a_source_line_move():
    base = {
        "tool": "semgrep", "file_path": "website/views.py", "rule_id": "python.sql-injection",
        "title": "Potential SQL injection",
        "raw": {"extra": {"lines": "cursor.execute(query)"}},
    }
    moved = {**base, "line_number": 81}
    original = {**base, "line_number": 18}
    assert sast_fingerprint(original) == sast_fingerprint(moved)


@pytest.mark.parametrize("score,expected", [(None, "unknown"), (0, "unknown"), (3.9, "low"),
                                            (4, "medium"), (7, "high"), (9, "critical"), (11, "unknown")])
def test_osv_score_is_not_invented(score, expected):
    package = {"groups": [{"max_severity": score, "ids": ["CVE-test"]}]}
    assert osv_severity(package) == expected
    result = severity_evidence(SimpleNamespace(tool="osv-scanner", raw_output=json.dumps(package)))
    assert "CVE-test" in result["reason"] if expected != "unknown" else result["reason"]


def test_osv_vectors_are_attributed_only_to_ids_in_max_score_group():
    package = {"groups": [{"max_severity": 9.1, "ids": ["GHSA-a"]}, {"max_severity": 4.0, "ids": ["GHSA-b"]}],
               "vulnerabilities": [{"id": "GHSA-a", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:N"}]},
                                   {"id": "GHSA-b", "severity": [{"type": "CVSS_V3", "score": "CVSS:3.1/AV:L"}]}]}
    grade = severity_evidence(SimpleNamespace(tool="osv-scanner", raw_output=json.dumps(package)))
    assert len(grade["vectors"]) == 1 and "GHSA-a" in grade["vectors"][0]
    assert "GHSA-b" not in grade["vectors"][0]


@pytest.mark.parametrize(("tool", "raw", "expected_source", "expected_result"), [
    ("bandit", {"issue_severity": "HIGH"}, "issue_severity = HIGH", "HIGH → High"),
    ("semgrep", {"extra": {"severity": "ERROR"}}, "extra.severity = ERROR", "ERROR → High"),
    ("zap", {"alert": {"riskcode": "2"}}, "alert.riskcode = 2", "2 → Medium"),
    ("osv-scanner", {"groups": [{"max_severity": 9.8, "ids": ["GHSA-demo"]}]},
     "groups[].max_severity", "max(9.8) = 9.8 → Critical"),
])
def test_each_tool_exposes_the_raw_value_and_mapping_used_for_display_severity(
        tool, raw, expected_source, expected_result):
    grade = severity_evidence(SimpleNamespace(tool=tool, raw_output=json.dumps(raw)))
    assert expected_source in grade["calculation"]["source"]
    assert expected_result in grade["calculation"]["result"]


def test_semgrep_critical_is_preserved_from_raw_scanner_output(tmp_path, monkeypatch):
    source = tmp_path / "app.py"
    source.write_text("print('test')", encoding="utf-8")
    raw = {"results": [{"path": str(source), "check_id": "demo.rule", "start": {"line": 1},
                         "extra": {"severity": "CRITICAL", "message": "demo"}}]}
    monkeypatch.setattr("scanning.pipeline._run_json_command", lambda *_args, **_kwargs: raw)
    findings = run_semgrep(str(tmp_path))
    assert findings[0]["severity"] == "critical"
    persisted = SimpleNamespace(tool="semgrep", severity="critical", raw_output=json.dumps(findings[0]["raw"]))
    assert scanner_evidence_state(persisted)["severity_consistent"]


def test_bandit_skips_non_python_repository_without_running_the_binary(tmp_path, monkeypatch):
    (tmp_path / "index.php").write_text("<?php echo 'hello';", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline._run_json_command", lambda *_args, **_kwargs: pytest.fail("Bandit must not run"))
    findings = run_bandit(str(tmp_path), [str(tmp_path)], [])
    assert findings == []
    assert findings.not_applicable is True
    assert "Python" in findings.note


def test_semgrep_uses_explicit_ruleset_when_metrics_are_off(tmp_path, monkeypatch):
    (tmp_path / "app.py").write_text("pass\n", encoding="utf-8")
    commands = []
    monkeypatch.setenv("SEMGREP_SEND_METRICS", "off")
    monkeypatch.setattr("scanning.pipeline._run_json_command",
                        lambda cmd, *_: commands.append(cmd) or {"results": []})
    assert run_semgrep(str(tmp_path)) == []
    assert "--config=p/default" in commands[0]
    assert "--metrics=off" in commands[0]


def test_semgrep_skips_repository_without_recognised_source_without_running_the_binary(tmp_path, monkeypatch):
    (tmp_path / "README.md").write_text("documentation only", encoding="utf-8")
    monkeypatch.setattr("scanning.pipeline._run_json_command", lambda *_args, **_kwargs: pytest.fail("Semgrep must not run"))
    findings = run_semgrep(str(tmp_path), [str(tmp_path)], [])
    assert findings == []
    assert findings.not_applicable is True
    assert "Semgrep" in findings.note


def test_osv_runs_from_clone_and_marks_missing_dependency_source_not_applicable(tmp_path, monkeypatch):
    seen = {}

    def no_package_source(command, tool_name, timeout, *, cwd=None):
        seen.update({"command": command, "tool_name": tool_name, "timeout": timeout, "cwd": cwd})
        raise ScannerError("OSV-Scanner không tạo dữ liệu JSON (exit code 128): No package sources found")

    monkeypatch.setattr("scanning.pipeline._run_json_command", no_package_source)
    findings = run_osv_scanner(str(tmp_path))
    assert findings == []
    assert findings.not_applicable is True
    assert seen["command"] == ["osv-scanner", "--format", "json", "--all-packages", "-r", "."]
    assert seen["cwd"] == str(tmp_path)
    assert "manifest" in findings.note


def test_osv_all_packages_records_checked_source_without_inventing_findings(tmp_path, monkeypatch):
    lockfile = tmp_path / 'requirements.txt'
    lockfile.write_text('safe-package==1.0', encoding='utf-8')
    data = {'results': [{'source': {'path': str(lockfile)}, 'packages': [
        {'package': {'name': 'safe-package', 'version': '1.0', 'ecosystem': 'PyPI'}}]}]}
    monkeypatch.setattr('scanning.pipeline._run_json_command', lambda *_args, **_kwargs: data)
    findings = run_osv_scanner(str(tmp_path))
    assert findings == []
    assert findings.evidence['checked_sources'] == ['requirements.txt']
    assert findings.evidence['scanned'] == []
    inventory = build_inventory(str(tmp_path), {'osv-scanner': findings.evidence}, [str(tmp_path)], [])
    assert inventory['tool_summaries']['osv-scanner']['checked_sources'] == ['requirements.txt']
    assert inventory['files'][0]['status']['osv-scanner'] == 'chưa xác định'


def test_osv_old_version_keeps_scan_but_does_not_claim_clean_source_coverage(tmp_path, monkeypatch):
    lockfile = tmp_path / 'requirements.txt'
    lockfile.write_text('demo==1.0', encoding='utf-8')
    calls = []
    def command(args, *_args, **_kwargs):
        calls.append(args)
        if '--all-packages' in args:
            raise ScannerError('unknown flag: --all-packages')
        return {'results': [{'source': {'path': str(lockfile)}, 'packages': [{
            'package': {'name': 'demo', 'version': '1.0'},
            'groups': [{'max_severity': 8.0, 'ids': ['CVE-demo']}]}]}]}
    monkeypatch.setattr('scanning.pipeline._run_json_command', command)
    findings = run_osv_scanner(str(tmp_path))
    assert len(calls) == 2 and len(findings) == 1
    assert findings.evidence['checked_sources'] == []


def test_osv_relative_source_path_is_resolved_against_checkout(tmp_path, monkeypatch):
    (tmp_path / 'requirements.txt').write_text('demo==1.0\n', encoding='utf-8')
    data = {'results': [{'source': {'path': 'requirements.txt'}, 'packages': [{
        'package': {'name': 'demo', 'version': '1.0', 'ecosystem': 'PyPI'},
        'groups': [{'max_severity': 8.0, 'ids': ['CVE-demo']}]}]}]}
    monkeypatch.setattr('scanning.pipeline._run_json_command', lambda *_args, **_kwargs: data)
    findings = run_osv_scanner(str(tmp_path))
    assert findings[0]['file_path'] == 'requirements.txt'
    assert findings[0]['line_number'] == 1
    assert findings.evidence['checked_sources'] == ['requirements.txt']


def test_incremental_osv_keeps_only_dependency_sources_in_confirmed_scope(tmp_path, monkeypatch):
    """A changed-file report must not inherit an unrelated lockfile CVE."""
    changed = tmp_path / "app.py"
    lockfile = tmp_path / "requirements.txt"
    changed.write_text("print('changed')", encoding="utf-8")
    lockfile.write_text("demo==1.0", encoding="utf-8")
    raw = {"results": [{
        "source": {"path": str(lockfile)},
        "packages": [{
            "package": {"name": "demo", "version": "1.0"},
            "groups": [{"max_severity": 9.1, "ids": ["CVE-demo"]}],
            "vulnerabilities": [{"id": "CVE-demo"}],
        }],
    }]}
    monkeypatch.setattr("scanning.pipeline._run_json_command", lambda *_args, **_kwargs: raw)

    unrelated = run_osv_scanner(str(tmp_path), [str(changed)])
    assert unrelated == []
    assert unrelated.not_applicable is False

    scoped = run_osv_scanner(str(tmp_path), [str(lockfile)])
    assert len(scoped) == 1
    assert scoped[0]["file_path"] == "requirements.txt"


@pytest.mark.parametrize("source,expected", [
    ("CRITICAL", "critical"), ("HIGH", "high"), ("ERROR", "high"),
    ("MEDIUM", "medium"), ("WARNING", "medium"), ("LOW", "low"), ("INFO", "low"),
])
def test_semgrep_current_and_legacy_severity_labels_are_normalized(source, expected):
    assert normalized_scanner_severity("semgrep", {"extra": {"severity": source}}) == expected


def test_missing_or_mismatched_raw_output_is_not_evidence_backed():
    missing = SimpleNamespace(tool="semgrep", severity="high", raw_output=None)
    mismatch = SimpleNamespace(tool="semgrep", severity="medium",
                               raw_output=json.dumps({"extra": {"severity": "ERROR"}}))
    assert not scanner_evidence_state(missing)["source_present"]
    assert not scanner_evidence_state(mismatch)["severity_consistent"]


def test_evidence_digest_detects_a_raw_record_changed_after_persistence():
    original = json.dumps({"extra": {"severity": "ERROR"}})
    finding = SimpleNamespace(
        tool="semgrep", severity="high", raw_output=original,
        evidence_sha256="0" * 64, rule_id="demo.rule",
    )
    state = scanner_evidence_state(finding)
    assert state["digest_status"] == "mismatch"
    assert not state["severity_consistent"]


def test_evidence_receipt_redacts_raw_payload_but_keeps_verifiable_metadata():
    raw = json.dumps({
        "alert": {"riskcode": "2", "pluginId": "40012", "confidence": "Medium",
                  "evidence": "secret=must-not-be-shown", "uri": "https://example.test/?token=no"},
    })
    finding = SimpleNamespace(
        tool="zap", severity="medium", raw_output=raw, evidence_sha256=None,
        rule_id="40012", title="Demo",
    )
    receipt = scanner_evidence_receipt(finding)
    serialized = json.dumps(receipt)
    assert receipt["recomputed_severity"] == "medium"
    assert receipt["source_fields"]["riskcode"] == "2"
    assert receipt["raw_output_sha256"]
    assert "must-not-be-shown" not in serialized
    assert "token=no" not in serialized


def test_finding_admission_evidence_shows_the_four_recorded_checks():
    run = SimpleNamespace(
        scan_scope="code", scan_mode="full", repository_generation=7,
        display_number=3,
    )
    raw = json.dumps({"check_id": "demo.rule", "extra": {"severity": "ERROR"}})
    finding = SimpleNamespace(
        tool="semgrep", severity="high", raw_output=raw,
        evidence_sha256=hashlib.sha256(raw.encode("utf-8")).hexdigest(),
        rule_id="demo.rule", fingerprint="a" * 64, scan_run=run,
    )

    admission = finding_admission_evidence(
        finding, current_repository_generation=7, current_dast_target=None,
    )

    assert admission["accepted"]
    assert all(admission[key]["passed"] for key in ("raw", "identity", "scope", "severity"))
    assert "Full Code Scan #3" in admission["scope"]["text"]
    assert admission["raw"]["storage"] == "JSON output từ semgrep → finding #? · raw_output"
    assert admission["raw"]["source_fields"] == [
        ("check_id", "demo.rule"), ("extra.severity", "ERROR"),
    ]


def test_malformed_results_json_is_rejected_not_rendered_as_partial_findings():
    with pytest.raises(ScannerError, match="danh sách results"):
        _scanner_result_list({"results": {"not": "a-list"}}, "Semgrep")


def test_file_inventory_uses_only_reported_evidence(tmp_path):
    (tmp_path / "main.py").write_text("print('hello')", encoding="utf-8")
    (tmp_path / "other.py").write_text("pass", encoding="utf-8")
    bandit = scanner_evidence("bandit", {"metrics": {"main.py": {}, "_totals": {}}, "errors": []}, str(tmp_path))
    semgrep = scanner_evidence("semgrep", {"paths": {"scanned": [], "skipped": [{"path": "other.py", "reason": "excluded"}]}}, str(tmp_path))
    osv = scanner_evidence("osv-scanner", {"results": []}, str(tmp_path))
    inventory = build_inventory(str(tmp_path), {"bandit": bandit, "semgrep": semgrep, "osv-scanner": osv}, [str(tmp_path)], [])
    by_path = {item["path"]: item["status"] for item in inventory["files"]}
    assert "ghi nhận" in by_path["main.py"]["bandit"]
    assert "chưa xác định" in by_path["other.py"]["bandit"]
    assert "excluded" in by_path["other.py"]["semgrep"]
    assert "chưa xác định" in by_path["main.py"]["osv-scanner"]


def test_file_inventory_keeps_non_applicable_tool_out_of_unscanned_queue(tmp_path):
    (tmp_path / "index.php").write_text("<?php", encoding="utf-8")
    evidence = {"scanned": [], "errors": [], "skipped": {}, "error_details": {},
                "not_applicable": True, "reason": "Bandit chỉ phân tích mã Python."}
    inventory = build_inventory(str(tmp_path), {"bandit": evidence}, [str(tmp_path)], [])
    item = inventory["files"][0]
    assert item["status"]["bandit"].startswith("không áp dụng:")
    assert inventory["tool_summaries"]["bandit"] == {
        "not_applicable": True, "reason": "Bandit chỉ phân tích mã Python.",
    }


def test_file_inventory_retains_tool_errors_with_bounded_redacted_details(tmp_path):
    (tmp_path / "broken.py").write_text("invalid syntax", encoding="utf-8")
    bandit = scanner_evidence("bandit", {"errors": [
        {"filename": "broken.py", "reason": "syntax error at line 2"},
        {"filename": "broken.py", "reason": "syntax error at line 2"},
        {"filename": "broken.py", "reason": 'password="my-secret"'},
        {"filename": "../outside.py", "reason": "not in repository"},
    ]}, str(tmp_path))
    semgrep = scanner_evidence("semgrep", {"paths": {"scanned": ["broken.py"]}, "errors": [
        {"location": {"path": "broken.py"}, "message": "parse error near line 3"},
        {"path": "broken.py", "short_msg": "x" * 600},
        {"path": "broken.py", "message": "third error"},
        {"path": "broken.py", "message": "fourth error"},
    ]}, str(tmp_path))
    inventory = build_inventory(str(tmp_path), {"bandit": bandit, "semgrep": semgrep}, [str(tmp_path)], [])
    item = inventory["files"][0]
    assert item["status"]["bandit"] == item["status"]["semgrep"] == "lỗi phân tích/đọc"
    assert item["error_details"]["bandit"][0] == "syntax error at line 2"
    assert "my-secret" not in json.dumps(item)
    assert item["error_details"]["semgrep"][0] == "parse error near line 3"
    assert len(item["error_details"]["semgrep"]) == 3
    assert len(item["error_details"]["semgrep"][1]) == 501
    assert "../outside.py" not in bandit["error_details"]


def test_file_inventory_does_not_invent_missing_error_details(tmp_path):
    (tmp_path / "broken.py").write_text("broken", encoding="utf-8")
    evidence = scanner_evidence("bandit", {"errors": [{"filename": "broken.py"}]}, str(tmp_path))
    item = build_inventory(str(tmp_path), {"bandit": evidence}, [str(tmp_path)], [])["files"][0]
    assert item["status"]["bandit"] == "lỗi phân tích/đọc"
    assert "bandit" not in item["error_details"]


def test_sast_scope_summary_separates_default_dirs_from_remaining_files(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("pass", encoding="utf-8")
    (tmp_path / "src" / "node_modules").mkdir()
    (tmp_path / "src" / "node_modules" / "dependency.py").write_text("pass", encoding="utf-8")
    (tmp_path / "dist").mkdir()
    (tmp_path / "dist" / "package-lock.json").write_text("{}", encoding="utf-8")
    (tmp_path / "elsewhere.py").write_text("pass", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("git metadata", encoding="utf-8")
    osv = scanner_evidence("osv-scanner", {"results": [{"source": {"path": "dist/package-lock.json"},
                           "packages": [{"groups": [{"ids": ["CVE-test"]}]}]}]}, str(tmp_path))
    result = build_inventory(str(tmp_path), {"osv-scanner": osv}, [str(tmp_path / "src")], ["node_modules", "dist", ".git", "*.py"])
    summary = result["sast_scope_summary"]
    assert result["total"] == 4
    assert (summary["eligible"], summary["default_excluded"], summary["outside_scope"]) == (1, 2, 1)
    assert not summary["walk_incomplete"]
    by_path = {item["path"]: item for item in result["files"]}
    assert by_path["src/app.py"]["sast_scope_group"] == "eligible"  # Custom globs are not guessed.
    assert by_path["src/node_modules/dependency.py"]["sast_excluded_dir"] == "node_modules"
    assert by_path["elsewhere.py"]["sast_scope_group"] == "outside_scope"
    assert by_path["dist/package-lock.json"]["status"]["osv-scanner"] == "nguồn có finding được OSV ghi nhận"


def test_sast_scope_summary_reports_inventory_limits(tmp_path):
    for name in ["a.py", "b.py", "c.py"]:
        (tmp_path / name).write_text("pass", encoding="utf-8")
    limited_list = build_inventory(str(tmp_path), {}, [str(tmp_path)], [], limit=1)
    assert limited_list["total"] == 3 and len(limited_list["files"]) == 1
    assert limited_list["truncated"] and not limited_list["sast_scope_summary"]["walk_incomplete"]
    limited_walk = build_inventory(str(tmp_path), {}, [str(tmp_path)], [], max_files=2)
    assert limited_walk["total"] == 2 and limited_walk["sast_scope_summary"]["walk_incomplete"]


def test_initial_file_count_includes_files_before_sast_exclusions(tmp_path):
    (tmp_path / "src").mkdir()
    (tmp_path / "src" / "app.py").write_text("pass", encoding="utf-8")
    (tmp_path / "node_modules").mkdir()
    (tmp_path / "node_modules" / "dependency.js").write_text("", encoding="utf-8")
    (tmp_path / ".git").mkdir()
    (tmp_path / ".git" / "config").write_text("metadata", encoding="utf-8")
    initial = initial_repository_count(str(tmp_path))
    assert initial == {"total": 2, "incomplete": False, "walk_error_count": 0}
    (tmp_path / "created_during_scan.py").write_text("pass", encoding="utf-8")
    after = build_inventory(str(tmp_path), {}, [str(tmp_path / "src")], ["node_modules"])
    assert initial["total"] == 2 and after["total"] == 3
    assert initial_repository_count(str(tmp_path), max_files=1)["incomplete"]


def test_initial_count_flags_unreadable_directory(tmp_path, monkeypatch):
    def failed_walk(_root, followlinks, onerror):
        onerror(PermissionError("unreadable"))
        return iter([])
    monkeypatch.setattr("scanning.scan_inventory.os.walk", failed_walk)
    assert initial_repository_count(str(tmp_path)) == {"total": 0, "incomplete": True, "walk_error_count": 1}


def test_route_candidates_and_observation_are_not_scan_proof(tmp_path):
    (tmp_path / "bootstrap.ts").write_text("app.setGlobalPrefix('api/v1')", encoding="utf-8")
    (tmp_path / "sample.ts").write_text("@Controller('books')\nclass Books {\n@Get() list() {}\n@Post('new') create() {}\n}", encoding="utf-8")
    (tmp_path / "routes.js").write_text("router.get('/inventory', handler)", encoding="utf-8")
    (tmp_path / "app.py").write_text("@app.route('/items', methods=['GET', 'POST'])\ndef items(): pass", encoding="utf-8")
    catalog = collect_route_candidates(str(tmp_path))
    assert {('GET', '/api/v1/books'), ('POST', '/api/v1/books/new'), ('GET', '/inventory'), ('POST', '/items')} <= {(x['method'], x['path']) for x in catalog['items']}
    comparison = compare_routes(catalog, {"requests": {"items": [{"method": "GET", "url": "http://localhost/api/v1/books"}], "truncated": False}})
    assert next(x for x in comparison if x['path'] == '/api/v1/books')['comparison'] == 'có request cùng method/path'
    assert compare_routes(catalog, {"requests": {"items": [], "truncated": True}}) is None


def test_django_routes_do_not_guess_method_or_parent_prefix(tmp_path):
    (tmp_path / "urls.py").write_text(
        "urlpatterns = [path('books/', views.books), path('api/', include('api.urls')), "
        "re_path(r'^legacy/', views.legacy), path('books/<int:pk>/', views.book)]\n",
        encoding="utf-8")
    catalog = collect_route_candidates(str(tmp_path))
    assert {(x["method"], x["path"]) for x in catalog["items"]} == {
        ("UNKNOWN", "/books"), ("UNKNOWN", "/books/<int:pk>")}
    comparisons = compare_routes(catalog, {"requests": {"items": [{"method": "GET", "url": "http://localhost/books"}], "truncated": False}})
    assert all(x["comparison"] == "chưa thể đối chiếu" for x in comparisons)


def test_missing_express_router_path_is_not_definitively_missing(tmp_path):
    (tmp_path / "routes.js").write_text("router.get('/items', handler)", encoding="utf-8")
    catalog = collect_route_candidates(str(tmp_path))
    comparison = compare_routes(catalog, {"requests": {"items": [], "truncated": False}})
    assert comparison[0]["comparison"] == "chưa thể đối chiếu (prefix chưa xác định)"


def test_sast_guidance_prioritizes_review_without_asserting_correlation():
    routes = [
        {"file": "one.py", "comparison": "có request cùng method/path"},
        {"file": "two.py", "comparison": "chưa thấy request cùng method/path"},
        {"file": "three.py", "comparison": "chưa thể đối chiếu"},
    ]
    result = rank_route_guidance(routes, ["two.py", "three.py"])
    assert result[0]["file"] == "two.py" and result[0]["review_priority"]
    assert not next(x for x in result if x["file"] == "three.py")["review_priority"]


def test_openapi_import_summary_uses_only_specific_job_messages():
    result = _zap_openapi_import_summary("Job openapi added 12 URLs\nJob openapi finished, time taken: 00:00:03\n")
    assert result == {"job_finished": True, "reported_url_count": 12}
    assert _zap_openapi_import_summary("unrelated 12 URLs") == {"job_finished": False, "reported_url_count": None}


@pytest.mark.parametrize("version,field,accepted", [("2.0", "swagger", True), ("3.0.3", "openapi", True),
                                                   ("3.1.0", "openapi", True), ("3.2.0", "openapi", False)])
def test_openapi_probe_versions(version, field, accepted):
    document = {field: version, "paths": {"/items": {"get": {}}}}
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            body = json.dumps(document).encode()
            self.send_response(200)
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        result = subprocess.run([sys.executable, "-c", _OPENAPI_PROBE], input=json.dumps([f"http://127.0.0.1:{server.server_port}/openapi.json"]), text=True, capture_output=True, timeout=10, check=True)
        data = json.loads(result.stdout)
        assert ("document" in data) is accepted
        assert data["version"] == version
        if not accepted: assert data["status"] == "unsupported_version"
    finally:
        server.shutdown()
        server.server_close()
        worker.join()


@pytest.mark.parametrize("paths,accepted,remaining", [
    ({"/items": {"get": {}}, "/logout": {"get": {}}}, True, ["/items"]),
    ({"/items": {"get": {"$ref": "http://outside.example/spec.json"}}}, False, []),
    ({"/../private": {"get": {}}}, False, []),
])
def test_openapi_probe_restricts_unsafe_documents(paths, accepted, remaining):
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            self.send_response(200)
            self.end_headers()
            self.wfile.write(json.dumps({"openapi": "3.0.3", "paths": paths}).encode())
        def log_message(self, *_): pass
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        result = subprocess.run([sys.executable, "-c", _OPENAPI_PROBE], input=json.dumps([f"http://127.0.0.1:{server.server_port}/spec"]), text=True, capture_output=True, timeout=10, check=True)
        data = json.loads(result.stdout)
        assert ("document" in data) is accepted
        if accepted:
            assert list(data["document"]["paths"]) == remaining
    finally:
        server.shutdown()
        server.server_close()
        worker.join()
def test_inventory_keeps_more_than_three_thousand_files_by_default(tmp_path):
    for index in range(3001):
        (tmp_path / f"file-{index:04d}.txt").touch()
    inventory = build_inventory(str(tmp_path), {}, [str(tmp_path)], [])
    assert inventory["total"] == len(inventory["files"]) == 3001
    assert not inventory["truncated"]



def test_numbered_bandit_snippets_keep_identity_when_moved():
    from scanning.fingerprints import sast_occurrence_fingerprints

    def finding(line, snippet="assert permitted"):
        return {
            "tool": "bandit", "file_path": "checks.py", "rule_id": "B101", "line_number": line,
            "raw": {"line_number": line, "code": f"{line} {snippet}"},
        }

    initial = sast_occurrence_fingerprints([finding(2), finding(5), finding(5)])
    shifted = sast_occurrence_fingerprints([finding(12), finding(15)])
    assert initial[:2] == shifted
    assert initial[0] != initial[1] == initial[2]
    assert sast_fingerprint(finding(2, "assert ready")) != initial[0]


def test_osv_uses_lockfile_alongside_changed_manifest_only(tmp_path, monkeypatch):
    manifest = tmp_path / "package.json"
    manifest.touch()
    lockfile = tmp_path / "package-lock.json"
    lockfile.touch()
    nested = tmp_path / "nested"
    nested.mkdir()
    other = nested / "package-lock.json"
    other.touch()

    def result(path):
        return {"source": {"path": str(path)}, "packages": [{
            "package": {"name": "demo", "version": "1.0"},
            "groups": [{"max_severity": 9.1, "ids": ["CVE-demo"]}],
            "vulnerabilities": [{"id": "CVE-demo"}],
        }]}

    monkeypatch.setattr("scanning.pipeline._run_json_command",
                        lambda *_args, **_kwargs: {"results": [result(lockfile), result(other)]})
    findings = run_osv_scanner(str(tmp_path), [str(manifest)])
    assert [item["file_path"] for item in findings] == ["package-lock.json"]
