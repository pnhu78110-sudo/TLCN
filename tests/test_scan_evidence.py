import json
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import SimpleNamespace

import pytest

from dast_preflight import _OPENAPI_PROBE
from route_inventory import collect_route_candidates, compare_routes, rank_route_guidance
from scan_inventory import build_inventory, scanner_evidence
from severity_evidence import osv_severity, severity_evidence
from pipeline import _zap_openapi_import_summary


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
