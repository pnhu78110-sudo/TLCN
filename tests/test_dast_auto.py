import json
import re
import subprocess
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import pytest
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker
from scanning.diff_logic import diff_latest_two_runs
from models import Base, Finding, Project, ScanRun, Team
from scanning.pipeline import ScannerError, _dast_seed_guidance, _dast_seed_url_from_inventory_path, _finding_fingerprint, _redact_dast_payload, _recoverable_zap_xml_prolog_warning, _request_observation_from_plan, _safe_dast_seed_url, _write_auto_dast_plan, _write_client_spider_plan, _zap_phase_durations, _ensure_zap_ajax_spider, run_full_scan, validate_dast_target, validate_dast_extra_origin, zap_semantic_alert_key
from dast.dast_preflight import _OPENAPI_PROBE, _PROBE
from core.db_migrations import migrate_schema
from dast.dast_coverage import compare_discovered_requests
from scanning.pipeline import _read_discovered_requests
from scanning.pipeline import run_zap_scan


def test_stopped_zap_without_report_is_not_called_complete(monkeypatch):
    from scanning.pipeline import ScanStopped, _scan_stop_check, run_zap_scan
    monkeypatch.setattr("scanning.pipeline.ensure_docker_available", lambda: None)
    monkeypatch.setattr("scanning.pipeline._run_interruptible", lambda *_args, **_kwargs:
                        (subprocess.CompletedProcess([], 1, "", ""), True))
    token = _scan_stop_check.set(lambda: False)
    try:
        with pytest.raises(ScanStopped, match="không có finding"):
            run_zap_scan("http://example.test", "baseline", target_type="auto")
    finally:
        _scan_stop_check.reset(token)


def test_dast_accepts_common_local_bind_address_for_docker_desktop():
    assert validate_dast_target("http://0.0.0.0:3000") == "http://host.docker.internal:3000"


def test_har_discovery_summarizes_methods_and_redacts_secrets(tmp_path):
    har = tmp_path / "messages.har"
    entries = [
        {"request": {"method": "POST", "url": "http://example.test/api/users/123?token=SECRET", "headers": [{"name": "Authorization", "value": "Bearer SECRET"}], "postData": {"text": "password=SECRET"}}},
        {"request": {"method": "GET", "url": "http://example.test/api/users/a%40b.test"}},
        {"request": {"method": "GET", "url": "http://outside.test/private"}},
        {"request": {"method": "POST", "url": "http://example.test/api/users/123?token=OTHER"}},
    ]
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    result = _read_discovered_requests(str(har), "http://example.test")
    assert result["total"] == 2
    assert {item["method"] for item in result["items"]} == {"GET", "POST"}
    assert all(item["url"] == "http://example.test/api/users/{value}" for item in result["items"])
    assert "SECRET" not in json.dumps(result) and "password" not in json.dumps(result)
    assert _read_discovered_requests(str(har), "http://example.test", max_bytes=1) is None


def test_har_observation_receipt_lists_only_jobs_before_har_export():
    plan = {"jobs": [
        {"type": "requestor"},
        {"type": "spider"},
        {"type": "openapi"},
        {"type": "export", "parameters": {"type": "url"}},
        {"type": "export", "parameters": {"type": "har"}},
        {"type": "activeScan"},
    ]}
    assert _request_observation_from_plan(plan) == {
        "format": "har", "captured_before": "active_scan",
        "steps": ["requestor", "spider", "openapi"],
    }
    assert _request_observation_from_plan({"jobs": [{"type": "spider"}]}) is None


def test_coverage_comparison_never_guesses_for_old_or_truncated_runs():
    old = {"requests": {"items": [{"method": "GET", "url": "http://x/a"}], "truncated": False}}
    new = {"requests": {"items": [{"method": "POST", "url": "http://x/b"}], "truncated": False}}
    comparison = compare_discovered_requests(new, old)
    assert comparison["added"] == [("POST", "http://x/b")]
    assert comparison["missing"] == [("GET", "http://x/a")]
    assert compare_discovered_requests(new, {}) is None
    assert compare_discovered_requests(new, {"requests": {"items": [], "truncated": True}}) is None


def test_coverage_template_reads_dict_items_not_dict_method():
    from jinja2 import Environment, FileSystemLoader
    env = Environment(loader=FileSystemLoader("templates"))
    env.filters["vn_time"] = lambda value: value
    env.filters["scan_duration"] = lambda value: value
    template = env.get_template("overview.html")
    assert template is not None
    snippet = env.from_string("{% for item in observed['items'] %}{{ item.method }} {{ item.url }}{% endfor %}")
    assert snippet.render(observed={"items": [{"method": "GET", "url": "http://example.test/"}]}) == "GET http://example.test/"


def test_auto_plan_keeps_passive_without_active_or_import(tmp_path):
    compile(_OPENAPI_PROBE, "<docker-openapi-probe>", "exec")
    compile(_PROBE, "<docker-preflight-probe>", "exec")
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline", openapi_document={"paths": {}})
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" in kinds and "spiderClient" not in kinds
    assert "activeScan" not in kinds and "openapi" not in kinds
    assert "passiveScan-wait" in kinds
    assert plan["env"]["contexts"][0]["excludePaths"]


def test_auto_plan_uses_only_safe_get_seed_urls(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "active",
                                 seed_urls=["http://example.test/api/health", "http://example.test/reports"])
    plan = json.loads(open(path, encoding="utf-8").read())
    requestor = next(job for job in plan["jobs"]
                     if job["type"] == "requestor" and len(job.get("requests", [])) == 2)
    assert requestor["requests"] == [
        {"url": "http://example.test/api/health", "method": "GET"},
        {"url": "http://example.test/reports", "method": "GET"},
    ]
    assert plan["jobs"].index(requestor) < next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "spider")


def test_dynamic_or_redacted_paths_are_never_reused_as_requestor_seed(tmp_path):
    target = "http://example.test"
    for suffix in ("/orders/{value}", "/products/%7Bvalue%7D", "/users/<id>"):
        assert _safe_dast_seed_url(target + suffix, (target,)) is None
    path = _write_auto_dast_plan(
        str(tmp_path), target, 1, 2, "active",
        seed_urls=[target + "/products", target + "/orders/{value}", target + "/users/%7Bvalue%7D"],
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    requestor = next(job for job in plan["jobs"]
                     if job["type"] == "requestor" and job.get("requests") == [
                         {"url": target + "/products", "method": "GET"}])
    assert requestor["requests"] == [{"url": target + "/products", "method": "GET"}]


def test_dangerous_filename_routes_are_never_reused_as_requestor_seed(tmp_path):
    target = "http://example.test"
    for suffix in ("/logout.php", "/signout.html", "/delete-user", "/reset_token"):
        assert _safe_dast_seed_url(target + suffix, (target,)) is None
    plan = json.loads(open(_write_client_spider_plan(str(tmp_path), target, 1, 2), encoding="utf-8").read())
    excluded = plan["env"]["contexts"][0]["excludePaths"][0]
    assert re.match(excluded, target + "/logout.php")


def test_inventory_seed_keeps_a_target_base_path_exactly_once():
    target = "http://host.docker.internal/Project-Taaza/"
    assert _dast_seed_url_from_inventory_path(
        target, "/Project-Taaza/about.php", (target,)
    ) == "http://host.docker.internal/Project-Taaza/about.php"
    assert _dast_seed_url_from_inventory_path(
        target, "/Project-Taaza/Project-Taaza/about.php", (target,)
    ) is None


def test_fast_guided_plan_keeps_traditional_crawler_for_mpa(tmp_path):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "active",
        seed_urls=["http://example.test/orders"], guided_fast=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" in kinds
    assert "spiderClient" not in kinds
    assert "activeScan" in kinds
    assert any(job["type"] == "requestor" and job.get("requests") == [
        {"url": "http://example.test/orders", "method": "GET"}
    ] for job in plan["jobs"])


def test_demo_preset_has_an_explicit_one_minute_active_budget_and_keeps_discovery(tmp_path):
    from scanning.pipeline import DAST_ACTIVE_PRESETS

    assert DAST_ACTIVE_PRESETS["demo"] == {
        "spider_minutes": 1, "active_minutes": 1, "ajax": False,
    }
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, DAST_ACTIVE_PRESETS["demo"]["active_minutes"], "active",
        seed_urls=["http://example.test/orders"], guided_fast=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    active = next(job for job in plan["jobs"] if job["type"] == "activeScan")
    assert active["parameters"]["maxScanDurationInMins"] == 1
    assert "spider" in kinds and "spiderClient" not in kinds


def test_fast_guided_plan_keeps_client_crawler_for_spa(tmp_path):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "active",
        client_hint=True, seed_urls=["http://example.test/orders"], guided_fast=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" not in kinds
    assert "spiderClient" in kinds
    assert "activeScan" in kinds


def test_first_scan_keeps_traditional_crawler_when_no_spa_hint(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "active")
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" in kinds and "spiderClient" not in kinds


def test_dast_seed_guidance_uses_previous_gets_and_static_routes_safely():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project); session.commit()
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast",
                       dast_target_snapshot="http://localhost:5173",
                       dast_discovery_json=json.dumps({"requests": {"items": [
                           {"method": "GET", "url": "http://host.docker.internal:5173/orders?token=secret"},
                           {"method": "POST", "url": "http://host.docker.internal:5173/orders"},
                           {"method": "GET", "url": "http://host.docker.internal:5173/logout"},
                       ]}}))
    code = ScanRun(project_id=project.id, status="completed", scan_scope="code",
                   code_coverage_json=json.dumps({"routes": {"items": [
                       {"method": "GET", "path": "/api/v1/reports", "file": "api.ts"},
                       {"method": "GET", "path": "/api/v1/users/:id", "file": "api.ts"},
                       {"method": "POST", "path": "/api/v1/orders", "file": "api.ts"},
                   ]}, "architecture": {"classification": "spa_separate_backend", "confidence": "high",
                                         "client_spider_hint": True}}))
    session.add_all([previous, code]); session.commit()
    session.add(Finding(scan_run_id=code.id, tool="semgrep", severity="high", title="test", file_path="api.ts", fingerprint="seed-route",
                        raw_output=json.dumps({"extra": {"severity": "ERROR"}})))
    session.commit()
    guidance = _dast_seed_guidance(session, project.id, "http://host.docker.internal:5173",
                                    "http://host.docker.internal:5001")
    assert guidance["urls"] == [
        "http://host.docker.internal:5001/api/v1/reports",
        "http://host.docker.internal:5173/orders",
    ]
    meta = guidance["metadata"]
    assert meta["previous_dast_run_id"] == previous.id and meta["code_run_id"] == code.id
    assert meta["from_previous_dast"] == 1 and meta["from_sast_priority_routes"] == 1
    assert meta["from_unobserved_catalogue"] == 1
    assert meta["from_observed_inventory"] == 1
    assert meta["skipped_dynamic_code_routes"] == 1
    assert meta["architecture_classification"] == "spa_separate_backend"
    assert meta["architecture_client_spider_hint"] is True
    assert meta["seed_routes"] == [
        {"method": "GET", "path": "/api/v1/reports", "origin_scope": "auto",
         "sources": ["Route Code Scan"], "sast_priority": True, "observed_by_zap": False},
        {"method": "GET", "path": "/orders", "origin_scope": "target",
         "sources": ["DAST trước"], "sast_priority": False, "observed_by_zap": True},
    ]


def test_dast_seed_guidance_uses_safe_site_tree_urls_when_har_is_unavailable():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project); session.commit()
    previous = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast",
        dast_target_snapshot="http://localhost:3000",
        dast_discovery_json=json.dumps({"urls": [
            "http://host.docker.internal:3000/",
            "http://host.docker.internal:3000/app",
            "http://host.docker.internal:3000/_next/static/app.js",
            "http://host.docker.internal:3000/logout",
        ], "requests": None}),
    )
    session.add(previous); session.commit()

    guidance = _dast_seed_guidance(session, project.id, "http://host.docker.internal:3000")

    assert guidance["urls"] == [
        "http://host.docker.internal:3000/",
        "http://host.docker.internal:3000/app",
    ]
    assert guidance["metadata"]["previous_dast_run_id"] == previous.id
    assert guidance["metadata"]["from_previous_discovered_urls"] == 2


def test_fast_preflight_reuse_requires_recent_compatible_success():
    from datetime import datetime, timezone
    from scanning.pipeline import _reusable_fast_preflight

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project); session.commit()
    previous = ScanRun(
        project_id=project.id, status="completed", scan_scope="dast",
        dast_target_snapshot="http://localhost:5173",
        finished_at=datetime.now(timezone.utc),
        dast_preflight_json=json.dumps({
            "auth_mode": "browser", "auth_verify_url": "http://host.docker.internal:5001/me",
            "auth_status": "preflight_verified", "checks": {
                "target": {"reachable": True}, "extra_origin": {"reachable": True},
                "login": {"reachable": True}, "auth_check": {"reachable": True},
            },
        }),
        dast_discovery_json=json.dumps({"origins": [
            {"origin": "http://host.docker.internal:5173"},
            {"origin": "http://host.docker.internal:5001"},
        ]}),
    )
    session.add(previous); session.commit()
    auth = {"mode": "browser", "login_url": "http://host.docker.internal:5173/login",
            "verify_url": "http://host.docker.internal:5001/me"}
    reused = _reusable_fast_preflight(session, project.id, "http://localhost:5173",
                                      None, auth, "http://host.docker.internal:5001")
    assert reused and reused[1] == previous.id
    assert _reusable_fast_preflight(session, project.id, "http://localhost:5174",
                                    None, auth, "http://host.docker.internal:5001") is None


def test_client_plan_excludes_common_sensitive_paths_without_claiming_complete_safety(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline")
    with open(path, encoding="utf-8") as handle:
        excluded = json.load(handle)["env"]["contexts"][0]["excludePaths"][0]
    for path in ("/logout", "/admin/delete/3", "/reset?code=1", "/disable"):
        assert re.match(excluded, "http://example.test" + path)
    assert not re.match(excluded, "http://example.test/products")


def test_auto_plan_imports_local_spec_and_overrides_server(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test:8000", 1, 2, "active", openapi_document={"openapi": "3.0.0", "paths": {}})
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    job = next(job for job in plan["jobs"] if job["type"] == "openapi")
    assert job["parameters"]["apiFile"] == "/zap/wrk/openapi.json"
    assert job["parameters"]["targetUrl"] == "http://example.test:8000"


def test_client_hint_enables_browser_discovery(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline", client_hint=True)
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    client = next(job for job in plan["jobs"] if job["type"] == "spiderClient")
    assert "runOnlyIfModern" not in client["parameters"]


def test_only_completed_client_spider_xml_prolog_warnings_are_recoverable():
    output = "\n".join([
        "Job spider started",
        "Job spider finished, time taken: 00:00:00",
        "Job spiderClient started",
        "[Fatal Error] :1:1: Content is not allowed in prolog.",
        "[Fatal Error] :1:1: Content is not allowed in prolog.",
        "Job spiderClient finished, time taken: 00:00:04",
        "Job report started",
        "Job report finished, time taken: 00:00:00",
    ])
    assert _recoverable_zap_xml_prolog_warning(output) == 2
    assert _recoverable_zap_xml_prolog_warning(output.replace(
        "Job spiderClient finished, time taken: 00:00:04\n", "")) == 0
    assert _recoverable_zap_xml_prolog_warning(output.replace(
        "Content is not allowed in prolog.", "Unexpected parser failure.")) == 0


def test_browser_auth_starts_with_link_only_ajax_spider(tmp_path):
    auth = {"mode": "browser", "login_url": "http://example.test/login"}
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline", auth=auth)
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    assert plan["jobs"][0]["type"] == "requestor"
    assert plan["jobs"][0]["requests"] == [{"url": "http://example.test", "method": "GET"}]
    assert plan["jobs"][1]["type"] == "spiderAjax"
    assert plan["jobs"][1]["parameters"]["elements"] == ["a"]


def test_fast_guided_browser_crawl_has_a_small_state_budget(tmp_path):
    auth = {"mode": "browser", "login_url": "http://example.test/login"}
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "active", auth=auth,
        seed_urls=["http://example.test/dashboard"], guided_fast=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    ajax = next(job for job in plan["jobs"] if job["type"] == "spiderAjax")["parameters"]
    assert ajax["maxCrawlDepth"] == 3
    assert ajax["maxCrawlStates"] == 4
    assert ajax["eventWait"] == ajax["reloadWait"] == 250


def test_two_origin_plan_uses_one_budget_and_checks_session(tmp_path):
    auth = {"mode": "browser", "login_url": "http://example.test:5173/login",
            "verify_url": "http://example.test:5001/me"}
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test:5173", 1, 4, "active",
                                 auth=auth, extra_origin="http://example.test:5001")
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    context = plan["env"]["contexts"][0]
    assert len(context["includePaths"]) == 2
    assert context["urls"] == ["http://example.test:5173"]
    scan = next(job for job in plan["jobs"] if job["type"] == "activeScan")
    assert "url" not in scan["parameters"]
    assert "user" not in scan["parameters"]
    assert scan["parameters"]["maxScanDurationInMins"] == 4
    jobs = [job["type"] for job in plan["jobs"]]
    ajax = next(job for job in plan["jobs"] if job["type"] == "spiderAjax")
    assert ajax["parameters"]["clickDefaultElems"] is False
    assert ajax["parameters"]["elements"] == ["a"]
    assert "spiderClient" not in jobs
    assert jobs.index("requestor") < jobs.index("activeScan")
    rule = next(job for job in plan["jobs"] if job["type"] == "replacer")["rules"][0]
    assert re.match(rule["url"], "http://example.test:5173/dashboard")
    assert re.match(rule["url"], "https://third-party.test/")
    assert not re.match(rule["url"], "http://example.test:5001/me")
    assert rule["matchString"] == "Authorization" and rule["replacementString"] == ""
    assert plan["env"]["parameters"]["failOnWarning"] is True


def test_zap_phase_durations_excludes_log_data():
    result = _zap_phase_durations("Job spiderClient finished, time taken: 00:00:22\n"
                                  "Job activeScan finished, time taken: 00:01:03\n"
                                  "secret: fixture-token\nJob unknown finished, time taken: 00:00:05")
    assert result == {"spiderClient": 22, "activeScan": 63}


def test_ajax_addon_check_fails_closed_without_real_addon(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setattr("scanning.pipeline.subprocess.run", lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="Client Side Integration\tclient\t1.0\n"))
    with pytest.raises(ScannerError, match="chưa có AJAX Spider"):
        _ensure_zap_ajax_spider("image")
    monkeypatch.setattr("scanning.pipeline.subprocess.run", lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="Ajax Spider\tspiderAjax\tv23.33.0\n"))
    _ensure_zap_ajax_spider("image")


@pytest.mark.parametrize("value", ["http://example.test/api", "http://example.test/?x=1",
                                  "http://user:password@example.test", "http://example.test/#fragment"])
def test_extra_origin_rejects_paths_queries_and_credentials(value):
    with pytest.raises(ScannerError):
        validate_dast_extra_origin(value)


def test_extra_origin_api_jwt_rejected_before_zap(monkeypatch):
    monkeypatch.setattr("scanning.pipeline.ensure_docker_available", lambda: None)
    with pytest.raises(ScannerError, match="Origin bổ sung"):
        run_zap_scan("http://localhost:5173", target_type="auto", extra_origin="http://localhost:5001",
                     auth={"mode": "api_jwt"})


def test_browser_scan_rejects_verify_url_outside_all_authorized_origins(monkeypatch):
    monkeypatch.setattr("scanning.pipeline.ensure_docker_available", lambda: None)
    with pytest.raises(ScannerError, match="phạm vi"):
        run_zap_scan("http://localhost:5173", target_type="auto", extra_origin="http://localhost:5001",
                     auth={"mode": "browser", "verify_url": "http://outside.test/me"})


def test_openapi_probe_rejects_external_references_and_logout():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            if self.path == "/page":
                body = b'<html><div id="root"></div><script src="/app.js"></script></html>'
                self.send_response(200); self.send_header("Content-Type", "text/html")
                self.end_headers(); self.wfile.write(body); return
            document = {"openapi": "3.0.0", "paths": {"/books": {}, "/logout": {}}}
            if self.path == "/unsafe":
                document["paths"]["/books"] = {"$ref": "http://outside.example/spec.json"}
            body = json.dumps(document).encode()
            self.send_response(200); self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(body)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        base = f"http://127.0.0.1:{server.server_port}"
        def probe(path):
            result = subprocess.run([sys.executable, "-c", _OPENAPI_PROBE], input=json.dumps([base + path]),
                                    text=True, capture_output=True, timeout=10, check=True)
            return json.loads(result.stdout)
        assert probe("/unsafe") == {}
        assert list(probe("/safe")["document"]["paths"]) == ["/books"]
        preflight = subprocess.run([sys.executable, "-c", _PROBE], input=json.dumps({"target": base + "/page"}),
                                   text=True, capture_output=True, timeout=10, check=True)
        assert json.loads(preflight.stdout)["target"]["client_spider_hint"] is True
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


def test_fingerprint_ignores_query_values_but_not_method_or_parameter():
    def item(url, method="GET", param="id"):
        return {"tool": "zap", "file_path": url, "rule_id": "123", "raw": {"instance": {"method": method, "param": param}}}
    assert _finding_fingerprint(item("https://example.test/a?id=one")) == _finding_fingerprint(item("https://example.test/a?id=two"))
    assert _finding_fingerprint(item("https://example.test/a?id=one")) != _finding_fingerprint(item("https://example.test/a?id=one", "POST"))
    assert _finding_fingerprint(item("https://example.test/a?id=one")) != _finding_fingerprint(item("https://example.test/a?id=one", param="name"))


def test_origin_configuration_alerts_are_grouped_but_route_findings_are_not():
    def item(url, title, rule="10021"):
        return {"tool": "zap", "file_path": url, "rule_id": rule, "title": title,
                "raw": {"instance": {"method": "GET", "param": ""}}}

    header = 'X-Content-Type-Options Header Missing'
    assert _finding_fingerprint(item("https://example.test/a", header)) == _finding_fingerprint(
        item("https://example.test/b", header)
    )
    assert _finding_fingerprint(item("https://example.test/a", header)) != _finding_fingerprint(
        item("https://other.test/a", header)
    )
    assert _finding_fingerprint(item("https://example.test/a", "Absence of Anti-CSRF Tokens", "10202")) != _finding_fingerprint(
        item("https://example.test/b", "Absence of Anti-CSRF Tokens", "10202")
    )


def test_semantic_zap_aggregation_requires_a_matching_safe_cause_marker():
    def item(url, title, rule, instance):
        return {"tool": "zap", "file_path": url, "rule_id": rule, "title": title,
                "raw": {"instance": instance}}

    cookie_a = item("https://example.test/a", "Cookie No HttpOnly Flag", "10010",
                    {"method": "GET", "param": "PHPSESSID", "evidence": "not used for grouping"})
    cookie_b = item("https://example.test/b", "Cookie No HttpOnly Flag", "10010",
                    {"method": "GET", "param": "PHPSESSID", "evidence": "different secret-like value"})
    different_cookie = item("https://example.test/c", "Cookie No HttpOnly Flag", "10010",
                            {"method": "GET", "param": "remember_me"})
    external_a = item("https://example.test/a", "Cross-Domain JavaScript Source File Inclusion", "10017",
                      {"method": "GET", "evidence": "https://cdn.example.test/app.js"})
    external_b = item("https://example.test/b", "Cross-Domain JavaScript Source File Inclusion", "10017",
                      {"method": "GET", "evidence": "https://cdn.example.test/other.js"})
    external_other = item("https://example.test/c", "Cross-Domain JavaScript Source File Inclusion", "10017",
                          {"method": "GET", "evidence": "https://widgets.example.test/embed.js"})
    csrf_a = item("https://example.test/a", "Absence of Anti-CSRF Tokens", "10202",
                  {"method": "POST", "param": ""})
    csrf_b = item("https://example.test/b", "Absence of Anti-CSRF Tokens", "10202",
                  {"method": "POST", "param": ""})

    assert _finding_fingerprint(cookie_a) == _finding_fingerprint(cookie_b)
    assert _finding_fingerprint(cookie_a) != _finding_fingerprint(different_cookie)
    assert _finding_fingerprint(external_a) == _finding_fingerprint(external_b)
    assert _finding_fingerprint(external_a) != _finding_fingerprint(external_other)
    assert _finding_fingerprint(csrf_a) != _finding_fingerprint(csrf_b)
    assert zap_semantic_alert_key("Cookie No HttpOnly Flag", "https://example.test/a", "10010",
                                  {"param": "unsafe value with space"}) is None


def test_redaction_keeps_json_valid_even_for_special_character_passwords():
    result = _redact_dast_payload({"evidence": 'password=quote"and\\slash'}, ('quote"and\\slash',))
    assert json.loads(json.dumps(result))["evidence"] == "password=[REDACTED]"


def test_dast_evidence_redacts_opaque_tokens_and_cookie_headers():
    raw = {"request": "GET / HTTP/1.1\r\nAuthorization: Bearer opaque-secret\r\nCookie: session=secret\r\nHost: example.test",
           "response": "Set-Cookie: session=other-secret; HttpOnly\r\nContent-Type: text/html",
           "headers": {"Authorization": "Basic abc123", "X-Api-Key": "opaque-key"},
           "body": {"accessToken": "non-jwt-secret", "refresh_token": "refresh-secret"},
           "url": "https://example.test/a?token=opaque-token&x=1",
           "body_text": '{"data":{"accessToken":"nested-secret"}}'}
    rendered = json.dumps(_redact_dast_payload(raw, ()))
    for secret in ("opaque-secret", "session=secret", "other-secret", "abc123", "opaque-key", "non-jwt-secret", "refresh-secret", "opaque-token", "nested-secret"):
        assert secret not in rendered
    assert "Host: example.test" in rendered


@pytest.mark.parametrize("target", ["http://user:secret@example.test", "http://169.254.169.254", "http://localhost:notaport"])
def test_invalid_or_metadata_target_is_rejected(target):
    with pytest.raises(ScannerError):
        validate_dast_target(target)


def test_worker_rejects_missing_authorization():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused", dast_enabled=1, dast_authorized=0, dast_target_url="http://localhost:8000")
    session.add(project); session.commit()
    with pytest.raises(ScannerError, match="quyền kiểm thử"):
        run_full_scan(session, project, scan_scope="dast")


def test_schema_migration_preserves_existing_history_without_granting_consent():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY, name TEXT)"))
        conn.execute(text("CREATE TABLE scan_runs (id INTEGER PRIMARY KEY, project_id INTEGER)"))
        conn.execute(text("INSERT INTO projects (id, name) VALUES (1, 'existing')"))
        conn.execute(text("INSERT INTO scan_runs (id, project_id) VALUES (5, 1)"))
    migrate_schema(engine)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT name, dast_authorized FROM projects WHERE id=1")).one() == ("existing", 0)
        assert conn.execute(text("SELECT project_id, dast_target_snapshot FROM scan_runs WHERE id=5")).one() == (1, None)


def test_auto_scan_stops_if_login_was_not_verified(monkeypatch):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused", dast_enabled=1,
                      dast_authorized=1, dast_target_url="http://localhost:8000", dast_target_type="auto",
                      dast_auth_enabled=1, dast_auth_username_enc="test-user", dast_auth_password_enc="test-password",
                      dast_auth_login_url="http://localhost:8000/login", dast_auth_verify_url="http://localhost:8000/me")
    session.add(project); session.commit()
    monkeypatch.setattr("scanning.pipeline.decrypt_secret", lambda value: value)
    monkeypatch.setattr("scanning.pipeline.run_dast_preflight", lambda *_args, **_kwargs: {
        "checks": {"target": {"reachable": True}, "login": {"reachable": True}}, "auth_status": "unverified",
        "auth_diagnostic": {"verified": False, "reason": "authenticated_http_status", "http_status": 401}})
    monkeypatch.setattr("scanning.pipeline.run_zap_scan", lambda *_args, **_kwargs: pytest.fail("unverified login must stop scan"))
    run = run_full_scan(session, project, scan_scope="dast")
    assert run.status == "failed"
    assert "Chưa xác minh được đăng nhập" in run.error_message
    assert json.loads(run.dast_preflight_json)["auth_diagnostic"]["http_status"] == 401
    assert "test-password" not in run.dast_preflight_json


def test_missing_dast_finding_is_not_automatically_fixed():
    from datetime import timedelta
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project); session.flush()
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active")
    session.add(previous); session.flush()
    session.add(Finding(scan_run_id=previous.id, tool="zap", severity="medium", title="example", fingerprint="one"))
    session.flush()
    latest = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active")
    session.add(latest); session.flush()
    latest.created_at = previous.created_at + timedelta(seconds=1)
    session.commit()
    assert diff_latest_two_runs(session, project.id, "dast", "active")["fixed"] == []


def test_dast_diff_does_not_compare_different_targets():
    from datetime import timedelta
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project); session.flush()
    previous = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                       dast_target_snapshot="http://localhost:8000", dast_target_type="auto")
    session.add(previous); session.flush()
    latest = ScanRun(project_id=project.id, status="completed", scan_scope="dast", scan_profile="active",
                     dast_target_snapshot="http://localhost:9000", dast_target_type="auto")
    session.add(latest); session.flush()
    latest.created_at = previous.created_at + timedelta(seconds=1)
    session.commit()
    result = diff_latest_two_runs(session, project.id, "dast", "active")
    assert result["comparison_unavailable"] is True
    assert result["comparison_status"] == "configuration_changed"
