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
from dast.dast_config import matches_current_dast_target
from core.db_migrations import migrate_schema
from dast.dast_coverage import compare_discovered_requests
from scanning.pipeline import _read_discovered_requests
from scanning.pipeline import run_zap_scan
from repository.route_inventory import collect_route_candidates


@pytest.mark.parametrize(("saved", "current", "expected"), [
    ("http://localhost:3000/", "http://localhost:3000", True),
    ("https://example.test:443/app", "https://EXAMPLE.test/app", True),
    ("https://example.test/app/", "https://example.test/app", False),
    ("http://localhost:3000/app", "http://localhost:3000/other", False),
    ("http://localhost:3000/app?mode=a", "http://localhost:3000/app?mode=b", False),
    ("http://localhost:3000", "https://localhost:3000", False),
    ("http://localhost:3000", "http://127.0.0.1:3000", False),
])
def test_dast_target_comparison_normalizes_only_url_format(saved, current, expected):
    assert matches_current_dast_target(
        type("Run", (), {"dast_target_snapshot": saved})(), current,
    ) is expected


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
    from dast.dast_auth_context import auth_context_label
    env.filters["dast_auth_label"] = auth_context_label
    env.filters["vn_time"] = lambda value: value
    env.filters["scan_duration"] = lambda value: value
    env.filters["scan_status_label"] = lambda value: value
    template = env.get_template("overview.html")
    assert template is not None
    snippet = env.from_string("{% for item in observed['items'] %}{{ item.method }} {{ item.url }}{% endfor %}")
    assert snippet.render(observed={"items": [{"method": "GET", "url": "http://example.test/"}]}) == "GET http://example.test/"


def test_baseline_plan_reads_specs_without_executable_import(tmp_path):
    compile(_OPENAPI_PROBE, "<docker-openapi-probe>", "exec")
    compile(_PROBE, "<docker-preflight-probe>", "exec")
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline", openapi_document={"paths": {"/items": {"get": {}}}})
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" in kinds and "spiderClient" not in kinds
    assert "activeScan" not in kinds and "openapi" not in kinds
    assert "passiveScan-wait" in kinds
    assert plan["env"]["contexts"][0]["excludePaths"]


def test_baseline_plan_without_openapi_keeps_normal_web_discovery(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline")
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" in kinds
    assert "openapi" not in kinds
    assert "activeScan" not in kinds


def test_auto_openapi_import_separates_authorized_origins(tmp_path):
    target = "http://example.test:5173"
    backend = "http://example.test:5001"
    spec = {"openapi": "3.0.0", "servers": [{"url": "https://outside.example"}],
            "paths": {"/items": {"get": {}, "post": {}}}}
    path = _write_auto_dast_plan(
        str(tmp_path), target, 1, 2, "active", extra_origin=backend,
        openapi_documents=[(target, spec), (backend, spec), ("https://outside.example", spec)],
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    jobs = [job for job in plan["jobs"] if job["type"] == "openapi"]
    assert [job["parameters"]["targetUrl"] for job in jobs] == [target, backend]
    assert [job["parameters"]["apiFile"] for job in jobs] == ["/zap/wrk/openapi.json", "/zap/wrk/openapi-1.json"]
    assert "post" not in json.loads((tmp_path / "openapi-1.json").read_text(encoding="utf-8"))["paths"]["/items"]


def test_automatic_openapi_probe_never_accepts_unrelated_origin(monkeypatch):
    from scanning.pipeline import _probe_scoped_openapi_sources
    calls = []
    def probe(scope, explicit=None):
        calls.append((scope, explicit))
        return {"url": "https://outside.example/openapi.json", "document": {"paths": {}}}
    monkeypatch.setattr("scanning.pipeline.probe_openapi_spec", probe)
    assert _probe_scoped_openapi_sources("http://example.test:5173", "http://example.test:5001") == []
    assert [item[0] for item in calls] == ["http://example.test:5173", "http://example.test:5001"]


def test_automatic_openapi_probes_inside_application_path(monkeypatch):
    from types import SimpleNamespace
    from dast.dast_preflight import probe_openapi_spec
    calls = []
    def run_probe(script, candidates, timeout):
        calls.extend(candidates)
        return SimpleNamespace(returncode=0, stdout="{}")
    monkeypatch.setattr("dast.dast_preflight._run_probe_container", run_probe)
    assert probe_openapi_spec("http://example.test/app/") is None
    assert calls and all(url.startswith("http://example.test/app/") for url in calls)


def test_openapi_import_does_not_replay_write_operations(tmp_path):
    spec = {"openapi": "3.0.0", "paths": {
        "/items": {"get": {}, "post": {}, "delete": {}},
        "/write-only": {"post": {}}, "/logout": {"get": {}},
    }}
    _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "active", openapi_document=spec)
    saved = json.loads((tmp_path / "openapi.json").read_text(encoding="utf-8"))
    assert saved["paths"] == {"/items": {"get": {}}}
    assert "post" in spec["paths"]["/items"]


def test_active_plan_keeps_all_safe_seeds_above_eighty(tmp_path):
    seeds = [f"http://example.test/page-{index:03}" for index in range(125)]
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "active",
                                 seed_urls=seeds + [seeds[0] + "?token=private", "http://example.test/logout"])
    plan = json.loads(open(path, encoding="utf-8").read())
    urls = [item["url"] for job in plan["jobs"] if job["type"] == "requestor"
            for item in job.get("requests", [])]
    assert urls == seeds
    assert any(job["type"] == "spider" for job in plan["jobs"])


def test_baseline_plan_requests_saved_get_seeds_and_still_discovers(tmp_path):
    target = "http://example.test"
    path = _write_auto_dast_plan(str(tmp_path), target, 1, 2, "baseline",
                                 seed_urls=[target + "/old-route"])
    plan = json.loads(open(path, encoding="utf-8").read())
    requestor_urls = [item["url"] for job in plan["jobs"] if job["type"] == "requestor"
                      for item in job.get("requests", [])]
    assert target + "/old-route" in requestor_urls
    assert any(job["type"] == "spider" for job in plan["jobs"])


def test_incremental_plan_crawls_but_defers_new_urls_until_next_run(tmp_path):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 5, 2, "active", seed_urls=["http://example.test/new"],
        active_mode="no_new_eligible_routes", discover_new=True,
        excluded_active_urls=["http://example.test/old"],
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" in kinds and "activeScan" not in kinds


def test_incremental_plan_only_actively_scans_preselected_routes(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 5, 2, "active",
        active_mode="incremental", discover_new=True,
        active_route_urls=["http://example.test/selected"])
    plan = json.loads(open(path, encoding="utf-8").read())
    assert any(job["type"] == "spider" for job in plan["jobs"])
    active = next(job for job in plan["jobs"] if job["type"] == "activeScan")
    context = next(item for item in plan["env"]["contexts"] if item["name"] == active["parameters"]["context"])
    assert any(re.match(pattern, "http://example.test/selected") for pattern in context["includePaths"])
    assert not any(re.match(pattern, "http://example.test/newly-discovered") for pattern in context["includePaths"])


@pytest.mark.parametrize("budget,expected", [(1, [1]), (4, [1, 3]), (8, [1, 7])])
def test_pending_repair_is_scanned_first_within_selected_active_budget(tmp_path, budget, expected):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 5, budget, "active", active_mode="incremental",
        discover_new=True, active_route_urls=["http://example.test/repaired", "http://example.test/other"],
        priority_active_urls=["http://example.test/repaired"],
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    scans = [job for job in plan["jobs"] if job["type"] == "activeScan"]
    assert [job["parameters"]["maxScanDurationInMins"] for job in scans] == expected
    assert scans[0]["parameters"]["context"] == "SentriAI Verification"
    context = next(item for item in plan["env"]["contexts"] if item["name"] == "SentriAI Verification")
    assert any(re.match(pattern, "http://example.test/repaired") for pattern in context["includePaths"])
    assert not any(re.match(pattern, "http://example.test/other") for pattern in context["includePaths"])


def test_baseline_plan_keeps_traditional_spider_with_spa_hint(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "baseline", client_hint=True)
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spiderClient" not in kinds
    assert "spider" in kinds


def test_api_only_baseline_keeps_web_spider_and_skips_import(tmp_path):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "baseline",
        openapi_document={"openapi": "3.1.0", "paths": {"/health": {"get": {}}}}, api_only_hint=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "openapi" not in kinds
    assert "spider" in kinds and "spiderClient" not in kinds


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
    snapshot = next(i for i, job in enumerate(plan["jobs"]) if job.get("type") == "export"
                    and job.get("parameters", {}).get("fileName") == "/zap/wrk/discovered-messages.har")
    assert next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "spider") < snapshot
    assert snapshot < plan["jobs"].index(requestor) < next(i for i, job in enumerate(plan["jobs"]) if job["type"] == "activeScan")


def test_dynamic_or_redacted_paths_are_never_reused_as_requestor_seed(tmp_path):
    target = "http://example.test"
    for suffix in ("/orders/{value}", "/products/%7Bvalue%7D", "/users/<id>"):
        assert _safe_dast_seed_url(target + suffix, (target,)) is None
    path = _write_auto_dast_plan(
        str(tmp_path), target, 1, 2, "baseline",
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


def test_incremental_active_plan_reuses_known_routes_without_crawling_again(tmp_path):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "active",
        seed_urls=["http://example.test/orders"],
        active_route_urls=["http://example.test/orders"],
        active_mode="incremental", reuse_known_routes=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert "spider" not in kinds
    assert "spiderClient" not in kinds
    assert "spiderAjax" not in kinds
    requestor = next(job for job in plan["jobs"] if job["type"] == "requestor")
    assert requestor["requests"] == [{"url": "http://example.test/orders", "method": "GET"}]
    active = next(job for job in plan["jobs"] if job["type"] == "activeScan")
    assert active["parameters"]["context"] == "SentriAI Active"


def test_incremental_active_plan_keeps_browser_crawler_for_fresh_login(tmp_path):
    path = _write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "active",
        auth={"mode": "browser", "login_url": "http://example.test/login"},
        seed_urls=["http://example.test/orders"],
        active_route_urls=["http://example.test/orders"],
        active_mode="incremental", reuse_known_routes=True,
    )
    plan = json.loads(open(path, encoding="utf-8").read())
    assert any(job["type"] == "spiderAjax" for job in plan["jobs"])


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


def test_advanced_and_deep_presets_have_distinct_active_budgets():
    from scanning.pipeline import DAST_ACTIVE_PRESETS

    assert DAST_ACTIVE_PRESETS["advanced"] == {
        "spider_minutes": 3, "active_minutes": 8, "ajax": True,
    }
    assert DAST_ACTIVE_PRESETS["deep"] == {
        "spider_minutes": 5, "active_minutes": 20, "ajax": True,
    }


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
    assert guidance["urls"] == ["http://host.docker.internal:5173/orders"]
    meta = guidance["metadata"]
    assert meta["previous_dast_run_id"] == previous.id and meta["code_run_id"] == code.id
    assert meta["from_previous_dast"] == 1 and meta["from_sast_priority_routes"] == 0
    assert meta["from_unobserved_catalogue"] == 0
    assert meta["from_observed_inventory"] == 1
    assert meta["skipped_dynamic_code_routes"] == 1
    assert meta["architecture_classification"] == "spa_separate_backend"
    assert meta["architecture_client_spider_hint"] is True
    assert meta["seed_routes"] == [
        {"method": "GET", "path": "/orders", "origin_scope": "target",
         "url": "http://host.docker.internal:5173/orders",
         "sources": ["DAST trước"], "sast_priority": False, "observed_by_zap": True,
         "_source_run_id": previous.id, "_source_site_tree": False},
    ]
    assert not next(row for row in meta["code_route_candidates"] if row["path"] == "/api/v1/reports")["eligible"]


def test_repository_openapi_seed_keeps_server_base_path_and_document_counts(tmp_path):
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="project", repo_url="unused")
    session.add(project)
    session.flush()
    (tmp_path / "api-definition.yaml").write_text(
        "openapi: 3.0.3\nservers:\n  - url: http://host.docker.internal:8000/api/v2\n"
        "paths:\n  /health:\n    get:\n      responses:\n        '200':\n          description: ok\n",
        encoding="utf-8")
    catalog = collect_route_candidates(tmp_path)
    code = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="full",
                   repository_generation=1, code_coverage_json=json.dumps({"routes": catalog}))
    session.add(code)
    session.commit()

    result = _dast_seed_guidance(session, project.id, "http://host.docker.internal:8000")
    assert result["urls"] == ["http://host.docker.internal:8000/api/v2/health"]
    meta = result["metadata"]
    assert meta["repository_api_documents"]["documents_valid"] == 1
    assert meta["repository_api_documents"]["operation_count"] == 1
    assert meta["repository_api_documents"]["endpoint_count"] == 1
    seed = next(item for item in meta["seed_routes"] if item["path"] == "/health")
    assert seed["source_files"] == ["api-definition.yaml"]
    candidate = next(item for item in meta["code_route_candidates"] if item["path"] == "/health")
    assert candidate["eligible"] is True
    assert candidate["origin_scope"] == "target"
    assert candidate["source_files"] == ["api-definition.yaml"]
    assert candidate["source_bases"] == ["http://host.docker.internal:8000/api/v2"]
    session.close()
    engine.dispose()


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
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test:8000", 1, 2, "active", openapi_document={"openapi": "3.0.0", "paths": {"/items": {"get": {}}}})
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    job = next(job for job in plan["jobs"] if job["type"] == "openapi")
    assert job["parameters"]["apiFile"] == "/zap/wrk/openapi.json"
    assert job["parameters"]["targetUrl"] == "http://example.test:8000"
    assert "maxMessages" not in job["parameters"]


def test_client_hint_enables_browser_discovery(tmp_path):
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "active", client_hint=True)
    with open(path, encoding="utf-8") as handle:
        plan = json.load(handle)
    client = next(job for job in plan["jobs"] if job["type"] == "spiderClient")
    assert "runOnlyIfModern" not in client["parameters"]
    assert not any(job["type"] == "spider" for job in plan["jobs"])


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
    path = _write_auto_dast_plan(str(tmp_path), "http://example.test", 1, 2, "active", auth=auth)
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
    with pytest.raises(ScannerError, match="backend bổ sung"):
        run_zap_scan("http://localhost:5173", profile="active", target_type="auto", extra_origin="http://localhost:5001",
                     auth={"mode": "api_jwt", "login_url": "http://localhost:5173/token",
                           "verify_url": "http://localhost:5001/profile"})


def test_preflight_rejects_cross_origin_login_before_probe_or_credentials(monkeypatch):
    from scanning.pipeline import run_dast_preflight
    monkeypatch.setattr('scanning.pipeline.ensure_docker_available', lambda: None)
    monkeypatch.setattr('scanning.pipeline.validate_dast_target', lambda value: value)
    monkeypatch.setattr('scanning.pipeline.validate_dast_extra_origin', lambda value: value)
    def forbidden(*args, **kwargs):
        pytest.fail('Network or credentials used before scope validation')
    monkeypatch.setattr('scanning.pipeline.probe_docker_urls', forbidden)
    monkeypatch.setattr('scanning.pipeline.requests.post', forbidden)
    auth = {'mode': 'api_jwt', 'login_url': 'http://outside.test/login',
            'verify_url': 'http://example.test/me', 'username': 'test', 'password': 'fixture'}
    with pytest.raises(ScannerError, match='Login URL'):
        run_dast_preflight('http://example.test', auth=auth)


def test_preflight_rejects_split_origin_jwt_before_any_credentials(monkeypatch):
    from scanning.pipeline import run_dast_preflight
    monkeypatch.setattr('scanning.pipeline.ensure_docker_available', lambda: None)
    monkeypatch.setattr('scanning.pipeline.validate_dast_target', lambda value: value)
    monkeypatch.setattr('scanning.pipeline.validate_dast_extra_origin', lambda value: value)
    monkeypatch.setattr('scanning.pipeline.probe_docker_urls', lambda *a, **kw: pytest.fail('Unexpected probe'))
    with pytest.raises(ScannerError, match='backend bổ sung'):
        run_dast_preflight('http://example.test', extra_origin='http://api.test',
                           auth={'mode': 'api_jwt', 'login_url': 'http://example.test/login'})


def test_api_login_does_not_follow_or_accept_redirect(monkeypatch):
    from scanning.pipeline import _get_api_auth_header
    from types import SimpleNamespace
    captured = {}
    def post(_url, **kwargs):
        captured.update(kwargs)
        return SimpleNamespace(status_code=302)
    monkeypatch.setattr('scanning.pipeline.requests.post', post)
    auth = {'mode': 'api_jwt', 'login_url': 'http://example.test/login', 'username': 'test',
            'password': 'fixture', 'username_field': 'username', 'password_field': 'password'}
    with pytest.raises(ScannerError, match='chuyển hướng'):
        _get_api_auth_header(auth)
    assert captured['allow_redirects'] is False


def test_dast_redacts_opaque_token_without_header_prefix():
    from scanning.pipeline import _dast_auth_secret_values, _redact_dast_payload
    auth = {'username': 'fixture-user', 'password': 'fixture-password', 'header_prefix': 'Bearer '}
    data = {'alert': {'evidence': 'response included opaque-fixture-token'},
            'request': {'Authorization': 'Bearer opaque-fixture-token'}}
    safe = _redact_dast_payload(data, _dast_auth_secret_values(auth, 'Bearer opaque-fixture-token'))
    assert 'opaque-fixture-token' not in json.dumps(safe)
    assert safe['request']['Authorization'] == '[REDACTED]'


def test_runtime_rejects_cross_origin_login_before_credentials(monkeypatch):
    monkeypatch.setattr('scanning.pipeline.ensure_docker_available', lambda: None)
    monkeypatch.setattr('scanning.pipeline.validate_dast_target', lambda value: value)
    monkeypatch.setattr('scanning.pipeline.validate_dast_extra_origin', lambda value: value)
    monkeypatch.setattr('scanning.pipeline._get_api_auth_header', lambda *a: pytest.fail('Unexpected login'))
    with pytest.raises(ScannerError, match='Login URL'):
        run_zap_scan('http://example.test', profile="active", target_type='auto',
                     auth={'mode': 'api_jwt', 'login_url': 'http://outside.test/login',
                           'verify_url': 'http://example.test/profile'})


def test_browser_scan_rejects_verify_url_outside_all_authorized_origins(monkeypatch):
    monkeypatch.setattr("scanning.pipeline.ensure_docker_available", lambda: None)
    with pytest.raises(ScannerError, match="phạm vi"):
        run_zap_scan("http://localhost:5173", profile="active", target_type="auto", extra_origin="http://localhost:5001",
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


def test_openapi_docs_probe_follows_only_same_origin_static_spec():
    visits = []
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            visits.append(self.path)
            if self.path in ('/docs', '/bad/docs'):
                url = '/v1/openapi.json' if self.path == '/docs' else 'http://outside.example/spec.json'
                body = ("SwaggerUIBundle({url: '" + url + "'})").encode()
                content_type = 'text/html'
            else:
                body = json.dumps({'openapi': '3.0.0', 'paths': {'/health': {'get': {}}}}).encode()
                content_type = 'application/json'
            self.send_response(200); self.send_header('Content-Type', content_type)
            self.end_headers(); self.wfile.write(body)
    server = ThreadingHTTPServer(('127.0.0.1', 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    try:
        base = f'http://127.0.0.1:{server.server_port}'
        def probe(path):
            result = subprocess.run([sys.executable, '-c', _OPENAPI_PROBE], input=json.dumps([base + path]),
                                    text=True, capture_output=True, timeout=10, check=True)
            return json.loads(result.stdout)
        assert '/health' in probe('/docs')['document']['paths']
        assert probe('/bad/docs') == {}
        assert visits == ['/docs', '/v1/openapi.json', '/bad/docs']
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


def test_openapi_zap_import_strips_references_and_rejects_unsafe_paths():
    from scanning.pipeline import _safe_openapi_discovery_document

    document = {
        "openapi": "3.0.3",
        "paths": {
            "/health": {"get": {"responses": {"200": {
                "description": "ok", "content": {"application/json": {
                    "schema": {"$ref": "https://outside.example/schema.json"}}}}}}},
            "//outside.example/admin": {"get": {}},
            "/api/%2f../admin": {"get": {}},
        },
    }

    safe = _safe_openapi_discovery_document(document)
    assert list(safe["paths"]) == ["/health"]
    assert "$ref" not in json.dumps(safe)


def test_fingerprint_ignores_query_values_but_not_method_or_parameter():
    def item(url, method="GET", param="id"):
        return {"tool": "zap", "file_path": url, "rule_id": "123", "raw": {"instance": {"method": method, "param": param}}}
    assert _finding_fingerprint(item("https://example.test/a?id=one")) == _finding_fingerprint(item("https://example.test/a?id=two"))
    assert _finding_fingerprint(item("https://example.test/a?id=one")) != _finding_fingerprint(item("https://example.test/a?id=one", "POST"))
    assert _finding_fingerprint(item("https://example.test/a?id=one")) != _finding_fingerprint(item("https://example.test/a?id=one", param="name"))


def test_duplicate_zap_alert_uses_highest_severity_supported_by_raw_output():
    from scanning.pipeline import _preferred_duplicate_indices
    def alert(severity, riskcode):
        return {"tool": "zap", "severity": severity, "title": "Test",
                "file_path": "https://example.test/a", "rule_id": "123",
                "raw": {"alert": {"riskcode": riskcode}, "instance": {"method": "GET"}}}
    items = [alert("low", "1"), alert("high", "3"), alert("critical", "1")]
    fingerprints = [_finding_fingerprint(item) for item in items]
    assert len(set(fingerprints)) == 1
    assert _preferred_duplicate_indices(items, fingerprints) == [1]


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
                      dast_profile="active", dast_auth_enabled=1, dast_auth_username_enc="test-user", dast_auth_password_enc="test-password",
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
