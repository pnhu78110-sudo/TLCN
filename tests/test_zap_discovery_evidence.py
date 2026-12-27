import json
import re
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text

from core.db_migrations import migrate_schema
from scanning.pipeline import _read_active_attempted_requests, _read_discovered_requests, _read_discovered_urls, _write_client_spider_plan


def test_url_processing_accounts_for_dedup_and_rejections(tmp_path):
    export = tmp_path / 'urls.txt'
    export.write_text('\n'.join([
        'http://example.test/items/1?a=secret', 'http://example.test/items/1?b=other',
        'http://example.test/items/2', 'http://outside.test/items/3',
        'http://user:password@example.test/private', 'not-a-url',
    ]), encoding='utf-8')
    result = _read_discovered_urls(str(export), 'http://example.test')
    info = result['url_processing']
    assert (info['raw_entries'], info['accepted_entries'], info['unique_urls']) == (6, 3, 2)
    assert (info['duplicate_entries'], info['excluded_outside_or_invalid'], info['excluded_credentials']) == (1, 2, 1)
    assert info['display_groups'] == 1
    assert result['urls'] == ['http://example.test/items/1', 'http://example.test/items/2']
    assert 'secret' not in json.dumps(result) and 'password' not in json.dumps(result)


def test_code_seed_requires_unambiguous_scoped_openapi_origin():
    frontend, backend = 'http://frontend.test:3000', 'http://backend.test:8000'
    doc = {'openapi': '3.0.0', 'paths': {'/health': {'get': {}}, '/orders': {'post': {}}}}
    rows = [{'method': 'GET', 'path': '/health', 'eligible': False},
            {'method': 'POST', 'path': '/orders', 'eligible': False}]
    seeds = pipeline._confirm_code_seeds_from_openapi(rows, [(backend, {'document': doc})],
                                                       frontend, backend, None)
    assert seeds == [backend + '/health']
    assert rows[0]['eligible'] and rows[0]['origin_scope'] == 'extra'
    assert not rows[1]['eligible']
    duplicate = [{'method': 'GET', 'path': '/health', 'eligible': False}]
    assert not pipeline._confirm_code_seeds_from_openapi(
        duplicate, [(frontend, {'document': doc}), (backend, {'document': doc})], frontend, backend, None)
    assert not duplicate[0]['eligible']
    evil = {'openapi': '3.0.0', 'servers': [{'url': 'http://evil.test'}], 'paths': doc['paths']}
    assert not pipeline._confirm_code_seeds_from_openapi(
        [{'method': 'GET', 'path': '/health'}], [(backend, {'document': evil})], frontend, backend, None)


def test_openapi_import_does_not_guess_dynamic_get_or_send_post():
    document = {'openapi': '3.0.0', 'paths': {'/public': {'get': {}},
                 '/users/{id}': {'get': {}}, '/users/:id': {'get': {}},
                 '/orders': {'post': {}}}}
    safe = pipeline._safe_openapi_discovery_document(document)
    assert list(safe['paths']) == ['/public']
    assert pipeline._safe_dast_seed_url('http://example.test/users/:id', ['http://example.test']) is None
import scanning.pipeline as pipeline
from dast.dast_coverage import (
    compare_dast_findings,
    compare_dast_profiles,
    summarize_dast_discovery_by_origin,
    summarize_dast_findings,
)


def test_finding_comparison_separates_info_security_and_unknown():
    def finding(fp, severity):
        return SimpleNamespace(fingerprint=fp, severity=severity)
    before = [finding("same", "medium"), finding("gone", "low")]
    after = [finding("same", "medium"), finding("new-info", "informational"), finding("unknown", None)]
    assert summarize_dast_findings(after) == {"security": 1, "informational": 1, "unknown": 1}
    diff = compare_dast_findings(after, before)
    assert (diff["shared"], diff["added_total"], diff["missing_total"]) == (1, 2, 1)
    assert diff["added_counts"] == {"security": 0, "informational": 1, "unknown": 1}
    assert diff["missing_counts"]["security"] == 1


def test_scanner_outdated_alert_is_compared_across_changed_urls():
    def finding(rule, fingerprint, path, tool="zap"):
        return SimpleNamespace(tool=tool, rule_id=rule, fingerprint=fingerprint,
                               file_path=path, severity="low")

    old = [finding("10116", "old", "/old"), finding("10020", "other-old", "/old")]
    new = [finding("10116", "new", "/new"), finding("10020", "other-new", "/new")]
    diff = compare_dast_findings(new, old)
    assert (diff["shared"], diff["added_total"], diff["missing_total"]) == (1, 1, 1)
    assert diff["added"][0].rule_id == diff["missing"][0].rule_id == "10020"
    profiles = compare_dast_profiles(old, new)
    assert (profiles["shared"], profiles["baseline_only_total"], profiles["active_only_total"]) == (1, 1, 1)

    other_tool = compare_dast_findings([finding("10116", "new", "/new", "other")], old[:1])
    assert (other_tool["shared"], other_tool["added_total"], other_tool["missing_total"]) == (0, 1, 1)


def test_active_har_receipt_requires_zap_marker_and_redacts_route_values(tmp_path, monkeypatch):
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY", raising=False)
    monkeypatch.delenv("FLASK_SECRET_KEY", raising=False)
    har = tmp_path / "active-messages.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "http://example.test/orders/42?token=SECRET",
                     "headers": [{"name": "X-ZAP-Scan-ID", "value": "40018"}]}},
        {"request": {"method": "GET", "url": "http://example.test/public", "headers": []}},
    ]}}), encoding="utf-8")
    receipt = _read_active_attempted_requests(str(har), "http://example.test")
    assert receipt == {
        "items": [{"method": "GET", "url": "http://example.test/orders/{value}", "rule_ids": [40018],
                   "request_values": {"samples": [], "masked_count": 1, "truncated": False}}],
        "total": 1, "truncated": False, "source": "zap_har_after_active_marker",
    }


def test_active_har_stores_only_unambiguous_zap_rule_ids_per_route(tmp_path):
    def request(url, values):
        return {"request": {"method": "GET", "url": url, "headers": [
            {"name": "x-zap-scan-ID", "value": value} for value in values
        ]}}

    target = "http://example.test"
    entries = [
        request(target + "/known", ["40019"]),
        request(target + "/known", ["40018"]),
        request(target + "/known", ["40019"]),
        request(target + "/unknown", ["raw-header-secret"]),
        request(target + "/unknown", ["40018", "40019"]),
        request(target + "/unknown", ["40018, 40019"]),
        request(target + "/unknown", ["2147483648"]),
        request("http://outside.test/known", ["40020"]),
    ]
    har = tmp_path / "marked.har"
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    receipt = _read_active_attempted_requests(str(har), target)
    assert receipt["items"] == [
        {"method": "GET", "url": target + "/known", "rule_ids": [40018, 40019]},
        {"method": "GET", "url": target + "/unknown"},
    ]
    assert "raw-header-secret" not in json.dumps(receipt)


def test_active_har_pairs_http_status_with_the_rule_and_input_on_the_same_request(tmp_path):
    target = "http://example.test"

    def entry(suffix, rule, status, **metadata):
        return {"request": {"method": "GET", "url": target + suffix, **metadata,
                            "headers": [{"name": "X-ZAP-Scan-ID", "value": str(rule)}]},
                "response": {"status": status}}

    har = tmp_path / "marked.har"
    har.write_text(json.dumps({"log": {"entries": [
        entry("/catalog", 123, 404), entry("/catalog", 456, 200),
        entry("/catalog?id=7", 123, 200), entry("/catalog", 123, 200, bodySize=8),
    ]}}), encoding="utf-8")
    (item,) = _read_active_attempted_requests(str(har), target)["items"]
    assert item["http_statuses"] == [200, 404]
    assert item["rule_unparameterized_http_statuses"] == {"123": [404], "456": [200]}


def test_discovery_and_active_receipts_retain_over_five_hundred_routes(tmp_path):
    urls = [f"http://example.test/item-{i:03}" for i in range(600)]
    export = tmp_path / "urls.txt"
    export.write_text("\n".join(urls), encoding="utf-8")
    har = tmp_path / "messages.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": url,
                     "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}]}}
        for url in urls
    ]}}), encoding="utf-8")

    discovery = _read_discovered_urls(str(export), "http://example.test")
    requests = _read_discovered_requests(str(har), "http://example.test")
    active = _read_active_attempted_requests(str(har), "http://example.test")
    assert len(discovery["urls"]) == len(requests["items"]) == len(active["items"]) == 600
    assert not discovery["truncated"] and not requests["truncated"] and not active["truncated"]

    assert _read_discovered_urls(str(export), "http://example.test", limit=10)["truncated"]
    assert _read_discovered_requests(str(har), "http://example.test", limit=10)["truncated"]
    assert _read_active_attempted_requests(str(har), "http://example.test", limit=10)["truncated"]


def test_masked_active_paths_only_match_the_selected_exact_route(tmp_path, monkeypatch):
    from scanning.pipeline import _active_route_private_id
    from dast.dast_coverage import matched_active_requests, unmatched_active_requests
    monkeypatch.setenv("FLASK_SECRET_KEY", "unit-test-key")
    monkeypatch.delenv("SECRETS_ENCRYPTION_KEY", raising=False)
    har = tmp_path / "active.har"
    har.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": f"http://example.test/orders/{value}",
                     "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}]}}
        for value in ("123", "456")
    ]}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    selected_id = _active_route_private_id("GET", "http://example.test/orders/123")
    discovery = {"active_routes": {"receipt_available": True, "evidence": result["source"],
        "route_evidence_version": 2, "mode": "incremental", "attempted": result["items"],
        "planned": [{"method": "GET", "url": "http://example.test/orders/{value}", "route_id": selected_id}]}}
    assert len(matched_active_requests(discovery)) == 1
    assert matched_active_requests(discovery)[0]["route_id"] == selected_id
    assert len(unmatched_active_requests(discovery)) == 1
    assert "123" not in json.dumps(result) and "456" not in json.dumps(result)


def test_active_har_receipt_accepts_zap_har_above_sixty_four_megabytes(tmp_path):
    har = tmp_path / "active-messages.har"
    har.write_text(json.dumps({"log": {"entries": [{
        "request": {"method": "GET", "url": "http://example.test/orders",
                    "headers": [{"name": "X-ZAP-Scan-ID", "value": "40018"}]},
        "response": {"content": {"text": "x" * (65 * 1024 * 1024)}},
    }]}}), encoding="utf-8")

    receipt = _read_active_attempted_requests(str(har), "http://example.test")

    assert receipt["total"] == 1
    assert receipt["items"] == [{"method": "GET", "url": "http://example.test/orders", "rule_ids": [40018]}]


def test_active_har_does_not_return_partial_receipt_for_invalid_json(tmp_path):
    har = tmp_path / "active-messages.har"
    har.write_text('{"log":{"entries":[{"request":{"method":"GET",'
                   '"url":"http://example.test/", "headers":'
                   '[{"name":"X-ZAP-Scan-ID","value":"1"}]}}]', encoding="utf-8")
    assert _read_active_attempted_requests(str(har), "http://example.test") is None


def test_baseline_har_reads_large_files_and_more_than_fifty_thousand_requests(tmp_path):
    har = tmp_path / "baseline.har"
    entries = [{"request": {"method": "GET", "url": f"http://example.test/item-{i:05}"},
                "response": {"status": 200}} for i in range(50001)]
    entries[0]["response"]["content"] = {"text": "x" * (11 * 1024 * 1024)}
    har.write_text(json.dumps({"log": {"comment": '"entries": [ not the actual array', "entries": entries}}), encoding="utf-8")
    result = _read_discovered_requests(str(har), "http://example.test")
    assert result["total"] == 50001
    assert not result["truncated"]
    assert result["items"][-1]["url"].endswith("/item-50000")


def test_baseline_har_rejects_incomplete_json_without_returning_partial_results(tmp_path):
    har = tmp_path / "broken.har"
    har.write_text('{"log":{"entries":[{"request":{"method":"GET","url":"http://example.test/a"}}]', encoding="utf-8")
    assert _read_discovered_requests(str(har), "http://example.test") is None


def test_active_receipt_saves_only_status_codes_without_response_data(tmp_path):
    har = tmp_path / "active.har"
    har.write_text(json.dumps({"log": {"entries": [{
        "request": {"method": "GET", "url": "http://example.test/private?token=secret",
                    "headers": [{"name": "X-ZAP-Scan-ID", "value": "123"}]},
        "response": {"status": 403, "content": {"text": "private response"}},
    }]}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    assert result["items"] == [{"method": "GET", "url": "http://example.test/private", "http_statuses": [403], "rule_ids": [123],
                                "request_values": {"samples": [], "masked_count": 1, "truncated": False}}]
    assert "private response" not in json.dumps(result) and "secret" not in json.dumps(result)


def test_active_receipt_records_recognizable_values_without_storing_secrets(tmp_path):
    from urllib.parse import quote
    attack = "<script>alert(1)</script>"
    har = tmp_path / "active.har"
    har.write_text(json.dumps({"log": {"entries": [{
        "request": {"method": "POST", "url": "http://example.test/search?q=" + quote(attack) + "&token=private-secret",
                    "headers": [{"name": "X-ZAP-Scan-ID", "value": "123"}, {"name": "Authorization", "value": "Bearer private-secret"},
                                {"name": "X-Test", "value": attack}],
                    "postData": {"mimeType": "application/json", "text": json.dumps({"q": attack, "password": attack, "name": "private-name"})}},
        "response": {"status": 200, "content": {"text": "private-response"}},
    }]}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    saved = result["items"][0]["request_values"]
    assert saved["samples"] == [{"location": "query", "value": attack, "http_statuses": [200]},
                                {"location": "header", "value": attack, "http_statuses": [200]},
                                {"location": "body", "value": attack, "http_statuses": [200]}]
    assert saved["masked_count"] == 3
    assert "private" not in json.dumps(result)


def test_active_receipt_keeps_all_safe_samples_and_masks_unknown_identifiers(tmp_path):
    from urllib.parse import urlencode
    har = tmp_path / "active.har"
    entries = [{"request": {"method": "GET", "url": "http://example.test/search?" + urlencode({"q": f"UNION SELECT {i}"}),
                            "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}]}} for i in range(120)]
    entries.append({"request": {"method": "GET", "url": "http://example.test/search?" + urlencode({"q": "UNION SELECT ConfidentialCustomer"}),
                                "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}]}})
    entries.append({"request": {"method": "GET", "url": "http://example.test/search?" + urlencode({"q": "UNION SELECT Nguyễn"}),
                                "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}]}})
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    values = result["items"][0]["request_values"]
    assert len(values["samples"]) == 121
    assert not values["truncated"]
    assert "ConfidentialCustomer" not in json.dumps(result)
    assert "Nguyễn" not in json.dumps(result, ensure_ascii=False)
    assert any("[MASKED]" in item["value"] for item in values["samples"])


def test_active_receipt_parses_xml_and_multipart_without_sensitive_values(tmp_path):
    attack = "<script>alert(1)</script>"
    har = tmp_path / "active.har"
    entries = [
        {"request": {"method": "POST", "url": "http://example.test/xml", "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}],
                     "postData": {"mimeType": "application/xml", "text": "<root><query>UNION SELECT 1</query><password>UNION SELECT 1</password></root>"}}},
        {"request": {"method": "POST", "url": "http://example.test/upload", "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}],
                     "postData": {"mimeType": "multipart/form-data", "text": "not retained", "params": [
                         {"name": "query", "value": attack}, {"name": "file", "fileName": "private.txt"}]}}},
    ]
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    rows = {item["url"]: item for item in result["items"]}
    assert rows["http://example.test/xml"]["request_values"]["masked_count"] == 1
    assert rows["http://example.test/xml"]["request_values"]["samples"][0]["value"] == "UNION SELECT 1"
    assert rows["http://example.test/upload"]["request_values"]["truncated"]
    assert "private.txt" not in json.dumps(result)


def test_active_sample_keeps_its_own_observed_response_codes(tmp_path):
    from urllib.parse import urlencode
    har = tmp_path / "active.har"
    entries = []
    for value, status in (("UNION SELECT 1", 200), ("UNION SELECT 1", 403), ("UNION SELECT 2", 500)):
        entries.append({"request": {"method": "GET", "url": "http://example.test/search?" + urlencode({"q": value}),
                                   "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}]},
                        "response": {"status": status}})
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    samples = {sample["value"]: sample["http_statuses"] for sample in result["items"][0]["request_values"]["samples"]}
    assert samples == {"UNION SELECT 1": [200, 403], "UNION SELECT 2": [500]}


def test_zap_test_syntax_covers_ssrf_and_command_injection_without_exposing_hosts():
    from dast.dast_coverage import _displayable_zap_attack
    assert _displayable_zap_attack("http://private.internal/path") == "http://[MASKED]/[MASKED]"
    assert _displayable_zap_attack("; whoami") == "; whoami"
    assert _displayable_zap_attack("OR 1=1") == "OR 1=1"
    assert _displayable_zap_attack("password=UNION SELECT 1") is None


def test_active_har_receipt_uses_before_after_delta_when_marker_is_unavailable(tmp_path):
    before = tmp_path / "discovered-messages.har"
    after = tmp_path / "active-messages.har"
    before.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "http://example.test/orders", "headers": []}},
    ]}}), encoding="utf-8")
    after.write_text(json.dumps({"log": {"entries": [
        {"request": {"method": "GET", "url": "http://example.test/orders", "headers": []}},
        {"request": {"method": "GET", "url": "http://example.test/orders?id=7", "headers": []}},
        {"request": {"method": "POST", "url": "http://example.test/orders", "headers": []}},
    ]}}), encoding="utf-8")

    receipt = _read_active_attempted_requests(
        str(after), "http://example.test", before_active_path=str(before),
    )

    assert receipt == {
        "items": [
            {"method": "GET", "url": "http://example.test/orders"},
            {"method": "POST", "url": "http://example.test/orders"},
        ],
        "total": 2, "truncated": False, "source": "zap_har_before_after_delta",
    }


def test_active_plan_exports_a_post_active_receipt_and_scopes_incremental_routes(tmp_path):
    path = pipeline._write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "active",
        active_mode="incremental", active_route_urls=["http://example.test/orders"],
        seed_urls=["http://example.test/orders"],
    )
    plan = json.loads(Path(path).read_text(encoding="utf-8"))
    active = next(job for job in plan["jobs"] if job["type"] == "activeScan")
    assert active["parameters"]["context"] == "SentriAI Active"
    assert "url" not in active["parameters"]
    assert active["parameters"]["injectPluginIdInHeader"] is True
    active_config = next(job for job in plan["jobs"] if job["type"] == "activeScan-config")
    assert active_config["parameters"]["injectPluginIdInHeader"] is True
    assert plan["jobs"].index(active_config) < plan["jobs"].index(active)
    active_context = next(item for item in plan["env"]["contexts"] if item["name"] == "SentriAI Active")
    assert any(re.match(pattern, "http://example.test/orders") for pattern in active_context["includePaths"])
    # Context URLs also include subtrees in ZAP; the exclusion narrows it to the selected route.
    assert not any(re.match(pattern, "http://example.test/orders") for pattern in active_context["excludePaths"])
    assert not any(re.match(pattern, "http://example.test/orders?id=1") for pattern in active_context["excludePaths"])
    assert any(re.match(pattern, "http://example.test/previous") for pattern in active_context["excludePaths"])
    assert any(re.match(pattern, "http://example.test/orders/other") for pattern in active_context["excludePaths"])
    receipt = next(job for job in plan["jobs"] if job.get("parameters", {}).get("fileName") == "/zap/wrk/active-messages.har")
    # History is registered against the discovery context, even though only
    # the second context constrains the Active Scan.
    assert receipt["parameters"]["context"] == "SentriAI"


def test_baseline_plan_has_no_active_marker_configuration(tmp_path):
    path = pipeline._write_auto_dast_plan(
        str(tmp_path), "http://example.test", 1, 2, "baseline",
    )
    plan = json.loads(Path(path).read_text(encoding="utf-8"))
    assert "activeScan" not in [job["type"] for job in plan["jobs"]]
    assert "activeScan-config" not in [job["type"] for job in plan["jobs"]]


@pytest.mark.parametrize("save_discovery", [True, False])
def test_active_web_scan_uses_automation_to_keep_a_route_receipt(monkeypatch, save_discovery):
    """A manual web choice must not silently lose Active-route evidence."""
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    monkeypatch.setattr(pipeline, "zap_docker_image", lambda: pipeline.DEFAULT_ZAP_DOCKER_IMAGE)
    captured = {}

    def fake_run(command, **_kwargs):
        captured["command"] = command
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        (directory / "report.json").write_text(json.dumps({"@version": "2.16.1", "site": []}), encoding="utf-8")
        if save_discovery:
            (directory / "discovered-urls.txt").write_text("http://example.test/\n", encoding="utf-8")
        plan = json.loads((directory / "automation-plan.json").read_text(encoding="utf-8"))
        assert plan["jobs"][-1]["parameters"]["name"] == "SentriAI Active rule evidence"
        (directory / "active-rule-evidence.json").write_text(json.dumps({
            "scanners": [{"id": "0", "enabled": "true"}],
            "scans": [{"id": "3", "hosts": [{"host": "http://example.test", "rules": [
                {"id": "0", "status": "Complete", "timeInMs": "100", "reqCount": "2", "alertCount": "0"},
            ]}]}],
        }), encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    result = pipeline.run_zap_scan("http://example.test", profile="active", scan_preset="fast", target_type="web")

    assert "-autorun" in captured["command"]
    assert result.discovery["active_rule_evidence"] == {
        "source": "zap_active_scan_views", "policy": {0: True}, "progress": [
            {"scan_id": 3, "host": "http://example.test", "rule_id": 0, "state": "complete", "reason": None,
             "duration_ms": 100, "requests": 2, "alerts": 0},
        ],
    }


def test_discovery_summary_groups_origin_and_classifies_documented_api_paths():
    discovery = {
        "origins": [
            {"origin": "https://web.example.test:5173", "url_count": 2},
            {"origin": "https://api.example.test:5001", "url_count": 2},
        ],
        "urls": [
            "https://web.example.test:5173/",
            "https://web.example.test:5173/orders",
            "https://api.example.test:5001/api/v1/me",
            "https://api.example.test:5001/products/{value}",
        ],
        "requests": {"items": [
            {"method": "GET", "url": "https://web.example.test:5173/orders"},
            {"method": "GET", "url": "https://api.example.test:5001/api/v1/me"},
            {"method": "POST", "url": "https://api.example.test:5001/products/{value}"},
        ]},
        "openapi_routes": [{"method": "GET", "path": "/products/{id}"}],
    }
    findings = [SimpleNamespace(file_path="https://api.example.test:5001/api/v1/me")]

    groups = summarize_dast_discovery_by_origin(discovery, findings)

    assert groups == [
        {"origin": "https://web.example.test:5173", "url_count": 2,
         "web_other_url_count": 2, "api_url_count": 0, "request_count": 1,
         "web_other_request_count": 1, "api_request_count": 0, "finding_count": 0,
         "web_urls": ["https://web.example.test:5173/", "https://web.example.test:5173/orders"],
         "api_urls": [],
         "web_requests": [{"method": "GET", "url": "https://web.example.test:5173/orders"}],
         "api_requests": []},
        {"origin": "https://api.example.test:5001", "url_count": 2,
         "web_other_url_count": 0, "api_url_count": 2, "request_count": 2,
         "web_other_request_count": 0, "api_request_count": 2, "finding_count": 1,
         "web_urls": [],
         "api_urls": ["https://api.example.test:5001/api/v1/me", "https://api.example.test:5001/products/{value}"],
         "web_requests": [],
         "api_requests": [
             {"method": "GET", "url": "https://api.example.test:5001/api/v1/me"},
             {"method": "POST", "url": "https://api.example.test:5001/products/{value}"},
         ]},
    ]


def test_baseline_url_evidence_does_not_conflate_normalized_dynamic_paths():
    discovery = {
        "urls": ["http://example.test/", "http://example.test/orders/1", "http://example.test/orders/2",
                 "http://example.test/api/health"],
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [1, -1, True, 999]},
        "requests": {"items": [
            {"method": "GET", "url": "http://example.test/"},
            {"method": "GET", "url": "http://example.test/orders/{value}"},
            {"method": "GET", "url": "http://example.test/api/health"},
        ]},
    }
    finding = SimpleNamespace(id=123, tool="zap", file_path="http://example.test/orders/1", raw_output=json.dumps({
        "instance": {"uri": "http://example.test/orders/1?token=private", "method": "GET"},
    }))
    groups = summarize_dast_discovery_by_origin(discovery, [finding], evidence_findings=[finding])
    rows = {item["url"]: item for group in groups for item in group["web_url_rows"] + group["api_url_rows"]}
    assert rows["http://example.test/"]["request_recorded"]
    assert rows["http://example.test/api/health"]["request_recorded"]
    assert not rows["http://example.test/orders/1"]["request_recorded"]
    assert not rows["http://example.test/orders/2"]["request_recorded"]
    assert rows["http://example.test/orders/1"]["finding_id"] == 123
    assert rows["http://example.test/orders/2"]["finding_id"] is None
    assert rows["http://example.test/orders/1"]["passive_observed"]
    assert not rows["http://example.test/orders/2"]["passive_observed"]
    assert not rows["http://example.test/"]["passive_observed"]
    assert "private" not in json.dumps(groups)


@pytest.mark.parametrize("image,observer_expected", [
    ("ghcr.io/zaproxy/zaproxy:2.16.1", True), ("example/custom-zap:latest", False),
])
def test_baseline_observer_only_enabled_for_verified_image(monkeypatch, image, observer_expected):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "zap_docker_image", lambda: image)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    seen = {}

    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        plan = json.loads((directory / "automation-plan.json").read_text(encoding="utf-8"))
        seen["scripts"] = [job["parameters"]["type"] for job in plan["jobs"] if job["type"] == "script"]
        (directory / "report.json").write_text(json.dumps({"site": []}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("http://example.test/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    result = pipeline.run_zap_scan("http://example.test", profile="baseline", target_type="auto")
    assert ("passive" in seen["scripts"]) == observer_expected
    assert seen["scripts"].count("standalone") == 2
    assert "passive_receipt" not in result.discovery


def test_baseline_sends_and_reports_inventory_seeds(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    captured = {}

    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        captured["plan"] = json.loads((directory / "automation-plan.json").read_text(encoding="utf-8"))
        (directory / "report.json").write_text(json.dumps({"site": []}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("http://example.test/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    result = pipeline.run_zap_scan(
        "http://example.test", profile="baseline", target_type="auto",
        seed_urls=["http://example.test/old-route"],
        seed_guidance={"total": 1, "seed_routes": [{"method": "GET", "path": "/old-route",
                         "origin_scope": "target", "sources": ["DAST trước"]}]},
    )
    requested = [item["url"] for job in captured["plan"]["jobs"] if job["type"] == "requestor"
                 for item in job.get("requests", [])]
    assert "http://example.test/old-route" in requested
    assert result.discovery["scan_guidance"]["total"] == 1
    assert result.discovery["scan_guidance"]["seed_routes"][0]["request_observed"] is None


def test_active_seeds_all_eligible_routes_and_omits_previous_attempts(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    target = "http://example.test"
    seeds = [f"{target}/page-{index:03}" for index in range(125)]
    rows = [{"method": "GET", "path": f"/page-{index:03}", "origin_scope": "target",
             "sources": ["Route Code Scan"], "sast_priority": False, "observed_by_zap": False}
            for index in range(125)]
    captured = {}

    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        captured["plan"] = json.loads((directory / "automation-plan.json").read_text(encoding="utf-8"))
        (directory / "report.json").write_text(json.dumps({"site": []}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text(target + "/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    findings = pipeline.run_zap_scan(
        target, profile="active", scan_preset="demo", target_type="auto",
        seed_urls=seeds + [seeds[3] + "?token=private", target + "/logout"],
        seed_guidance={"seed_routes": rows},
        active_guidance={"mode": "incremental", "excluded_urls": [seeds[0]]},
        active_route_urls=[seeds[-1]],
    )
    requestor_urls = [request["url"] for job in captured["plan"]["jobs"] if job["type"] == "requestor"
                      for request in job.get("requests", [])]
    assert requestor_urls == [seeds[-1]]
    assert seeds[0] not in requestor_urls and target + "/logout" not in requestor_urls
    assert all("?" not in url for url in requestor_urls)
    guidance = findings.discovery["scan_guidance"]
    assert guidance["total"] == len(guidance["seed_routes"]) == 1
    assert guidance["from_code_routes"] == 1
    assert "/page-000" not in {item["path"] for item in guidance["seed_routes"]}


def test_automatic_scan_saves_sanitized_config_and_report_version(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "_ensure_zap_ajax_spider", lambda _image: None)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        (directory / "report.json").write_text(json.dumps({"@version": "2.16.1", "site": []}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("http://example.test:5173/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    findings = pipeline.run_zap_scan("http://example.test:5173", profile="active", scan_preset="fast",
        target_type="auto", extra_origin="http://example.test:5001",
        seed_guidance={"auth_identity_key": "identity-hash"},
        auth={"mode": "browser", "login_url": "http://example.test:5173/login",
              "verify_url": "http://example.test:5001/me", "username": "private-user", "password": "private-pass"})
    meta = findings.discovery["scan_metadata"]
    assert meta["zap_version"] == "2.16.1"
    assert meta["active_budget_minutes"] == 2
    assert meta["auth_mode"] == "browser"
    assert meta["active_settings"]["maxRuleDurationInMins"] == 1
    assert "spiderAjax" in meta["automation_jobs"]
    assert "activeScan" in meta["automation_jobs"]
    assert "private-user" not in json.dumps(meta)
    assert "private-pass" not in json.dumps(meta)
    assert findings.discovery["auth_identity_key"] == "identity-hash"
    assert "private-pass" not in json.dumps(findings.discovery)


def test_deep_preset_uses_twenty_minutes_without_forcing_an_irrelevant_crawler(monkeypatch):
    monkeypatch.delenv("DAST_ACTIVE_AJAX_SPIDER", raising=False)
    monkeypatch.delenv("DAST_ACTIVE_SCAN_MINUTES", raising=False)
    monkeypatch.delenv("DAST_ACTIVE_SPIDER_MINUTES", raising=False)
    monkeypatch.delenv("DAST_ACTIVE_TIMEOUT_SECONDS", raising=False)
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "_ensure_zap_ajax_spider", lambda _image: None)
    monkeypatch.setattr(pipeline, "probe_openapi_spec", lambda *_args: None)
    captured = {}
    original_write_plan = pipeline._write_auto_dast_plan

    def capture_plan(*args, **kwargs):
        captured["client_hint"] = kwargs.get("client_hint")
        return original_write_plan(*args, **kwargs)

    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        (directory / "report.json").write_text(json.dumps({"@version": "2.16.1", "site": []}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("http://example.test/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")

    monkeypatch.setattr(pipeline, "_write_auto_dast_plan", capture_plan)
    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    result = pipeline.run_zap_scan("http://example.test", profile="active", scan_preset="deep", target_type="auto")

    # More time increases the Active budget; it must not force a JavaScript
    # crawler when source/runtime evidence did not identify a modern web app.
    assert captured["client_hint"] is False
    assert result.discovery["scan_metadata"]["active_budget_minutes"] == 20


def test_complete_zap_report_survives_only_xml_prolog_client_spider_warning(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)

    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        (directory / "report.json").write_text(json.dumps({"site": []}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("http://example.test/\n", encoding="utf-8")
        output = "\n".join([
            "Job spider started",
            "Job spider finished, time taken: 00:00:00",
            "Job spiderClient started",
            "[Fatal Error] :1:1: Content is not allowed in prolog.",
            "Job spiderClient finished, time taken: 00:00:01",
            "Job report started",
            "Job report finished, time taken: 00:00:00",
        ])
        return SimpleNamespace(returncode=2, stdout=output, stderr="")

    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    findings = pipeline.run_zap_scan("http://example.test", profile="baseline",
                                     target_type="auto", client_hint=True)

    assert findings.discovery["recoverable_xml_prolog_warnings"] == 1


def test_preflight_requires_protected_control_before_claiming_login(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    calls = []
    monkeypatch.setattr(pipeline, "_verify_browser_login", lambda *args: calls.append(args) or True)
    auth = {"mode": "browser", "login_url": "http://localhost:5173/login",
            "verify_url": "http://localhost:5173/api/me", "username": "u", "password": "p"}
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda urls: {
        "target": {"reachable": True}, "login": {"reachable": True},
        "auth_check": {"reachable": True, "http_status": 200}})
    assert pipeline.run_dast_preflight("http://localhost:5173", auth=auth)["auth_status"] == "unverified"
    assert not calls
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda urls: {
        "target": {"reachable": True}, "login": {"reachable": True},
        "auth_check": {"reachable": True, "http_status": 401}})
    assert pipeline.run_dast_preflight("http://localhost:5173", auth=auth)["auth_status"] == "preflight_verified"
    assert len(calls) == 1


def test_browser_auth_diagnostic_keeps_only_matched_status_and_no_secrets():
    url = "http://example.test/api/me?secret=do-not-save"
    output = (f"Difference in response code values for message GET {url} Expected : 200 Received : 401\n"
              "Authorization: Bearer confidential-token\npassword=secret-password")
    diagnostic = pipeline._browser_auth_diagnostic(SimpleNamespace(returncode=2, stdout=output, stderr=""), url)
    assert diagnostic == {"verified": False, "reason": "authenticated_http_status", "http_status": 401}
    assert "secret" not in json.dumps(diagnostic)
    other = pipeline._browser_auth_diagnostic(SimpleNamespace(returncode=2, stdout=output, stderr=""),
                                               "http://example.test/different")
    assert other == {"verified": False, "reason": "zap_plan_failed", "exit_code": 2}
    assert "secret" not in json.dumps(other)


@pytest.mark.parametrize("output,returncode,reason", [
    ("Error sending message sentriai-auth-verify in job requestor : secret", 2, "verify_request_failed"),
    ("container could not start: secret", 125, "docker_runner_failed"),
    ("missing output: secret", 0, "verify_result_unavailable"),
])
def test_browser_auth_diagnostic_classifies_without_retaining_output(output, returncode, reason):
    diagnostic = pipeline._browser_auth_diagnostic(SimpleNamespace(returncode=returncode, stdout="", stderr=output),
                                                    "http://example.test/me")
    assert diagnostic["reason"] == reason
    assert diagnostic["verified"] is False
    assert "secret" not in json.dumps(diagnostic)


@pytest.mark.parametrize("error,reason", [
    (subprocess.TimeoutExpired("docker", 120), "zap_timeout"),
    (OSError("sensitive error"), "docker_start_failed"),
])
def test_browser_auth_diagnostic_handles_process_failures(monkeypatch, error, reason):
    monkeypatch.setattr(pipeline, "_prepare_form_auth_for_zap", lambda *args: {})
    def fail(*args, **kwargs):
        raise error
    monkeypatch.setattr(pipeline.subprocess, "run", fail)
    diagnostic = pipeline._verify_browser_login("http://example.test", "http://example.test/login",
        "http://example.test/me", {"username": "username-secret", "password": "password-secret"})
    assert diagnostic == {"verified": False, "reason": reason}


def test_preflight_reports_browser_diagnostic_without_claiming_login(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda urls: {
        "target": {"reachable": True, "http_status": 200}, "login": {"reachable": True, "http_status": 200},
        "auth_check": {"reachable": True, "http_status": 401}})
    monkeypatch.setattr(pipeline, "_verify_browser_login", lambda *args: {
        "verified": False, "reason": "authenticated_http_status", "http_status": 401})
    result = pipeline.run_dast_preflight("http://example.test", auth={
        "mode": "browser", "login_url": "http://example.test/login", "verify_url": "http://example.test/me"})
    assert result["auth_status"] == "unverified"
    assert result["auth_diagnostic"]["http_status"] == 401


def test_preflight_rejects_out_of_scope_verification(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    with pytest.raises(pipeline.ScannerError):
        pipeline.run_dast_preflight("http://localhost:5173", auth={
            "mode": "browser", "verify_url": "http://localhost:5001/api/me"})


def test_preflight_allows_explicit_extra_origin_without_inference(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "_verify_browser_login", lambda *args: True)
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda urls: {
        "target": {"reachable": True}, "extra_origin": {"reachable": True},
        "login": {"reachable": True}, "auth_check": {"reachable": True, "http_status": 401}})
    auth = {"mode": "browser", "login_url": "http://localhost:5173/login",
            "verify_url": "http://localhost:5001/api/me"}
    result = pipeline.run_dast_preflight("http://localhost:5173", auth=auth,
                                          extra_origin="http://localhost:5001")
    assert result["auth_status"] == "preflight_verified"


def test_openapi_scan_rejects_target_with_partial_path(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    with pytest.raises(pipeline.ScannerError, match="URL gốc"):
        pipeline.run_zap_scan("http://localhost:5001/api", profile="active", target_type="openapi",
                              api_definition_url="http://localhost:5001/openapi.json")


@pytest.mark.parametrize("mode,verifier", [("form", "_verify_form_login"), ("api_jwt", "_verify_api_login"),
                                            ("oauth2_password", "_verify_api_login")])
def test_preflight_form_and_api_need_protected_control(monkeypatch, mode, verifier):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    calls = []
    monkeypatch.setattr(pipeline, verifier, lambda *args: calls.append(args) or True)
    auth = {"mode": mode, "login_url": "http://localhost:5173/login",
            "verify_url": "http://localhost:5173/private"}
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda urls: {
        "target": {"reachable": True}, "login": {"reachable": True},
        "auth_check": {"reachable": True, "http_status": 302, "redirect_to_login": True}})
    assert pipeline.run_dast_preflight("http://localhost:5173", auth=auth)["auth_status"] == "preflight_verified"
    assert len(calls) == 1


def test_client_plan_exports_before_active(tmp_path):
    plan = json.loads(open(_write_client_spider_plan(str(tmp_path), "http://example.test", 1, 2), encoding="utf-8").read())
    kinds = [job["type"] for job in plan["jobs"]]
    assert kinds.index("spiderClient") < kinds.index("export") < kinds.index("activeScan")
    assert next(job for job in plan["jobs"] if job["type"] == "export")["parameters"]["type"] == "url"


def test_url_export_is_scoped_and_strips_sensitive_query(tmp_path):
    export = tmp_path / "urls.txt"
    export.write_text("https://example.test/a?token=secret\nhttps://example.test/a?x=2\n"
                      "https://elsewhere.test/a\nhttps://example.test:bad/a\n", encoding="utf-8")
    result = _read_discovered_urls(str(export), "https://example.test")
    assert result["urls"] == ["https://example.test/a"]
    assert result["total"] == 1
    assert result["origins"] == [{"origin": "https://example.test", "url_count": 1}]
    assert _read_discovered_urls(str(tmp_path / "missing"), "https://example.test") is None


def test_url_export_reports_empty_target_origin(tmp_path):
    export = tmp_path / "urls.txt"
    export.write_text("https://outside.test/a\n", encoding="utf-8")
    result = _read_discovered_urls(str(export), "https://example.test:5173")
    assert result["origins"] == [{"origin": "https://example.test:5173", "url_count": 0}]


def test_url_export_keeps_only_explicit_origins(tmp_path):
    export = tmp_path / "urls.txt"
    export.write_text("https://example.test:5173/a\nhttps://example.test:5001/api/me?token=secret\n"
                      "https://example.test:5002/private\n", encoding="utf-8")
    result = _read_discovered_urls(str(export), "https://example.test:5173",
                                   extra_origin="https://example.test:5001")
    assert result["total"] == 2
    assert result["origins"] == [{"origin": "https://example.test:5173", "url_count": 1},
                                 {"origin": "https://example.test:5001", "url_count": 1}]
    assert all("secret" not in value and "5002" not in value for value in result["urls"])


def test_two_origin_zap_report_excludes_unapproved_origin(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    def fake_run(command, **kwargs):
        directory = Path(command[command.index("-v") + 1].rsplit(":/zap/wrk:rw", 1)[0])
        instances = [{"uri": url} for url in ("http://example.test:5173/", "http://example.test:5001/api",
                                               "http://outside.test/private")]
        (directory / "report.json").write_text(json.dumps({"site": [{"alerts": [{"riskcode": "1", "instances": instances}]}]}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("http://example.test:5173/\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    findings = pipeline.run_zap_scan("http://example.test:5173", profile="baseline", target_type="auto",
                                     extra_origin="http://example.test:5001")
    assert {item["file_path"] for item in findings} == {"http://example.test:5173/", "http://example.test:5001/api"}


def test_old_informational_alerts_migrate_without_changing_other_findings(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE findings (id INTEGER PRIMARY KEY, tool TEXT, severity TEXT, raw_output TEXT)"))
        for ident, tool, severity, raw in [(1, "zap", "low", '{"alert":{"riskcode":"0"}}'),
                                           (2, "zap", "low", '{"alert":{"riskcode":"1"}}'),
                                           (3, "zap", "low", '{bad'),
                                           (4, "semgrep", "low", '{"alert":{"riskcode":"0"}}')]:
            conn.execute(text("INSERT INTO findings VALUES (:id,:tool,:severity,:raw)"),
                         {"id": ident, "tool": tool, "severity": severity, "raw": raw})
    migrate_schema(engine)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT severity FROM findings ORDER BY id")).scalars().all() == [
            "informational", "low", "low", "low"]


def test_migration_renames_only_legacy_eight_minute_deep_preset(tmp_path):
    engine = create_engine(f"sqlite:///{tmp_path / 'test.db'}")
    legacy_discovery = json.dumps({"scan_metadata": {"preset": "deep", "active_budget_minutes": 8}})
    with engine.begin() as conn:
        conn.execute(text("CREATE TABLE projects (id INTEGER PRIMARY KEY, dast_scan_preset TEXT)"))
        conn.execute(text("""
            CREATE TABLE scan_runs (
                id INTEGER PRIMARY KEY, project_id INTEGER, dast_scan_preset TEXT,
                dast_discovery_json TEXT
            )
        """))
        conn.execute(text("INSERT INTO projects (id, dast_scan_preset) VALUES (1, 'deep')"))
        conn.execute(text("""
            INSERT INTO scan_runs (id, project_id, dast_scan_preset, dast_discovery_json)
            VALUES (1, 1, 'deep', :payload)
        """), {"payload": legacy_discovery})

    migrate_schema(engine)
    with engine.begin() as conn:
        assert conn.execute(text("SELECT dast_scan_preset FROM projects WHERE id = 1")).scalar_one() == "advanced"
        assert conn.execute(text("SELECT dast_scan_preset FROM scan_runs WHERE id = 1")).scalar_one() == "advanced"
        migrated = json.loads(conn.execute(text("SELECT dast_discovery_json FROM scan_runs WHERE id = 1")).scalar_one())
        assert migrated["scan_metadata"]["preset"] == "advanced"
        conn.execute(text("UPDATE projects SET dast_scan_preset = 'deep' WHERE id = 1"))
        conn.execute(text("UPDATE scan_runs SET dast_scan_preset = 'deep' WHERE id = 1"))

    migrate_schema(engine)
    with engine.connect() as conn:
        assert conn.execute(text("SELECT dast_scan_preset FROM projects WHERE id = 1")).scalar_one() == "deep"
        assert conn.execute(text("SELECT dast_scan_preset FROM scan_runs WHERE id = 1")).scalar_one() == "deep"


def test_zap_keeps_all_instances_and_informational(monkeypatch):
    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    def fake_run(command, **kwargs):
        mount = command[command.index("-v") + 1]
        directory = Path(mount.rsplit(":/zap/wrk:rw", 1)[0])
        alert = {"riskcode": "0", "alert": "Modern Web Application", "pluginid": "10109",
                 "instances": [{"uri": f"https://example.test/{i}"} for i in range(12)]}
        (directory / "report.json").write_text(json.dumps({"site": [{"alerts": [alert]}]}), encoding="utf-8")
        (directory / "discovered-urls.txt").write_text("https://example.test/a?secret=x\n", encoding="utf-8")
        return SimpleNamespace(returncode=0, stdout="", stderr="")
    monkeypatch.setattr(pipeline.subprocess, "run", fake_run)
    findings = pipeline.run_zap_scan("https://example.test", "active", web_discovery="client")
    assert len(findings) == 12
    assert all(item["severity"] == "informational" for item in findings)
    assert "instances" not in findings[0]["raw"]["alert"]
    assert findings.discovery["urls"] == ["https://example.test/a"]


def test_auth_header_has_strict_url_scope_and_shlex_keeps_bearer():
    target = "https://example.test:443/api"
    options = pipeline._zap_header_replacer_config("Authorization", "Bearer safe-test-token", target)
    scope = next(item.split(".url=", 1)[1] for item in options if ".url=" in item)
    assert re.match(scope, "https://example.test:443/api/users?x=1")
    assert not re.match(scope, "https://example.test:443.evil.test/api")
    assert not re.match(scope, "https://example.test:444/api")
    assert not re.match(scope, "https://example.test:443/api-other")
    tokens = [token for item in options for token in ("-config", item.removeprefix("-config "))]
    assert shlex.split(shlex.join(tokens)) == tokens


def test_browser_auth_plan_does_not_embed_credentials(tmp_path):
    plan = json.loads(Path(pipeline._write_client_spider_plan(
        str(tmp_path), "http://example.test", 1, 2, "http://example.test/login"
    )).read_text(encoding="utf-8"))
    context = plan["env"]["contexts"][0]
    assert context["authentication"]["method"] == "browser"
    assert context["users"][0]["credentials"]["password"] == "${SENTRIAI_DAST_PASSWORD}"
    jobs = {job["type"]: job for job in plan["jobs"]}
    assert jobs["spiderClient"]["parameters"]["user"] == "sentriai-test-user"
    assert jobs["activeScan"]["parameters"]["user"] == "sentriai-test-user"
def test_active_receipt_reads_deep_json_and_xml_without_exposing_secrets(tmp_path):
    payload = {"password": "secret-password", "value": "UNION SELECT 1"}
    for _ in range(40):
        payload = {"nested": payload}
    xml = "<nested>" * 40 + "<value>UNION SELECT 2</value><password>secret-password</password>" + "</nested>" * 40
    har = tmp_path / "active.har"
    entries = []
    for index, (mime, body) in enumerate((("application/json", json.dumps(payload)), ("application/xml", xml))):
        entries.append({"request": {"method": "POST", "url": f"http://example.test/item-{index}",
                                    "headers": [{"name": "X-ZAP-Scan-ID", "value": "1"}],
                                    "postData": {"mimeType": mime, "text": body}}})
    har.write_text(json.dumps({"log": {"entries": entries}}), encoding="utf-8")
    result = _read_active_attempted_requests(str(har), "http://example.test")
    assert result["total"] == 2
    serialized = json.dumps(result)
    assert "UNION SELECT 1" in serialized and "UNION SELECT 2" in serialized
    assert "secret-password" not in serialized
    assert all(not item["request_values"]["truncated"] for item in result["items"])


def test_dast_comparison_keeps_all_entries():
    items = [SimpleNamespace(fingerprint=str(i), severity="low", tool="zap", rule_id=str(i)) for i in range(60)]
    assert len(compare_dast_findings(items, [])["added"]) == 60
    assert len(compare_dast_profiles([], items)["active_only_findings"]) == 60
    from dast.dast_coverage import compare_discovered_requests
    current = {"requests": {"items": [{"method": "GET", "url": f"http://example.test/{i}"} for i in range(60)]}}
    previous = {"requests": {"items": []}}
    assert len(compare_discovered_requests(current, previous)["added"]) == 60
