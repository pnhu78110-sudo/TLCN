from types import SimpleNamespace

import pytest
from werkzeug.datastructures import MultiDict

from dast.detail_tables import active_plan_counts, saved_detail_tables


def row(method, path):
    return {"method": method, "url": "https://sample.test" + path}


def test_saved_plan_counts_compare_unique_pairs_and_do_not_count_requests_as_endpoints():
    plan = [row("GET", "/catalog"), row("GET", "/profile"), row("GET", "/catalog")]
    attempted = [row("GET", "/catalog"), row("GET", "/catalog"), row("POST", "/profile")]
    snapshot = {"active_routes": {
        "planned": plan, "planned_total": 3, "mode": "incremental", "route_evidence_version": 2,
        "receipt_available": True, "evidence": "zap_har_after_active_marker", "attempted": attempted,
    }}
    progress = {"unmatched_active_requests": [row("POST", "/profile"), row("POST", "/profile")]}
    assert active_plan_counts(snapshot, progress) == {"planned": 2, "matched": 1, "missing": 1, "outside": 1}


@pytest.mark.parametrize("receipt_delta", [
    {"planned_total": 3},
    {"planned": [row("GET", "/{value}")]},
    {"mode": "full_scope"},
    {"route_evidence_version": 1},
])
def test_saved_plan_mismatch_does_not_create_a_missing_count(receipt_delta):
    receipt = {"planned": [row("GET", "/catalog")], "planned_total": 1, "mode": "incremental",
               "route_evidence_version": 2, "receipt_available": True, "evidence": "zap_har_after_active_marker",
               "attempted": []}
    receipt.update(receipt_delta)
    counts = active_plan_counts({"active_routes": receipt}, {})
    assert counts["planned"] is counts["matched"] is counts["missing"] is None


def test_saved_plan_keeps_a_supported_zero_separate_from_missing_receipt():
    receipt = {"planned": [], "planned_total": 0, "mode": "incremental",
               "route_evidence_version": 2, "receipt_available": True, "evidence": "zap_har_after_active_marker",
               "attempted": []}
    progress = {"unmatched_active_requests": []}
    assert active_plan_counts({"active_routes": receipt}, progress) == dict(planned=0, matched=0, missing=0, outside=0)
    receipt["receipt_truncated"] = True
    assert active_plan_counts({"active_routes": receipt}, progress) == dict(planned=0, matched=None, missing=None, outside=None)
    snapshot = {"active_routes": receipt, "scan_metadata": {"automation_jobs": ["spider"]}}
    assert active_plan_counts(snapshot, progress) == dict(planned=None, matched=None, missing=None, outside=None)


def test_saved_detail_pages_limit_rows_and_preserve_filters():
    def example(index, method, origin):
        return {"url": f"{origin}/example-{index:03d}", "requests": [{"method": method}], "origin": origin,
                "progress": {"comparison_group": "new"}}
    origin, extra = "https://sample.test", "https://other.test"
    rows = [example(i, "GET", origin) for i in range(37)] + [example(40, "POST", extra)]
    run = SimpleNamespace(dast_discovery={}, dast_discovery_view={
        "rows": rows, "origins": [(origin, "Target"), (extra, "Backend")], "methods": ["GET", "POST"],
    })
    tabs = saved_detail_tables(run, MultiDict({"dast_table": "urls", "dast_page": "2", "dast_q": "EXAMPLE",
                                             "dast_origin": origin, "dast_method": "GET", "dast_state": "new"}))
    page = tabs["urls"]
    assert page["total"] == 38 and page["count"] == 37
    assert page["start"] == 21 and page["end"] == 37 and len(page["rows"]) == 17
    assert page["next"] is None and page["previous"]["dast_origin"] == origin
    assert page["previous"]["dast_q"] == "EXAMPLE" and page["previous"]["dast_method"] == "GET"
    empty = saved_detail_tables(run, MultiDict({"dast_table": "urls", "dast_q": "absent"}))["urls"]
    assert empty["total"] == 38 and not empty["rows"] and empty["count"] == 0



def test_active_table_preserves_evidence_in_one_filtered_list():
    from copy import deepcopy
    saved = {
        "rows": [
            {"state": "current", "active_this_run": True, "method": "GET", "url": "https://example.test/a",
             "active_http_status_labels": ["200"], "request_rule_ids": [1]},
            {"state": "current", "active_this_run": True, "method": "GET", "url": "https://example.test/a",
             "active_http_status_labels": ["302"], "request_rule_ids": [2]},
            {"state": "previous", "eligible": True, "method": "GET", "url": "https://example.test/old",
             "last_active_run_id": 35},
            {"state": "unknown", "eligible": True, "method": "GET", "url": "https://example.test/new",
             "http_status_labels": ["200"]},
        ],
        "unmatched_active_requests": [
            {"method": "POST", "url": "https://example.test/a", "http_statuses": [404]},
            *[{"method": "GET", "url": f"https://other.test/row-{i}", "http_statuses": [200]}
              for i in range(25)]
        ],
    }
    original = deepcopy(saved)
    run = SimpleNamespace(dast_discovery={}, dast_discovery_view={}, dast_route_progress=saved)
    def page(**args):
        return saved_detail_tables(run, MultiDict(dict(dast_table="active", **args)), tab="active")["active"]
    rows = page(dast_state="current", dast_q="example.test")["rows"]
    assert len(rows) == 2 and rows[0]["codes"] == {"200", "302"} and rows[0]["rules"] == [(1, None), (2, None)]
    assert rows[1]["method"] == "POST" and rows[1]["codes"] == {"404"}
    assert "dast_state" not in page(dast_state="previous")["params"]
    assert {r["url"] for r in page(dast_state="missing")["rows"]} == {
        "https://example.test/new", "https://example.test/old"}
    unknown = page(dast_state="missing")["rows"][0]
    assert not unknown["codes"] and "discovery_codes" not in unknown
    next_page = page(dast_state="current", dast_q="other.test")["next"]
    assert next_page["dast_page"] == 2 and next_page["dast_state"] == "current"
    assert len(saved_detail_tables(run, MultiDict(next_page), tab="active")["active"]["rows"]) == 5
    assert saved == original


def test_source_view_separates_observations_from_compatible_origin_and_handles_masking():
    import json
    from copy import deepcopy
    origin = "http://host.docker.internal:7100"
    entry = dict(method="GET", origin_scope="target", path="/docs", url=origin + "/docs",
                 sources=["DAST trước"], selected=True)
    fallback = dict(entry, sources=["Danh sách kiểm thử"])
    masked = dict(fallback, path="/post/{value}", url=origin + "/post/{value}")
    seed = dict(version=4, auth_context_key="B", previous_dast_run_id=12, code_run_id=7,
                seed_routes=[fallback, masked], inventory_candidates=[dict(entry, url=None), dict(masked, sources=["DAST trước"])],
                code_route_candidates=[dict(method="GET", path="/test", source_kind="combined")])
    data = dict(scan_guidance=seed, active_routes={"planned": [fallback, masked]},
                auth_context_kind="public", auth_context_key="B")
    run = SimpleNamespace(dast_discovery=data, dast_discovery_view={}, dast_target_snapshot="http://localhost:7100",
                          dast_discovery_json=json.dumps(data))
    original = deepcopy(data)
    def earlier(i, context, url):
        return SimpleNamespace(id=i, scan_profile="baseline", dast_discovery_json=json.dumps(
            dict(urls=[url], auth_context_key=context, auth_context_kind="public")))
    history = [earlier(8,"A",entry["url"]), earlier(9,"B",entry["url"]), earlier(10,"B",origin + "/docs/"),
               earlier(11,"B","https://other.test/docs"), earlier(12,"A",entry["url"])]
    def rows():
        return saved_detail_tables(run, MultiDict(), tab="sources", history=history,
                                   run_numbers={i: i - 6 for i in range(7, 14)})["seed"]["rows"]
    first, hidden, code, _ = rows()
    assert first["seen_numbers"] == [2, 3, 6]
    assert first["source_labels"] == ["Kế hoạch Active", "DAST #3 (đối chiếu)"]
    assert hidden["masked_path"] and "seen_numbers" not in hidden
    assert hidden["source_labels"] == ["Kế hoạch Active"]
    assert code["source_labels"] == ["Code Scan #1", "Tài liệu API"]
    assert first["display_url"] == entry["url"]
    history.append(earlier(13,"B",entry["url"]))
    assert rows()[0]["source_labels"] == ["Kế hoạch Active"]
    assert data == original


def test_previous_active_http_and_rule_names_never_used_on_current_page():
    import json
    target = row("GET", "/previous")
    record = dict(target, rule_ids=[60, 70], http_statuses=[302])
    prior = dict(auth_context_key="one", requests={"items": [target]},
                 active_routes=dict(receipt_available=True, evidence="zap_har_after_active_marker",
                                    context_key="one", attempted=[record, dict(record, method="POST", http_statuses=[404])]),
                 active_rule_evidence=dict(source="zap_active_scan_views", policy={"60": True, "71": True},
                                           rule_names={"60": "First rule", "71": "Unrelated"}))
    previous = SimpleNamespace(id=111, scan_profile="active", dast_discovery_json=json.dumps(prior))
    run = SimpleNamespace(id=115, dast_discovery={"auth_context_key": "one"}, dast_discovery_view={},
                          dast_route_progress={"rows": [dict(target, eligible=True, state="previous",
                            last_active_run_id=111, http_status_labels=["200"], active_http_status_labels=["500"])]})
    def rendered():
        return saved_detail_tables(run, MultiDict(), tab="active", history=[previous],
                                   run_numbers={111: 4, 115: 6})["active"]["rows"][0]
    value = rendered()
    assert value["sent_number"] is None and value["state"] == "missing"
    assert not value["codes"] and not value["rules"]
    run.dast_discovery["auth_context_key"] = "other"
    assert not rendered()["codes"] and not rendered()["rules"]


def test_per_url_source_id_wins_over_history_and_follows_project_renumbering():
    import json
    from copy import deepcopy

    target = "https://sample.test"
    entry = dict(method="GET", path="/docs", url=target + "/docs", origin_scope="target",
                 sources=["Route Code Scan", "DAST trước"], code_run_id=41, source_run_id=45)
    hidden = dict(entry, path="/{value}", url=target + "/{value}", source_run_id=46)
    unknown = dict(entry, source_run_id=None)
    data = dict(auth_context_kind="public", auth_context_key="context", scan_guidance=dict(
        version=4, auth_context_key="context", previous_dast_run_id=46, code_run_id=41,
        seed_routes=[entry, hidden, unknown], inventory_candidates=[dict(entry, selected=True)]))
    run = SimpleNamespace(dast_discovery=data, dast_discovery_view={}, dast_target_snapshot=target,
                          dast_discovery_json=json.dumps(data))
    original = deepcopy(data)
    history = [SimpleNamespace(id=i, scan_profile="baseline", dast_discovery_json=json.dumps(
        dict(urls=[entry["url"]], auth_context_key="context", auth_context_kind="public"))) for i in (45, 46)]
    def rows(numbers):
        return saved_detail_tables(run, MultiDict(), tab="sources", history=history,
                                   run_numbers=numbers)["seed"]["rows"]
    first, masked, uncertain, _ = rows({41: 1, 45: 3, 46: 4})
    assert first["source_labels"] == ["Code Scan #1", "DAST #3"] and first["seen_numbers"] == [3, 4]
    assert masked["source_labels"] == ["Code Scan #1", "DAST #4"] and masked["masked_path"]
    assert uncertain["source_labels"] == ["Code Scan #1", "Danh mục DAST"]
    after = rows({41: 1, 46: 2})
    assert after[0]["source_labels"] == ["Code Scan #1", "Danh mục DAST"]
    assert after[1]["source_labels"] == ["Code Scan #1", "DAST #2"]
    assert data == original
