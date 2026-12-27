import json
from types import SimpleNamespace

from dast.dast_coverage import (passive_receipts_by_url, summarize_active_route_progress,
                                summarize_baseline_url_progress)


def run(run_id, profile, data, status="completed"):
    return SimpleNamespace(id=run_id, scan_profile=profile, status=status,
                           dast_discovery_json=json.dumps(data))


def request(path, method="GET"):
    return {"method": method, "url": "http://example.test" + path}


def receipt(attempted, planned=None, context="same", **kwargs):
    planned = attempted if planned is None else planned
    return {"context_key": context, "receipt_available": True, "evidence": "zap_har_after_active_marker",
            "route_evidence_version": 2,
            "attempted": list(attempted), "planned": list(planned), "planned_total": len(planned),
            "eligible_total": len(planned), **kwargs}


def test_progress_merges_evidence_and_keeps_auth_contexts_separate():
    baseline = run(1, "baseline", {"auth_context_key": "same", "requests": {"items": [
        request("/old"), request("/next"), request("/body", "POST")]}})
    previous = run(2, "active", {"auth_context_key": "same", "requests": {"items": []},
                                  "active_routes": receipt([request("/old")])})
    other_account = run(3, "active", {"auth_context_key": "other", "active_routes": receipt(
        [request("/pending")], context="other")})
    planned = [request("/next"), request("/pending"), request("/from-code")]
    current = run(4, "active", {"auth_context_key": "same", "requests": {"items": [
        request("/next"), request("/body", "POST")]},
        "scan_guidance": {"code_run_id": 7, "seed_routes": [{"method": "GET", "path": "/from-code",
                         "sources": ["Route Code Scan"]}]},
        "active_routes": receipt([request("/next")], planned, eligible_total=4)})

    result = summarize_active_route_progress(current, [baseline, previous, other_account], retained_run_ids={7})
    rows = {(row["method"], row["url"].split(".test")[-1]): row for row in result["rows"]}
    assert rows[("GET", "/old")]["state"] == "previous"
    assert rows[("GET", "/old")]["last_active_run_id"] == 2
    assert rows[("GET", "/next")]["state"] == "current"
    assert rows[("GET", "/next")]["source_run_id"] == 1
    assert rows[("GET", "/pending")]["state"] == "pending"
    assert rows[("GET", "/pending")]["active_contexts"] == {("unknown", False): 3}
    assert rows[("GET", "/from-code")]["source_run_id"] == 7
    assert rows[("POST", "/body")]["state"] == "manual"
    assert not result["all_sent"]

    # Deleting the only prior receipt keeps the Baseline observation, not its Active status.
    after_deletion = summarize_active_route_progress(current, [baseline, other_account], retained_run_ids=set())
    assert next(row for row in after_deletion["rows"] if row["url"].endswith("/old"))["state"] == "pending"
    assert next(row for row in after_deletion["rows"] if row["url"].endswith("/from-code"))["source_run_id"] is None


def test_previous_selected_masked_route_remains_visible_in_progress():
    masked = {**request("/orders/{value}"), "route_id": "a" * 64}
    previous = run(1, "active", {"auth_context_key": "same",
        "active_routes": receipt([masked], [masked])})
    current = run(2, "active", {"auth_context_key": "same", "requests": {"items": []},
        "active_routes": receipt([], [request("/next")])})
    result = summarize_active_route_progress(current, [previous])
    row = next(item for item in result["rows"] if "{value}" in item["url"])
    assert row["state"] == "previous" and row["eligible"]
    assert row["last_active_run_id"] == previous.id


def test_previous_active_evidence_is_visible_across_auth_contexts_without_marking_current_complete():
    previous = run(1, "active", {"auth_context_key": "public-key", "auth_context_kind": "public",
                                 "active_routes": receipt([request("/old"), request("/shared")], context="public-key")})
    current = run(2, "active", {"auth_context_key": "auth-key", "auth_context_kind": "authenticated",
        "requests": {"items": [request("/shared")]},
        "active_routes": receipt([request("/shared")], [request("/shared")], context="auth-key")})
    result = summarize_active_route_progress(current, [previous])
    rows = {row["url"].rsplit("/", 1)[-1]: row for row in result["rows"]}
    assert rows["old"]["state"] == "other" and rows["old"]["last_active_run_id"] is None
    assert rows["old"]["active_contexts"] == {("public", False): 1}
    assert rows["old"]["previous_active_contexts"] == {("public", False): 1}
    assert rows["shared"]["state"] == "current"
    assert rows["shared"]["active_contexts"] == {("public", False): 1, ("authenticated", True): 2}
    assert rows["shared"]["previous_active_contexts"] == {("public", False): 1}
    assert result["all_sent"]
    assert {row["url"] for row in summarize_active_route_progress(current, [])["rows"]} == {"http://example.test/shared"}


def test_current_receipt_does_not_hide_previous_same_context():
    previous = run(1, "active", {"auth_context_key": "same", "auth_context_kind": "public",
                                 "active_routes": receipt([request("/shared")])})
    current = run(2, "active", {"auth_context_key": "same", "auth_context_kind": "public",
                                "active_routes": receipt([request("/shared")])})
    row = summarize_active_route_progress(current, [previous])["rows"][0]
    assert row["state"] == "current"
    assert row["previous_active_contexts"] == {("public", True): 1}


def test_active_only_request_is_not_added_to_route_list():
    current = run(2, "active", {"auth_context_key": "same", "auth_context_kind": "public",
                                "requests": {"items": []},
                                "active_routes": receipt([{**request("/WEB-INF/test.xml"), "http_statuses": [404]}], planned=[])})
    result = summarize_active_route_progress(current, [])
    assert result["rows"] == []
    assert result["unmatched_active_requests"] == [{"method": "GET", "url": "http://example.test/WEB-INF/test.xml",
                                                   "http_statuses": [404], "samples": []}]

    current.dast_discovery_json = json.dumps({"auth_context_key": "same", "requests": {"items": []},
                                             "active_routes": {"attempted": [request("/unverified")]}})
    result = summarize_active_route_progress(current, [])
    assert not result or all(row["source_label"] != "Request Active" for row in result["rows"])


def test_newly_discovered_route_is_deferred_even_if_active_probe_matches_it():
    active = receipt([request("/new")], planned=[])
    active["mode"] = "incremental"
    current = run(2, "active", {"auth_context_key": "same", "urls": ["http://example.test/new"],
                                "requests": {"items": [request("/new")]}, "active_routes": active})
    result = summarize_active_route_progress(current, [])
    assert result["rows"][0]["state"] != "current"
    assert result["unmatched_active_requests"][0]["url"].endswith("/new")


def test_unmatched_active_requests_are_deduplicated_and_secrets_not_shown():
    active = receipt([
        {**request("/probe"), "http_statuses": [404], "request_values": {"samples": [
            {"location": "query", "value": "<script>alert(1)</script>"},
            {"location": "query", "value": "password=supersecret"}]}},
        {**request("/probe"), "http_statuses": [500]},
    ], planned=[])
    current = run(2, "active", {"auth_context_key": "same", "requests": {"items": []}, "active_routes": active})
    result = summarize_active_route_progress(current, [])
    assert len(result["unmatched_active_requests"]) == 1
    assert result["unmatched_active_requests"][0]["http_statuses"] == [404, 500]
    assert "supersecret" not in json.dumps(result)


def test_completion_requires_actual_complete_receipts_and_full_plan():
    planned = [request("/a"), request("/b")]
    data = {"auth_context_key": "same", "requests": {"items": planned, "truncated": False},
            "active_routes": receipt(planned, planned)}
    current = run(2, "active", data)
    result = summarize_active_route_progress(current, [])
    assert result["all_sent"]
    assert all(row["state"] == "current" for row in result["rows"])

    data["active_routes"]["receipt_truncated"] = True
    assert not summarize_active_route_progress(run(2, "active", data), [])["all_sent"]
    data["active_routes"]["receipt_truncated"] = False
    data["active_routes"]["evidence"] = "zap_har_before_after_delta"
    missing_marker = summarize_active_route_progress(run(2, "active", data), [])
    assert not missing_marker["all_sent"]
    assert all(row["state"] == "unknown" for row in missing_marker["rows"])
    data["active_routes"]["evidence"] = "zap_har_after_active_marker"
    data["active_routes"]["planned_total"] = 3
    assert not summarize_active_route_progress(run(2, "active", data), [])["all_sent"]
    assert not summarize_active_route_progress(run(2, "active", data, status="stopped"), [])["all_sent"]

    data["active_routes"]["planned_total"] = 2
    incomplete_history = run(1, "baseline", {"auth_context_key": "same",
                                               "requests": {"items": [], "truncated": True}})
    assert not summarize_active_route_progress(run(2, "active", data), [incomplete_history])["all_sent"]


def test_large_har_is_reported_without_inventing_active_results():
    current = run(4, "active", {"requests": {"items": []}, "active_routes": {
        "receipt_available": False, "receipt_error": "har_too_large"}})
    progress = summarize_active_route_progress(current, [])
    assert progress["receipt_error"] == "har_too_large"
    assert not progress["receipt_confirmed"] and not progress["all_sent"]


def test_baseline_progress_uses_exact_url_receipts_and_retained_context():
    urls = ["http://example.test/items/1", "http://example.test/items/2", "http://example.test/old"]
    previous = run(1, "baseline", {"auth_context_key": "same", "auth_context_kind": "public",
        "urls": urls, "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0, True, 50]},
        "requests": {"items": [request("/old")]}})
    other_account = run(2, "baseline", {"auth_context_key": "other", "urls": ["http://example.test/private"],
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]}})
    current = run(3, "baseline", {"auth_context_key": "same", "auth_context_kind": "public",
        "urls": ["http://example.test/items/2", "http://example.test/new"],
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [1]},
        "requests": {"items": [{**request("/new"), "http_statuses": [404]}]}})
    result = summarize_baseline_url_progress(current, [previous, other_account])
    rows = {row["url"]: row for row in result["rows"]}
    assert rows["http://example.test/items/1"]["passive_run_id"] == 1
    assert rows["http://example.test/items/2"]["passive_run_id"] is None
    assert rows["http://example.test/items/2"]["first_run_id"] == 1
    assert rows["http://example.test/items/2"]["seen_run_ids"] == [1, 3]
    assert rows["http://example.test/new"]["passive_run_id"] == 3
    assert rows["http://example.test/new"]["passive_requests"] == [{"method": "GET", "statuses": [404]}]
    assert rows["http://example.test/items/1"]["passive_requests"] == []
    assert rows["http://example.test/new"]["active_options"][0]["http_status_labels"] == ["404 (không tìm thấy)"]
    assert rows["http://example.test/private"]["active_eligible"]
    assert not result["incomplete"]
    assert {key: result['comparison'][key] for key in ('previous_run_id', 'same_context', 'shared', 'new', 'missing')} == {"previous_run_id": 2, "same_context": False, "shared": 0, "new": 2, "missing": 1}

    after_delete = summarize_baseline_url_progress(current, [])
    assert "http://example.test/items/1" not in {row["url"] for row in after_delete["rows"]}
    no_context = run(4, "baseline", {"urls": ["http://example.test/new"]})
    assert len(summarize_baseline_url_progress(no_context, [previous])["rows"]) == 4
    assert passive_receipts_by_url([run(5, "active", {"urls": urls,
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]}})]) == {}


def test_baseline_404_is_evaluated_per_authentication_context():
    public = run(1, "baseline", {"auth_context_key": "public", "urls": ["http://example.test/private"],
        "requests": {"items": [{**request("/private"), "http_statuses": [404]}]}})
    auth = run(2, "baseline", {"auth_context_key": "auth", "urls": ["http://example.test/private"],
        "requests": {"items": [{**request("/private"), "http_statuses": [200]}]}})
    row = summarize_baseline_url_progress(auth, [public])["rows"][0]
    assert row["active_eligible"]
    public_again = run(3, "baseline", {"auth_context_key": "public", "urls": ["http://example.test/private"],
        "requests": {"items": []}})
    row = summarize_baseline_url_progress(public_again, [public, auth])["rows"][0]
    assert not row["active_eligible"] and row["active_deep_only"] and "404" in row["active_seed_reason"]


def test_baseline_seed_filter_uses_existing_safety_rules_and_explains_rejections():
    current = run(3, "baseline", {
        "urls": ["http://example.test/products", "http://example.test/static/app.js",
                 "http://example.test/logout", "http://example.test/orders/%7Bid%7D"],
        "requests": {"items": [{**request("/products"), "http_statuses": [404]}]},
    })
    rows = {row["url"]: row for row in summarize_baseline_url_progress(current, [])["rows"]}
    assert not rows["http://example.test/products"]["active_eligible"]
    assert rows["http://example.test/products"]["active_deep_only"]
    assert rows["http://example.test/products"]["active_options"][0]["http_status_labels"] == ["404 (không tìm thấy)"]
    assert "HTTP 404" in rows["http://example.test/products"]["active_seed_reason"]
    assert not rows["http://example.test/static/app.js"]["active_eligible"]
    assert "Tài nguyên tĩnh" in rows["http://example.test/static/app.js"]["active_seed_reason"]
    assert not rows["http://example.test/logout"]["active_eligible"]
    assert "thay đổi dữ liệu" in rows["http://example.test/logout"]["active_seed_reason"]
    assert not rows["http://example.test/orders/%7Bid%7D"]["active_eligible"]
    assert "giá trị cụ thể" in rows["http://example.test/orders/%7Bid%7D"]["active_seed_reason"]

    current.dast_target_snapshot = "http://example.test/app"
    current.dast_discovery_json = json.dumps({"urls": ["http://example.test/app/app/page"]})
    repeated = summarize_baseline_url_progress(current, [])["rows"][0]
    assert not repeated["active_eligible"]
    assert "lặp tiền tố" in repeated["active_seed_reason"]


def test_active_source_records_discovery_from_a_different_account_history():
    old = run(1, "baseline", {"auth_context_key": "other", "requests": {"items": [request("/private")]}})
    current = run(2, "active", {"auth_context_key": "same", "requests": {"items": [request("/private")]},
                               "active_routes": receipt([])})
    row = summarize_active_route_progress(current, [old])["rows"][0]
    assert row["source_run_id"] == 1


def test_active_includes_site_tree_urls_and_only_compares_compatible_complete_history():
    previous = run(1, "baseline", {"auth_context_key": "same", "urls": ["http://example.test/old", "http://example.test/shared"], "requests": {"items": []}})
    current = run(2, "active", {"auth_context_key": "same", "urls": ["http://example.test/shared", "http://example.test/new"], "requests": {"items": []}, "active_routes": receipt([])})
    result = summarize_active_route_progress(current, [previous])
    assert {row["url"] for row in result["rows"]} == {"http://example.test/old", "http://example.test/shared", "http://example.test/new"}
    assert {key: result['comparison'][key] for key in ('previous_run_id', 'same_context', 'shared', 'new', 'missing')} == {"previous_run_id": 1, "same_context": True, "shared": 1, "new": 1, "missing": 1}
    previous.dast_discovery_json = json.dumps({"auth_context_key": "same", "urls": [], "truncated": True})
    assert summarize_active_route_progress(current, [previous])["comparison"] is None


def test_active_discovery_includes_retained_urls_and_its_passive_receipt():
    baseline = run(1, "baseline", {"auth_context_key": "same", "urls": ["http://example.test/shared"],
        "requests": {"items": []}})
    current = run(2, "active", {"auth_context_key": "same", "urls": ["http://example.test/shared", "http://example.test/new", "http://example.test/logout"],
        "requests": {"items": [{**request("/new"), "http_statuses": [200]}]},
        "active_routes": {"route_evidence_version": 2, "discovery_isolated": True},
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [1]}})
    rows = {row["url"]: row for row in summarize_baseline_url_progress(current, [baseline])["rows"]}
    assert rows["http://example.test/shared"]["seen_run_ids"] == [1, 2]
    assert rows["http://example.test/new"]["passive_run_id"] == 2
    assert rows["http://example.test/new"]["active_eligible"]
    assert not rows["http://example.test/logout"]["active_eligible"]
    assert rows["http://example.test/logout"]["active_seed_reason"]


def test_active_queue_includes_baseline_urls_from_other_auth_context():
    previous = run(1, "baseline", {"auth_context_key": "public", "urls": ["http://example.test/shared"],
        "requests": {"items": []}})
    current = run(2, "active", {"auth_context_key": "authenticated", "urls": [],
        "requests": {"items": []}, "active_routes": {"route_evidence_version": 2}})
    rows = summarize_active_route_progress(current, [previous])["rows"]
    assert any(row["url"] == "http://example.test/shared" and row["eligible"] for row in rows)


def test_legacy_active_only_url_is_not_presented_as_eligible():
    old = run(2, "active", {"urls": ["http://example.test/unknown"], "requests": {"items": []}})
    row = summarize_baseline_url_progress(old, [])["rows"][0]
    assert not row["active_eligible"]
    assert row["active_seed_reason"]


def test_unmatched_active_distinguishes_planned_path_and_prior_receipt():
    from dast.dast_coverage import unmatched_active_requests

    active = receipt([dict(request("/planned"), method="POST"), request("/prior"), request("/new")],
                     planned=[request("/planned")])
    active["mode"] = "incremental"
    active["previous_attempted"] = [request("/prior")]
    rows = {item["url"].rsplit("/", 1)[1]: item for item in unmatched_active_requests({"active_routes": active})}
    assert rows["planned"]["different_planned_method"]
    assert rows["prior"]["seen_in_previous_active"]
    assert "seen_in_previous_active" not in rows["new"]
    assert "different_planned_method" not in rows["new"]


def test_discovery_receipt_shows_profile_and_groups_only_same_source_url_method():
    host = "http://example.test"
    previous = run(1, "baseline", {
        "urls": [host], "auth_context_key": "same",
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]},
        "requests": {"items": [{"method": "GET", "url": host, "http_statuses": [404]}]},
    })
    current = run(2, "active", {
        "urls": [host + "/", host + "/unknown", host + "/other"],
        "auth_context_key": "same",
        "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0, 1, 2]},
        "requests": {"items": [
            {"method": "GET", "url": host},
            {"method": "GET", "url": host + "/?view=all", "http_statuses": [200, 304]},
            {"method": "GET", "url": host + "/", "http_statuses": [200]},
            {"method": "POST", "url": host + "/", "http_statuses": [201]},
            {"method": "GET", "url": host + "/unknown"},
            {"method": "GET", "url": host + "/other", "http_statuses": [401]},
        ]},
    })
    rows = {item["url"]: item for item in summarize_baseline_url_progress(current, [previous])["rows"]}
    root = rows[host + "/"]
    assert (root["passive_profile"], root["passive_run_id"]) == ("active", 2)
    assert root["passive_requests"] == [{"method": "GET", "statuses": [200, 304]},
                                         {"method": "POST", "statuses": [201]}]
    assert rows[host + "/unknown"]["passive_requests"] == [{"method": "GET", "statuses": []}]
    assert rows[host + "/other"]["passive_requests"] == [{"method": "GET", "statuses": [401]}]
