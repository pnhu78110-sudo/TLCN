from dast.dast_coverage import unmatched_active_requests
from dast.endpoint_evidence_view import active_origin_evidence, endpoint_contract, endpoint_label, label_active_routes


def test_classify_endpoint_using_origin_declaration_and_http_evidence():
    backend = "http://api.example.test:8000"
    frontend = "http://web.example.test:3000"
    contract = endpoint_contract({"openapi_routes": [
        {"origin": backend + "/catalog", "method": "GET", "path": "/v2/items"},
        {"method": "GET", "path": "/unscoped"},
    ]})

    assert endpoint_label("GET", backend + "/catalog/v2/items", [], contract) == "Operation khai báo trong OpenAPI"
    assert endpoint_label("POST", backend + "/catalog/v2/items", [], contract) == "Chưa xác nhận endpoint"
    assert endpoint_label("GET", frontend + "/catalog/v2/items", [], contract) == "Chưa xác nhận endpoint"
    assert "Tiền tố" in endpoint_label("GET", backend + "/catalog/v2", [404], contract)
    assert endpoint_label("GET", backend + "/catalog/v20", [404], contract) == "Chưa xác nhận endpoint"
    assert endpoint_label("GET", backend + "/catalog/v2", [], contract) == "Chưa xác nhận endpoint"
    assert endpoint_label("GET", frontend + "/catalog/v2", [404], contract) == "Chưa xác nhận endpoint"
    assert endpoint_label("GET", frontend + "/home", [200], contract) == "Có phản hồi HTTP 2xx"
    assert endpoint_label("GET", backend + "/probe", [200], contract, observed_before=False) == "Chỉ ghi nhận trong yêu cầu Active"


def test_origin_summary_keeps_discovery_and_previous_requests_out_of_current_evidence():
    frontend = "http://web.example.test:3000"
    backend = "http://api.example.test:8000"
    target = {"method": "GET", "url": backend + "/catalog"}
    probe = {"method": "GET", "url": backend + "/probe", "http_statuses": [404]}
    front = {"method": "GET", "url": frontend + "/", "http_statuses": [200]}
    snapshot = {
        "urls": [front["url"], target["url"]],
        "requests": {"items": [front, target]},
        "openapi_routes": [{"origin": backend, "method": "GET", "path": "/catalog/items"}],
        "active_routes": {
            "mode": "incremental", "route_evidence_version": 2, "planned_total": 1,
            "evidence": "zap_har_after_active_marker", "receipt_available": True, "receipt_truncated": False,
            "planned": [target], "attempted": [{**target, "http_statuses": [404]}, probe],
            "previous_attempted": [front],
        },
    }
    progress = {"rows": [target.copy()], "unmatched_active_requests": unmatched_active_requests(snapshot)}
    label_active_routes(snapshot, progress, endpoint_contract(snapshot))
    assert "Tiền tố" in progress["rows"][0]["endpoint_label"]
    assert progress["unmatched_active_requests"][0]["endpoint_label"] == "Chỉ ghi nhận trong yêu cầu Active"

    origins = [(frontend, "Target / Frontend"), (backend, "Backend / Origin bổ sung")]
    evidence = {item["origin"]: item for item in active_origin_evidence(snapshot, origins, progress)}
    assert (evidence[backend]["planned"], evidence[backend]["matched"], evidence[backend]["unmatched"]) == (1, 1, 1)
    assert (evidence[frontend]["planned"], evidence[frontend]["matched"], evidence[frontend]["unmatched"]) == (0, 0, 0)

    assert evidence[backend]["sent"] and not evidence[frontend]["sent"]
    snapshot["active_routes"]["attempted"].append({"method": "", "url": front["url"]})
    unclassified = active_origin_evidence(snapshot, origins, progress)
    assert any(item["origin"] == frontend and item["sent"] and not item["matched"] for item in unclassified)

    snapshot["active_routes"]["receipt_truncated"] = True
    assert all(item["matched"] is None and item["unmatched"] is None
               for item in active_origin_evidence(snapshot, origins, progress))
