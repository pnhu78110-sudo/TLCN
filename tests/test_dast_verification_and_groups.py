import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from dast.aggregation_summary import summarize_saved_groups
from dast.dast_coverage import summarize_run_routes, summarize_baseline_active_candidates, observed_auth_contexts
from models import Base, Finding, FindingStatusLog, Project, ScanRun, ScanToolRun, Team
from services.finding_verification import rescan_verification_state


def test_project_summary_prefers_highest_evidenced_severity_over_newest():
    from app import _summary_representatives
    run = ScanRun(scan_scope="dast")
    high = Finding(id=1, scan_run=run, tool="zap", severity="high", title="Missing header",
                   rule_id="10021", file_path="https://example.test/a", fingerprint="same",
                   raw_output=json.dumps({"alert": {"riskcode": "3"}, "instance": {"method": "GET"}}))
    low = Finding(id=2, scan_run=run, tool="zap", severity="low", title="Missing header",
                  rule_id="10021", file_path="https://example.test/b", fingerprint="same",
                  raw_output=json.dumps({"alert": {"riskcode": "1"}, "instance": {"method": "GET"}}))
    assert _summary_representatives([high, low]) == [high]


def _fixture():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    project = Project(team=Team(name="team"), name="demo", repo_url="unused")
    session.add(project)
    session.flush()
    now = datetime.now(timezone.utc)
    common = dict(project_id=project.id, repository_generation=1, scan_scope="dast",
                  scan_profile="active", status="completed", dast_target_snapshot="http://example.test",
                  dast_scan_preset="fast", dast_target_type="auto", dast_web_discovery="traditional",
                  dast_preflight_json=json.dumps({"auth_mode": "none", "auth_status": "not_required"}),
                  dast_discovery_json=json.dumps({"auth_identity_key": "public-fixture"}))
    original = ScanRun(**common, created_at=now - timedelta(minutes=5))
    candidate = ScanRun(**common, created_at=now)
    session.add_all([original, candidate])
    session.flush()
    finding = Finding(scan_run_id=original.id, tool="zap", severity="medium", title="alert",
                      fingerprint="fingerprint", file_path="http://example.test/orders", rule_id="123",
                      raw_output=json.dumps({"alert": {"riskcode": "2"},
                                             "instance": {"method": "GET", "uri": "http://example.test/orders"}}))
    session.add_all([finding, ScanToolRun(scan_run_id=candidate.id, tool="zap", status="completed")])
    session.commit()
    return session, finding, candidate


def _receipt(url="http://example.test/orders", source="zap_har_after_active_marker"):
    return json.dumps({"auth_identity_key": "public-fixture", "requests": {"items": [{"method": "GET", "url": url}]},
                       "active_rule_evidence": {"source": "zap_active_scan_views", "progress": [
                           {"rule_id": 123, "state": "complete", "host": "http://example.test", "requests": 1}]},
                       "active_routes": {"receipt_available": True, "receipt_truncated": False,
                       "evidence": source, "attempted": [{"method": "GET", "url": url, "rule_ids": [123],
                                                          "http_statuses": [200],
                                                          "rule_unparameterized_http_statuses": {"123": [200]}}]}})


def test_dast_fix_verification_requires_actual_matching_active_evidence():
    session, finding, candidate = _fixture()
    for receipt in (None, _receipt("http://example.test/other"),
                    _receipt(source="zap_har_before_after_delta")):
        candidate.dast_discovery_json = receipt or json.dumps({"auth_identity_key": "public-fixture"})
        assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
        assert not rescan_verification_state(session, finding)["can_verify"]
    candidate.dast_discovery_json = _receipt()
    assert rescan_verification_state(session, finding)["state"] == "not_observed"
    assert rescan_verification_state(session, finding)["can_verify"]


def test_active_http_receipt_is_insufficient_without_same_rule_and_completed_progress():
    session, finding, candidate = _fixture()
    for case in ("discovery_only", "different_rule", "rule_pending", "zero_requests", "other_origin",
                 "not_found", "unknown_input", "legacy_unpaired", "http_200_from_other_rule",
                 "conflicting_status", "conflicting_progress", "partial_run"):
        data = json.loads(_receipt())
        raw = json.loads(finding.raw_output)
        progress = data["active_rule_evidence"]["progress"][0]
        if case == "discovery_only":
            data["scan_metadata"] = {"automation_jobs": ["spider", "report"]}
        elif case == "different_rule":
            data["active_routes"]["attempted"][0]["rule_ids"] = [456]
        elif case == "rule_pending":
            progress["state"] = "pending"
        elif case == "zero_requests":
            progress["requests"] = 0
        elif case == "other_origin":
            progress["host"] = "http://example.test:8000"
        elif case == "not_found":
            data["active_routes"]["attempted"][0]["rule_unparameterized_http_statuses"] = {"123": [404]}
        elif case == "unknown_input":
            raw["instance"]["param"] = "category"
        elif case == "legacy_unpaired":
            data["active_routes"]["attempted"][0].pop("rule_unparameterized_http_statuses")
        elif case == "http_200_from_other_rule":
            data["active_routes"]["attempted"][0].update(
                rule_ids=[123, 456], http_statuses=[200, 404], rule_unparameterized_http_statuses={"123": [404], "456": [200]},
            )
        elif case == "conflicting_status":
            data["active_routes"]["attempted"][0]["rule_unparameterized_http_statuses"] = {"123": [200, 403]}
        elif case == "conflicting_progress":
            data["active_rule_evidence"]["progress"].append({**progress, "state": "skipped"})
        else:
            candidate.status = "partial"
        finding.raw_output = json.dumps(raw)
        candidate.dast_discovery_json = json.dumps(data)
        assert not rescan_verification_state(session, finding)["can_verify"], case
    session.close()


def test_consolidated_report_retains_open_active_risk_after_discovery_only_run():
    from app import _finding_summary_groups, evidence_backed_findings, report_service
    from dast.saved_evidence_view import is_discovery_only_active, unresolved_active_history

    session, first, candidate = _fixture()
    project = first.scan_run.project
    project.dast_target_url = first.scan_run.dast_target_snapshot
    original = first.scan_run
    active = json.loads(_receipt())
    active["scan_metadata"] = {"automation_jobs": ["spider", "activeScan", "report"]}
    active["active_rule_evidence"]["progress"][0]["alerts"] = 6
    original.dast_discovery_json = json.dumps(active)
    first.severity, first.raw_output = "high", first.raw_output.replace('"2"', '"3"')
    for index in range(5):
        session.add(Finding(scan_run=original, tool="zap", severity="high", title="Fixture finding",
                            fingerprint=f"earlier-{index}", file_path=f"http://example.test/item-{index}",
                            rule_id="123", raw_output=first.raw_output))
    candidate.dast_discovery_json = json.dumps({
        "auth_identity_key": "public-fixture", "scan_metadata": {"automation_jobs": ["spider", "report"]},
        "active_routes": {"mode": "no_new_eligible_routes", "planned_total": 0},
    })
    session.flush()
    assert is_discovery_only_active(candidate)
    assert len(unresolved_active_history([original, candidate], [candidate], project.dast_target_url,
                                         evidence_backed_findings, _finding_summary_groups)) == 6
    consolidated = report_service.build_data(session, project.id, "dast")
    assert consolidated["severity_counts"]["high"] == consolidated["open_high_count"] == 6
    assert consolidated["confirmed_fixed_count"] == 0
    assert {item.scan_run_id for item in consolidated["latest_findings"]} == {original.id}
    assert "Chỉ khám phá" in consolidated["scan_labels"][candidate.id]
    assert "Chỉ khám phá" not in consolidated["scan_labels"][original.id]
    assert "Chỉ khám phá" in report_service.markdown(project, consolidated)
    selected = report_service.build_data(session, project.id, "dast", candidate.id)
    assert selected["severity_counts"]["high"] == 0
    assert "chỉ khám phá và phân tích thụ động" in report_service.markdown(project, selected)
    assert not rescan_verification_state(session, first)["can_verify"]
    session.close()


def test_legacy_fixed_active_finding_stays_visible_when_receipt_cannot_confirm_it():
    from app import report_service

    session, finding, candidate = _fixture()
    project = finding.scan_run.project
    project.dast_target_url = finding.scan_run.dast_target_snapshot
    original = json.loads(_receipt())
    original["active_rule_evidence"]["progress"][0]["alerts"] = 1
    finding.scan_run.dast_discovery_json = json.dumps(original)
    finding.status = "fixed"
    older_evidence = json.loads(_receipt())
    older_evidence["active_routes"]["attempted"][0].pop("rule_unparameterized_http_statuses")
    candidate.dast_discovery_json = json.dumps(older_evidence)
    session.add(FindingStatusLog(finding_id=finding.id, new_status="fixed", old_status="pending_verification",
                                 verification_run_id=candidate.id))
    session.flush()
    report = report_service.build_data(session, project.id, "dast")
    assert report["confirmed_fixed_count"] == 0
    assert report["open_finding_count"] == 1
    assert report["displayed_status"][finding.id] == "pending_verification"
    assert finding.status == "fixed"
    session.close()


def test_saved_eight_minute_run_can_use_strictly_compatible_verification_evidence():
    session, finding, candidate = _fixture()
    finding.scan_run.dast_scan_preset = "advanced"
    candidate.dast_scan_preset = "deep"
    duration_settings = {"maxRuleDurationInMins": 1, "defaultStrength": "Medium", "defaultThreshold": "Medium"}
    source, evidence = json.loads(_receipt()), json.loads(_receipt())
    source["scan_metadata"] = {"active_budget_minutes": 8, "active_settings": duration_settings}
    evidence["scan_metadata"] = {"active_budget_minutes": 20, "active_settings": {**duration_settings}}
    finding.scan_run.dast_discovery_json = json.dumps(source)
    candidate.dast_discovery_json = json.dumps(evidence)
    assert rescan_verification_state(session, finding)["can_verify"]
    evidence["scan_metadata"]["active_settings"]["defaultThreshold"] = "Low"
    candidate.dast_discovery_json = json.dumps(evidence)
    assert rescan_verification_state(session, finding)["state"] == "no_compatible_rescan"
    session.close()


def test_grouped_finding_requires_evidence_for_every_location():
    session, finding, candidate = _fixture()
    finding.raw_output = json.dumps({"alert": {"riskcode": "2"}, "related_instance_count": 2,
        "related_instances": [{"method": "GET", "uri": "http://example.test/orders"},
                              {"method": "GET", "uri": "http://example.test/profile"}]})
    candidate.dast_discovery_json = _receipt()
    assert not rescan_verification_state(session, finding)["can_verify"]


def test_duplicate_active_receipts_cannot_hide_a_conflict_at_one_grouped_location():
    session, finding, candidate = _fixture()
    urls = [finding.file_path, "http://example.test/profile"]
    finding.raw_output = json.dumps({"alert": {"riskcode": "2"}, "related_instance_count": 2,
                                     "related_instances": [{"method": "GET", "uri": url} for url in urls]})
    snapshot = json.loads(_receipt())
    receipt = snapshot["active_routes"]["attempted"]
    receipt.append({**receipt[0], "url": urls[1]})
    snapshot["requests"]["items"].append({"method": "GET", "url": urls[1]})
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["can_verify"]
    receipt.append({**receipt[1], "url": "http://EXAMPLE.test/profile",
                    "rule_unparameterized_http_statuses": {"123": [403]}})
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
    session.close()


def test_unverified_or_contradictory_saved_auth_does_not_verify_a_finding():
    session, finding, candidate = _fixture()
    public = finding.scan_run.dast_preflight_json
    snapshot = json.loads(_receipt())
    snapshot["auth_context_kind"] = "authenticated"
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
    unverified = json.dumps({"auth_mode": "form", "auth_status": "unverified"})
    finding.scan_run.dast_preflight_json = candidate.dast_preflight_json = unverified
    assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
    finding.scan_run.dast_preflight_json = candidate.dast_preflight_json = public
    snapshot["auth_context_kind"] = "public"
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["can_verify"]
    session.close()


def test_same_finding_in_rescan_takes_precedence_over_missing_receipt():
    session, finding, candidate = _fixture()
    session.add(Finding(scan_run_id=candidate.id, tool="zap", severity="medium", title="alert",
                        fingerprint=finding.fingerprint, file_path=finding.file_path,
                        raw_output=finding.raw_output))
    session.flush()
    state = rescan_verification_state(session, finding)
    assert state["state"] == "still_present"
    assert not state["can_verify"]


def test_authenticated_verification_requires_same_account_context():
    session, finding, candidate = _fixture()
    auth = json.dumps({"auth_mode": "form", "auth_status": "preflight_verified",
                       "auth_verify_url": "http://example.test/me"})
    finding.scan_run.dast_preflight_json = candidate.dast_preflight_json = auth
    finding.scan_run.dast_discovery_json = json.dumps({"auth_identity_key": "account-a"})
    discovery = json.loads(_receipt())
    discovery["auth_identity_key"] = "account-b"
    candidate.dast_discovery_json = json.dumps(discovery)
    assert rescan_verification_state(session, finding)["state"] == "no_compatible_rescan"
    discovery["auth_identity_key"] = "account-a"
    candidate.dast_discovery_json = json.dumps(discovery)
    assert rescan_verification_state(session, finding)["state"] == "not_observed"
    finding.scan_run.dast_discovery_json = "{}"
    assert not rescan_verification_state(session, finding)["can_verify"]


def test_dynamic_or_query_locations_do_not_establish_fix_from_coarse_receipts():
    session, finding, candidate = _fixture()
    candidate.dast_discovery_json = _receipt()
    for url in ("http://example.test/orders?id=4", "http://example.test/orders/4"):
        finding.raw_output = json.dumps({"alert": {"riskcode": "2"},
                                         "instance": {"method": "GET", "uri": url}})
        assert not rescan_verification_state(session, finding)["can_verify"]
    finding.raw_output = json.dumps({"alert": {"riskcode": "2"}, "related_instance_count": 101,
                                    "related_instances_truncated": True,
                                    "related_instances": [{"method": "GET", "uri": "http://example.test/orders"}]})
    assert not rescan_verification_state(session, finding)["can_verify"]


def test_group_summary_reads_stored_run_evidence_without_inventing_categories():
    rows = [SimpleNamespace(tool="zap", raw_output=json.dumps(value)) for value in [
        {"related_instance_count": 3, "aggregation": {"kind": "origin_configuration"}},
        {"related_instance_count": 2, "aggregation": {"kind": "semantic_alert"}},
        {"related_instance_count": 4}, {},
    ]]
    assert summarize_saved_groups(rows, 3) == {
        "origin_configuration": 1, "semantic_alert": 1, "other": 1,
        "recorded_grouped": 3, "summary_merged": 1,
    }


def test_baseline_candidate_reasons_use_only_sanitized_observations():
    discovery = {"urls": ["http://example.test/site-only?token=private"], "requests": {"truncated": True, "items": [
        {"method": "GET", "url": "http://example.test/products?token=private", "http_statuses": [200]},
        {"method": "POST", "url": "http://example.test/orders", "http_statuses": [401]},
        {"method": "GET", "url": "http://example.test/orders/42"},
        {"method": "GET", "url": "http://example.test/logout"},
        {"method": "GET", "url": "http://example.test/static/app.js"},
        {"method": "UNKNOWN", "url": "http://example.test/unknown"},
    ]}}
    summary = summarize_baseline_active_candidates(discovery)
    rows = {(item["method"], item["url"]): item for item in summary["rows"]}
    assert summary["truncated"]
    assert rows[("GET", "http://example.test/products")]["kind"] == "seed"
    assert rows[("POST", "http://example.test/orders")]["kind"] == "rediscover"
    assert rows[("GET", "http://example.test/orders/{value}")]["kind"] == "rediscover"
    assert rows[("GET", "http://example.test/logout")]["kind"] == "review"
    assert rows[("GET", "http://example.test/static/app.js")]["kind"] == "review"
    assert rows[("UNKNOWN", "http://example.test/unknown")]["kind"] == "unknown"
    assert rows[("UNKNOWN", "http://example.test/site-only")]["kind"] == "seed"
    assert "private" not in json.dumps(summary)
    assert "401" in rows[("POST", "http://example.test/orders")]["http_status_labels"][0]


def test_baseline_categories_keep_http_errors_and_incomplete_data_distinct():
    discovery = {"requests": {"items": [
        {"method": "GET", "url": "http://example.test/ready", "http_statuses": [200]},
        {"method": "GET", "url": "http://example.test/missing", "http_statuses": [404]},
        {"method": "GET", "url": "http://example.test/broken", "http_statuses": [500]},
        {"method": "GET", "url": "http://example.test/errors", "http_statuses": [404, 500]},
        {"method": "GET", "url": "http://example.test/redirect", "http_statuses": [302]},
        {"method": "GET", "url": "http://example.test/no-status"},
        {"method": "POST", "url": "http://example.test/order", "http_statuses": [200]},
        {"method": "GET", "url": "http://example.test/items/1", "http_statuses": [200]},
        {"method": "GET", "url": "http://example.test/items/2", "http_statuses": [404]},
    ]}}
    rows = {(item["method"], item["url"]): item for item in summarize_baseline_active_candidates(discovery)["rows"]}
    assert rows[("GET", "http://example.test/ready")]["category"] == "ready"
    for name in ("missing", "broken", "errors"):
        row = rows[("GET", f"http://example.test/{name}")]
        assert row["category"] == "error" and "HTTP" in row["category_reason"]
    for name in ("redirect", "no-status"):
        assert rows[("GET", f"http://example.test/{name}")]["category"] == "unknown"
    assert rows[("POST", "http://example.test/order")]["category"] == "unknown"
    mixed = rows[("GET", "http://example.test/items/{value}")]
    assert mixed["category"] == "unknown"
    assert mixed["http_status_labels"] == ["200", "404 (không tìm thấy)"]


def test_route_summary_does_not_treat_unmarked_delta_as_active_evidence():
    discovery = {"requests": {"items": [{"method": "GET", "url": "http://example.test/orders?token=secret"}]},
                 "active_routes": {"receipt_available": True, "evidence": "zap_har_before_after_delta",
                                   "attempted": [{"method": "GET", "url": "http://example.test/orders"}]}}
    result = summarize_run_routes(discovery)
    assert not result["receipt_confirmed"]
    assert not result["rows"][0]["active_sent"]
    assert "secret" not in json.dumps(result)


def test_route_payload_comes_only_from_saved_alert_and_masks_sensitive_values():
    discovery = {"requests": {"items": [{"method": "GET", "url": "http://example.test/search"}]},
                 "active_routes": {"receipt_available": True, "evidence": "zap_har_after_active_marker",
                                   "attempted": [{"method": "GET", "url": "http://example.test/search"}]}}
    def finding(identifier, attack):
        return SimpleNamespace(id=identifier, tool="zap", raw_output=json.dumps({"instance": {
            "method": "GET", "uri": "http://example.test/search", "attack": attack}}))
    result = summarize_run_routes(discovery, [finding(1, "<script>alert(1)</script>"),
                                               finding(2, "<script>alert(password-secret)</script>")])
    assert result["rows"][0]["payloads"] == [{"value": "<script>alert(1)</script>", "finding_id": 1}]
    assert "password-secret" not in json.dumps(result)


def test_route_summary_accepts_only_safe_saved_request_values():
    discovery = {"requests": {"items": []}, "active_routes": {
        "receipt_available": True, "evidence": "zap_har_after_active_marker", "route_evidence_version": 2,
        "planned": [{"method": "GET", "url": "http://example.test/search"}], "attempted": [{
            "method": "GET", "url": "http://example.test/search", "request_values": {
                "samples": [{"location": "query", "value": "<script>alert(1)</script>"},
                            {"location": "query", "value": "password=secret"}],
                "masked_count": 1, "truncated": False}}]}}
    row = summarize_run_routes(discovery)["rows"][0]
    assert row["request_values"]["samples"] == [{"location": "query", "value": "<script>alert(1)</script>", "http_statuses": []}]
    assert "password=secret" not in json.dumps(row)


def test_observation_context_is_derived_only_from_saved_run_metadata():
    request = {"method": "GET", "url": "http://example.test/orders"}
    rows = [SimpleNamespace(dast_discovery_json=json.dumps({"auth_context_kind": kind,
                                                           "requests": {"items": [request]}}))
            for kind in ("public", "authenticated", "unknown")]
    assert observed_auth_contexts(rows) == {("GET", "http://example.test/orders"): {"public", "authenticated"}}


def test_incompatible_run_is_visible_but_cannot_verify_or_undo_a_recorded_fix():
    from app import _finding_summary_groups
    from dast.dast_auth_context import latest_dast_context_runs
    from models import FindingStatusLog
    from services.fixed_statistics import confirmed_fix_findings

    session, finding, candidate = _fixture()
    project = finding.scan_run.project
    project.dast_target_url = candidate.dast_target_snapshot
    candidate.dast_discovery_json = _receipt()
    finding.status = "fixed"
    session.add(FindingStatusLog(finding_id=finding.id, old_status="pending_verification",
                                 new_status="fixed", verification_run_id=candidate.id))
    later = ScanRun(project_id=project.id, repository_generation=1, scan_scope="dast",
                    scan_profile="active", status="completed", dast_scan_preset="fast",
                    dast_target_snapshot=candidate.dast_target_snapshot, dast_target_type="auto",
                    dast_web_discovery="traditional", created_at=candidate.created_at + timedelta(minutes=2),
                    dast_preflight_json=json.dumps({"auth_mode": "form", "auth_status": "preflight_verified"}),
                    dast_discovery_json=json.dumps({"auth_context_kind": "authenticated", "auth_identity_key": "other"}))
    later.findings = [Finding(tool="zap", severity="medium", title=finding.title, fingerprint=finding.fingerprint,
                              file_path=finding.file_path, raw_output=finding.raw_output)]
    session.add(later)
    session.flush()
    assert latest_dast_context_runs([finding.scan_run, candidate, later], project.dast_target_url,
                                    lambda run: False) == [later, candidate]
    assert not rescan_verification_state(session, finding, candidate_run_id=later.id)["can_verify"]
    assert confirmed_fix_findings(session, project, _finding_summary_groups) == [finding]
    later.dast_preflight_json = candidate.dast_preflight_json
    later.dast_discovery_json = candidate.dast_discovery_json
    assert confirmed_fix_findings(session, project, _finding_summary_groups) == []
    session.close()


def test_aggregate_preserves_permission_context_and_distinct_parameters():
    from app import _finding_summary_groups
    from scanning.pipeline import _finding_fingerprint

    url = "http://example.test/orders"
    public = ScanRun(id=2, scan_scope="dast", dast_target_snapshot=url,
                     dast_discovery_json=json.dumps({"auth_context_kind": "public"}))
    member = ScanRun(id=3, scan_scope="dast", dast_target_snapshot=url,
                     dast_discovery_json=json.dumps({"auth_context_kind": "authenticated",
                                                    "auth_identity_key": "member-fixture"}))
    same_member = ScanRun(id=4, scan_scope="dast", dast_target_snapshot=url,
                          dast_discovery_json=member.dast_discovery_json)

    def saved(run, param):
        instance = {"method": "GET", "param": param, "uri": url}
        raw = {"instance": instance, "alert": {"riskcode": "2"}}
        fingerprint = _finding_fingerprint({"tool": "zap", "rule_id": "10001", "file_path": url, "raw": raw})
        return Finding(scan_run=run, tool="zap", title="Fixture", rule_id="10001", file_path=url,
                       severity="medium", fingerprint=fingerprint, raw_output=json.dumps(raw))

    groups = _finding_summary_groups([saved(public, "a"), saved(member, "a"), saved(same_member, "a"),
                                      saved(member, "b")])
    assert list(map(len, groups)) == [1, 2, 1]


def test_verified_group_needs_receipt_for_each_location_and_auth_context():
    from services.fixed_statistics import covered_dast_fix_groups

    session, original, verification = _fixture()
    verification.dast_discovery_json = _receipt()
    source = original.scan_run
    duplicate = Finding(id=100, scan_run=source, tool="zap", rule_id=original.rule_id,
                        fingerprint=original.fingerprint, raw_output=original.raw_output)
    assert covered_dast_fix_groups([[original, duplicate]], {original: verification}) == {
        original.id: original, duplicate.id: original,
    }
    duplicate.raw_output = original.raw_output.replace("/orders", "/profile")
    assert covered_dast_fix_groups([[original, duplicate]], {original: verification}) == {}
    duplicate.raw_output = original.raw_output
    duplicate.scan_run = ScanRun(
        created_at=source.created_at, scan_profile=source.scan_profile, dast_target_snapshot=source.dast_target_snapshot,
        dast_target_type=source.dast_target_type, dast_web_discovery=source.dast_web_discovery,
        dast_scan_preset=source.dast_scan_preset,
        dast_preflight_json=json.dumps({"auth_mode": "form", "auth_status": "preflight_verified"}),
        dast_discovery_json=json.dumps({"auth_identity_key": "member-fixture"}),
    )
    assert covered_dast_fix_groups([[original, duplicate]], {original: verification}) == {}
    duplicate.scan_run = verification
    assert covered_dast_fix_groups([[original, duplicate]], {original: verification}) == {}
    session.close()


def test_retired_active_preset_accepts_balanced_only_with_compatible_coverage():
    from services.finding_verification import _same_dast_configuration

    session, finding, candidate = _fixture()
    candidate.dast_scan_preset = "balanced"
    assert not _same_dast_configuration(finding.scan_run, candidate)
    assert rescan_verification_state(session, finding)["state"] == "no_compatible_rescan"
    for budget in (1, 4):
        data = json.loads(_receipt())
        data["scan_metadata"] = {"active_budget_minutes": budget}
        candidate.dast_discovery_json = json.dumps(data)
        assert rescan_verification_state(session, finding)["can_verify"] == (budget == 4)
    old = json.loads(finding.scan_run.dast_discovery_json)
    old["scan_metadata"] = {"active_budget_minutes": 5}
    finding.scan_run.dast_discovery_json = json.dumps(old)
    assert not rescan_verification_state(session, finding)["can_verify"]
    old["scan_metadata"]["active_budget_minutes"] = 2
    finding.scan_run.dast_discovery_json = json.dumps(old)
    data = json.loads(_receipt("http://example.test/other"))
    data["scan_metadata"] = {"active_budget_minutes": 4}
    candidate.dast_discovery_json = json.dumps(data)
    assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
    data["auth_identity_key"] = "different-fixture"
    candidate.dast_discovery_json = json.dumps(data)
    assert rescan_verification_state(session, finding)["state"] == "no_compatible_rescan"
    session.close()


def test_baseline_verification_requires_passive_receipt_and_successful_response():
    session, finding, candidate = _fixture()
    finding.scan_run.scan_profile = candidate.scan_profile = "baseline"
    finding.rule_id = "10038"
    url = finding.file_path
    snapshot = {"auth_identity_key": "public-fixture", "urls": [url],
                "requests": {"items": [{"method": "GET", "url": url, "http_statuses": [200]}]}}
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
    snapshot["passive_receipt"] = {"source": "zap_passive_script_callback", "url_indexes": [0]}
    snapshot["requests"]["items"][0]["http_statuses"] = [404]
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["state"] == "route_evidence_unavailable"
    snapshot["requests"]["items"][0]["http_statuses"] = [200]
    candidate.dast_discovery_json = json.dumps(snapshot)
    assert rescan_verification_state(session, finding)["can_verify"]
    session.close()


def test_verification_rejects_conflicting_receipt_scope_status_and_disabled_rule():
    session, finding, candidate = _fixture()
    try:
        for case in ("wrong_context", "old_run", "wrong_response", "disabled", "terminated", "missing_status"):
            saved = json.loads(_receipt())
            item = saved["active_routes"]["attempted"][0]
            if case == "wrong_context":
                saved["auth_context_key"] = "current"
                saved["active_routes"]["context_key"] = "other"
            elif case == "old_run":
                item["scan_run_id"] = finding.scan_run_id
            elif case == "wrong_response":
                item["http_statuses"] = [401]
            elif case == "disabled":
                saved["active_rule_evidence"]["policy"] = {"123": False}
            elif case == "terminated":
                saved["active_diagnostics"] = {"jobs_terminated": 1}
            else:
                item.pop("http_statuses")
            candidate.dast_discovery_json = json.dumps(saved)
            assert not rescan_verification_state(session, finding)["can_verify"], case
        assert finding.status != "fixed"
    finally:
        session.close()


def test_older_informational_active_is_retained_without_changing_latest_run():
    from app import report_service
    from services.ai_policy import minimal_finding_evidence
    session, finding, candidate = _fixture()
    try:
        project = finding.scan_run.project
        project.dast_target_url = finding.scan_run.dast_target_snapshot
        finding.rule_id = "10058"
        finding.severity = "informational"
        finding.raw_output = finding.raw_output.replace('"2"', '"0"')
        saved = json.loads(_receipt())
        row = saved["active_rule_evidence"]["progress"][0]
        row["scan_id"] = 1
        saved["active_rule_evidence"]["progress"].append(dict(row, rule_id=10058, state="skipped", requests=0))
        candidate.dast_discovery_json = json.dumps(saved)
        session.flush()
        assert not rescan_verification_state(session, finding)["can_verify"]
        combined = report_service.build_data(session, project.id, "dast")
        assert finding in combined["latest_findings"]
        selected = report_service.build_data(session, project.id, "dast", candidate.id)
        assert finding not in selected["latest_findings"]
        assert "Kiểm thử một phần" in report_service.markdown(project, selected)
        test_item = SimpleNamespace(tool="zap", rule_id="123", severity="low", scan_run=candidate)
        preview = minimal_finding_evidence(test_item)["sources"][0]["content"]
        assert "Kiểm thử một phần" in preview and "fixture" not in preview
    finally:
        session.close()


def test_all_formats_preserve_same_active_evidence_and_missing_progress(tmp_path):
    import hashlib
    import re
    from io import BytesIO
    import pytest
    from docx import Document
    from app import report_service
    from dast.saved_evidence_view import active_assessment, active_plan_counts, plan_summary
    PdfReader = pytest.importorskip("pypdf").PdfReader
    session, finding, later = _fixture()
    try:
        run = finding.scan_run
        project = run.project
        project.dast_target_url = run.dast_target_snapshot
        finding.title = "Thiếu tiêu đề phản hồi"
        finding.fingerprint = hashlib.sha256(b"fingerprint-one").hexdigest()
        finding.evidence_sha256 = hashlib.sha256(finding.raw_output.encode()).hexdigest()
        data = json.loads(_receipt())
        data["auth_context_key"] = "scope-fixture"
        data["urls"] = ["http://example.test/orders/10/", "http://example.test/orders/11/"]
        data["url_groups"] = [{"indices": [0, 1]}]
        data["active_diagnostics"] = dict(jobs_started=1, jobs_finished=1, exit_code=0)
        data["phase_seconds"] = {"activeScan": 27}
        progress = data["active_rule_evidence"]["progress"]
        progress[0].update(scan_id=1)
        for rid, reason in ((124, "rule_timeout"), (125, "dependency"), (126, None), (127, "scan_timeout")):
            progress.append(dict(progress[0], state="skipped", reason=reason, rule_id=rid, requests=0))
        entry = data["active_routes"]["attempted"][0]
        entry["request_values"] = {"samples": [{"location": "body", "value": "SECRET_CANARY_112"}]}
        data["active_routes"].update(mode="incremental", route_evidence_version=2, context_key="scope-fixture",
                                     planned_total=2, planned=[dict(method="GET", url=entry["url"]),
                                                               dict(method="GET", url=entry["url"] + "/")])
        masked = dict(method="GET", url="http://example.test/posts/{value}/", route_id="a" * 64)
        routes = data["active_routes"]
        routes["planned"].append(masked)
        routes["planned_total"] = 3
        routes["attempted"].extend([dict(masked), dict(masked, route_id="b" * 64)])
        run.dast_discovery_json = json.dumps(data)
        later.status = "cancelled"
        session.add(ScanToolRun(scan_run_id=run.id, tool="zap", status="completed"))
        session.flush()
        original = (finding.raw_output, finding.fingerprint, finding.evidence_sha256, run.dast_discovery_json)
        assessment = active_assessment(run, data)
        assert assessment["rules"] == dict(complete=1, rule_timeout=1, scan_timeout=1, other_reason=1,
                                            no_reason=1, unknown=0)
        assert assessment["label"] == "Kiểm thử một phần"
        expected = [finding.title, finding.fingerprint, finding.evidence_sha256,
                    "Trạng thái tác vụ · Hoàn tất", "Thực hiện Active · Kiểm thử một phần", assessment["detail"],
                    plan_summary(active_plan_counts(data, {}, run)), "2 URL", "dast_family=1",
                    "123 (HTTP 200)", "1 → 1", "27 giây", "Khớp biên nhận 2",
                    "Cặp phương thức–URL có bằng chứng Active: 3", "1 cặp có bằng chứng ngoài kế hoạch"]
        for selection in (run.id, None, later.id):
            report = report_service.build_data(session, project.id, "dast", selection)
            for fmt in ("markdown", "docx", "pdf"):
                path = tmp_path / f"check-{selection}.{fmt}"
                payload = getattr(report_service, fmt)(project, report)
                path.write_bytes(payload.encode("utf-8") if fmt == "markdown" else payload)
                if fmt == "markdown":
                    text = path.read_text(encoding="utf-8")
                elif fmt == "docx":
                    text = " ".join(Document(path)._element.xpath("//w:t/text()"))
                else:
                    text = " ".join(page.extract_text() for page in PdfReader(BytesIO(path.read_bytes())).pages)
                compact = re.sub(r"\s+", "", text)
                if selection == later.id:
                    assert "Trạngtháitácvụ·Đãhủy" in compact and "Tiếnđộquytắc·Chưaxácđịnh" in compact
                    assert "KhớpbiênnhậnChưaxácđịnh" in compact and finding.fingerprint not in compact
                else:
                    for phrase in expected:
                        assert re.sub(r"\s+", "", phrase) in compact, (selection, fmt, phrase)
                assert "SECRET_CANARY_112" not in text and "scope-fixture" not in text
                assert "a" * 64 not in compact and "b" * 64 not in compact
        assert original == (finding.raw_output, finding.fingerprint, finding.evidence_sha256, run.dast_discovery_json)
    finally:
        session.close()


def test_ai_context_separates_history_rescan_and_owner_verification():
    from services.ai_policy import minimal_finding_evidence, finding_snapshot_hash
    from services.ai_service import grounded_remediation_prompt
    session, finding, later = _fixture()
    try:
        project = finding.scan_run.project
        project.dast_target_url = finding.scan_run.dast_target_snapshot
        later.status = "cancelled"
        session.flush()

        def content():
            return minimal_finding_evidence(finding)["sources"][0]["content"]

        assert "Nguồn hiện tại" in content() and "Chưa kiểm thử lại" in content()
        initial = finding_snapshot_hash(finding)
        later.status = "completed"
        later.dast_discovery_json = _receipt()
        session.flush()
        assert "Lịch sử" in content() and "Chưa thấy lại" in content()
        assert initial != finding_snapshot_hash(finding)
        finding.status = "fixed"
        session.flush()
        assert "Chưa xác minh khắc phục" in content()
        session.add(FindingStatusLog(finding_id=finding.id, old_status="pending_verification",
                                     new_status="fixed", verification_run_id=later.id))
        session.flush()
        assert "Đã xác minh khắc phục" in content()
        prompt = grounded_remediation_prompt(finding, minimal_finding_evidence(finding), "quick")
        assert "Không kết luận đã sửa" in prompt and "public-fixture" not in prompt
        later.status = "partial"
        session.flush()
        assert "Đã xác minh khắc phục" not in content()
    finally:
        session.close()


def test_passive_rule_in_active_uses_passive_proof_across_compatible_profiles():
    session, finding, candidate = _fixture()
    try:
        finding.rule_id = "10038"
        url = finding.file_path
        data = {"auth_identity_key": "public-fixture", "urls": [url],
                "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]},
                "requests": {"items": [{"method": "GET", "url": url, "http_statuses": [200]}]}}
        candidate.dast_discovery_json = json.dumps(data)
        for profile in ("active", "baseline"):
            candidate.scan_profile = profile
            assert rescan_verification_state(session, finding)["can_verify"]
        candidate.dast_target_snapshot = "http://other.test"
        assert not rescan_verification_state(session, finding)["can_verify"]
        candidate.dast_target_snapshot = finding.scan_run.dast_target_snapshot
        for field, value in (("auth_identity_key", "other"), ("passive_receipt", {}),
                             ("passive_receipt", dict(data["passive_receipt"], run_id=999)),
                             ("requests", {"items": [dict(data["requests"]["items"][0], method="POST")]}),
                             ("requests", {"items": [dict(data["requests"]["items"][0], http_statuses=[200, 403])]})):
            candidate.dast_discovery_json = json.dumps(dict(data, **{field: value}))
            assert not rescan_verification_state(session, finding)["can_verify"], field
        candidate.dast_discovery_json = json.dumps(data)
        finding.rule_id = "40018"
        assert not rescan_verification_state(session, finding)["can_verify"]
        finding.scan_run.scan_profile = "baseline"
        finding.rule_id = "123"
        assert not rescan_verification_state(session, finding)["can_verify"]
        finding.rule_id = "10038"
        candidate.status = "partial"
        assert not rescan_verification_state(session, finding)["can_verify"]
    finally:
        session.close()


def test_passive_group_never_uses_one_path_as_query_or_second_location():
    session, finding, candidate = _fixture()
    try:
        finding.rule_id = "10038"
        url = finding.file_path
        data = {"auth_identity_key": "public-fixture", "urls": [url],
                "passive_receipt": {"source": "zap_passive_script_callback", "url_indexes": [0]},
                "requests": {"items": [{"method": "GET", "url": url, "http_statuses": [200]}]}}
        candidate.dast_discovery_json = json.dumps(data)
        for suffix in ("?page=2", "/other", "/", "/{value}"):
            finding.raw_output = json.dumps({"alert": {"riskcode": "2"}, "related_instances": [
                {"method": "GET", "uri": url}, {"method": "GET", "uri": url+suffix}]})
            assert not rescan_verification_state(session, finding)["can_verify"]
    finally:
        session.close()


def test_passive_exact_query_proof_is_scoped_and_rejects_conflicts(tmp_path, monkeypatch):
    import hashlib
    import hmac
    from dast.passive_receipt import add_passive_observer, read_passive_observer

    monkeypatch.setenv("SECRETS_ENCRYPTION_KEY", "isolated-test-secret")
    plan = tmp_path / "plan.json"
    plan.write_text('{"jobs":[]}')
    key = add_passive_observer(plan, tmp_path)
    script = (tmp_path / "passive-observer.js").read_text()
    assert "isolated-test-secret" not in script
    subkey = script.split('var exactKey = "')[1].split('"')[0]
    session, finding, candidate = _fixture()
    try:
        finding.rule_id = "10038"
        url = finding.file_path
        full = url + "?page=private-value"
        data = {"auth_identity_key": "public-fixture", "urls": [url],
                "requests": {"items": [{"method": "GET", "url": url, "http_statuses": [200]}]}}
        path = hmac.new(key.encode(), url.encode(), hashlib.sha256).hexdigest()
        digest = hmac.new(subkey.encode(), ("GET " + full).encode(), hashlib.sha256).hexdigest()
        row = f"v1:{path}:{digest}:"
        from dast.passive_receipt import har_proof_collector
        from scanning.pipeline import _read_discovered_requests
        har = tmp_path / "discovered.har"
        for suffix, ok in (("", True), (row + "bad", False), ("v1:invalid", False),
                           ("wrong-query", False), ("wrong-method", False), ("failed", False)):
            collect, proofs = har_proof_collector(key)
            entry = {"request": {"method": "POST" if suffix == "wrong-method" else "GET",
                                 "url": full + ("2" if suffix == "wrong-query" else "")},
                     "response": {"status": 401 if suffix == "failed" else 200,
                                  "headers": [{"name": "Content-Security-Policy", "value": "default-src 'self'"}]}}
            har.write_text(json.dumps({"log": {"entries": [entry]}}))
            data["requests"] = _read_discovered_requests(har, "http://example.test", collect_proof=collect)
            (tmp_path / "passive-receipt.txt").write_text(path + "\n" + row + "ok\n" + suffix)
            data["passive_receipt"] = read_passive_observer(tmp_path, key, data, har_proofs=proofs())
            candidate.dast_discovery_json = json.dumps(data)
            assert all(s not in candidate.dast_discovery_json for s in ("private-value", key, subkey))
            for uri in (full, full+"2", url):
                finding.raw_output = json.dumps({"alert": {"riskcode": "2"},
                                                 "instance": {"method": "GET", "uri": uri}})
                assert rescan_verification_state(session, finding)["can_verify"] == (ok and uri == full)
    finally:
        session.close()


def test_csp_error_requires_matching_status_and_enforced_header(tmp_path, monkeypatch):
    import hashlib
    import hmac
    from dast.passive_receipt import add_passive_observer, har_proof_collector, read_passive_observer
    from scanning.pipeline import _read_discovered_requests

    monkeypatch.setenv("SECRETS_ENCRYPTION_KEY", "isolated-key")
    session, finding, candidate = _fixture()
    try:
        finding.rule_id = "10038"
        url = finding.file_path
        plan = tmp_path / "plan.json"
        har = tmp_path / "messages.har"
        header = {"name": "content-Security-Policy", "value": "default-src 'self'; script-src 'nonce-private'"}

        def snapshot(code, headers, extra=None, callback=None, uri=url):
            plan.write_text('{"jobs":[]}')
            key = add_passive_observer(plan, tmp_path)
            subkey = (tmp_path / "passive-observer.js").read_text().split('var exactKey = "')[1].split('"')[0]
            path = hmac.new(key.encode(), url.encode(), hashlib.sha256).hexdigest()
            digest = hmac.new(subkey.encode(), ("GET " + uri).encode(), hashlib.sha256).hexdigest()
            tag = callback or ("ok" if code == 200 else str(code))
            (tmp_path / "passive-receipt.txt").write_text(f"{path}\nv1:{path}:{digest}:{tag}\n")
            entry = {"request": {"method": "GET", "url": uri}, "response": {"status": code, "headers": headers}}
            entries = [entry]
            if extra is not None:
                entries.append(dict(entry, response=extra))
            har.write_text(json.dumps({"log": {"entries": entries}}))
            collect, proofs = har_proof_collector(key)
            data = {"urls": [url], "auth_identity_key": "public-fixture",
                    "requests": _read_discovered_requests(har, "http://example.test", collect_proof=collect)}
            data["passive_receipt"] = read_passive_observer(tmp_path, key, data, har_proofs=proofs())
            assert "private" not in json.dumps(data)
            return json.dumps(data)

        def allowed():
            return rescan_verification_state(session, finding)["can_verify"]

        old = finding.scan_run.dast_discovery_json
        for status in (404, 500):
            candidate.dast_discovery_json = snapshot(status, [header])
            finding.scan_run.dast_discovery_json = old
            assert not allowed()
            legacy = json.loads(snapshot(status, []))
            legacy["passive_receipt"].pop("exact_v1")
            finding.scan_run.dast_discovery_json = json.dumps(legacy)
            assert allowed()
            legacy["requests"]["items"][0]["http_statuses"] = [200, status]
            finding.scan_run.dast_discovery_json = json.dumps(legacy)
            assert not allowed()
            finding.scan_run.dast_discovery_json = snapshot(200, [])
            assert not allowed()
            finding.scan_run.dast_discovery_json = snapshot(status, [])
            assert allowed()
            finding.rule_id = "10020"
            assert not allowed()
            finding.rule_id = "10038"
            for bad in ([], [dict(header, value="  ")], [dict(header, name="Content-Security-Policy-Report-Only")]):
                candidate.dast_discovery_json = snapshot(status, bad)
                assert not allowed()
            for bad in ({"status": status, "headers": []}, {"status": 200, "headers": [header]}):
                candidate.dast_discovery_json = snapshot(status, [header], extra=bad)
                assert not allowed()
            for kwargs in ({"callback": "ok"}, {"uri": url+"?private=2"}):
                candidate.dast_discovery_json = snapshot(status, [header], **kwargs)
                assert not allowed()
        finding.scan_run.dast_discovery_json = snapshot(404, [])
        candidate.dast_discovery_json = snapshot(500, [header])
        assert not allowed()
        query = url + "?page=private"
        finding.raw_output = json.dumps({"alert": {"riskcode": "2"}, "instance": {"method": "GET", "uri": query}})
        candidate.dast_discovery_json = snapshot(404, [header], uri=query)
        assert not allowed()
        legacy = json.loads(finding.scan_run.dast_discovery_json)
        legacy["passive_receipt"].pop("exact_v1")
        finding.scan_run.dast_discovery_json = json.dumps(legacy)
        assert not allowed()
        finding.scan_run.dast_discovery_json = snapshot(404, [], uri=query)
        assert allowed()
        candidate.status = "partial"
        assert not allowed()
        candidate.status = "completed"
        candidate.dast_discovery_json = snapshot(404, [header], uri=url+"?page=[REDACTED]")
        assert not allowed()
    finally:
        session.close()
