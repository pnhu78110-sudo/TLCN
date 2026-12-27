"""Dashboard evidence uses read-only, compatible saved observations."""

import json
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest

from dast.saved_evidence_view import (
    active_end_state,
    aggregate_active_evidence,
    current_active_evidence,
    finding_sources,
    opposite_auth_comparison,
)


def snapshot(number, paths=("/",), *, preset="demo", kind="public", revision="a", context="public",
             profile="active", host="http://demo.example.test", status="completed", marker=True, findings=()):
    pairs = [{"method": method, "url": host + path, "http_statuses": [code]}
             for path, method, code in ((path, "GET", 200) if isinstance(path, str) else path for path in paths)]
    data = {
        "urls": [pair["url"] for pair in pairs], "requests": {"items": pairs}, "origins": [{"origin": host}],
        "auth_context_kind": kind, "scan_guidance": {"code_commit_hash": revision * 40},
        "scan_metadata": {
            "zap_version": "2.16.1", "target_type": "auto", "automation_jobs": ["spider", "activeScan"],
            "active_settings": {"maxRuleDurationInMins": 1, "defaultStrength": "Medium", "defaultThreshold": "Medium"},
            "active_budget_minutes": 20 if preset == "deep" else 1,
        },
        "active_routes": {
            "mode": "full_scope" if preset == "deep" else "incremental", "discovery_isolated": True,
            "receipt_available": marker, "route_evidence_version": 2,
            "evidence": "zap_har_after_active_marker" if marker else "zap_har_before_after_delta",
            "context_key": context, "planned": pairs, "attempted": pairs,
        },
        "phase_seconds": {"activeScan": 12},
    }
    started = datetime(2026, 12, 1, tzinfo=timezone.utc) + timedelta(minutes=number)
    run = SimpleNamespace(id=number, project_id=1, repository_generation=1, commit_hash=None, findings=list(findings),
                          scan_profile=profile, status=status, dast_scan_preset=preset, dast_target_snapshot=host,
                          dast_target_type="auto", dast_web_discovery=None, dast_api_definition_url=None,
                          dast_preflight_json=None, dast_discovery_json=json.dumps(data),
                          started_at=started, finished_at=started + timedelta(seconds=20))
    return run, data


def group(items):
    result = {}
    for item in items:
        result.setdefault(item.fingerprint, []).append(item)
    return list(result.values())


def finding(number, fingerprint, source):
    return SimpleNamespace(scan_run_id=number, fingerprint=fingerprint,
                           raw_output=json.dumps({"alert": {"sourceid": source, "messageId": "42", "sourceMessageId": 19}}))


def test_active_history_only_combines_comparable_pairs_and_keeps_each_reference():
    first, _ = snapshot(1, ["/", "/catalog"], findings=[finding(1, "header", "3")])
    second, data = snapshot(2, ["/", ("/catalog", "POST", 401), "/new"], preset="balanced",
                           findings=[finding(2, "header", "3"), finding(2, "active", "1")])
    other_revision, _ = snapshot(3, ["/new"], revision="b", preset="advanced")
    other_auth, _ = snapshot(4, ["/private"], kind="authenticated", context="account")
    historical, _ = snapshot(5, ["/", "/catalog", "/extra"], preset="deep")
    historical_other, _ = snapshot(6, ["/"], preset="deep", revision="b")
    unverified, _ = snapshot(7, ["/unverified"], marker=False)
    runs = [first, second, other_revision, other_auth, historical, historical_other, unverified]
    result = aggregate_active_evidence(runs, list, group, reference_run_id=5)
    shared = next(item for item in result["groups"] if item["runs"] == [first, second])
    assert len(shared["urls"]) == 3
    assert len(shared["http"]) == len(shared["pair_rows"]) == 4
    assert shared["findings"] == {"active": 1, "passive": 1, "mixed": 0, "unknown": 0}
    assert [(item["method"], [run.id for run in item["runs"]]) for item in shared["pair_rows"]
            if item["url"] == first.dast_target_snapshot + "/"] == [("GET", [1, 2])]
    assert {run.id for run in result["legacy_full"]} == {5, 6}
    assert result["separate"] == [unverified]
    assert result["comparison"]["runs"] == [first, second]
    assert len(result["comparison"]["pairs_both"]) == 2
    assert len(result["comparison"]["pairs_short"]) == 2
    assert len(result["comparison"]["pairs_reference"]) == 1
    assert result["comparison"]["summary"][-1] == ("Tổng thời lượng", 40, 20)
    assert current_active_evidence(second, data, [first]) == {
        "state": "Bước Active đã kết thúc · chưa lưu lý do", "seconds": 12, "pairs": 3, "new": 2, "repeated": 1,
    }
    assert current_active_evidence(second, data, [other_auth])["new"] is None


def test_active_comparison_filters_short_runs_by_vietnam_dates_only():
    earlier, _ = snapshot(1, ["/old"])
    earlier.created_at = datetime(2026, 12, 6, 16, 59)
    newer, _ = snapshot(2, ["/new"])
    newer.created_at = datetime(2026, 12, 6, 17, 1)
    reference, _ = snapshot(3, ["/ref"], preset="deep")
    result = aggregate_active_evidence([earlier, newer, reference], list, group,
                                       reference_run_id=3, from_date="2026-12-07", to_date="2026-12-07")
    assert result["comparison"]["runs"] == [newer]
    assert result["comparison"]["reference"] is reference
    invalid = aggregate_active_evidence([earlier, newer, reference], list, group,
                                        reference_run_id=3, from_date="2026-12-08", to_date="2026-12-07")
    assert invalid["invalid_dates"] and invalid["comparison"] is None


def test_opposite_auth_comparison_keeps_http_observations_separate():
    public, _ = snapshot(1, [("/orders", "GET", 401)], profile="baseline",
                         findings=[finding(1, "same", 3)])
    private, _ = snapshot(2, [("/orders", "GET", 200)], profile="baseline", kind="authenticated",
                          findings=[finding(2, "same", "3")])
    stale, _ = snapshot(3, [("/orders", "GET", 500)], profile="baseline", revision="b")
    comparison = opposite_auth_comparison(private, [stale, private, public], list, group)
    assert comparison["other"] is public and comparison["shared_findings"] == 1
    assert comparison["rows"][0]["current"] == [200]
    assert comparison["rows"][0]["other"] == [401]
    assert opposite_auth_comparison(private, [stale], list, group) is None


@pytest.mark.parametrize(("status", "expected"), [
    ("failed", "Tiến trình lỗi hoặc gián đoạn"),
    ("stopped", "Lượt quét đã dừng hoặc hủy"),
    ("completed", "Chỉ khám phá · chưa kiểm thử chủ động vì không còn URL phù hợp"),
])
def test_active_end_reasons_derive_from_snapshot(status, expected):
    run, saved = snapshot(1, status=status)
    saved["scan_metadata"]["automation_jobs"] = ["spider"]
    saved["active_routes"] = {"mode": "no_new_eligible_routes", "planned_total": 0}
    saved.pop("phase_seconds")
    assert active_end_state(run, saved) == (expected, None)


def test_discovery_only_plan_never_displays_active_pairs():
    run, saved = snapshot(1, [("/old", "GET", 200)])
    saved["scan_metadata"]["automation_jobs"] = ["spider"]
    saved["active_routes"].update(mode="no_new_eligible_routes", planned_total=0)
    summary = current_active_evidence(run, saved, [])
    assert summary == {"state": "Chỉ khám phá · chưa kiểm thử chủ động vì không còn URL phù hợp",
                       "seconds": None, "pairs": None, "new": None, "repeated": None}


def test_active_diagnostics_use_only_official_job_markers():
    from scanning.pipeline import _zap_active_diagnostics
    output = "\n".join((
        "Job activeScan started",
        "non-ZAP data Job activeScan terminated",
        "Job passiveScan-wait terminated",
        "Job activeScan terminated",
        "Job activeScan finished, time taken: 00:00:12",
    ))
    run, data = snapshot(1)
    data["active_diagnostics"] = _zap_active_diagnostics(output, 0)
    assert data["active_diagnostics"] == {"exit_code": 0, "jobs_started": 1, "jobs_terminated": 1, "jobs_finished": 1}
    assert active_end_state(run, data) == ("ZAP báo dừng bước Active · chưa lưu lý do", 12)
    data["active_diagnostics"] = _zap_active_diagnostics(output.splitlines()[0], 0)
    data.pop("phase_seconds")
    assert active_end_state(run, data) == ("ZAP đã báo bắt đầu · chưa lưu trạng thái kết thúc", None)


def test_saved_process_timeout_is_not_a_rule_timeout():
    run, data = snapshot(1, status="failed")
    run.error_message = "ZAP vượt giới hạn 5 phút cho toàn bộ tiến trình; chưa hoàn tất báo cáo."
    assert active_end_state(run, data)[0] == "Tiến trình ZAP hết thời gian"


def test_active_completion_and_truncation_are_independent():
    run, saved = snapshot(1)
    saved["active_diagnostics"] = {"exit_code": 0, "jobs_started": 1, "jobs_terminated": 0, "jobs_finished": 1}
    saved["active_routes"]["receipt_truncated"] = True
    assert current_active_evidence(run, saved, []) == {
        "state": "ZAP báo bước Active đã kết thúc bình thường", "seconds": 12,
        "pairs": None, "new": None, "repeated": None,
    }


def test_traditional_json_history_id_is_not_an_alert_source():
    records = [
        SimpleNamespace(raw_output=json.dumps({"alert": {"sourceid": source, "instances": []}}),
                        fingerprint=source)
        for source in ("1", "3", "956")
    ]
    assert finding_sources(records, group)["unknown"] == records


def test_alert_source_is_independent_of_run_profile():
    active_occurrence = finding(1, "mixed", "1")
    phases = finding_sources([
        finding(1, "passive", 3), finding(1, "active", "1"), finding(1, "tool", 4),
        finding(1, "unknown", None), finding(1, "mixed", "3"), active_occurrence,
    ], group)
    assert phases["mixed"] == [active_occurrence]
    assert {key: len(value) for key, value in phases.items()} == {
        "passive": 1, "active": 1, "mixed": 1, "unknown": 2,
    }


def test_discovery_only_plan_hides_contradictory_receipts_from_route_views():
    from dast.dast_coverage import (
        summarize_active_route_receipt, summarize_run_routes, unmatched_active_requests,
    )
    from dast.endpoint_evidence_view import active_origin_evidence

    _, saved = snapshot(1, [("/old", "GET", 200)])
    saved["scan_metadata"]["automation_jobs"] = ["spider"]
    saved["requests"] = {"items": [{
        "url": "http://app.example.test/old", "method": "GET", "http_statuses": [200],
    }]}
    receipt = summarize_active_route_receipt(saved)
    assert not receipt["receipt_available"]
    assert receipt["attempted_total"] is None
    assert unmatched_active_requests(saved) == []
    assert all(not row["active_sent"] for row in summarize_run_routes(saved)["rows"])
    origins = active_origin_evidence(saved, {"http://app.example.test": "Web"}, None)
    assert all(row["sent"] is None for row in origins)


def test_active_scan_timeout_uses_official_reason_and_does_not_guess_from_rule_duration():
    run, saved = snapshot(1)
    row = {"state": "skipped", "reason": "rule_timeout", "duration_ms": 60000}
    saved["active_rule_evidence"] = {"source": "zap_active_scan_views", "progress": [row]}
    assert "chưa lưu lý do" in active_end_state(run, saved)[0]
    saved["active_diagnostics"] = {"exit_code": 0, "jobs_started": 1, "jobs_finished": 1}
    assert active_end_state(run, saved) == (
        "ZAP báo bước Active đã kết thúc · có quy tắc hết thời gian", 12,
    )
    row["reason"] = "scan_timeout"
    assert active_end_state(run, saved) == ("ZAP ghi nhận quy tắc bị bỏ qua do hết thời gian bước Active", 12)
