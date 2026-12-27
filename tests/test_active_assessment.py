"""Presentation and verification only. No requests to ZAP or a target application."""

from copy import deepcopy
from types import SimpleNamespace

import pytest
from werkzeug.datastructures import MultiDict

from dast.detail_tables import active_plan_counts, saved_detail_tables
from dast.discovery_view import discovery_view
from dast.saved_evidence_view import active_assessment, active_summary


def _sample():
    entry = dict(method="GET", url="https://fixture.test/articles/{value}/", route_id="a" * 64)
    snapshot = dict(auth_context_key="alpha", active_routes=dict(
        context_key="alpha", mode="incremental", route_evidence_version=2, receipt_available=True,
        evidence="zap_har_after_active_marker", planned=[entry, dict(entry, route_id="b" * 64)],
        planned_total=2, attempted=[dict(entry, http_statuses=[200], rule_ids=[101])]),
        active_diagnostics=dict(jobs_started=1, jobs_finished=1, exit_code=0),
        active_rule_evidence=dict(source="zap_active_scan_views", policy={"101": True, "102": True},
            progress=[dict(scan_id=1, host="https://fixture.test", rule_id=101, state="complete", requests=1),
                      dict(scan_id=1, host="https://fixture.test", rule_id=102, state="skipped", requests=0)]))
    run = SimpleNamespace(id=42, status="completed", dast_discovery=snapshot,
                          dast_discovery_view={}, dast_route_progress={})
    return run, snapshot


def test_masked_receipts_use_private_identity_without_mutating_snapshot():
    run, data = _sample()
    original = deepcopy(data)
    result = active_assessment(run, data)
    assert result["label"] == "Kiểm thử một phần"
    assert "1 hoàn tất · 1 bỏ qua" in result["detail"] and "hết giờ" not in result["detail"]
    tables = saved_detail_tables(run, MultiDict(), tab="active", run_numbers={42: 3})
    assert tables["plan_counts"] == dict(planned=2, matched=1, missing=1, outside=0)
    row = tables["active"]["rows"][0]
    assert row["sent_number"] == 3 and row["extent"].startswith("Chưa xác định")
    assert row["variants"][0]["responses"] == {}
    assert data == original


@pytest.mark.parametrize("field, value, count", [
    ("route_id", "c" * 64, 0), ("route_id", None, None), ("method", "POST", 0),
    ("url", "https://fixture.test/articles/{value}", 0),
    ("url", "https://fixture.test/articles/{value}/update/", 0),
    ("url", "https://other.test/articles/{value}/", 0),
    ("url", "https://fixture.test/articles/{value}/?page=1", None),
    ("context_key", "other", None), ("scan_run_id", 41, None),
])
def test_receipt_match_requires_unambiguous_identity(field, value, count):
    run, data = _sample()
    data["active_routes"]["attempted"][0][field] = value
    assert active_plan_counts(data, {}, run)["matched"] == count
    if field in ("context_key", "scan_run_id"):
        assert active_assessment(run, data)["label"] == "Chưa xác định"
        assert not saved_detail_tables(run, MultiDict(), tab="active")["active"]["rows"]


def test_partial_and_missing_evidence_never_imply_completion():
    run, data = _sample()
    rule = data["active_rule_evidence"]["progress"][1]
    rule["reason"] = "rule_timeout"
    assert "1 hết giờ riêng" in active_summary(run, data)[0]
    data["active_rule_evidence"]["progress"].append(dict(rule, state="complete", reason=None))
    assert active_assessment(run, data)["label"] == "Chưa xác định"
    data.pop("active_rule_evidence")
    assert active_assessment(run, data)["label"] == "Chưa xác định"
    data["scan_metadata"] = {"automation_jobs": ["spider", "report"]}
    assert active_assessment(run, data)["label"] == "Chỉ khám phá"
    assert not saved_detail_tables(run, MultiDict(), tab="active")["active"]["rows"]


def test_group_members_are_paginated_and_keep_their_own_http_and_slash():
    urls = [f"https://fixture.test/posts/{i}/" for i in range(25)]
    urls += ["https://fixture.test/posts/1", "https://fixture.test/posts/1/update/"]
    snapshot = dict(urls=urls, url_groups=[dict(indices=list(range(25)))],
                    requests={"items": [dict(method="GET", url=url, http_statuses=[200 if i else 404])
                                        for i, url in enumerate(urls)]})
    original = deepcopy(snapshot)
    run = SimpleNamespace(dast_discovery=snapshot, dast_target_snapshot="https://fixture.test")
    run.dast_discovery_view = discovery_view(run, None)
    def page(args):
        return saved_detail_tables(run, MultiDict(args), tab="urls")["urls"]
    top = page({})
    assert top["count"] == 3
    family = top["rows"][0]
    assert family["family_count"] == 25
    first = page(family["family_link"])
    assert first["rows"][0]["requests"][0]["statuses"] == [404]
    assert first["rows"][1]["requests"][0]["statuses"] == [200]
    second = page(first["next"])
    assert len(first["rows"]) == 20 and len(second["rows"]) == 5
    assert page(second["back"])["count"] == 3
    assert snapshot == original


def test_render_group_link_opens_only_members_and_renders_partial_status():
    from flask import render_template
    from security_core_support import app
    from services.scan_result_view import active_receipt_metrics

    run, data = _sample()
    run.dast_target_snapshot = "https://fixture.test"
    run.scan_profile = "active"
    data.update(urls=["https://fixture.test/articles/1/", "https://fixture.test/articles/2/"],
                url_groups=[dict(indices=[0, 1])])
    run.dast_discovery_view = discovery_view(run, None)
    run.dast_current_evidence = active_assessment(run, data)
    def render(tab, params=None):
        run.dast_tab = tab
        run.dast_detail_tables = saved_detail_tables(run, MultiDict(params or {}), tab=tab, run_numbers={42: 7})
        with app.test_request_context("/"):
            return render_template("_dast_discovery_detail.html", run=run,
                                   project=SimpleNamespace(id=12), finding_count=lambda phase: 0)
    grouped = render("urls")
    assert "Xem 2 URL" in grouped and "dast_family=1" in grouped
    members = render("urls", {"dast_table": "urls", "dast_family": "1"})
    assert "URL 1" in members and "URL 2" in members and "Xem 2 URL" not in members
    detail = render("active")
    assert "Kiểm thử một phần" in detail and "1 mục tiêu chưa khớp biên nhận" in detail
    assert "<dd>#7</dd>" in detail and "a" * 64 not in detail
    data["active_routes"]["attempted"][0]["scan_run_id"] = 39
    assert active_receipt_metrics(data, run)[1] is None
    assert "<dd>#7</dd>" not in render("active")


def test_receipts_with_identical_display_labels_stay_distinct_by_saved_identity():
    from services.scan_result_view import active_receipt_metrics
    from dast.saved_evidence_view import plan_summary

    run, data = _sample()
    receipt = data["active_routes"]
    first = receipt["attempted"][0]
    receipt["planned"].append(dict(first, route_id="c" * 64))
    receipt["planned_total"] = 3
    receipt["attempted"] += [dict(first), dict(first, route_id="c" * 64, rule_ids=[202], http_statuses=[404]),
                             dict(first, route_id="d" * 64, rule_ids=[303], http_statuses=[403])]
    original = deepcopy(data)
    run.dast_route_progress = {"unmatched_active_requests": []}
    tables = saved_detail_tables(run, MultiDict(), tab="active")
    assert active_receipt_metrics(data, run)[1] == 3
    assert tables["plan_counts"] == dict(planned=3, matched=2, missing=1, outside=1)
    assert tables["plan_summary"] == plan_summary(active_plan_counts(data, None, run))
    assert "1 cặp có bằng chứng ngoài kế hoạch" in tables["plan_summary"]
    rows = tables["active"]["rows"]
    assert [(r["plan_line"], r["state"], r["codes"]) for r in rows] == [
        (1, "current", {"200"}), (3, "current", {"404"}),
        (None, "current", {"403"}), (2, "missing", set())]
    assert len(rows[0]["variants"]) == 2
    assert rows[1]["rules"] == [(202, None)] and rows[2]["rules"] == [(303, None)]
    assert rows[2]["outside"] and not rows[3]["outside"]
    assert "a" * 64 not in repr(rows)
    assert data == original


def test_same_display_label_pagination_preserves_receipt_and_plan_lines():
    from services.scan_result_view import active_receipt_metrics

    run, data = _sample()
    receipt = data["active_routes"]
    rows = [dict(receipt["attempted"][0], route_id=f"{index:064x}", rule_ids=[index + 1])
            for index in range(31)]
    receipt.update(planned=rows, planned_total=len(rows), attempted=rows[:25], attempted_total=25)
    assert active_receipt_metrics(data, run)[1] == 25
    def table(**args):
        return saved_detail_tables(run, MultiDict(args), tab="active")["active"]
    first = table(dast_table="active", dast_state="current")
    assert first["count"] == 25 and len(first["rows"]) == 20
    last = table(**first["next"])
    assert [r["rules"] for r in last["rows"]] == [[(i, None)] for i in range(21, 26)]
    assert table(dast_table="active", dast_state="missing")["count"] == 6
    for changes in (dict(attempted_total=26), dict(receipt_truncated=True),
                    dict(attempted=[dict(rows[0], route_id=None)], attempted_total=1)):
        broken = dict(data, active_routes=dict(receipt, **changes))
        assert active_receipt_metrics(broken, run)[1] is None
        assert active_plan_counts(broken, {}, run)["outside"] is None
