"""Regression checks for the read-only DAST detail and evidence boundaries."""
import json
from types import SimpleNamespace

import pytest
from werkzeug.datastructures import MultiDict

from core.csrf_redaction import MASK
from dast.detail_tables import saved_detail_tables
from scanning.pipeline import _finding_fingerprint, _redact_dast_payload, _redact_scan_diagnostic
from services.ai_redaction import redact_sensitive_text
from services.report_rendering import _clean


@pytest.mark.parametrize("value", [
    'csrfmiddlewaretoken=safeCanary&keep=ok',
    'https://example.test/?a=1&_csrf=safeCanary&keep=ok',
    'X-XSRF-TOKEN: safeCanary\nkeep=ok',
    '__RequestVerificationToken=safeCanary&keep=ok',
    'authenticity_token=safeCanary&keep=ok',
    'csrf%5Ftoken=safeCanary&keep=ok',
    '%7B%22csrf_token%22%3A%22safeCanary%22%2C%22keep%22%3A1%7D',
    r'error: {\"csrf_token\":\"safeCanary\",\"keep\":1}',
    '{"instance":{"param":"csrfmiddlewaretoken","evidence":"safeCanary","keep":1}}',
    'next=https%3A%2F%2Fexample.test%3Fcsrf_token%3DsafeCanary%26keep%3Dok',
    'csrfmiddlewaretoken%3DsafeCanary%26keep%3Dok',
    '{"evidence":"x-csrf-token=safeCanary&keep=ok"}',
    json.dumps({"evidence": json.dumps({"csrfToken": "safeCanary", "keep": "ok"})}),
    '<input value="safeCanary" type="hidden" name="csrf_token"><input name="keep" value="ok">',
    'Content-Disposition: form-data; name="_csrf"\r\n\r\nsafeCanary\r\nkeep=ok',
])
def test_csrf_strings_redacted_at_boundaries(value):
    for clean in (_redact_scan_diagnostic, redact_sensitive_text, _clean):
        result = clean(value)
        assert 'safeCanary' not in result
    assert "keep" in _redact_scan_diagnostic(value)


def test_csrf_nested_dast_report_keeps_identity_and_safe_fields():
    raw = {"instance": {"method": "POST", "param": "user", "evidence": "csrfmiddlewaretoken=safeCanary&page=2"},
           "other": [{"name": "csrf_token", "value": "safeCanary"}, {"X-CSRFToken": "safeCanary"}]}
    clean = _redact_dast_payload(raw, ())
    assert "safeCanary" not in json.dumps(clean)
    assert clean["other"][0] == {"name": "csrf_token", "value": MASK}
    assert clean["instance"]["evidence"] == "csrfmiddlewaretoken=[REDACTED]&page=2"
    item = dict(tool="zap", file_path="https://example.test/a", rule_id="10058")
    assert _finding_fingerprint(dict(item, raw=raw)) == _finding_fingerprint(dict(item, raw=clean))


def test_current_receipt_replaces_only_same_context_method_and_exact_url():
    def entry(path, method="GET", ctx="same", **kwargs):
        return dict(method=method, url="https://example.test" + path,
                    auth_context_key=ctx, eligible=True, **kwargs)

    planned = [entry("/a", active_before=True), entry("/a/"), entry("/a."), entry("/a", method="POST"),
               entry("/a", ctx="different"), entry("/{value}"), entry("/{value}")]
    outside = [entry("/a", http_statuses=[404], rule_ids=["12"]), entry("/{value}")]
    run = SimpleNamespace(id=44, dast_discovery={}, dast_discovery_view={},
                          dast_route_progress={"rows": planned, "unmatched_active_requests": outside})
    def table(state):
        args = MultiDict({"dast_table": "active", "dast_state": state})
        return saved_detail_tables(run, args, tab="active", run_numbers={44: 10})["active"]
    assert table("missing")["count"] == 6
    assert table("current")["count"] == 2
    assert table("previous")["count"] == 8
    assert all(not r["codes"] and r["sent_number"] is None for r in table("missing")["rows"])
    row = next(r for r in table("current")["rows"] if r["url"].endswith("/a"))
    assert row["sent_number"] == 10 and row["codes"] == {"404"} and row["rule_ids"] == {"12"}


def test_source_table_combines_dual_attribution_not_masked_or_different_endpoints():
    target = "https://example.test"
    item = dict(method="GET", path="/alpha", origin_scope="target", selected=True)
    seed = {"seed_routes": [dict(item, url=target + "/alpha", request_observed=True,
                                 sources=["Route Code Scan", "DAST trước"], code_run_id=1, source_run_id=2),
                            dict(item, path="/{value}", url=target + "/{value}")],
            "code_route_candidates": [dict(item, file="web.py"), dict(item, path="/{value}"),
                                      dict(item, path="/alpha/"), dict(item, path="/alpha."),
                                      dict(item, method="POST")],
            "inventory_candidates": [dict(item, sources=["DAST trước"]),
                                     dict(item, origin_scope="extra", url="https://api.example.test/alpha")]}
    run = SimpleNamespace(dast_discovery={"scan_guidance": seed}, dast_target_snapshot=target, dast_discovery_view={})
    args = MultiDict({"dast_table": "seed", "dast_state": "selected"})
    rows = saved_detail_tables(run, args, tab="sources", run_numbers={1: 3, 2: 5})["seed"]["rows"]
    assert len(rows) == 7
    assert rows[0]["source_labels"] == ["Code Scan #3", "DAST #5"]
    assert rows[0]["source_files"] == ["web.py"] and rows[0]["request_observed"] is True
    assert "source_files" not in seed["seed_routes"][0]


def test_compare_prior_runs_uses_stored_identity_and_evidence_not_totals():
    from datetime import datetime, timedelta
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from models import Base, ScanRun, Finding
    from dast.result_comparison import compare_panel, comparison_rows, valid_pair

    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        target = "https://example.test"
        numbers = {}

        def add_run(*fps, login="a", preset="balanced", revision="aaa", **changes):
            start = datetime(2026, 1, 1) + timedelta(minutes=len(numbers))
            meta = dict(scan_metadata={"auth_mode": "form"}, auth_identity_key=login,
                        auth_context_key=revision + login, origins=[{"origin": target}])
            data = dict(project_id=1, scan_scope="dast", scan_profile="active", status="completed",
                        dast_target_snapshot=target, repository_generation=2, dast_scan_preset=preset,
                        dast_discovery_json=json.dumps(meta), commit_hash=revision,
                        started_at=start, created_at=start, finished_at=start + timedelta(seconds=30))
            run = ScanRun(**{**data, **changes})
            db.add(run)
            db.flush()
            numbers[run.id] = len(numbers) + 1
            run.dast_discovery = meta
            run.evidence_findings = []
            for fp in fps:
                f = Finding(scan_run_id=run.id, tool="zap", fingerprint=fp, title="same title",
                            rule_id="10058", severity="informational",
                            raw_output=json.dumps({"alert": {"riskcode": "0"}}))
                db.add(f)
                run.evidence_findings.append(f)
            db.flush()
            return run

        first = add_run("seen")
        assert not compare_panel(db, first, numbers, None)["options"]
        blank = add_run(login="b")
        assert compare_panel(db, blank, numbers, None)["selected"] is None
        before = add_run("shared", "other")
        db.add(Finding(scan_run_id=before.id, tool="zap", title="Scanner", severity="low", rule_id="10116",
                       fingerprint="excluded", raw_output='{"alert":{"riskcode":"1"}}'))
        different = add_run("other", login="c", preset="deep")
        invalid = [add_run(**fields) for fields in ({"project_id": 2}, {"repository_generation": 1},
                   {"status": "failed"}, {"status": "running"}, {"scan_scope": "code"},
                   {"status": "cancelled"}, {"status": "partial"}, {"dast_target_snapshot": target + "/other"})]
        current = add_run("seen", "shared", revision="bbb")
        panel = compare_panel(db, current, numbers, None)
        assert panel["selected"] == before.id
        assert panel["counts"] == {"only_current": 1, "shared": 1, "only_other": 1}
        assert "Khác phiên bản mã nguồn" in panel["differences"]
        assert not any(valid_pair(db, current, r) or r.id in dict(panel["options"]) for r in invalid)
        assert not valid_pair(db, first, current)
        assert compare_panel(db, current, numbers, blank.id)["counts"]["only_current"] == 2
        manual = compare_panel(db, current, numbers, different.id)
        assert {"Khác chế độ quét", "Khác xác thực"} <= set(manual["differences"])
        for group, fp in [("only_current", "seen"), ("only_other", "other"), ("shared", "shared")]:
            left, right = (before, current) if group == "only_other" else (current, before)
            selected = comparison_rows(db, left.evidence_findings, right, group)
            assert [f.fingerprint for f in selected] == [fp]


def test_masked_receipts_keep_codes_paired_with_their_own_rule_ids():
    url = "https://example.test/{value}"
    records = [dict(method="GET", url=url, http_statuses=[code], rule_ids=[number], route_id=str(number)*64)
               for number, code in [(1, 404), (2, 200)]]
    run = SimpleNamespace(
        id=12, dast_discovery_view={},
        dast_discovery={"active_routes": {"receipt_available": True, "evidence": "zap_har_after_active_marker",
                                         "attempted": records}},
        dast_route_progress={"unmatched_active_requests": [{"method": "GET", "url": url, "rule_ids": [1, 2],
                                                            "http_statuses": [200, 404]}]})
    rows = saved_detail_tables(run, MultiDict(), tab="active", run_numbers={12: 4})["active"]["rows"]
    assert [(r["codes"], r["rules"]) for r in rows] == [({"404"}, [(1, None)]), ({"200"}, [(2, None)])]
    assert all(len(r["variants"]) == 1 and not r["outside"] for r in rows)
    assert [r["variants"][0]["codes"] for r in rows] == [{"404"}, {"200"}]
