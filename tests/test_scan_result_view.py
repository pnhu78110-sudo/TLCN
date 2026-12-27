from types import SimpleNamespace as Row

from werkzeug.datastructures import MultiDict

from services.scan_result_view import result_finding_page, result_metrics


def test_result_metrics_preserve_missing_counts_and_tool_status():
    run = Row(scan_scope="code", tool_runs=[
        Row(tool="bandit", status="failed"), Row(tool="semgrep", status="completed"),
        Row(tool="osv-scanner", status="not_applicable"),
    ])
    cards, levels = result_metrics(run, [], {})
    assert [item[1] for item in cards] == [0, None, 0, None]
    assert levels["high"] == 0
    assert cards[1][2] == "Lỗi thực thi" and cards[3][2] == "Không áp dụng"
    run.tool_runs = []
    assert result_metrics(run, [], {})[1] is None


def test_result_legacy_partial_receipt_and_public_baseline():
    run = Row(scan_scope="dast", scan_profile="active", tool_runs=[],
              dast_active_route_receipt={"receipt_available": True, "receipt_truncated": True},
              dast_active_request_pairs=10)
    cards, levels = result_metrics(run, [], {})
    assert levels is None and all(value is None for _, value, _ in cards)
    run.scan_profile = "baseline"
    run.tool_runs = [Row(tool="zap", status="completed")]
    cards, levels = result_metrics(run, [], {"url_processing": {"unique_urls": 0}})
    assert len(cards) == 3 and all(value == 0 for _, value, _ in cards)


def test_code_filter_is_applied_before_slicing():
    run = Row(scan_scope="code")
    findings = [Row(severity="low", title=f"test {i}", file_path="file.py",
                    rule_id="Test", tool="semgrep" if i<25 else "bandit",
                    status="fixed" if i==25 else "assigned") for i in range(49)]
    page = result_finding_page(run, findings, MultiDict(finding_args := {
        "finding_tool": "bandit", "finding_status": "open", "finding_q": "FILE.PY",
        "finding_page": "2",
    }))
    assert page["total"] == 23 and page["rows"] == findings[-3:]
    finding_args["finding_status"] = "fixed"
    assert result_finding_page(run, findings, MultiDict(finding_args))["rows"] == [findings[25]]
