"""The DAST page uses one navigation and only the saved run's measurements."""
from pathlib import Path
from types import SimpleNamespace

import pytest
from jinja2 import Environment, FileSystemLoader

from services.scan_result_view import result_metrics


@pytest.fixture
def template():
    directory = Path(__file__).resolve().parents[1] / "templates"
    env = Environment(loader=FileSystemLoader(directory), autoescape=True)
    for name in ("safe_discovery_url", "scan_status_label", "dast_failure_notice",
                 "task_note", "dast_auth_label", "vn_time", "scan_duration"):
        env.filters[name] = lambda value, *args: "—"
    env.globals.update(url_for=lambda endpoint, **kw: "/" + endpoint, dast_preset_label=lambda _: "—")
    return env.get_template("_dast_overview.html")


def render(template, profile, discovery, receipt=None, tab="runtime", status="completed"):
    run = SimpleNamespace(
        id=42, display_number=4, dast_discovery=discovery, dast_tab=tab,
        dast_rule_types={"passive": 1, "unknown": 1}, status=status, scan_scope="dast",
        tool_runs=[SimpleNamespace(tool="zap", status=status)], dast_timing={}, scan_profile=profile,
        dast_active_route_receipt=receipt, dast_active_request_pairs=0, dast_saved_auth="none",
        dast_target_snapshot="http://test.invalid/",
    )
    findings = [SimpleNamespace(severity=severity) for severity in ("medium", "unknown")] if status == "completed" else []
    cards, levels = result_metrics(run, findings, discovery)
    if profile == "baseline":
        cards.append(("Cặp có bằng chứng Active", None, None))
    return template.render(run=run, cards=cards, levels=levels, project=SimpleNamespace(id=1), show_inventory=True)


def test_baseline_has_four_metrics_without_active_measurement(template):
    html = render(template, "baseline", {"total": 0, "requests": {"total": 0}})
    assert html.count("data-result-metric") == 4 and 'data-result-tab' not in html
    assert html.count('id="discovery-') == 5 and html.count('aria-current="page"') == 1
    assert "Cặp có bằng chứng Active</span><strong>—</strong>" in html
    assert "URL khám phá</span><strong>0</strong>" in html
    assert "Finding từ Passive</dt><dd>1</dd>" in html
    assert "URL thành viên" not in html and "Rủi ro cần xử lý" not in html
    baseline_active = render(template, "baseline", {}, tab="active")
    assert "Không áp dụng cho Baseline" in baseline_active and "data-table-row" not in baseline_active


@pytest.mark.parametrize("receipt, value", [
    (None, "—"),
    ({"receipt_available": True, "receipt_truncated": True}, "—"),
    ({"receipt_available": True, "receipt_truncated": False}, "0"),
])
def test_active_overview_distinguishes_unknown_from_confirmed_zero(template, receipt, value):
    html = render(template, "active", {}, receipt)
    assert html.count("data-result-metric") == 4
    assert f"Cặp có bằng chứng Active</span><strong>{value}</strong>" in html
    assert "URL khám phá</span><strong>—</strong>" in html
    assert "Finding từ Active</dt><dd>0</dd>" in html
    assert "Rủi ro bảo mật</span><strong>1</strong>" in html


def test_empty_failed_run_has_no_fabricated_counts_or_broken_findings_link(template):
    html = render(template, "active", {}, status="failed")
    assert html.count("<strong>—</strong>") == 4 and "Finding từ Active</dt><dd>—</dd>" in html
    assert "disabled" in html and 'href="/findings_list"' not in html and 'role="alert"' in html
