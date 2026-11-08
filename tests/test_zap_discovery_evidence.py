import json
import re
import shlex
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest
from sqlalchemy import create_engine, text

from core.db_migrations import migrate_schema
from scanning.pipeline import _read_discovered_urls, _write_client_spider_plan
import scanning.pipeline as pipeline
from dast.dast_coverage import compare_dast_findings, summarize_dast_findings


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
