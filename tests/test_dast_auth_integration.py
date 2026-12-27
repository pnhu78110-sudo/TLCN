"""Opt-in real Docker/ZAP auth tests; uses only a disposable in-memory target."""
import json
import os
import subprocess
import tempfile
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest

from dast.dast_config import zap_docker_image
from dast.passive_receipt import add_passive_observer, read_passive_observer
from scanning.pipeline import (run_dast_preflight, run_zap_scan, _write_client_spider_plan,
                               _write_auto_dast_plan, _read_discovered_urls, validate_dast_target)

# Docker reaches host fixtures through host.docker.internal.
FIXTURE_BIND_HOST = "0.0.0.0"


class SplitApiHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _cors(self):
        self.send_header("Access-Control-Allow-Origin", self.server.frontend_origin)
        self.send_header("Access-Control-Allow-Headers", "authorization, content-type")
        self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")

    def do_OPTIONS(self):
        self.send_response(204); self._cors(); self.end_headers()

    def do_GET(self):
        if self.path == "/":
            self.send_response(404); self._cors(); self.end_headers(); return
        if self.path != "/me":
            self.send_response(200); self._cors(); self.end_headers(); return
        valid = self.headers.get("Authorization") == "Bearer fixture-token"
        if valid:
            self.server.authenticated_visits += 1
        self.send_response(200 if valid else 401); self._cors()
        self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(b'{"user":"fixture"}' if valid else b'{}')

    def do_POST(self):
        if self.path == "/danger":
            self.server.danger_visits += 1
        length = int(self.headers.get("Content-Length", "0"))
        try:
            data = json.loads(self.rfile.read(length))
        except ValueError:
            data = {}
        good = self.path == "/login" and data.get("username") == "test" and data.get("password") == "test-pass"
        self.send_response(200 if good else 401); self._cors()
        self.send_header("Content-Type", "application/json"); self.end_headers()
        self.wfile.write(b'{"success":true,"data":{"accessToken":"fixture-token"}}' if good else b'{}')


class SplitFrontendHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_POST(self):
        if self.headers.get("Authorization"):
            self.server.unexpected_authorization += 1
        self.send_response(405); self.end_headers()

    do_PUT = do_POST
    do_PATCH = do_POST
    do_DELETE = do_POST

    def do_GET(self):
        if self.headers.get("Authorization"):
            self.server.unexpected_authorization += 1
        api = self.server.api_origin
        page = '''<html><body><form id="login"><input name="username" autocomplete="username">
        <input type="password" name="password" autocomplete="current-password"><button type="submit">Login</button></form>
        <a href="/dashboard">Dashboard</a><button type="button" id="danger">Remove product</button><script>
        const api = %s;
        fetch(api + '/health');
        document.querySelector('#danger').onclick = () => fetch(api + '/danger', {method:'POST'});
        document.querySelector('#login').onsubmit = async e => {
          e.preventDefault(); const f = e.target;
          const r = await fetch(api + '/login', {method:'POST', headers:{'Content-Type':'application/json'},
            body:JSON.stringify({username:f.username.value, password:f.password.value})});
          if (r.ok) { const j = await r.json(); localStorage.setItem('token',j.data.accessToken);
            await fetch(api + '/me',{headers:{Authorization:'Bearer '+j.data.accessToken}});
            location.href='/dashboard'; }
        };
        const token = localStorage.getItem('token');
        if (token) fetch(api + '/me',{headers:{Authorization:'Bearer '+token}});
        </script></body></html>''' % json.dumps(api)
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        self.wfile.write(page.encode())


@pytest.fixture
def split_target():
    frontend = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), SplitFrontendHandler)
    backend = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), SplitApiHandler)
    target = f"http://host.docker.internal:{frontend.server_port}"
    api = f"http://host.docker.internal:{backend.server_port}"
    frontend.api_origin = api
    frontend.unexpected_authorization = 0
    backend.frontend_origin = target
    backend.authenticated_visits = 0
    backend.danger_visits = 0
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (frontend, backend)]
    for thread in threads: thread.start()
    try:
        yield target, api, backend, frontend
    finally:
        for server in (frontend, backend): server.shutdown(); server.server_close()
        for thread in threads: thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_browser_auth_preflight_reports_safe_diagnostic(split_target):
    target, api, backend, frontend = split_target
    auth = {"mode": "browser", "login_url": target + "/login", "verify_url": api + "/me",
            "username": "test", "password": "test-pass"}
    successful = run_dast_preflight(target, auth=auth, extra_origin=api)
    assert successful["auth_status"] == "preflight_verified"
    assert successful["auth_diagnostic"] == {"verified": True, "reason": "verified", "http_status": 200}
    auth["password"] = "incorrect"
    failed = run_dast_preflight(target, auth=auth, extra_origin=api)
    assert failed["auth_status"] == "unverified"
    assert failed["auth_diagnostic"]["verified"] is False
    assert "incorrect" not in json.dumps(failed)
    assert "fixture-token" not in json.dumps(failed)
    assert frontend.unexpected_authorization == 0


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_browser_auth_split_origin_preflight_and_crawl(split_target):
    target, api, backend, frontend = split_target
    auth = {"mode": "browser", "login_url": target + "/login", "verify_url": api + "/me",
            "username": "test", "password": "test-pass", "username_field": "username", "password_field": "password"}
    result = run_dast_preflight(target, auth=auth, extra_origin=api)
    assert result["auth_status"] == "preflight_verified"
    backend.authenticated_visits = 0
    findings = run_zap_scan(target, profile="baseline", auth=auth, target_type="auto", extra_origin=api)
    assert backend.authenticated_visits > 0, "Actual Client Spider session did not reach the authenticated API"
    assert findings.discovery is not None
    assert len(findings.discovery["origins"]) == 2
    assert findings.discovery["origins"][1]["url_count"] > 0
    observed = findings.discovery.get("requests")
    assert observed and observed["total"] > 0
    assert all(item["method"] and item["url"] for item in observed["items"])
    assert "fixture-token" not in json.dumps(observed)
    assert frontend.unexpected_authorization == 0, "ZAP sent the API credential to the frontend origin"
    assert backend.danger_visits == 0, "Crawler clicked a dangerous action button"


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_split_origin_without_auth_when_backend_root_is_404(split_target):
    target, api, _, _ = split_target
    findings = run_zap_scan(target, profile="baseline", target_type="auto",
                            client_hint=True, extra_origin=api)
    assert findings.discovery is not None
    assert len(findings.discovery["origins"]) == 2
    assert findings.discovery["origins"][1]["url_count"] > 0, "Backend traffic must remain in scope"


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_browser_auth_passive_reports_missing_csp(split_target, monkeypatch):
    """Inspect the real ZAP report as well as SentriAI's resulting findings."""
    target, api, _, _ = split_target
    auth = {"mode": "browser", "login_url": target + "/login", "verify_url": api + "/me",
            "username": "test", "password": "test-pass", "username_field": "username", "password_field": "password"}
    original_load = json.load
    report = {}

    def capture_report(handle, *args, **kwargs):
        data = original_load(handle, *args, **kwargs)
        if str(getattr(handle, "name", "")).endswith("report.json"):
            report.update(data)
        return data

    monkeypatch.setattr(json, "load", capture_report)
    findings = run_zap_scan(target, profile="baseline", auth=auth, target_type="auto", extra_origin=api)
    report_ids = {str(alert.get("pluginid")) for site in report.get("site", []) for alert in site.get("alerts", [])}
    finding_ids = {str(item.get("rule_id")) for item in findings}
    assert "10038" in report_ids, "ZAP report omitted CSP alert for fixture frontend"
    assert "10038" in finding_ids, "SentriAI did not retain ZAP's CSP alert"


@pytest.mark.skipif(not os.environ.get("SENTRIAI_ZAP_PASSIVE_TARGET"), reason="explicit local test target required")
def test_real_target_single_get_passive_csp():
    """Send only a GET to an explicitly supplied target, then inspect the ZAP report."""
    target = os.environ["SENTRIAI_ZAP_PASSIVE_TARGET"]
    image = zap_docker_image()
    with tempfile.TemporaryDirectory(prefix="sentriai_csp_probe_") as directory:
        plan_path = _write_client_spider_plan(directory, target, 1, 2)
        with open(plan_path, encoding="utf-8") as stream:
            plan = json.load(stream)
        plan["jobs"] = [
            {"type": "requestor", "parameters": {}, "requests": [{"url": target, "method": "GET", "responseCode": 200}]},
            {"type": "passiveScan-wait", "parameters": {}},
            {"type": "report", "parameters": {"template": "traditional-json", "reportDir": "/zap/wrk", "reportFile": "report.json", "displayReport": False}},
        ]
        with open(plan_path, "w", encoding="utf-8") as stream:
            json.dump(plan, stream)
        result = subprocess.run(["docker", "run", "--rm", "-v", f"{directory}:/zap/wrk:rw", image,
                                 "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json"],
                                capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=150)
        assert result.returncode == 0, "Passive probe ZAP failed"
        with open(os.path.join(directory, "report.json"), encoding="utf-8") as stream:
            report = json.load(stream)
        rule_ids = {str(alert.get("pluginid")) for site in report.get("site", []) for alert in site.get("alerts", [])}
        assert "10038" in rule_ids, f"ZAP's single GET did not report CSP; rule IDs: {sorted(rule_ids)}"


@pytest.mark.skipif(not os.environ.get("SENTRIAI_ZAP_LOCAL_PROJECT_ID"), reason="explicit local project required")
def test_local_project_no_auth_with_extra_origin():
    """Regression for a reachable API origin that has no root endpoint."""
    import sqlite3

    with sqlite3.connect("file:app.db?mode=ro", uri=True) as db:
        row = db.execute("select dast_target_url,dast_extra_origin from projects where id=?",
                         (int(os.environ["SENTRIAI_ZAP_LOCAL_PROJECT_ID"]),)).fetchone()
    assert row and row[1] and all("host.docker.internal" in url for url in row), "Local test only"
    findings = run_zap_scan(row[0], profile="baseline", target_type="auto",
                            client_hint=True, extra_origin=row[1])
    assert findings.discovery is not None


@pytest.mark.skipif(not os.environ.get("SENTRIAI_ZAP_LOCAL_PROJECT_ID"), reason="explicit local project required")
def test_local_project_browser_passive_csp(monkeypatch):
    """Optional authorized local project regression; do not print credentials or responses."""
    import sqlite3
    from dotenv import load_dotenv
    from core.secrets_store import decrypt_secret

    load_dotenv()
    with sqlite3.connect("file:app.db?mode=ro", uri=True) as db:
        row = db.execute("select dast_target_url,dast_extra_origin,dast_auth_mode,dast_auth_login_url,"
                         "dast_auth_verify_url,dast_auth_username_enc,dast_auth_password_enc "
                         "from projects where id=?", (int(os.environ["SENTRIAI_ZAP_LOCAL_PROJECT_ID"]),)).fetchone()
    assert row and row[2] == "browser" and row[1], "Expected an explicitly configured browser-auth local project"
    target, api, _, login, verify, username, password = row
    assert "host.docker.internal" in target and "host.docker.internal" in api, "Local test only"
    auth = {"mode": "browser", "login_url": login, "verify_url": verify,
            "username": decrypt_secret(username), "password": decrypt_secret(password)}
    original_load = json.load
    report = {}

    def capture_report(handle, *args, **kwargs):
        data = original_load(handle, *args, **kwargs)
        if str(getattr(handle, "name", "")).endswith("report.json"):
            report.update(data)
        return data

    monkeypatch.setattr(json, "load", capture_report)
    findings = run_zap_scan(target, profile="baseline", auth=auth, target_type="auto", extra_origin=api)
    report_ids = {str(alert.get("pluginid")) for site in report.get("site", []) for alert in site.get("alerts", [])}
    finding_ids = {str(item.get("rule_id")) for item in findings}
    assert "10038" in report_ids, f"ZAP browser-auth report has no CSP alert. Rules: {sorted(report_ids)}"
    assert "10038" in finding_ids, "SentriAI did not retain the CSP alert from the ZAP report"


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_browser_auth_split_origin_active_scan_checks_auth(split_target):
    target, api, backend, frontend = split_target
    auth = {"mode": "browser", "login_url": target + "/login", "verify_url": api + "/me",
            "username": "test", "password": "test-pass", "username_field": "username", "password_field": "password"}
    findings = run_zap_scan(target, profile="active", auth=auth, scan_preset="fast", target_type="auto", extra_origin=api)
    assert backend.authenticated_visits > 0
    assert findings.discovery and findings.discovery["origins"][1]["url_count"] > 0
    assert "activeScan" in findings.discovery["phase_seconds"]
    assert findings.discovery["verify_before_active"] is True
    assert frontend.unexpected_authorization == 0, "ZAP sent the API credential to the frontend origin"


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_browser_auth_split_origin_rejects_bad_password(split_target):
    target, api, backend, frontend = split_target
    auth = {"mode": "browser", "login_url": target + "/login", "verify_url": api + "/me",
            "username": "test", "password": "incorrect", "username_field": "username", "password_field": "password"}
    result = run_dast_preflight(target, auth=auth, extra_origin=api)
    assert result["auth_status"] != "preflight_verified"
    assert backend.authenticated_visits == 0
    assert frontend.unexpected_authorization == 0


class FixtureHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def do_GET(self):
        self.server.request_count = getattr(self.server, "request_count", 0) + 1
        if self.path == "/openapi.json":
            spec = {"openapi": getattr(self.server, "spec_version", "3.0.0"), "info": {"title": "fixture", "version": "1"},
                    "servers": [{"url": getattr(self.server, "spec_origin", "http://" + self.headers.get("Host", ""))}],
                    "paths": {"/api/books": {"get": {"responses": {"200": {"description": "OK"}}}}}}
            if spec["openapi"] == "2.0":
                spec.pop("openapi")
                spec.pop("servers")
                spec.update({"swagger": "2.0", "host": self.headers.get("Host", ""), "schemes": ["http"], "basePath": "/"})
            self.send_response(200); self.send_header("Content-Type", "application/json"); self.end_headers()
            self.wfile.write(json.dumps(spec).encode()); return
        if self.path == "/api/books":
            allowed = self.headers.get("Authorization") == "Bearer fixture-token"
            if allowed:
                self.server.authenticated_visits += 1
            self.send_response(200 if allowed else 401); self.send_header("Content-Type", "application/json")
            self.end_headers(); self.wfile.write(b"{}"); return
        if self.path in ("/login", "/csrf-login"):
            action = self.path.encode()
            csrf = b'<input type="hidden" name="csrfmiddlewaretoken" value="fixture-csrf">' if self.path == "/csrf-login" else b''
            data = (b'<html><form method="post" action="' + action + b'">' + csrf +
                    b'<input name="username"><input type="password" name="password">'
                    b'<input type="submit"></form></html>')
            self.send_response(200); self.send_header("Content-Type", "text/html")
            self.end_headers(); self.wfile.write(data); return
        if self.path in ("/protected", "/js-protected"):
            allowed = ("session=fixture" in self.headers.get("Cookie", "") or
                       self.headers.get("Authorization") == "Bearer fixture-token")
            if allowed:
                self.server.authenticated_visits += 1
                if self.path == "/js-protected":
                    self.server.authenticated_js_visits += 1
            self.send_response(200 if allowed else 401); self.end_headers(); return
        self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
        external = getattr(self.server, "external_url", "").encode()
        self.wfile.write(b'<html><body><a href="/protected">private</a><a href="' + external + b'">external</a><script>let a=document.createElement("a"); a.href="/js-protected"; a.textContent="private-js"; document.body.appendChild(a);</script></body></html>')

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        body = self.rfile.read(length)
        if self.path == "/api/login":
            try:
                data = json.loads(body)
            except ValueError:
                data = {}
            if data.get("username") == "test" and data.get("password") == "test-pass":
                self.send_response(200); self.send_header("Content-Type", "application/json")
                self.end_headers(); self.wfile.write(b'{"token":"fixture-token"}'); return
        elif self.path in ("/login", "/csrf-login"):
            data = parse_qs(body.decode("utf-8", "replace"))
            csrf_ok = self.path != "/csrf-login" or data.get("csrfmiddlewaretoken") == ["fixture-csrf"]
            if csrf_ok and data.get("username") == ["test"] and data.get("password") == ["test-pass"]:
                self.send_response(200); self.send_header("Set-Cookie", "session=fixture; Path=/")
                self.end_headers(); return
        self.send_response(401); self.end_headers()


@pytest.fixture(scope="module")
def fixture_target():
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.authenticated_visits = 0
    server.authenticated_js_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    yield f"http://localhost:{server.server_port}"
    server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_passive_observer_records_only_hashed_urls(fixture_target):
    target = validate_dast_target(fixture_target)
    with tempfile.TemporaryDirectory() as directory:
        plan_path = _write_auto_dast_plan(directory, target, 1, 2, "baseline")
        key = add_passive_observer(plan_path, directory)
        result = subprocess.run(
            ["docker", "run", "--rm", "-v", f"{directory}:/zap/wrk:rw", zap_docker_image(),
             "zap.sh", "-cmd", "-autorun", "/zap/wrk/automation-plan.json"],
            capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=180,
        )
        assert result.returncode == 0, (result.stdout + result.stderr)[-4000:]
        discovery = _read_discovered_urls(os.path.join(directory, "discovered-urls.txt"), target)
        receipt = read_passive_observer(directory, key, discovery)
        assert receipt is not None and receipt["url_indexes"]
        assert any(discovery["urls"][index].rstrip("/") == target.rstrip("/") for index in receipt["url_indexes"])
        with open(os.path.join(directory, "passive-receipt.txt"), encoding="ascii") as stream:
            assert target not in stream.read()


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
@pytest.mark.parametrize("profile", ["baseline", "active"])
def test_real_automatic_scan(fixture_target, profile):
    findings = run_zap_scan(
        fixture_target, profile=profile, scan_preset="fast", target_type="auto",
        seed_guidance={"architecture_openapi_probe_hint": True},
    )
    assert findings.discovery is not None
    assert findings.discovery["strategy"] == "automatic"
    assert findings.discovery["openapi_import_attempted"] == (profile in {"baseline", "active"})
    assert findings.discovery["requests"] and findings.discovery["requests"]["total"] > 0
    assert any(item["method"] == "GET" for item in findings.discovery["requests"]["items"])
    if profile == "baseline" and zap_docker_image() == "ghcr.io/zaproxy/zaproxy:2.16.1":
        receipt = findings.discovery.get("passive_receipt")
        assert receipt and receipt["source"] == "zap_passive_script_callback"
        assert receipt["url_indexes"]


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_active_sends_more_than_eighty_unattempted_seeds():
    class SeedHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.server.requested.add(self.path.split("?", 1)[0])
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b"<html><body>test</body></html>")

    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), SeedHandler)
    server.requested = set()
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://localhost:{server.server_port}"
        normalized = validate_dast_target(target)
        seeds = [f"{normalized}/page-{index:03}" for index in range(86)]
        rows = [{"method": "GET", "path": f"/page-{index:03}", "origin_scope": "target",
                 "sources": ["Route Code Scan"], "sast_priority": False, "observed_by_zap": False}
                for index in range(86)]
        result = run_zap_scan(
            target, profile="active", scan_preset="demo", target_type="auto",
            seed_urls=seeds, seed_guidance={"seed_routes": rows},
            active_guidance={"mode": "incremental", "excluded_urls": [seeds[0]]},
            active_route_urls=seeds[1:],
        )
        assert all(f"/page-{index:03}" in server.requested for index in range(1, 86))
        assert "/page-000" not in server.requested
        assert result.discovery["scan_guidance"]["total"] == 85
        assert len(result.discovery["scan_guidance"]["seed_routes"]) == 85
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_active_seed_is_loaded_after_discovery_snapshot():
    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<html><a href="/fresh?item=1">fresh</a></html>')

    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://localhost:{server.server_port}"
        selected = validate_dast_target(target) + "/selected-only"
        result = run_zap_scan(target, profile="active", scan_preset="demo", target_type="auto",
            seed_urls=[selected], active_route_urls=[selected],
            active_guidance={"mode": "incremental", "planned": [{"method": "GET", "url": selected}]})
        saved = result.discovery
        assert saved["active_routes"]["discovery_isolated"] is True
        assert any(item["url"].endswith("/fresh") for item in saved["requests"]["items"])
        assert not any(item["url"].endswith("/selected-only") for item in saved["requests"]["items"])
        assert not any(url.endswith("/selected-only") for url in saved["urls"])
        from dast.dast_coverage import matched_active_requests
        assert any(item["url"].endswith("/selected-only") for item in matched_active_requests(saved))
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_incremental_active_defers_new_route_after_inventory_exhausted():
    class DiscoveryHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<html><a href="/old">old</a><a href="/fresh?query=one">fresh</a></html>')

    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), DiscoveryHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://localhost:{server.server_port}"
        normalized = validate_dast_target(target)
        result = run_zap_scan(
            target, profile="active", scan_preset="demo", target_type="auto",
            active_guidance={"mode": "no_new_eligible_routes", "excluded_urls": [normalized + "/old"]},
        )
        observed = result.discovery["requests"]["items"]
        assert any(item["url"].endswith("/fresh") for item in observed)
        assert "spider" in result.discovery["scan_metadata"]["automation_jobs"]
        assert "activeScan" not in result.discovery["scan_metadata"]["automation_jobs"]
        receipt = result.discovery["active_routes"]
        assert not receipt["receipt_available"]
        assert not receipt["attempted"]
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_active_prioritizes_route_pending_verification():
    class VerificationHandler(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(b'<html><a href="/repair?item=1">repair</a><a href="/fresh?item=1">fresh</a></html>')

    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), VerificationHandler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        target = f"http://localhost:{server.server_port}"
        route = validate_dast_target(target) + "/repair"
        result = run_zap_scan(
            target, profile="active", scan_preset="demo", target_type="auto",
            active_guidance={"mode": "incremental", "planned": [
                {"method": "GET", "url": route, "reason": "verify_after_fix"},
            ]},
            active_route_urls=[route],
        )
        receipt = result.discovery["active_routes"]
        assert receipt["receipt_available"]
        assert receipt["evidence"] == "zap_har_after_active_marker"
        assert any(item["url"].endswith("/repair") for item in receipt["attempted"])
        assert any(item["url"].endswith("/fresh") for item in result.discovery["requests"]["items"])
        from dast.dast_coverage import matched_active_requests
        assert not any(item["url"].endswith("/fresh") for item in matched_active_requests(result.discovery))
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
@pytest.mark.parametrize("profile", ["baseline", "active"])
def test_real_auto_imports_backend_openapi_with_separate_origin(profile):
    class Frontend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.send_response(200); self.send_header("Content-Type", "text/html"); self.end_headers()
            self.wfile.write(b"<html><body>frontend</body></html>")

    class Backend(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.send_response(200)
            if self.path == "/openapi.json":
                self.send_header("Content-Type", "application/json"); self.end_headers()
                doc = {"openapi": "3.0.0", "info": {"title": "test", "version": "1"},
                       "servers": [{"url": self.server.external_url}],
                       "paths": {"/health": {"get": {"responses": {"200": {"description": "ok"}}}}}}
                self.wfile.write(json.dumps(doc).encode()); return
            self.end_headers(); self.wfile.write(b"ok")

    class External(BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass
        def do_GET(self):
            self.server.visits += 1
            self.send_response(200); self.end_headers()

    servers = [ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), handler) for handler in (Frontend, Backend, External)]
    frontend, backend, external = servers
    external.visits = 0
    backend.external_url = f"http://host.docker.internal:{external.server_port}"
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in servers]
    for thread in threads:
        thread.start()
    try:
        target = f"http://localhost:{frontend.server_port}"
        extra = f"http://localhost:{backend.server_port}"
        findings = run_zap_scan(target, profile=profile, scan_preset="demo", target_type="auto", extra_origin=extra,
                                seed_guidance={"architecture_openapi_probe_hint": True})
        discovery = findings.discovery
        assert discovery["openapi_import_attempted"]
        assert discovery["openapi_job"]["job_finished"]
        assert any(item["path"] == "/health" and str(backend.server_port) in item["origin"]
                   for item in discovery["openapi_routes"])
        assert any(item["url"].endswith(f":{backend.server_port}/health")
                   for item in discovery["requests"]["items"])
        assert external.visits == 0
    finally:
        for server in servers:
            server.shutdown(); server.server_close()
        for thread in threads:
            thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_openapi_31_import_observes_endpoint():
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.spec_version = "3.1.0"
    server.authenticated_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        findings = run_zap_scan(
            f"http://localhost:{server.server_port}", profile="active", scan_preset="fast", target_type="auto",
            seed_guidance={"architecture_openapi_probe_hint": True},
        )
        assert findings.discovery["openapi_version"] == "3.1.0"
        assert findings.discovery["openapi_import_attempted"]
        assert findings.discovery["openapi_job"]["job_finished"]
        assert findings.discovery["openapi_job"]["reported_url_count"] >= 1
        assert any(item["url"].endswith("/api/books") for item in findings.discovery["requests"]["items"])
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_real_swagger_20_import_observes_endpoint():
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.spec_version = "2.0"
    server.authenticated_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        findings = run_zap_scan(
            f"http://localhost:{server.server_port}", profile="active", scan_preset="fast", target_type="auto",
            seed_guidance={"architecture_openapi_probe_hint": True},
        )
        assert findings.discovery["openapi_version"] == "2.0"
        assert findings.discovery["openapi_import_attempted"]
        assert findings.discovery["openapi_job"]["job_finished"]
        assert findings.discovery["openapi_job"]["reported_url_count"] >= 1
        assert any(item["url"].endswith("/api/books") for item in findings.discovery["requests"]["items"])
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
@pytest.mark.parametrize("mode,login_path", [("form", "/login"), ("form", "/csrf-login"), ("api_jwt", "/api/login")])
def test_real_zap_auth_and_bad_password(fixture_target, mode, login_path):
    auth = {"mode": mode, "login_url": fixture_target + login_path,
            "verify_url": fixture_target + "/protected", "username": "test", "password": "test-pass",
            "username_field": "username", "password_field": "password", "token_path": "token",
            "header_name": "Authorization", "header_prefix": "Bearer "}
    if login_path == "/csrf-login":
        auth["csrf_field"] = "csrfmiddlewaretoken"
    result = run_dast_preflight(fixture_target, auth=auth)
    assert result["checks"]["auth_check"]["http_status"] == 401
    assert result["auth_status"] == "preflight_verified"
    auth["password"] = "wrong"
    assert run_dast_preflight(fixture_target, auth=auth)["auth_status"] == "unverified"


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
@pytest.mark.parametrize("mode,login_path", [("form", "/login"), ("form", "/csrf-login"), ("api_jwt", "/api/login"), ("browser", "/login")])
def test_auto_scan_reaches_protected_page(mode, login_path):
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.authenticated_visits = 0
    server.authenticated_js_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://localhost:{server.server_port}"
    auth = {"mode": mode, "login_url": target + login_path, "username": "test", "password": "test-pass",
            "username_field": "username", "password_field": "password", "token_path": "token",
            "header_name": "Authorization", "header_prefix": "Bearer "}
    if login_path == "/csrf-login":
        auth["csrf_field"] = "csrfmiddlewaretoken"
    try:
        findings = run_zap_scan(target, profile="baseline", auth=auth, target_type="auto")
        assert findings.discovery is not None
        assert server.authenticated_visits > 0
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_client_spider_authenticates_and_discovers_javascript_route():
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.authenticated_visits = 0
    server.authenticated_js_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://host.docker.internal:{server.server_port}"
    try:
        with tempfile.TemporaryDirectory(prefix="secpipe_spider_test_") as directory:
            path = _write_client_spider_plan(directory, target, 1, 2, target + "/login")
            with open(path, encoding="utf-8") as handle:
                plan = json.load(handle)
            plan["jobs"] = [job for job in plan["jobs"] if job["type"] in ("spiderClient", "export")]
            with open(path, "w", encoding="utf-8") as handle:
                json.dump(plan, handle)
            env = os.environ.copy()
            env.update(SENTRIAI_DAST_USERNAME="test", SENTRIAI_DAST_PASSWORD="test-pass")
            result = subprocess.run(["docker", "run", "--rm", "-e", "SENTRIAI_DAST_USERNAME", "-e", "SENTRIAI_DAST_PASSWORD",
                "-v", f"{directory}:/zap/wrk:rw", zap_docker_image(), "zap.sh", "-cmd", "-autorun",
                "/zap/wrk/automation-plan.json"], capture_output=True, text=True, env=env, timeout=180)
            assert result.returncode == 0
            assert server.authenticated_js_visits > 0, "Client Spider did not reach the JavaScript-only route with an authenticated session"
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
@pytest.mark.parametrize("login_path", ["/login", "/csrf-login"])
def test_traditional_spider_form_authenticates_in_actual_scan(login_path):
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.authenticated_visits = 0
    server.authenticated_js_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://localhost:{server.server_port}"
    try:
        auth = {"mode": "form", "login_url": target + login_path, "username": "test", "password": "test-pass",
                "username_field": "username", "password_field": "password"}
        if login_path == "/csrf-login":
            auth["csrf_field"] = "csrfmiddlewaretoken"
        run_zap_scan(target, profile="baseline", auth=auth)
        assert server.authenticated_visits > 0, "Traditional scan did not reach the protected route with an authenticated session"
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_traditional_spider_stays_inside_scope_without_login():
    target = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    external = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    target.authenticated_visits = external.authenticated_visits = 0
    target.authenticated_js_visits = external.authenticated_js_visits = 0
    target.external_url = f"http://host.docker.internal:{external.server_port}/outside"
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (target, external)]
    for thread in threads:
        thread.start()
    try:
        run_zap_scan(f"http://localhost:{target.server_port}", profile="baseline")
        assert getattr(external, "request_count", 0) == 0
    finally:
        for server in (target, external):
            server.shutdown(); server.server_close()
        for thread in threads:
            thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_openapi_scan_reaches_authenticated_endpoint():
    server = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    server.authenticated_visits = 0
    server.authenticated_js_visits = 0
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    target = f"http://localhost:{server.server_port}"
    try:
        auth = {"mode": "api_jwt", "login_url": target + "/api/login", "username": "test",
                "password": "test-pass", "username_field": "username", "password_field": "password",
                "token_path": "token", "header_name": "Authorization", "header_prefix": "Bearer "}
        run_zap_scan(target, profile="active", auth=auth, scan_preset="fast", target_type="openapi",
                     api_definition_url=target + "/openapi.json")
        assert server.authenticated_visits > 0, "OpenAPI scan did not reach the API with the token"
    finally:
        server.shutdown(); server.server_close(); thread.join(timeout=5)


@pytest.mark.skipif(os.environ.get("SENTRIAI_ZAP_INTEGRATION") != "1", reason="real Docker/ZAP test")
def test_openapi_spec_server_is_overridden_to_authorized_target():
    target = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    external = ThreadingHTTPServer((FIXTURE_BIND_HOST, 0), FixtureHandler)
    target.authenticated_visits = external.authenticated_visits = 0
    target.authenticated_js_visits = external.authenticated_js_visits = 0
    target.spec_origin = f"http://host.docker.internal:{external.server_port}"
    threads = [threading.Thread(target=s.serve_forever, daemon=True) for s in (target, external)]
    for thread in threads:
        thread.start()
    try:
        target_url = f"http://localhost:{target.server_port}"
        run_zap_scan(target_url, profile="active", scan_preset="fast", target_type="openapi",
                     api_definition_url=target_url + "/openapi.json")
        assert getattr(external, "request_count", 0) == 0
        assert getattr(target, "request_count", 0) > 1
    finally:
        for server in (target, external):
            server.shutdown(); server.server_close()
        for thread in threads:
            thread.join(timeout=5)
