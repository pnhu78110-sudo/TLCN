"""Opt-in ZAP container integration checks; never touches user containers."""
import json
import os
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from dast.dast_config import zap_docker_image
from scanning.pipeline import _stop_zap_container


@pytest.mark.skipif(os.environ.get("SENTRIAI_TEST_ZAP_LIVE") != "1", reason="requires Docker and an existing ZAP image")
def test_zap_cmd_exposes_local_api_during_automation(tmp_path):
    # ZAP requires a context even when this test sends no target request.
    plan = {"env": {"contexts": [{"name": "SentriAI test", "urls": ["http://example.test"]}]},
            "jobs": [{"type": "delay", "parameters": {"time": "120"}}]}
    (tmp_path / "plan.json").write_text(json.dumps(plan), encoding="utf-8")
    name = "sentriai-stop-test-" + uuid.uuid4().hex[:12]
    key = uuid.uuid4().hex
    process = subprocess.Popen(["docker", "run", "--rm", "--name", name,
        "-v", f"{tmp_path}:/zap/wrk:rw", zap_docker_image(), "zap.sh",
        "-cmd", "-host", "127.0.0.1", "-port", "8090", "-config", f"api.key={key}",
        "-autorun", "/zap/wrk/plan.json"], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
        text=True, encoding="utf-8", errors="replace")
    script = ("import sys,urllib.request; key=sys.stdin.read(); "
              "r=urllib.request.Request('http://127.0.0.1:8090/OTHER/core/other/jsonreport/', "
              "headers={'X-ZAP-API-Key':key}); print(urllib.request.urlopen(r,timeout=3).read().decode())")
    try:
        for _ in range(30):
            if process.poll() is not None:
                stdout, stderr = process.communicate(timeout=5)
                pytest.fail(f"ZAP exited before API became ready: {stdout[-1000:]} {stderr[-1000:]}")
            result = subprocess.run(["docker", "exec", "-i", name, "python3", "-c", script],
                input=key, capture_output=True, text=True, timeout=8)
            if result.returncode == 0:
                assert "site" in json.loads(result.stdout)
                report = tmp_path / "stopped-report.json"
                assert _stop_zap_container(name, key, str(report))
                assert "site" in json.loads(report.read_text(encoding="utf-8"))
                break
            time.sleep(2)
        else:
            pytest.fail("ZAP API did not become available inside the temporary container")
    finally:
        subprocess.run(["docker", "stop", "--time", "2", name], capture_output=True, timeout=20)
        try:
            process.communicate(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.communicate()


@pytest.mark.skipif(os.environ.get("SENTRIAI_TEST_ZAP_LIVE") != "1", reason="requires Docker and an existing ZAP image")
@pytest.mark.parametrize("profile", ["baseline", "active"])
def test_dast_stop_retains_live_zap_alerts(tmp_path, monkeypatch, profile):
    from scanning.pipeline import _scan_stop_check, run_zap_scan, _dast_scope_regex
    seen = []
    class Handler(BaseHTTPRequestHandler):
        def do_GET(self):
            seen.append(time.monotonic())
            body = b"<html><body>Local SentriAI test</body></html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.end_headers()
            self.wfile.write(body)
        def log_message(self, *_args):
            pass
    server = ThreadingHTTPServer(("0.0.0.0", 0), Handler)
    server_thread = threading.Thread(target=server.serve_forever, daemon=True)
    server_thread.start()
    target = f"http://host.docker.internal:{server.server_port}"
    def make_plan(directory, target_url, *_args, **_kwargs):
        scan_job = ({"type": "activeScan", "parameters": {"context": "SentriAI",
                         "url": target_url, "maxScanDurationInMins": 1}}
                    if profile == "active" else {"type": "delay", "parameters": {"time": "120"}})
        plan = {"env": {"contexts": [{"name": "SentriAI", "urls": [target_url],
                                      "includePaths": [_dast_scope_regex(target_url)]}]},
                "jobs": [{"type": "requestor", "parameters": {},
                          "requests": [{"url": target_url + "/?q=test", "method": "GET"}]},
                         {"type": "passiveScan-wait", "parameters": {}},
                         scan_job]}
        path = os.path.join(directory, "automation-plan.json")
        with open(path, "w", encoding="utf-8") as stream:
            json.dump(plan, stream)
        return path
    monkeypatch.setattr("scanning.pipeline._write_auto_dast_plan", make_plan)
    monkeypatch.setattr("scanning.pipeline.probe_openapi_spec", lambda *_args: None)
    started = time.monotonic()
    token = _scan_stop_check.set(lambda: bool(
        time.monotonic() - started > 90 or
        (len(seen) >= 4 if profile == "active" else seen and time.monotonic() - seen[0] > 5)))
    try:
        findings = run_zap_scan(target, profile, target_type="auto")
        assert findings.stopped
        if profile == "active":
            assert len(seen) >= 4, "the test must actually stop while Active Scan is sending requests"
            request_count = len(seen)
            time.sleep(1)
            assert len(seen) == request_count, "requests must cease when the container is stopped"
        assert findings, "ZAP should retain passive alerts from the local test response"
        assert all(item["file_path"].startswith(target) for item in findings)
    finally:
        _scan_stop_check.reset(token)
        server.shutdown()
        server.server_close()
        server_thread.join(timeout=5)
