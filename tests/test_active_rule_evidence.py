import json
import shutil
import subprocess
from pathlib import Path

import pytest

from dast.active_rule_evidence import active_rule_view, add_active_rule_observer, read_active_rule_evidence


def test_observer_leaves_existing_jobs_unchanged_and_skips_discovery_only(tmp_path):
    plan_path = tmp_path / "plan.json"
    spider = {"type": "spider", "parameters": {"context": "Allowed"}}
    discover = {"jobs": [spider]}
    plan_path.write_text(json.dumps(discover), encoding="utf-8")
    add_active_rule_observer(plan_path, tmp_path)
    assert json.loads(plan_path.read_text(encoding="utf-8")) == discover
    assert not (tmp_path / "active-rule-observer.js").exists()

    active = {"type": "activeScan", "parameters": {"context": "Allowed", "policy": "Fixture", "maxScanDurationInMins": 8}}
    original = {"env": {"contexts": [{"name": "Allowed"}]}, "jobs": [spider, active, {"type": "report"}]}
    plan_path.write_text(json.dumps(original), encoding="utf-8")
    add_active_rule_observer(plan_path, tmp_path)
    modified = json.loads(plan_path.read_text(encoding="utf-8"))
    assert modified["env"] == original["env"]
    assert modified["jobs"][:3] == original["jobs"]
    assert [(job["type"], job["parameters"]["action"]) for job in modified["jobs"][3:]] == [
        ("script", "add"), ("script", "run"),
    ]
    assert 'const policy = "Fixture";' in (tmp_path / "active-rule-observer.js").read_text(encoding="utf-8")


def test_rule_evidence_checks_scope_and_keeps_status_at_host_level(tmp_path):
    def progress(rule_id, status, time=0, requests=0, alerts=0):
        return {"id": rule_id, "status": status, "timeInMs": time, "reqCount": requests, "alertCount": alerts}

    saved = {"scanners": [{"id": "0", "enabled": "true"}, {"id": "91", "enabled": "false"}],
             "scans": [{"id": "0", "hosts": [
                 {"host": "http://frontend.example.test:3000", "rules": [
                     progress("0", "Complete", "1400", "12", "1"), progress("2", "Pending"),
                     progress("3", "Skipped, unrecognized text with secret."), progress("4", "28%"),
                     progress("5", "Complete"),
                 ]},
                 {"host": "backend.example.test:8000", "rules": [
                     progress("0", "Skipped, exceeded max rule time.", 60_100, 8, 0),
                     progress("8", "Skipped, exceeded max scan time.", 50_000, 4, 0),
                 ]},
                 {"host": "frontend.example.test:9999", "rules": [progress("300", "Complete")]},
                 {"host": "http://frontend.example.test:3000/private", "rules": [progress("301", "Complete")]},
             ]}, {"id": "1", "hosts": [
                 {"host": "backend.example.test:8000", "rules": [progress("0", "Complete", 100, 1, 0)]},
             ]}]}
    (tmp_path / "active-rule-evidence.json").write_text(json.dumps(saved), encoding="utf-8")
    evidence = read_active_rule_evidence(tmp_path, "http://frontend.example.test:3000", "http://backend.example.test:8000")
    assert evidence["policy"] == {0: True, 91: False}
    assert len(evidence["progress"]) == 8
    assert "secret" not in json.dumps(evidence)
    assert "%" not in json.dumps(evidence)
    assert {row["reason"] for row in evidence["progress"]} == {None, "rule_timeout", "scan_timeout"}
    assert {row["rule_id"] for row in evidence["progress"]} == {0, 2, 3, 4, 5, 8}
    view = active_rule_view({"active_rule_evidence": json.loads(json.dumps(evidence))})
    assert (view["enabled"], view["disabled"], view["observations"]) == (1, 1, 8)
    assert view["states"] == {"complete": 3, "skipped": 3, "pending": 1, "running": 1}
    assert view["completed_without_request"] == 1
    assert view["request_count"] == 25
    assert len(view["groups"]) == 4
    host = view["groups"][-2]
    assert (host["scan_id"], host["host"]) == (1, "backend.example.test:8000")
    row, = host["rules"]
    assert row["scope_origin"] == "http://backend.example.test:8000"
    assert (row["rule_id"], row["rule_name"], row["catalog_name"]) == (0, "Directory browsing", True)
    assert (row["state"], row["reason"], row["duration_ms"], row["requests"], row["alerts"], row["enabled"]) == (
        "complete", None, 100, 1, 0, True,
    )
    policy_row, = view["groups"][-1]["rules"]
    assert policy_row["rule_id"] == 91 and policy_row["enabled"] is False


def test_missing_or_only_partial_evidence_is_not_reported_as_zero(tmp_path):
    assert read_active_rule_evidence(tmp_path, "https://example.test") is None
    assert active_rule_view({}) is None
    assert active_rule_view({"active_rule_evidence": {"source": "zap_active_scan_views", "policy": None}}) is None
    (tmp_path / "active-rule-evidence.json").write_text(json.dumps({
        "scans": [{"id": 0, "hosts": [{"host": "example.test:443", "rules": [{"id": 44, "status": "Complete"}]}]}],
    }), encoding="utf-8")
    evidence = read_active_rule_evidence(tmp_path, "https://example.test")
    view = active_rule_view({"active_rule_evidence": evidence})
    assert not view["policy_known"]
    assert view["completed_without_request"] == 0 and view["request_count"] is None
    row, = view["groups"][0]["rules"]
    assert row["enabled"] is None and row["duration_ms"] is None and row["requests"] is None and row["alerts"] is None


@pytest.mark.skipif(not shutil.which("node"), reason="Node is needed to execute the ZAP observer fixture")
def test_observer_reads_official_view_shapes_and_writes_only_selected_fields():
    source = Path(__file__).resolve().parents[1] / "dast" / "active_rule_observer.js"
    harness = r'''
const fs = require('node:fs'), vm = require('node:vm'), assert = require('node:assert/strict');
const list = rows => ({size: () => rows.length, get: index => rows[index]});
const response = (name, rows) => ({getName: () => name, getItems: () => list(rows)});
const element = (name, value) => ({getName: () => name, getValue: () => value});
const object = values => ({toJSON: () => ({getString: key => values[key], optString: (key, fallback) => values[key] ?? fallback})});
const calls = [];
let saved;
const views = {
  scanners: response('scanners', [object({id: '0', enabled: 'true', name: 'Fixture rule'})]),
  scans: response('scans', [object({id: '3'}), object({id: '4'})]),
  scanProgress: response('scanProgress', [element('id', 'https://example.test'), response('HostProcess', [
    response('Plugin', [element('id', '0'), element('status', 'Complete'), element('timeInMs', '54'),
                       element('reqCount', '2'), element('alertCount', '1'), element('name', 'Fixture rule'), element('payload', 'Discarded')]),
  ])]),
};
const types = {
  Control: {getSingleton: () => ({getExtensionLoader: () => ({getExtension: () => ({})})})},
  ExtensionActiveScan: {class: {}},
  ActiveScanAPI: class { handleApiView(name, params) {
    calls.push([name, params.fields]);
    if (params.fields.scanId === '4') throw Error('No progress');
    return views[name];
  } },
  JSONObject: class { fields = {}; put(key, value) { this.fields[key] = value; } },
  Files: {writeString: (path, json) => { assert.equal(path, '/zap/wrk/active-rule-evidence.json'); saved = JSON.parse(json); }},
  Paths: {get: path => path},
};
vm.runInNewContext(fs.readFileSync(process.argv[1], 'utf8').replace('__POLICY_JSON__', '"Fixture"'),
                   {Java: {type: name => types[name.split('.').at(-1)]}});
assert.deepEqual(calls, [['scanners', {scanPolicyName: 'Fixture'}], ['scans', {}],
                         ['scanProgress', {scanId: '3'}], ['scanProgress', {scanId: '4'}]]);
assert.deepEqual(saved, {scanners: [{id: '0', enabled: 'true', name: 'Fixture rule'}], scans: [{id: '3', hosts: [
  {host: 'https://example.test', rules: [{id: '0', status: 'Complete', timeInMs: '54', reqCount: '2', alertCount: '1', name: 'Fixture rule'}]},
]}]});
'''
    subprocess.run([shutil.which("node"), "-e", harness, str(source)], check=True, timeout=10)


def test_progress_prefer_saved_scanner_name_for_historical_display(tmp_path):
    (tmp_path / "active-rule-evidence.json").write_text(json.dumps({
        "scanners": [{"id": 0, "name": "Name in saved ZAP", "enabled": True}],
        "scans": [{"id": 0, "hosts": [{"host": "example.test:443", "rules": [
            {"id": 0, "status": "Complete", "reqCount": 0},
            {"id": 40043, "status": "Skipped", "name": "bad\nname", "reqCount": 0},
        ]}]}],
    }), encoding="utf-8")
    evidence = read_active_rule_evidence(tmp_path, "https://example.test")
    view = active_rule_view({"active_rule_evidence": evidence})
    assert evidence["rule_names"] == {0: "Name in saved ZAP"}
    completed, skipped = view["groups"][0]["rules"]
    assert completed["rule_name"] == "Name in saved ZAP" and not completed["catalog_name"]
    assert skipped["rule_name"].startswith("Log4Shell") and skipped["catalog_name"]
    assert skipped["reason"] is None
