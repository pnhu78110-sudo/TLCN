import subprocess
from types import SimpleNamespace

import pytest

from dast import dast_preflight


def test_timed_out_probe_removes_only_its_own_container(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        if command[1] == "run":
            raise subprocess.TimeoutExpired(command, 45)
        return SimpleNamespace(returncode=0)

    monkeypatch.setattr(dast_preflight.subprocess, "run", fake_run)
    monkeypatch.setattr(dast_preflight, "zap_docker_image", lambda: "zap-test")
    with pytest.raises(subprocess.TimeoutExpired):
        dast_preflight.probe_docker_urls({"target": "http://example.test"})
    name = calls[0][calls[0].index("--name") + 1]
    assert name.startswith("sentriai-probe-")
    assert calls[1] == ["docker", "rm", "-f", name]


def test_completed_probe_relies_on_docker_auto_remove(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return SimpleNamespace(returncode=0, stdout='{"target":{"reachable":true}}')

    monkeypatch.setattr(dast_preflight.subprocess, "run", fake_run)
    monkeypatch.setattr(dast_preflight, "zap_docker_image", lambda: "zap-test")
    assert dast_preflight.probe_docker_urls({"target": "http://example.test"})["target"]["reachable"]
    assert len(calls) == 1 and "--rm" in calls[0]


def test_preflight_timeout_is_not_misreported_as_bad_target(monkeypatch):
    from scanning import pipeline

    monkeypatch.setattr(pipeline, "ensure_docker_available", lambda: None)
    monkeypatch.setattr(pipeline, "probe_docker_urls", lambda urls: (_ for _ in ()).throw(
        subprocess.TimeoutExpired("probe", 45)))
    with pytest.raises(pipeline.ScannerError) as error:
        pipeline.run_dast_preflight("http://example.test")
    assert "hết thời gian" in str(error.value)
    assert "hết thời gian" in pipeline.summarize_dast_failure(error.value)
