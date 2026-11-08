import subprocess

from dast.dast_runtime import docker_runtime_status, ensure_zap_image_available


def test_docker_runtime_reports_ready_without_starting_a_container(monkeypatch):
    def fake_run(command, **kwargs):
        assert command == ["docker", "info", "--format", "{{.OSType}}|{{.ServerVersion}}"]
        return subprocess.CompletedProcess(command, 0, "linux|29.2.1\n", "")

    monkeypatch.setattr("dast.dast_runtime.subprocess.run", fake_run)
    status = docker_runtime_status(force=True)
    assert status["state"] == "ready"
    assert "29.2.1" in status["message"]


def test_docker_runtime_hides_engine_diagnostic(monkeypatch):
    monkeypatch.setattr(
        "dast.dast_runtime.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 1, "", "private details"),
    )
    status = docker_runtime_status(force=True)
    assert status["state"] == "unavailable"
    assert "private details" not in status["message"]


def test_docker_runtime_requires_linux_containers(monkeypatch):
    monkeypatch.setattr(
        "dast.dast_runtime.subprocess.run",
        lambda *args, **kwargs: subprocess.CompletedProcess(args[0], 0, "windows|29.2.1\n", ""),
    )
    status = docker_runtime_status(force=True)
    assert status["state"] == "unavailable"
    assert "Linux containers" in status["message"]


def test_zap_image_preparation_skips_pull_when_pinned_image_is_present(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        return subprocess.CompletedProcess(command, 0, "[]", "")

    monkeypatch.setattr("dast.dast_runtime.subprocess.run", fake_run)
    assert ensure_zap_image_available("example/zap:2.16.1") == "present"
    assert calls == [["docker", "image", "inspect", "example/zap:2.16.1"]]


def test_zap_image_preparation_pulls_missing_image_before_scan(monkeypatch):
    calls = []

    def fake_run(command, **kwargs):
        calls.append(command)
        code = 1 if command[:3] == ["docker", "image", "inspect"] else 0
        return subprocess.CompletedProcess(command, code, "", "")

    monkeypatch.setattr("dast.dast_runtime.subprocess.run", fake_run)
    assert ensure_zap_image_available("example/zap:2.16.1", timeout=60) == "pulled"
    assert calls == [
        ["docker", "image", "inspect", "example/zap:2.16.1"],
        ["docker", "pull", "example/zap:2.16.1"],
    ]


def test_zap_image_preparation_reports_pull_failure_without_docker_output(monkeypatch):
    def fake_run(command, **kwargs):
        code = 1
        return subprocess.CompletedProcess(command, code, "secret-token", "private-network-detail")

    monkeypatch.setattr("dast.dast_runtime.subprocess.run", fake_run)
    try:
        ensure_zap_image_available("example/zap:2.16.1", timeout=60)
    except RuntimeError as error:
        assert "example/zap:2.16.1" in str(error)
        assert "secret-token" not in str(error)
        assert "private-network-detail" not in str(error)
    else:
        raise AssertionError("missing image pull must fail clearly")
