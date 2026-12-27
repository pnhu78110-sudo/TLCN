"""Focused regressions for static scanner results and repository scope."""

import pytest

from scanning.pipeline import (
    _find_dependency_line, _run_json_command, _scanner_failure_diagnostic, resolve_code_scan_scope,
)


def test_json_scanner_accepts_a_warning_prefix(monkeypatch):
    class Result:
        returncode = 1
        stdout = "WARNING: deprecated option\n{\"results\": [{\"id\": \"B101\"}]}"
        stderr = ""

    monkeypatch.setattr("scanning.pipeline.subprocess.run", lambda *args, **kwargs: Result())
    assert _run_json_command(["bandit"], "Bandit", 1)["results"][0]["id"] == "B101"


def test_json_scanner_keeps_a_safe_diagnostic_when_output_is_invalid(monkeypatch):
    class Result:
        returncode = 2
        stdout = "not-json"
        stderr = "SyntaxError: invalid syntax in demo.py"

    monkeypatch.setattr("scanning.pipeline.subprocess.run", lambda *args, **kwargs: Result())
    with pytest.raises(Exception, match="SyntaxError"):
        _run_json_command(["bandit"], "Bandit", 1)


def test_semgrep_network_error_is_compacted_for_the_ui():
    message = _scanner_failure_diagnostic(
        "Semgrep", "",
        "configs_obj, config_errors = Config.from_config_list(...)\nraise ProxyError('semgrep.dev')",
    )
    assert message == "Không tải được rule Semgrep (lỗi mạng tới semgrep.dev)."


def test_semgrep_certificate_bootstrap_error_is_compacted_for_the_ui():
    message = _scanner_failure_diagnostic(
        "Semgrep", "", "Fatal error: CertOpenSystemStore returned NULL"
    )
    assert message == "Không khởi động được Semgrep do lỗi chứng chỉ của môi trường."


def test_osv_dependency_location_points_to_package_lock_version(tmp_path):
    lockfile = tmp_path / "package-lock.json"
    lockfile.write_text('''{
  "packages": {
    "node_modules/form-data": {
      "version": "3.0.1"
    }
  }
}''', encoding="utf-8")
    assert _find_dependency_line(str(lockfile), "form-data", "3.0.1") == 4


def test_code_scan_scope_is_relative_and_bounded_to_cloned_repository(tmp_path):
    (tmp_path / "server").mkdir()
    targets, excludes = resolve_code_scan_scope(str(tmp_path), "server", "node_modules, dist")
    assert targets == [str((tmp_path / "server").resolve())]
    assert excludes == ["node_modules", "dist"]
    with pytest.raises(Exception, match="đường dẫn tương đối"):
        resolve_code_scan_scope(str(tmp_path), "../outside", "")
