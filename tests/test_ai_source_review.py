import pytest

from services.ai_service import (
    AIServiceError, finding_evidence_pack, generate_grounded_remediation,
    remediation_warnings, validate_evidence_citations,
)


class Finding:
    tool = "semgrep"
    rule_id = "python.django.security.injection.open-redirect.open-redirect"
    severity = "medium"
    file_path = "website/security_lab.py"
    line_number = 64
    title = "Open redirect; use django.utils.http.is_safe_url()"
    code_snippet = 'return HttpResponseRedirect(request.GET.get("next"))'
    raw_output = "{}"


def test_saved_open_redirect_advice_is_flagged_even_if_source_id_exists():
    answer = "Dùng django.utils.http.is_safe_url() [E1]."
    assert validate_evidence_citations(answer, finding_evidence_pack(Finding()))["verified"]
    assert "Django" in remediation_warnings(answer)[0]
    assert remediation_warnings("Xem dữ liệu nguồn [E1].") == []


def test_new_remediation_rejects_removed_django_api_without_retry(monkeypatch):
    calls = []
    monkeypatch.setattr("services.ai_service.generate_gemini_text", lambda _: calls.append(1) or "Dùng is_safe_url() [E1].")
    with pytest.raises(AIServiceError, match="API Django đã bị loại bỏ"):
        generate_grounded_remediation(Finding(), "quick")
    assert len(calls) == 1


def test_zap_source_fetches_matching_official_alert(monkeypatch):
    class ZapFinding(Finding):
        tool = "zap"
        rule_id = "10021"

    class Response:
        status_code = 200
        def iter_content(self, chunk_size):
            yield b"<table><tr><td>Alert ID</td><td>10021</td></tr></table><h3>Summary</h3><p>Missing header.</p><h3>Solution</h3><p>Set nosniff.</p><h3>References</h3>"
        def close(self):
            pass

    calls = []
    def get(url, **kwargs):
        calls.append((url, kwargs))
        return Response()
    monkeypatch.setattr("services.ai_service.requests.get", get)
    pack = finding_evidence_pack(ZapFinding(), include_official_advisory=True)
    source = next(item for item in pack["sources"] if item["label"] == "Nội dung alert ZAP theo mã rule")
    assert "Solution: Set nosniff." in source["content"]
    assert calls[0][0] == "https://www.zaproxy.org/docs/alerts/10021/"
    assert calls[0][1]["allow_redirects"] is False


def test_zap_source_rejects_mismatched_alert(monkeypatch):
    class ZapFinding(Finding):
        tool = "zap"
        rule_id = "10021"
    class Response:
        status_code = 200
        def iter_content(self, chunk_size):
            yield b"<p>Alert ID 10020</p><h3>Solution</h3><p>Not the requested alert.</p>"
        def close(self):
            pass
    monkeypatch.setattr("services.ai_service.requests.get", lambda *a, **k: Response())
    pack = finding_evidence_pack(ZapFinding(), include_official_advisory=True)
    assert not any(source["label"] == "Nội dung alert ZAP theo mã rule" for source in pack["sources"])


def test_zap_source_never_fetches_an_invalid_rule_as_url(monkeypatch):
    class ZapFinding(Finding):
        tool = "zap"
        rule_id = "https://example.invalid/"
    calls = []
    monkeypatch.setattr("services.ai_service.requests.get", lambda *a, **k: calls.append(a))
    pack = finding_evidence_pack(ZapFinding(), include_official_advisory=True)
    assert not calls
    assert not any(source["label"] == "Nội dung alert ZAP theo mã rule" for source in pack["sources"])


def test_osv_source_preserves_package_ranges_and_update_date(monkeypatch):
    class OSVFinding(Finding):
        tool = "osv-scanner"
        rule_id = "GHSA-test-1234"
    class Response:
        status_code = 200
        def json(self):
            return {"id": "GHSA-test-1234", "modified": "2026-01-01T00:00:00Z", "summary": "Test",
                    "affected": [{"package": {"name": "example", "ecosystem": "PyPI"},
                                  "ranges": [{"events": [{"introduced": "0"}, {"fixed": "1.2.3"}]}]}]}
    monkeypatch.setattr("services.ai_service.requests.get", lambda *a, **k: Response())
    pack = finding_evidence_pack(OSVFinding(), include_official_advisory=True)
    source = next(item for item in pack["sources"] if item["label"].startswith("Snapshot advisory"))
    assert "2026-01-01T00:00:00Z" in source["content"]
    assert "example (PyPI)" in source["content"]
    assert "introduced=0, fixed=1.2.3" in source["content"]


def test_official_osv_snapshot_must_match_requested_id(monkeypatch):
    class OSVFinding(Finding):
        tool = "osv-scanner"
        rule_id = "GHSA-requested"

    class Response:
        status_code = 200

        def json(self):
            return {"id": "GHSA-unrelated", "aliases": [], "summary": "Unrelated advisory"}

    monkeypatch.setattr("services.ai_service.requests.get", lambda *a, **k: Response())
    pack = finding_evidence_pack(OSVFinding(), include_official_advisory=True)
    assert not any("Unrelated advisory" in source["content"] for source in pack["sources"])
