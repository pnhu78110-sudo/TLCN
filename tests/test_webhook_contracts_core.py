"""Focused regressions for webhook admission and Changed Code Scan inputs."""

import hashlib
import hmac

import pytest

from app import canonical_github_repo_url, normalize_webhook_public_base_url, verify_github_signature
from repository.push_changes import parse_selected_paths, summarize_push_payload


def test_webhook_url_and_repo_normalization_are_safe():
    assert normalize_webhook_public_base_url("https://demo.trycloudflare.com/") == "https://demo.trycloudflare.com"
    with pytest.raises(ValueError, match="HTTPS"):
        normalize_webhook_public_base_url("http://localhost:5000")
    assert canonical_github_repo_url("git@github.com:Owner/Demo.git") == "github.com/owner/demo"
    assert canonical_github_repo_url("https://github.com/owner/demo.git") == "github.com/owner/demo"


def test_webhook_signature_rejects_tampered_payloads():
    payload = b'{"after":"test"}'
    signature = "sha256=" + hmac.new(b"webhook-secret", payload, hashlib.sha256).hexdigest()
    assert verify_github_signature(payload, signature, "webhook-secret")
    assert not verify_github_signature(payload + b"!", signature, "webhook-secret")
    assert not verify_github_signature(payload, "", "webhook-secret")


def test_push_change_scope_keeps_dotfiles_and_rejects_non_repository_paths():
    """A reviewed webhook scope must remain an exact, safe repository scope."""
    selected = parse_selected_paths(
        "./.env.example\n.github/workflows/ci.yml\nsrc/app.py\n../outside.py\nC:\\temp\\bad.py\n/absolute.py"
    )
    assert selected == [".env.example", ".github/workflows/ci.yml", "src/app.py"]

    summary = summarize_push_payload({
        "size": 2,
        "commits": [
            {"added": [".env.example", "src/new.py"], "modified": ["src/app.py"]},
            {"modified": ["src/new.py"], "removed": ["src/old.py"]},
        ],
    })
    assert summary["added"] == [".env.example", "src/new.py"]
    assert summary["modified"] == ["src/app.py"]
    assert summary["removed"] == ["src/old.py"]
    assert summary["default_selection"] == [".env.example", "src/new.py", "src/app.py"]


def test_push_summary_respects_commit_order_and_reports_truncation():
    result = summarize_push_payload({"size": 2, "commits": [
        {"added": ["temporary.py"], "removed": ["restored.py"]},
        {"added": ["restored.py"], "removed": ["temporary.py"]},
    ]})
    assert result["added"] == []
    assert result["removed"] == []
    assert result["modified"] == ["restored.py"]
    assert result["default_selection"] == ["restored.py"]
    large = summarize_push_payload({"commits": [{"added": [f"file-{i}.py" for i in range(501)]}]})
    assert large["payload_incomplete"] and len(large["default_selection"]) == 500
