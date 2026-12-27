"""Focused regressions for AI prompt routing and redaction."""

from services.ai_service import chat_prompt, compact_assistant_reply, redact_sensitive_text


def test_ai_context_redacts_jwt_and_private_key():
    value = "token=abc -----BEGIN PRIVATE KEY-----\nsecret\n-----END PRIVATE KEY----- eyJhbGciOiJIUzI1NiJ9.eyJpZCI6MX0.signature"
    rendered = redact_sensitive_text(value)
    assert "PRIVATE KEY" not in rendered
    assert "[REDACTED_JWT]" in rendered


def test_ai_redaction_covers_quoted_json_keys_and_common_provider_secrets():
    samples = {
        'password = "hunter2secret"': "hunter2secret",
        '{"password": "json-secret-123"}': "json-secret-123",
        'SECRET_KEY = "dev-key-12345"': "dev-key-12345",
        'google="AIza' + "A" * 35 + '"': "AIza" + "A" * 35,
        'aws="AKIA' + "A" * 16 + '"': "AKIA" + "A" * 16,
        "DATABASE_URL=postgresql://user:database-pass@db.example/test": "database-pass",
    }
    for raw, leaked_value in samples.items():
        assert leaked_value not in redact_sensitive_text(raw)
        assert "[REDACTED" in redact_sensitive_text(raw)


def test_project_assistant_uses_bounded_contracts_for_summary_plan_and_diff_review():
    class ProjectStub:
        name = "assistant contracts"

    scan_context = "Code Scan · finding evidence-backed=2 (high=1, low=1)."
    summary = chat_prompt(
        ProjectStub(), "- [high] semgrep: issue", [], "Hãy tóm tắt lần quét gần nhất", "", scan_context,
    )
    plan = chat_prompt(
        ProjectStub(), "- [high] semgrep: issue", [], "Lập kế hoạch ưu tiên sửa", "", scan_context,
    )
    review = chat_prompt(
        ProjectStub(), "- [high] semgrep: issue", [], "Review diff sau sửa", "", scan_context,
    )

    assert "YÊU CẦU TÁC VỤ: TÓM TẮT LẦN QUÉT" in summary
    assert "YÊU CẦU TÁC VỤ: KẾ HOẠCH KHẮC PHỤC" in plan
    assert "YÊU CẦU TÁC VỤ: REVIEW DIFF SAU SỬA" in review
    assert "Code Scan · finding evidence-backed=2" in summary


def test_project_assistant_defaults_to_a_compact_answer_but_expands_on_explicit_request():
    class ProjectStub:
        name = "assistant concise"

    compact_prompt = chat_prompt(ProjectStub(), "", [], "DAST đang cần làm gì?")
    detailed_prompt = chat_prompt(ProjectStub(), "", [], "Giải thích chi tiết DAST đang cần làm gì?")
    long_answer = ("Một câu trả lời dài. " * 300).strip()

    assert "PHONG CÁCH TRẢ LỜI MẶC ĐỊNH" in compact_prompt
    assert "tối đa khoảng 180 từ" in compact_prompt
    assert "Người dùng đã yêu cầu chi tiết" in detailed_prompt
    compact_answer = compact_assistant_reply("DAST đang cần làm gì?", long_answer)
    assert len(compact_answer) < len(long_answer)
    assert "Đã rút gọn" in compact_answer
    assert compact_assistant_reply("Giải thích chi tiết", long_answer) == long_answer


def test_project_assistant_uses_non_conclusive_contract_for_reappeared_finding():
    class ProjectStub:
        name = "assistant contracts"

    prompt = chat_prompt(
        ProjectStub(), "- [high] bandit: issue", [],
        "Finding tái xuất sau khi đã xác nhận fix, giải thích giúp mình", "",
    )
    assert "FINDING TÁI XUẤT SAU FIX" in prompt
    assert "không được kết luận bản vá thất bại" in prompt
