import re
import threading
from types import SimpleNamespace

from services.ai_policy import filter_detailed_text, minimal_finding_evidence, safe_deletion
from services.ai_preview_store import PreviewStore
from dast.dast_scope import is_dast_url_in_scope
from scanning.pipeline import _dast_scope_regex
import pytest


def test_detailed_filter_removes_multiline_and_embedded_credentials():
    value = ('email=person@example.test\n'
             'url=https://example.test/a;jsessionid=fake-session-123\n'
             'password = """line-one-secret\nline-two-secret"""\n'
             'Authorization: Basic ZmFrZTpwYXNz\n'
             'unrelated = "opaque-secret-value"')
    result = filter_detailed_text(value)
    for item in ('person@example.test', 'fake-session-123', 'line-one-secret',
                 'line-two-secret', 'ZmFrZTpwYXNz', 'opaque-secret-value'):
        assert item not in result
    assert filter_detailed_text(result) == result


def test_minimal_scanner_metadata_does_not_send_unapproved_package_name(monkeypatch):
    monkeypatch.delenv('SENTRIAI_AI_PUBLIC_PACKAGES', raising=False)
    finding = SimpleNamespace(tool='osv-scanner', severity='high', rule_id='CVE-2024-1000',
        raw_output='{"package":{"name":"privatecompanytool","version":"2.3"}}')
    result = minimal_finding_evidence(finding)['sources'][0]['content']
    assert 'CVE-2024-1000' in result
    assert 'privatecompanytool' not in result
    monkeypatch.setenv('SENTRIAI_AI_PUBLIC_PACKAGES', 'publicpackage')
    finding.raw_output = '{"package":{"name":"publicpackage","version":"2.3"}}'
    assert 'Gói: publicpackage' in minimal_finding_evidence(finding)['sources'][0]['content']


def test_preview_store_ids_are_opaque_single_use_and_thread_safe():
    store = PreviewStore(ttl=30)
    draft = store.create({'final': False, 'user_id': 4, 'project_id': 7, 'secret': 'fake-opaque-value'})
    assert 'fake-opaque-value' not in draft and re.fullmatch(r'[A-Za-z0-9_-]+', draft)
    final = store.issue_final(draft, {'final': True, 'user_id': 4, 'project_id': 7}, user_id=4, project_id=7)
    assert store.read(final, user_id=5, project_id=7, final=True, consume=True) is None
    results = []
    barrier = threading.Barrier(2)
    def consume():
        barrier.wait()
        results.append(store.read(final, user_id=4, project_id=7, final=True, consume=True))
    threads = [threading.Thread(target=consume) for _ in range(2)]
    for thread in threads: thread.start()
    for thread in threads: thread.join()
    assert sum(item is not None for item in results) == 1
    assert store.read(draft, user_id=4, project_id=7) is None


def test_preview_store_expires_cancels_and_never_exceeds_capacity():
    now = [100.0]
    store = PreviewStore(ttl=10, capacity=2, clock=lambda: now[0])
    draft = store.create({'final': False, 'user_id': 1, 'project_id': 2})
    final = store.issue_final(draft, {'final': True, 'user_id': 1, 'project_id': 2}, user_id=1, project_id=2)
    assert final is not None
    assert store.issue_final(draft, {'final': True, 'user_id': 1, 'project_id': 2}, user_id=1, project_id=2)
    assert len(store._entries) <= 2
    assert not store.cancel(draft, user_id=9, project_id=2)
    assert store.cancel(draft, user_id=1, project_id=2)
    other = store.create({'final': False, 'user_id': 1, 'project_id': 2})
    now[0] += 11
    assert store.read(other, user_id=1, project_id=2) is None


def test_deletion_never_allows_arbitrary_insertions():
    assert safe_deletion('alpha beta', 'alpha [REDACTED]')
    assert not safe_deletion('alpha beta', 'alpha gamma')


def test_dast_scope_rejects_traversal_and_foreign_origins():
    target = 'https://example.test/project'
    assert is_dast_url_in_scope('https://example.test/project/page?x=1', target)
    for candidate in ('https://example.test/project/../admin',
                      'https://example.test/project/%2e%2e/admin',
                      'https://example.test/project/%252e%252e/admin',
                      'https://example.test/project/%2fadmin',
                      'https://user:pass@example.test/project',
                      'https://other.test/project'):
        assert not is_dast_url_in_scope(candidate, target)
        assert not re.match(_dast_scope_regex(target), candidate)


@pytest.mark.parametrize('status,expected_calls', [(401, 1), (429, 1), (503, 3)])
def test_provider_errors_do_not_expose_details_or_change_approved_payload(monkeypatch, status, expected_calls):
    from services.ai_policy import approved_provider_prompt
    from services.ai_service import AIServiceError, generate_gemini_text

    calls = []
    class ProviderError(Exception):
        status_code = status
    class Models:
        def generate_content(self, **kwargs):
            calls.append(kwargs['contents'])
            raise ProviderError('fake-provider-secret-never-show')
    monkeypatch.setattr('services.ai_service._gemini_client', lambda: SimpleNamespace(models=Models()))
    monkeypatch.setattr('services.ai_service.time.sleep', lambda _: None)
    prompt = 'Thông tin kiểm thử công khai.'
    with approved_provider_prompt(prompt), pytest.raises(AIServiceError) as error:
        generate_gemini_text(prompt)
    assert calls == [prompt] * expected_calls
    assert 'fake-provider-secret-never-show' not in str(error.value)
