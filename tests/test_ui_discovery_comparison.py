import json
from types import SimpleNamespace

from dast.dast_coverage import compare_saved_discovery_urls, summarize_baseline_url_progress


def run(number, urls, **extra):
    return SimpleNamespace(id=number, dast_discovery_json=json.dumps({'urls': urls, **extra}))


def test_comparison_lists_follow_unique_url_keys_and_hide_secrets():
    previous = run(1, ['https://example.test/shared?a=old', 'https://example.test/old',
                       'https://example.test/reset/fake-secret-value', 'https://example.test/old#again'], auth_context_key='a')
    current = run(2, ['https://example.test/shared?a=new', 'https://example.test/new',
                      'https://example.test/new#again'], auth_context_key='a')
    result = compare_saved_discovery_urls(current, [previous])
    assert (result['shared'], result['new'], result['missing']) == (1, 1, 2)
    assert result['same_context'] and result['previous_run_id'] == 1
    assert result['display_urls']['shared'] == ['https://example.test/shared']
    assert result['display_urls']['new'] == ['https://example.test/new']
    assert 'https://example.test/old' in result['display_urls']['missing']
    assert 'fake-secret-value' not in json.dumps(result['display_urls'])
    assert '?' not in json.dumps(result['display_urls']) and '#' not in json.dumps(result['display_urls'])


def test_comparison_handles_missing_truncated_and_other_context():
    current = run(2, [], auth_context_key='new')
    assert compare_saved_discovery_urls(current, []) is None
    assert compare_saved_discovery_urls(current, [run(1, [], truncated=True)]) is None
    assert compare_saved_discovery_urls(run(2, [], truncated=True), [run(1, [])]) is None
    result = compare_saved_discovery_urls(current, [run(1, [], auth_context_key='old')])
    assert not result['same_context']
    assert result['display_urls'] == {'shared': [], 'new': [], 'missing': []}


def test_comparison_keeps_existing_evidence_and_distinguishes_masked_urls():
    target = 'http://example.test'
    def saved(number, urls, *, profile='baseline', requests=None, receipt=None, active_routes=None):
        return SimpleNamespace(id=number, scan_profile=profile, dast_target_snapshot=target,
            dast_discovery_json=json.dumps({'urls': urls, 'auth_context_key': 'same',
                'requests': {'items': requests or []}, 'passive_receipt': receipt or {},
                'active_routes': active_routes or {}}))
    old = saved(1, [target + '/orders/1', target + '/gone'])
    current = saved(2, [target + '/orders/1?secret=fake', target + '/orders/2'],
        requests=[{'method': 'GET', 'url': target + '/orders/1', 'http_statuses': [200]}],
        receipt={'source': 'zap_passive_script_callback', 'url_indexes': [0]})
    finding = SimpleNamespace(id=42, tool='zap', raw_output=json.dumps({'instance': {
        'uri': target + '/orders/1', 'method': 'GET'}}))
    result = summarize_baseline_url_progress(current, [old], [finding])
    rows = {row['url']: row for row in result['rows']}
    shared, new, missing = rows[target + '/orders/1'], rows[target + '/orders/2'], rows[target + '/gone']
    assert shared['comparison_group'] == 'shared' and shared['passive_run_id'] == 2
    assert shared['passive_requests'] == [{'method': 'GET', 'statuses': [200]}]
    assert shared['finding_id'] == 42
    assert new['comparison_group'] == 'new' and missing['comparison_group'] == 'missing'
    assert not missing['seen_in_current'] and missing['finding_id'] is None
    assert shared['safe_display_url'] == new['safe_display_url']
    assert {shared['display_label'], new['display_label']} == {'URL 1', 'URL 2'}
    assert 'secret' not in shared['safe_display_url'] and 'fake' not in shared['safe_display_url']


def test_active_comparison_can_show_previous_legacy_url_without_inventing_evidence():
    target = 'http://example.test'
    old = SimpleNamespace(id=1, scan_profile='active', dast_target_snapshot=target,
        dast_discovery_json=json.dumps({'urls': [target + '/old'], 'requests': {'items': []}}))
    current = SimpleNamespace(id=2, scan_profile='active', dast_target_snapshot=target,
        dast_discovery_json=json.dumps({'urls': [target + '/new'], 'requests': {'items': []},
                                        'active_routes': {'discovery_isolated': True}}))
    result = summarize_baseline_url_progress(current, [old])
    row = next(item for item in result['rows'] if item['url'].endswith('/old'))
    assert row['comparison_only'] and row['comparison_group'] == 'missing'
    assert row['seen_run_ids'] == [1] and not row['seen_in_current']
    assert row['passive_run_id'] is None and row['finding_id'] is None and not row['active_eligible']
