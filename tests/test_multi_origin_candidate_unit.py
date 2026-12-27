import json
import re
from types import SimpleNamespace

import pytest
from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_form_probe import FormProbeError
from scanning.pipeline import (_dast_scope_regex, _restrict_api_credentials_to_verify_origin, _jwt_runtime_receipt_ok,
                               _write_auto_dast_plan, ScannerError)
from services.finding_verification import _same_dast_configuration


def test_backend_api_detected_when_get_is_405_even_with_spa_architecture():
    def no_get(*_args): raise FormProbeError('405', kind='method_not_allowed')
    kwargs = {'username': 'fixture-user', 'architecture': {'classification': 'spa'},
              'form_detector': no_get, 'openapi_loader': None}
    result = detect_dast_auth_configuration('http://api.test:8000', 'http://api.test:8000/api/login',
                                            api_backend_hint=True, **kwargs)
    assert result['mode'] == 'api_jwt'
    with pytest.raises(FormProbeError):
        detect_dast_auth_configuration('http://api.test:8000', 'http://api.test:8000/api/login', **kwargs)


def test_replacer_scope_rejects_other_scheme_host_port_and_host_prefix():
    backend = 'http://api.test:8000'
    allowed = re.compile(_dast_scope_regex(backend))
    assert allowed.fullmatch(backend + '/private')
    for url in ('https://api.test:8000/private', 'http://api.test:8001/private',
                'http://api.test.attacker:8000/private', 'http://front.test:8000/private'):
        assert not allowed.fullmatch(url)
    plan = {'jobs': []}
    _restrict_api_credentials_to_verify_origin(plan, 'http://front.test:3000', backend, backend + '/private')
    rules = plan['jobs'][0]['rules']
    assert {rule['matchString'] for rule in rules} == {'Authorization', 'Cookie'}
    for rule in rules:
        assert not re.match(rule['url'], backend + '/private')
        assert re.match(rule['url'], 'http://front.test:3000/private')
        assert re.match(rule['url'], 'http://api.test:8001/private')
        assert rule['replacementString'] == ''


@pytest.mark.parametrize('profile', ['baseline', 'active'])
def test_jwt_plan_verifies_before_and_after_and_strips_outside(tmp_path, profile):
    target, backend = 'http://front.test:3000', 'http://api.test:8000'
    auth = {'mode': 'api_jwt', 'login_url': backend + '/token', 'verify_url': backend + '/private'}
    if profile == 'baseline':
        from scanning.pipeline import ScannerError
        with pytest.raises(ScannerError, match="Baseline chỉ hỗ trợ quét công khai"):
            _write_auto_dast_plan(str(tmp_path), target, 1, 1, profile, auth=auth, extra_origin=backend)
        assert not list(tmp_path.iterdir())
        return
    path = _write_auto_dast_plan(str(tmp_path), target, 1, 1, profile, auth=auth, extra_origin=backend)
    plan = json.loads(open(path, encoding='utf-8').read())
    assert plan['env']['parameters']['failOnWarning'] is True
    assert next(job for job in plan['jobs'] if job['type'] != 'script')['type'] == 'replacer'
    checks = [(i, job) for i, job in enumerate(plan['jobs']) if job['type'] == 'requestor'
              and job.get('requests', [{}])[0].get('url') == auth['verify_url']]
    assert len(checks) == 2 and all(job['requests'][0]['responseCode'] == 200 for _, job in checks)
    assert checks[0][0] < checks[1][0]
    if profile == 'active':
        active = next(i for i, job in enumerate(plan['jobs']) if job['type'] == 'activeScan')
        assert checks[0][0] < active < checks[1][0]


def test_runtime_receipt_requires_both_distinct_verified_checks_in_order(tmp_path):
    target, backend = 'http://front.test:3000', 'http://api.test:8000'
    verify = backend + '/private'
    plan_path = _write_auto_dast_plan(str(tmp_path), target, 1, 1, 'active',
                                      auth={'mode': 'api_jwt', 'login_url': backend + '/token', 'verify_url': verify},
                                      extra_origin=backend)
    plan = json.loads(open(plan_path, encoding='utf-8').read())
    checks = [job['requests'][0] for job in plan['jobs'] if job.get('type') == 'requestor'
              and job.get('requests', [{}])[0].get('name', '').startswith('sentriai-jwt-')]
    def entry(check, status=200, authorization='Bearer test-token'):
        return {'request': {'method': 'GET', 'url': verify, 'headers': [
                    {'name': 'X-SentriAI-Auth-Check', 'value': check['headers'][0].split(': ', 1)[1]},
                    {'name': 'Authorization', 'value': authorization}]},
                'response': {'status': status}}
    har = tmp_path / 'auth-runtime.har'
    def write(entries): har.write_text(json.dumps({'log': {'entries': entries}}), encoding='utf-8')
    write([entry(checks[0]), entry(checks[1])])
    assert _jwt_runtime_receipt_ok(plan_path, str(har), verify, 'Bearer test-token')
    write([entry(checks[0]), entry(checks[0]), entry(checks[1])])
    assert _jwt_runtime_receipt_ok(plan_path, str(har), verify, 'Bearer test-token')
    for entries in ([entry(checks[0])], [entry(checks[0]), entry(checks[1], 401)],
                    [entry(checks[1]), entry(checks[0])],
                    [entry(checks[0]), entry(checks[0], 401), entry(checks[1])],
                    [entry(checks[0]), entry(checks[1], authorization='Bearer other')]):
        write(entries)
        assert not _jwt_runtime_receipt_ok(plan_path, str(har), verify, 'Bearer test-token')


def test_jwt_verification_requires_same_scope_identity_and_runtime_receipt():
    common = dict(scan_profile='active', dast_target_snapshot='http://front.test:3000', dast_target_type='auto',
                  dast_web_discovery='traditional', dast_scan_preset='demo', dast_preflight_json=json.dumps(
                      {'auth_mode': 'api_jwt', 'auth_status': 'preflight_verified',
                       'auth_verify_url': 'http://api.test:8000/private'}))
    def run(identity, runtime):
        return SimpleNamespace(**common, dast_discovery_json=json.dumps(
            {'auth_identity_key': identity, 'api_jwt_runtime_checks': runtime}))
    assert _same_dast_configuration(run('account-a', 'before_and_after_scan'), run('account-a', 'before_and_after_scan'))
    assert not _same_dast_configuration(run('account-a', 'before_and_after_scan'), run('account-b', 'before_and_after_scan'))
    assert not _same_dast_configuration(run('account-a', 'before_and_after_scan'), run('account-a', None))


def test_public_verification_requires_recorded_matching_origin_context():
    common = dict(scan_profile='baseline', dast_target_snapshot='http://front.test:3000', dast_target_type='auto',
                  dast_web_discovery='traditional', dast_scan_preset='demo', dast_preflight_json=json.dumps(
                      {'auth_mode': 'none', 'auth_status': 'not_configured', 'auth_verify_url': None}))
    def run(identity): return SimpleNamespace(**common, dast_discovery_json=json.dumps({'auth_identity_key': identity}))
    assert _same_dast_configuration(run('scope-a'), run('scope-a'))
    assert not _same_dast_configuration(run('scope-a'), run('scope-b'))
    assert not _same_dast_configuration(run(None), run(None))


def test_dast_diff_refuses_different_account_or_backend_context():
    from datetime import datetime, timedelta, timezone
    from sqlalchemy import create_engine
    from sqlalchemy.orm import Session
    from models import Base, Project, ScanRun, Team
    from scanning.diff_logic import diff_latest_two_runs
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        project = Project(team=Team(name='fixture'), name='fixture', repo_url='https://github.com/fixture/repo')
        db.add(project); db.flush()
        now = datetime.now(timezone.utc)
        auth = json.dumps({'auth_mode': 'api_jwt', 'auth_status': 'preflight_verified',
                           'auth_verify_url': 'http://api.test:8000/private'})
        common = dict(project_id=project.id, scan_scope='dast', scan_profile='active', status='completed',
                      dast_target_snapshot='http://front.test:3000', dast_target_type='auto',
                      dast_web_discovery='traditional', dast_scan_preset='demo', dast_preflight_json=auth)
        def discovery(identity): return json.dumps({'auth_identity_key': identity,
                                                    'api_jwt_runtime_checks': 'before_and_after_scan'})
        old = ScanRun(**common, created_at=now, dast_discovery_json=discovery('old-account-and-origin'))
        new = ScanRun(**common, created_at=now + timedelta(minutes=1),
                      dast_discovery_json=discovery('new-account-or-origin'))
        db.add_all([old, new]); db.flush()
        assert diff_latest_two_runs(db, project.id, 'dast', 'active')['comparison_status'] == 'configuration_changed'
        new.dast_discovery_json = discovery('old-account-and-origin'); db.flush()
        assert diff_latest_two_runs(db, project.id, 'dast', 'active')['comparison_status'] == 'comparable'


def test_aggregate_scope_excludes_old_jwt_account_or_backend(monkeypatch):
    from core.secrets_store import encrypt_secret
    from dast.dast_auth_context import matches_current_dast_auth_context
    from scanning.pipeline import (
        _dast_auth_context_key,
        validate_dast_extra_origin,
        validate_dast_target,
    )
    monkeypatch.setenv('FLASK_SECRET_KEY', 'fixture-context-key')
    monkeypatch.delenv('SECRETS_ENCRYPTION_KEY', raising=False)
    auth = {'mode': 'api_jwt', 'username': 'fixture-user', 'login_url': 'http://localhost:8000/api/login',
            'verify_url': 'http://localhost:8000/private', 'header_name': 'Authorization'}
    project = SimpleNamespace(id=1, dast_auth_enabled=1, dast_auth_mode='api_jwt',
        dast_auth_username_enc=encrypt_secret(auth['username']), dast_auth_login_url=auth['login_url'],
        dast_auth_verify_url=auth['verify_url'], dast_auth_header_name='Authorization',
        dast_target_url='http://localhost:3000/', dast_extra_origin='http://localhost:8000/')
    # The run pipeline stores the backend origin without a trailing slash.
    key = _dast_auth_context_key(1, auth, None, validate_dast_target(project.dast_target_url),
                                  validate_dast_extra_origin(project.dast_extra_origin), None)
    def run(context, marker='before_and_after_scan'):
        return SimpleNamespace(dast_discovery_json=json.dumps({'auth_identity_key': context,
                                                               'api_jwt_runtime_checks': marker}))
    assert matches_current_dast_auth_context(run(key), project)
    assert not matches_current_dast_auth_context(run('other'), project)
    assert not matches_current_dast_auth_context(run(key, None), project)
    project.dast_extra_origin = 'http://localhost:8001'
    assert not matches_current_dast_auth_context(run(key), project)
    project.dast_auth_mode = 'browser'
    assert not matches_current_dast_auth_context(run(key), project)
    assert matches_current_dast_auth_context(run(None, None), project)


def test_same_path_on_different_origins_has_distinct_zap_fingerprints():
    from scanning.pipeline import _finding_fingerprint
    item = {'tool': 'zap', 'rule_id': '10021', 'title': 'fixture',
            'file_path': 'http://localhost:3000/same', 'raw': {'instance': {'method': 'GET'}}}
    backend = {**item, 'file_path': 'http://localhost:8000/same'}
    assert _finding_fingerprint(item) != _finding_fingerprint(backend)


def test_api_login_rejects_control_characters_in_token(monkeypatch):
    from scanning.pipeline import _get_api_auth_header
    response = SimpleNamespace(status_code=200, raise_for_status=lambda: None,
                               json=lambda: {'token': 'fixture\r\nX-Injected: bad'})
    monkeypatch.setattr('scanning.pipeline.requests.post', lambda *a, **kw: response)
    auth = {'mode': 'api_jwt', 'login_url': 'http://example.test/login', 'username': 'fixture',
            'password': 'fixture', 'username_field': 'username', 'password_field': 'password',
            'token_path': 'token', 'header_name': 'Authorization', 'header_prefix': 'Bearer '}
    with pytest.raises(ScannerError, match='ký tự điều khiển'):
        _get_api_auth_header(auth)
