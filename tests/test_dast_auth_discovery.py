import pytest

from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_auth_discovery import code_scan_auth_suggestions, discover_auth_urls
from dast.dast_form_probe import FormProbeError


def document():
    return {'openapi': '3.0.0', 'components': {'securitySchemes': {'OAuth2': {
        'type': 'oauth2', 'flows': {'password': {'tokenUrl': '/v1/auth/login', 'scopes': {}}}}}},
        'paths': {'/v1/auth/login': {'post': {}},
                  '/v1/tasks': {'get': {'security': [{'OAuth2': []}]}},
                  '/public': {'get': {}}}}


def test_openapi_selects_backend_without_posting_credentials():
    seen = []
    def loader(origin, _explicit):
        seen.append(origin)
        return document() if ':8000' in origin else None
    result = discover_auth_urls('http://front.test:3000/', 'http://api.test:8000/', {}, loader=loader)
    assert result['login_url'] == 'http://api.test:8000/v1/auth/login'
    assert result['verify_url'] == 'http://api.test:8000/v1/tasks'
    assert len(seen) == 2


@pytest.mark.parametrize("path", [
    "/posts/create/", "/records/Edit/", "/item/delete", "/item/new", "/posts/update",
    "/session/sign-out", "/profile/logout.php", "/password/change/", "/account/changePassword",
    "/account/password_reset", "/records/disable", "/me?action=edit", "/records/%65dit",
])
def test_action_paths_are_not_session_controls_in_either_source(path):
    origin = "https://app.test"
    catalog = {"items": [
        {"method": "GET", "mount_unknown": False, "path": "/login"},
        {"method": "GET", "mount_unknown": False, "path": path, "auth_required": True},
    ]}
    assert not code_scan_auth_suggestions(origin, None, catalog)["verify"]
    doc = {"paths": {path: {"get": {"security": [{"session": []}]}}}}
    found = discover_auth_urls(origin, None, catalog, loader=lambda *_: doc)
    assert found["login_url"] == origin + "/login" and found["verify_url"] is None
    catalog["items"].append({"method": "GET", "mount_unknown": False, "path": "/profile", "auth_required": True})
    assert discover_auth_urls(origin, None, catalog, loader=lambda *_: doc)["verify_url"] == origin + "/profile"


def test_candidates_are_independent_and_ambiguous_is_not_guessed():
    spec = document()
    del spec['paths']['/v1/tasks']
    result = discover_auth_urls('http://api.test:8000/', None, {}, loader=lambda *_: spec)
    assert result['login_url'].endswith('/v1/auth/login') and result['verify_url'] is None
    spec['paths']['/a'] = {'get': {'security': [{'OAuth2': []}]}}
    spec['paths']['/b'] = {'get': {'security': [{'OAuth2': []}]}}
    result = discover_auth_urls('http://api.test:8000/', None, {}, loader=lambda *_: spec)
    assert result['login_url'].endswith('/v1/auth/login') and result['verify_url'] is None
    assert result['reason'] == 'ambiguous'


def test_manual_login_is_preserved_when_verify_is_discovered():
    result = discover_auth_urls('http://api.test:8000/', None, {},
        login_url='http://api.test:8000/custom', loader=lambda *_: document())
    assert result['login_url'] == 'http://api.test:8000/custom'
    assert result['verify_url'] == 'http://api.test:8000/v1/tasks'


def test_code_scan_auth_hints_require_known_mount_and_one_origin():
    target = 'http://app.test:3000'
    candidates = [{'path': '/login', 'method': 'GET', 'mount_unknown': True},
                  {'path': '/me', 'method': 'GET', 'auth_required': True}]
    catalog = {'items': candidates}
    assert not code_scan_auth_suggestions(target, None, catalog)['default_login_url']
    result = discover_auth_urls(target, None, catalog, loader=lambda *_: None)
    assert result == {'login_url': None, 'verify_url': None, 'reason': 'missing'}
    for item in candidates:
        item['mount_unknown'] = False
    assert code_scan_auth_suggestions(target, None, catalog)['default_verify_url'] == target + '/me'
    assert not code_scan_auth_suggestions(target, 'http://app.test:8000', catalog)['default_verify_url']
    candidates.append({'path': '/other/login', 'method': 'GET', 'mount_unknown': False})
    assert not code_scan_auth_suggestions(target, None, catalog)['default_login_url']


def test_automatic_login_and_verify_do_not_cross_frontend_backend_origins():
    front, backend = 'http://app.test:3000/', 'http://app.test:8000/'
    frontend_spec = document()
    frontend_spec['paths'] = {'/v1/tasks': {'get': {'security': [{'OAuth2': []}]}}}
    frontend_spec.pop('components')
    backend_spec = document()
    backend_spec['paths'].pop('/v1/tasks')
    specs = {front: frontend_spec, backend: backend_spec}

    result = discover_auth_urls(front, backend, {}, loader=lambda origin, _: specs[origin])

    assert result == {'login_url': None, 'verify_url': None, 'reason': 'ambiguous'}


@pytest.mark.parametrize('servers', [[{'url': 'https://outside.test'}], [{'url': '/v2'}], [{'url': '{host}'}]])
def test_openapi_external_or_unresolved_server_is_not_trusted(servers):
    spec = document(); spec['servers'] = servers
    result = discover_auth_urls('http://api.test:8000/', None, {}, loader=lambda *_: spec)
    assert result['login_url'] is None and result['verify_url'] is None


def test_openapi_oauth_password_is_not_misclassified_as_json():
    def post_only(*_args):
        raise FormProbeError('405', kind='method_not_allowed')
    result = detect_dast_auth_configuration('http://api.test:8000/', 'http://api.test:8000/v1/auth/login',
        api_backend_hint=True, form_detector=post_only, openapi_loader=lambda *_: document())
    assert result['mode'] == 'oauth2_password' and result['token_path'] == 'access_token'
    same_origin = detect_dast_auth_configuration('http://api.test:8000/', 'http://api.test:8000/v1/auth/login',
        form_detector=post_only, openapi_loader=lambda *_: document())
    assert same_origin['mode'] == 'oauth2_password'


def test_split_oauth_posts_form_and_requires_bearer_token(monkeypatch):
    from scanning import pipeline
    from types import SimpleNamespace
    calls = []
    response = SimpleNamespace(status_code=200, raise_for_status=lambda: None,
                               json=lambda: {'access_token': 'fixture-token', 'token_type': 'bearer'})
    monkeypatch.setattr(pipeline.requests, 'post', lambda url, **kwargs: calls.append(kwargs) or response)
    auth = {'mode': 'oauth2_password', 'login_url': 'https://api.test/login',
            'username_field': 'username', 'password_field': 'password',
            'username': 'fixture', 'password': 'fixture', 'token_path': 'access_token',
            'header_name': 'Authorization', 'header_prefix': 'Bearer '}
    assert pipeline._get_api_auth_header(auth, require_bearer_type=True)[1] == 'Bearer fixture-token'
    assert calls[0]['data']['grant_type'] == 'password' and 'json' not in calls[0]
    assert calls[0]['allow_redirects'] is False
    response.json = lambda: {'access_token': 'fixture-token', 'token_type': 'other'}
    with pytest.raises(pipeline.ScannerError, match='Bearer'):
        pipeline._get_api_auth_header(auth, require_bearer_type=True)


def test_split_oauth_verification_requires_same_account_and_runtime_receipt():
    import json
    from types import SimpleNamespace
    from services.finding_verification import _same_dast_configuration
    common = dict(scan_profile='active', dast_target_snapshot='http://front.test:3000',
                  dast_target_type='auto', dast_web_discovery='traditional', dast_scan_preset='demo',
                  dast_preflight_json=json.dumps({'auth_mode': 'oauth2_password', 'auth_status': 'preflight_verified',
                                                'auth_verify_url': 'http://api.test:8000/private'}))
    def run(identity, receipt):
        return SimpleNamespace(**common, dast_discovery_json=json.dumps(
            {'auth_identity_key': identity, 'api_jwt_runtime_checks': receipt}))
    valid = run('account-a', 'before_and_after_scan')
    assert _same_dast_configuration(valid, run('account-a', 'before_and_after_scan'))
    assert not _same_dast_configuration(valid, run('account-b', 'before_and_after_scan'))
    assert not _same_dast_configuration(valid, run('account-a', None))


def test_swagger_page_finds_local_spec_without_following_external_urls():
    import json
    from dast.dast_auth_auto import _load_openapi_document
    seen = []
    class Response:
        def __init__(self, url, status, content_type, body):
            self.url, self.status_code, self.headers, self.body = url, status, {'Content-Type': content_type}, body
        def iter_content(self, **_kwargs):
            yield self.body.encode()
        def close(self):
            pass
    def get(url, **kwargs):
        seen.append((url, kwargs))
        if url.endswith('/docs'):
            return Response(url, 200, 'text/html', "SwaggerUIBundle({url: '/v1/spec.json'})")
        if url.endswith('/v1/spec.json'):
            return Response(url, 200, 'application/json', json.dumps(document()))
        return Response(url, 404, 'text/plain', '')
    assert _load_openapi_document('http://api.test:8000/', http_get=get) == document()
    assert all(not options['allow_redirects'] for _, options in seen)
    seen.clear()
    def external(url, **kwargs):
        seen.append(url)
        return Response(url, 200 if url.endswith('/docs') else 404, 'text/html',
                        "SwaggerUIBundle({url: 'http://outside.test/spec.json'})")
    assert _load_openapi_document('http://api.test:8000/', http_get=external) is None
    assert all('outside.test' not in url for url in seen)


def test_unnamed_post_and_ambiguous_route_not_assumed_to_be_json_login():
    spec = {'openapi': '3.0.0', 'paths': {'/login': {'post': {}},
            '/private': {'get': {'security': [{'bearer': []}]}}}}
    found = discover_auth_urls('http://api.test:8000/', None, {}, loader=lambda *_: spec)
    assert found['login_url'] is None and found['verify_url'].endswith('/private')


def test_openapi_subpath_without_server_base_is_not_guessed():
    result = discover_auth_urls('http://api.test:8000/app/', None, {}, loader=lambda *_: document())
    assert result['login_url'] is None and result['verify_url'] is None


def test_malformed_or_recursive_openapi_does_not_crash_discovery():
    spec = document(); spec['servers'] = [{'url': 'http://[invalid'}]
    assert discover_auth_urls('http://api.test:8000/', None, {}, loader=lambda *_: spec)['login_url'] is None
    cyclic = {'openapi': '3.0.0', 'components': {'schemas': {'loop': {'allOf': [{'$ref': '#/components/schemas/loop'}]}}},
              'paths': {'/login': {'post': {'requestBody': {'content': {'application/json': {
                  'schema': {'$ref': '#/components/schemas/loop'}}}}}}}}
    assert discover_auth_urls('http://api.test:8000/', None, {}, loader=lambda *_: cyclic)['login_url'] is None
