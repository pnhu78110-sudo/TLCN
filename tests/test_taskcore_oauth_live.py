"""Opt-in ZAP tests against ephemeral containers built from TaskCore images."""
import base64
import hashlib
import hmac
import json
import os
import subprocess
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs

import pytest
import requests

import scanning.pipeline as pipeline
from dast.dast_auth_auto import detect_dast_auth_configuration
from dast.dast_auth_discovery import discover_auth_urls

pytestmark = pytest.mark.skipif(os.environ.get('SENTRIAI_TASKCORE_ZAP_TEST') != '1', reason='isolated TaskCore and ZAP required')
SECRET = 'fixture-only-taskcore-key'
PASSWORD = 'fixture-only-password'


class Proxy(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_GET(self):
        self.forward()

    def do_POST(self):
        self.forward()

    def forward(self):
        self.server.visits += 1
        auth = self.headers.get('Authorization')
        cookie = self.headers.get('Cookie')
        if self.server.role != 'backend' and (auth or cookie):
            self.server.leaks += 1
        body = self.rfile.read(int(self.headers.get('Content-Length', '0')))
        if self.server.role == 'backend' and self.command == 'POST' and self.path.endswith('/auth/login'):
            fields = parse_qs(body.decode('utf-8', 'replace'))
            self.server.form_login += int('username' in fields and 'password' in fields and
                                          fields.get('grant_type') == ['password'])
        if self.server.role == 'outside':
            self.send_response(200); self.end_headers(); return
        headers = {key: value for key, value in self.headers.items()
                   if key.lower() not in {'host', 'content-length', 'connection', 'accept-encoding'}}
        if self.server.role == 'backend' and self.headers.get('X-ZAP-Scan-ID') and self.server.pause_active:
            self.server.pause_active = False
            time.sleep(35)
        response = requests.request(self.command, self.server.upstream + self.path, headers=headers,
                                    data=body, timeout=15, allow_redirects=False)
        if self.server.role == 'backend' and self.path.startswith('/api/v1/tasks'):
            if self.headers.get('X-ZAP-Scan-ID'):
                self.server.active += 1
            if auth and response.status_code == 200:
                self.server.verified += 1
            if auth and response.status_code == 401:
                self.server.expired_responses += 1
        self.send_response(response.status_code)
        for name in ('Content-Type', 'Location'):
            if name in response.headers:
                self.send_header(name, response.headers[name])
        self.end_headers()
        self.wfile.write(response.content)


@pytest.fixture(scope='module')
def taskcore():
    containers, proxies, threads = [], [], []
    def docker(*args):
        return subprocess.run(['docker', *args], capture_output=True, text=True, check=True, timeout=90).stdout.strip()
    def start(image, port, *env):
        name = 'sentriai-oauth-test-' + uuid.uuid4().hex
        args = ['run', '-d', '--rm', '--name', name, '--label', 'sentriai-isolated-test=1',
                '-p', f'127.0.0.1::{port}']
        for value in env:
            args.extend(['-e', value])
        ident = docker(*args, image)
        assert len(ident) >= 12 and all(c in '0123456789abcdef' for c in ident)
        containers.append(ident)
        mapped = docker('port', ident, f'{port}/tcp').splitlines()[0].rsplit(':', 1)[1]
        return f'http://127.0.0.1:{int(mapped)}'
    def proxy(role, upstream=''):
        server = ThreadingHTTPServer(('0.0.0.0', 0), Proxy)
        server.role, server.upstream = role, upstream
        server.leaks = server.form_login = server.active = server.verified = server.visits = server.expired_responses = 0
        server.pause_active = False
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start(); proxies.append(server); threads.append(thread)
        return f'http://localhost:{server.server_port}', server
    try:
        backend = start('taskcore-fastapi-manager-backend', 8000,
                        'DATABASE_URL=sqlite:////tmp/sentriai-taskcore-fixture.sqlite3', 'SECRET_KEY=' + SECRET)
        frontend = start('taskcore-fastapi-manager-frontend', 3000)
        for _ in range(50):
            try:
                if requests.get(backend + '/health', timeout=2).status_code == 200:
                    break
            except requests.RequestException:
                pass
            time.sleep(.4)
        else:
            pytest.fail('Isolated TaskCore backend did not start')
        email = 'fixture-' + uuid.uuid4().hex + '@example.com'
        registered = requests.post(backend + '/api/v1/auth/register', json={'email': email, 'password': PASSWORD}, timeout=10)
        assert registered.status_code == 201
        target, front = proxy('front', frontend)
        extra, api = proxy('backend', backend)
        api.user_id = registered.json()['id']
        outside_url, outside = proxy('outside')
        candidates = discover_auth_urls(target, extra, {})
        assert candidates['login_url'] and candidates['verify_url']
        detected = detect_dast_auth_configuration(extra, candidates['login_url'], username=email, api_backend_hint=True)
        assert detected['mode'] == 'oauth2_password'
        auth = dict(detected, username=email, password=PASSWORD, verify_url=candidates['verify_url'])
        yield target, extra, auth, front, api, outside_url, outside
    finally:
        for server in proxies:
            server.shutdown(); server.server_close()
        for thread in threads:
            thread.join(timeout=5)
        for ident in reversed(containers):
            subprocess.run(['docker', 'stop', '--time', '1', ident], capture_output=True, timeout=30)


@pytest.mark.parametrize('profile', ['baseline', 'active'])
def test_taskcore_real_zap_authenticated(taskcore, profile, monkeypatch, caplog):
    target, extra, auth, front, backend, _outside_url, outside = taskcore
    tokens = []
    original = pipeline._get_api_auth_header
    def capture(*args, **kwargs):
        name, value = original(*args, **kwargs)
        tokens.append(value.removeprefix('Bearer '))
        return name, value
    monkeypatch.setattr(pipeline, '_get_api_auth_header', capture)
    assert pipeline.run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] == 'preflight_verified'
    before = backend.verified
    result = pipeline.run_zap_scan(target, profile=profile, scan_preset='demo', target_type='auto',
                                   auth=auth, extra_origin=extra, seed_urls=[auth['verify_url']])
    assert backend.verified >= before + 2 and backend.form_login > 0
    if profile == 'active':
        assert backend.active > 0
    assert front.leaks == outside.leaks == 0
    assert result.discovery['api_jwt_runtime_checks'] == 'before_and_after_scan'
    assert auth['password'] not in json.dumps(result.discovery)
    assert auth['password'] not in json.dumps(list(result))
    assert tokens and all(token not in json.dumps(result.discovery) and token not in json.dumps(list(result))
                          and token not in caplog.text for token in tokens)


def test_taskcore_wrong_password_and_public_verify(taskcore):
    target, extra, auth, front, _backend, _url, outside = taskcore
    wrong = dict(auth, password='incorrect-fixture')
    assert pipeline.run_dast_preflight(target, auth=wrong, extra_origin=extra)['auth_status'] != 'preflight_verified'
    public = dict(auth, verify_url=extra + '/health')
    assert pipeline.run_dast_preflight(target, auth=public, extra_origin=extra)['auth_status'] != 'preflight_verified'
    assert front.leaks == outside.leaks == 0


def test_taskcore_expired_token_rejected_during_zap(taskcore, monkeypatch):
    target, extra, auth, front, backend, _url, outside = taskcore
    assert pipeline.run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] == 'preflight_verified'
    def part(value):
        return base64.urlsafe_b64encode(json.dumps(value, separators=(',', ':')).encode()).rstrip(b'=')
    header, payload = part({'alg': 'HS256', 'typ': 'JWT'}), part({'sub': '1', 'exp': int(time.time()) - 1})
    signed = header + b'.' + payload
    token = signed + b'.' + base64.urlsafe_b64encode(hmac.new(SECRET.encode(), signed, hashlib.sha256).digest()).rstrip(b'=')
    monkeypatch.setattr(pipeline, '_get_api_auth_header', lambda *_args, **_kwargs: ('Authorization', 'Bearer ' + token.decode()))
    with pytest.raises(pipeline.ScannerError):
        pipeline.run_zap_scan(target, profile='baseline', scan_preset='demo', target_type='auto',
                              auth=auth, extra_origin=extra, seed_urls=[auth['verify_url']])
    assert front.leaks == outside.leaks == 0


def test_taskcore_token_expiring_mid_active_is_not_accepted(taskcore, monkeypatch):
    target, extra, auth, front, backend, _url, outside = taskcore
    assert pipeline.run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] == 'preflight_verified'
    def short_token(*_args, **_kwargs):
        def part(value):
            return base64.urlsafe_b64encode(json.dumps(value, separators=(',', ':')).encode()).rstrip(b'=')
        header = part({'alg': 'HS256', 'typ': 'JWT'})
        payload = part({'sub': str(backend.user_id), 'exp': int(time.time()) + 25})
        signed = header + b'.' + payload
        sig = base64.urlsafe_b64encode(hmac.new(SECRET.encode(), signed, hashlib.sha256).digest()).rstrip(b'=')
        return 'Authorization', 'Bearer ' + (signed + b'.' + sig).decode()
    monkeypatch.setattr(pipeline, '_get_api_auth_header', short_token)
    verified_before, expired_before = backend.verified, backend.expired_responses
    backend.pause_active = True
    try:
        with pytest.raises(pipeline.ScannerError):
            pipeline.run_zap_scan(target, profile='active', scan_preset='demo', target_type='auto',
                                  auth=auth, extra_origin=extra, seed_urls=[auth['verify_url']])
        assert backend.verified > verified_before
        assert backend.active > 0 and backend.expired_responses > expired_before
        assert front.leaks == outside.leaks == 0
    finally:
        backend.pause_active = False


def test_taskcore_zap_guard_blocks_other_origin(taskcore, monkeypatch):
    target, extra, auth, front, backend, outside_url, outside = taskcore
    original = pipeline._write_auto_dast_plan
    def plan(*args, **kwargs):
        path = original(*args, **kwargs)
        with open(path, encoding='utf-8') as stream:
            data = json.load(stream)
        data['jobs'].insert(1, {'type': 'requestor', 'parameters': {}, 'requests': [{
            'url': outside_url.replace('localhost', 'host.docker.internal') + '/check', 'method': 'GET',
            'headers': ['Authorization: Bearer fixture-only', 'Cookie: session=fixture-only'], 'responseCode': 200}]})
        with open(path, 'w', encoding='utf-8') as stream:
            json.dump(data, stream)
        return path
    monkeypatch.setattr(pipeline, '_write_auto_dast_plan', plan)
    pipeline.run_zap_scan(target, profile='baseline', target_type='auto', auth=auth, extra_origin=extra)
    assert outside.visits > 0 and front.leaks == outside.leaks == 0


@pytest.fixture(scope='module')
def taskcore_full_code_scan(tmp_path_factory):
    from sqlalchemy import create_engine
    from sqlalchemy.orm import sessionmaker
    from models import Base, Project, Team, ScanToolRun
    folder = tmp_path_factory.mktemp('isolated_taskcore_code')
    engine = create_engine('sqlite:///' + (folder / 'test.sqlite3').as_posix())
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine)()
    old_token = os.environ.get('GITHUB_TOKEN')
    os.environ['GITHUB_TOKEN'] = 'fixture-invalid-token-not-a-secret'
    try:
        project = Project(team=Team(name='fixture'), name='fixture',
                          repo_url='https://github.com/pnhu78110-sudo/taskcore-fastapi-manager.git')
        session.add(project); session.commit()
        run = pipeline.run_full_scan(session, project, scan_scope='code')
        assert run.status in {'completed', 'partial'}
        coverage = json.loads(run.code_coverage_json or '{}')
        print('TASKCORE_CODE_SCAN', run.status, 'routes', len(coverage.get('routes', {}).get('items', [])),
              'tools', [(row.tool, row.status) for row in session.query(ScanToolRun).filter_by(scan_run_id=run.id).all()])
        assert any(row.get('method') == 'GET' and row.get('path') == '/health'
                   for row in coverage.get('routes', {}).get('items', []))
        yield session, project
    finally:
        if old_token is None:
            os.environ.pop('GITHUB_TOKEN', None)
        else:
            os.environ['GITHUB_TOKEN'] = old_token
        session.close(); engine.dispose()


@pytest.mark.parametrize('profile', ['baseline', 'active'])
@pytest.mark.parametrize('two_origins', [False, True])
def test_taskcore_code_seed_real_zap(taskcore, taskcore_full_code_scan, profile, two_origins, monkeypatch):
    frontend, backend, _auth, front, api, _outside, outside = taskcore
    session, project = taskcore_full_code_scan
    target, extra = (frontend, backend) if two_origins else (backend, None)
    normalized_target = target.replace('localhost', 'host.docker.internal')
    normalized_extra = extra.replace('localhost', 'host.docker.internal') if extra else None
    guidance = pipeline._dast_seed_guidance(session, project.id, normalized_target, normalized_extra)
    plans = []
    write_plan = pipeline._write_auto_dast_plan
    def capture_plan(*args, **kwargs):
        path = write_plan(*args, **kwargs)
        with open(path, encoding='utf-8') as stream:
            plans.append(json.load(stream))
        return path
    monkeypatch.setattr(pipeline, '_write_auto_dast_plan', capture_plan)
    result = pipeline.run_zap_scan(target, extra_origin=extra, profile=profile, scan_preset='demo',
                                   target_type='auto', seed_urls=guidance['urls'],
                                   seed_guidance=guidance['metadata'])
    snapshot = result.discovery['scan_guidance']
    seed = next(row for row in snapshot.get('seed_routes', []) if row['url'].endswith('/health'))
    assert 'Route Code Scan' in seed['sources'] and 'OpenAPI' in seed['sources']
    assert any(request.get('url') == seed['url'] and request.get('method') == 'GET'
               for job in plans[0]['jobs'] if job.get('type') == 'requestor'
               for request in job.get('requests', []))
    assert seed['request_observed'] is True
    assert result.discovery['url_processing']['raw_entries'] >= result.discovery['total']
    print('TASKCORE_ZAP', profile, 'origins', 2 if two_origins else 1,
          'url_counts', result.discovery['url_processing'],
          'seed_observed', seed['request_observed'], 'discovery_requests',
          (result.discovery.get('requests') or {}).get('total'))
    assert front.leaks == outside.leaks == 0
