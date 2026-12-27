import json
import os
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

import pytest
import scanning.pipeline as pipeline
from scanning.pipeline import run_dast_preflight, run_zap_scan, ScannerError
from dast.dast_auth_auto import detect_dast_auth_configuration

assert Path(pipeline.__file__).resolve() == Path(__file__).resolve().parents[1] / 'scanning' / 'pipeline.py'
pytestmark = pytest.mark.skipif(os.environ.get('SENTRIAI_ZAP_INTEGRATION') != '1', reason='real ZAP')
TOKEN = 'fixture-multi-origin-opaque-token'


class Handler(BaseHTTPRequestHandler):
    def log_message(self, *args): pass
    def do_POST(self):
        self.server.visits += 1
        size = int(self.headers.get('Content-Length', '0'))
        try: data = json.loads(self.rfile.read(size))
        except ValueError: data = {}
        if self.server.role == 'outside' and (data or self.headers.get('Authorization')):
            self.server.leaks += 1
        if self.server.role == 'backend' and self.path == '/api/login' and self.server.login_redirect:
            self.send_response(307); self.send_header('Location', self.server.outside + '/redirect-destination')
            self.end_headers(); return
        good = (self.server.role == 'backend' and self.path == '/api/login'
                and data.get('username') == 'fixture-user' and data.get('password') == 'fixture-password')
        self.send_response(200 if good else 401)
        self.send_header('Content-Type', 'application/json'); self.end_headers()
        self.wfile.write(json.dumps({'token': TOKEN} if good else {}).encode())
    def do_GET(self):
        authorization = self.headers.get('Authorization')
        self.server.visits += 1
        if self.server.role in {'front', 'outside'} and (authorization or 'fixture-sensitive-cookie' in self.headers.get('Cookie', '')):
            self.server.leaks += 1
        if self.server.role == 'backend' and self.path == '/api/login':
            self.send_response(405); self.end_headers(); return
        if self.server.role == 'backend' and self.path == '/redirect':
            self.server.redirect_seen += 1
            self.send_response(302); self.send_header('Location', self.server.outside + '/redirect-destination')
            self.end_headers(); return
        if self.server.role == 'backend' and self.path.startswith('/private'):
            if self.headers.get('X-ZAP-Scan-ID'):
                self.server.active_requests += 1
                if self.server.expire_on_active: self.server.expired = True
            good = (authorization == 'Bearer ' + TOKEN and not self.server.expired) or self.server.public_verify
            self.server.authorized += int(good)
            self.send_response(200 if good else 401); self.end_headers()
            self.wfile.write(b'private' if good else b'unauthorized')
        else:
            self.send_response(200); self.send_header('Content-Type', 'text/html'); self.end_headers()
            self.wfile.write(b'<html><body><a href="/">home</a></body></html>')


@pytest.fixture
def lab():
    front, backend, outside = (ThreadingHTTPServer(('0.0.0.0', 0), Handler) for _ in range(3))
    for server, role in ((front, 'front'), (backend, 'backend'), (outside, 'outside')):
        server.role, server.leaks, server.authorized, server.active_requests, server.visits = role, 0, 0, 0, 0
        server.expired, server.expire_on_active, server.public_verify = False, False, False
        server.redirect_seen, server.login_redirect = 0, False
    backend.outside = f'http://host.docker.internal:{outside.server_port}'
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (front, backend, outside)]
    for thread in threads: thread.start()
    target, extra = [f'http://localhost:{server.server_port}' for server in (front, backend)]
    auth = {'mode': 'api_jwt', 'login_url': extra + '/api/login', 'verify_url': extra + '/private',
            'username': 'fixture-user', 'password': 'fixture-password', 'username_field': 'username',
            'password_field': 'password', 'token_path': 'token', 'header_name': 'Authorization', 'header_prefix': 'Bearer '}
    yield target, extra, auth, front, backend, outside
    for server in (front, backend, outside): server.shutdown(); server.server_close()
    for thread in threads: thread.join(timeout=5)


@pytest.mark.parametrize('profile', ['baseline', 'active'])
def test_candidate_real_jwt(lab, profile):
    target, extra, auth, front, backend, outside = lab
    preflight = run_dast_preflight(target, auth=auth, extra_origin=extra)
    assert preflight['auth_status'] == 'preflight_verified'
    backend.authorized = 0
    result = run_zap_scan(target, profile=profile, scan_preset='demo', target_type='auto',
                          auth=auth, extra_origin=extra, seed_urls=[extra + '/private'])
    assert backend.authorized >= 2
    if profile == 'active': assert backend.active_requests > 0
    assert front.leaks == 0
    assert result.discovery['api_jwt_runtime_checks'] == 'before_and_after_scan'
    assert TOKEN not in json.dumps(result.discovery)
    assert TOKEN not in json.dumps(list(result))


def test_candidate_detects_post_only_api_on_separate_backend(lab):
    _target, extra, auth, _front, _backend, _outside = lab
    detected = detect_dast_auth_configuration(extra, auth['login_url'], username=auth['username'],
        architecture={'classification': 'spa'}, api_backend_hint=True, openapi_loader=None)
    assert detected['mode'] == 'api_jwt' and detected['username_field'] == 'username'


def test_candidate_real_jwt_expiry_during_active(lab):
    target, extra, auth, front, backend, outside = lab
    assert run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] == 'preflight_verified'
    backend.expire_on_active = True
    with pytest.raises(ScannerError) as error:
        run_zap_scan(target, profile='active', scan_preset='demo', target_type='auto',
                     auth=auth, extra_origin=extra, seed_urls=[extra + '/private'])
    assert backend.active_requests > 0 and backend.expired
    assert TOKEN not in str(error.value)
    assert front.leaks == 0


def test_candidate_real_jwt_rejects_public_verify_and_wrong_password(lab):
    target, extra, auth, front, backend, outside = lab
    auth['password'] = 'incorrect-fixture-password'
    assert run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] != 'preflight_verified'
    auth['password'] = 'fixture-password'
    backend.public_verify = True
    assert run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] != 'preflight_verified'
    with pytest.raises(ScannerError, match='401 hoặc 403'):
        run_zap_scan(target, profile='baseline', target_type='auto', auth=auth, extra_origin=extra)
    assert front.leaks == 0


def test_candidate_real_login_redirect_does_not_forward_credentials(lab):
    target, extra, auth, front, backend, outside = lab
    backend.login_redirect = True
    preflight = run_dast_preflight(target, auth=auth, extra_origin=extra)
    assert preflight['auth_status'] != 'preflight_verified'
    assert outside.visits == 0 and outside.leaks == 0 and front.leaks == 0
    assert auth['password'] not in json.dumps(preflight) and TOKEN not in json.dumps(preflight)


def test_candidate_strips_forwarded_secrets_outside_backend(lab, monkeypatch):
    target, extra, auth, front, backend, outside = lab
    assert run_dast_preflight(target, auth=auth, extra_origin=extra)['auth_status'] == 'preflight_verified'
    original = pipeline._write_auto_dast_plan
    outside_url = f'http://host.docker.internal:{outside.server_port}/redirect-destination'
    def modified(*args, **kwargs):
        path = original(*args, **kwargs)
        plan = json.loads(open(path, encoding='utf-8').read())
        headers = ['Authorization: Bearer ' + TOKEN, 'Cookie: session=fixture-sensitive-cookie']
        plan['jobs'].insert(1, {'type': 'requestor', 'parameters': {}, 'requests': [
            {'url': outside_url, 'method': 'GET', 'headers': headers, 'responseCode': 200},
            {'url': f'http://host.docker.internal:{backend.server_port}/redirect', 'method': 'GET'}]})
        with open(path, 'w', encoding='utf-8') as stream: json.dump(plan, stream)
        return path
    monkeypatch.setattr(pipeline, '_write_auto_dast_plan', modified)
    result = run_zap_scan(target, profile='baseline', target_type='auto', auth=auth, extra_origin=extra)
    assert backend.redirect_seen > 0 and outside.visits > 0 and outside.leaks == 0 and front.leaks == 0
    assert TOKEN not in json.dumps(result.discovery)
    assert TOKEN not in json.dumps(list(result))


def test_candidate_real_zap_persists_redacted_evidence_and_reports(lab, monkeypatch, tmp_path):
    import sqlite3
    from io import BytesIO
    from pypdf import PdfReader
    from docx import Document
    from core.secrets_store import encrypt_secret
    from models import Project, Team
    from services.ai_service import finding_evidence_pack
    from scanning.pipeline import run_full_scan
    target, extra, auth, front, backend, outside = lab
    db_path = tmp_path / 'isolated-e2e.sqlite3'
    monkeypatch.setenv('SECPIPE_DATABASE_URL', 'sqlite:///' + db_path.as_posix())
    monkeypatch.setenv('FLASK_SECRET_KEY', 'isolated-integration-fixture-key')
    monkeypatch.delenv('SECRETS_ENCRYPTION_KEY', raising=False)
    monkeypatch.delenv('GEMINI_API_KEY', raising=False)
    monkeypatch.setenv('SECPIPE_SEED_DEMO', '0')
    import app as app_module
    db = app_module.SessionLocal()
    project = Project(team=Team(name='fixture'), name='fixture', repo_url='https://github.com/fixture/repo',
        dast_enabled=1, dast_authorized=1, dast_target_url=target, dast_extra_origin=extra,
        dast_target_type='auto', dast_web_discovery='traditional', dast_profile='baseline', dast_scan_preset='demo',
        dast_auth_enabled=1, dast_auth_mode='api_jwt', dast_auth_login_url=auth['login_url'],
        dast_auth_verify_url=auth['verify_url'], dast_auth_username_enc=encrypt_secret(auth['username']),
        dast_auth_password_enc=encrypt_secret(auth['password']), dast_auth_username_field='username',
        dast_auth_password_field='password', dast_auth_token_path='token',
        dast_auth_header_name='Authorization', dast_auth_header_prefix='Bearer ')
    db.add(project); db.commit()
    scan = run_full_scan(db, project, scan_scope='dast')
    assert scan.status == 'completed'
    assert json.loads(scan.dast_discovery_json)['api_jwt_runtime_checks'] == 'before_and_after_scan'
    assert front.leaks == 0 and backend.authorized >= 2
    db.expire_all()
    data = app_module.report_service.build_data(db, project.id, 'dast', scan.id)
    markdown = app_module.report_service.markdown(project, data)
    pdf = PdfReader(BytesIO(app_module.report_service.pdf(project, data)))
    docx = Document(BytesIO(app_module.report_service.docx(project, data)))
    reports = markdown + '\n'.join(page.extract_text() or '' for page in pdf.pages)
    reports += '\n'.join(paragraph.text for paragraph in docx.paragraphs)
    assert TOKEN not in reports
    for finding in scan.findings:
        assert TOKEN not in json.dumps(finding_evidence_pack(finding))
    with sqlite3.connect(db_path.as_posix()) as connection:
        for table in ('scan_runs', 'scan_tool_runs', 'findings', 'audit_logs'):
            for row in connection.execute(f'SELECT * FROM "{table}"'):
                assert TOKEN not in repr(row)
    app_module.SessionLocal.remove()
