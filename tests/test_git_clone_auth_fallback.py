from types import SimpleNamespace

import pytest

from scanning import pipeline


def test_invalid_token_retries_public_repository_without_credentials(monkeypatch, tmp_path):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    calls = []

    def run(args, **kwargs):
        calls.append((list(args), dict(kwargs['env'])))
        return SimpleNamespace(returncode=1 if len(calls) == 1 else 0, stdout='', stderr='')

    monkeypatch.setattr(pipeline.subprocess, 'run', run)
    assert pipeline.clone_repo('https://github.com/example/public.git', token='test-invalid-token') == str(destination)
    assert len(calls) == 2
    assert calls[0][1]['GIT_CONFIG_KEY_1'] == 'http.https://github.com/.extraheader'
    assert calls[1][1]['GIT_CONFIG_COUNT'] == '1'
    assert 'GIT_CONFIG_KEY_1' not in calls[1][1] and 'GIT_CONFIG_VALUE_1' not in calls[1][1]
    assert all('test-invalid-token' not in ' '.join(args) for args, _ in calls)


def test_private_repository_still_uses_token(monkeypatch, tmp_path):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    calls = []

    def run(args, **kwargs):
        calls.append(dict(kwargs['env']))
        return SimpleNamespace(returncode=0, stdout='', stderr='')

    monkeypatch.setattr(pipeline.subprocess, 'run', run)
    assert pipeline.clone_repo('https://github.com/example/private', token='test-token') == str(destination)
    assert len(calls) == 1 and calls[0]['GIT_CONFIG_KEY_1'].endswith('.extraheader')


def test_failed_authenticated_and_public_clone_do_not_expose_credentials(monkeypatch, tmp_path, caplog):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    calls = []

    def run(args, **kwargs):
        calls.append(dict(kwargs['env']))
        return SimpleNamespace(returncode=1, stdout='', stderr='sensitive fixture')

    monkeypatch.setattr(pipeline.subprocess, 'run', run)
    with pytest.raises(RuntimeError) as error:
        pipeline.clone_repo('https://github.com/example/private', token='test-token')
    assert len(calls) == 2
    assert 'sensitive fixture' not in str(error.value) and 'test-token' not in str(error.value)
    assert 'sensitive fixture' not in caplog.text and 'test-token' not in caplog.text
    assert 'Git clone failed: category=unknown' in caplog.text
    assert not destination.exists()


@pytest.mark.parametrize(('stderr', 'expected'), [
    ('fatal: Authentication failed for token fixture', 'xác thực'),
    ('remote: The requested URL returned error: 403', 'quyền truy cập'),
    ('fatal: repository not found', 'không có quyền'),
    ('fatal: Remote branch nonexistent not found', 'nhánh hoặc commit'),
    ('fatal: Could not resolve host: github.com', 'mạng, DNS'),
    ('fatal: could not create work tree dir', 'thư mục quét'),
])
def test_clone_errors_are_classified_without_exposing_stderr(monkeypatch, tmp_path, stderr, expected):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    monkeypatch.setattr(pipeline.subprocess, 'run', lambda *_args, **_kwargs:
                        SimpleNamespace(returncode=1, stdout='', stderr=stderr + ' SENSITIVE_MARKER'))
    with pytest.raises(RuntimeError) as error:
        pipeline.clone_repo('https://github.com/example/repo')
    assert expected in str(error.value)
    assert 'SENSITIVE_MARKER' not in str(error.value)
    assert not destination.exists()


def test_invalid_token_then_private_repo_reports_auth_failure(monkeypatch, tmp_path):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    replies = iter([SimpleNamespace(returncode=1, stderr='fatal: Authentication failed', stdout=''),
                    SimpleNamespace(returncode=1, stderr='fatal: Repository not found', stdout='')])
    monkeypatch.setattr(pipeline.subprocess, 'run', lambda *_args, **_kwargs: next(replies))
    with pytest.raises(RuntimeError, match='từ chối xác thực'):
        pipeline.clone_repo('https://github.com/example/private', token='invalid')
    assert not destination.exists()


@pytest.mark.parametrize(('exception', 'message'), [
    (FileNotFoundError(), 'Không tìm thấy Git'),
    (pipeline.subprocess.TimeoutExpired(cmd='git', timeout=1), 'hết thời gian'),
    (PermissionError(), 'quyền hệ điều hành'),
])
def test_clone_process_error_cleans_directory(monkeypatch, tmp_path, exception, message):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    def fail(*_args, **_kwargs):
        raise exception
    monkeypatch.setattr(pipeline.subprocess, 'run', fail)
    with pytest.raises(RuntimeError, match=message):
        pipeline.clone_repo('https://github.com/example/repo')
    assert not destination.exists()


def test_fetch_failure_cleans_up_and_does_not_leak_token(monkeypatch, tmp_path):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    calls = []
    def run(args, **kwargs):
        calls.append((args, dict(kwargs['env'])))
        if len(calls) == 1:
            return SimpleNamespace(returncode=0, stdout='', stderr='')
        if len(calls) == 2:
            return SimpleNamespace(returncode=0, stdout='b' * 40, stderr='')
        raise pipeline.subprocess.TimeoutExpired(cmd=args, timeout=1)
    monkeypatch.setattr(pipeline.subprocess, 'run', run)
    with pytest.raises(RuntimeError) as error:
        pipeline.clone_repo('https://github.com/example/repo', token='fake-token', commit_hash='a' * 40)
    assert 'fake-token' not in str(error.value)
    assert all('fake-token' not in ' '.join(args) for args, _ in calls)
    assert calls[-1][1]['GIT_CONFIG_VALUE_0'] == 'false'
    assert not destination.exists()


def test_anonymous_retry_fetches_exact_webhook_commit_without_token(monkeypatch, tmp_path):
    destination = tmp_path / 'clone'
    destination.mkdir()
    monkeypatch.setattr(pipeline.tempfile, 'mkdtemp', lambda **_kwargs: str(destination))
    replies = iter([
        SimpleNamespace(returncode=1, stdout='', stderr='Authentication failed'),
        SimpleNamespace(returncode=0, stdout='', stderr=''),
        SimpleNamespace(returncode=0, stdout='b' * 40, stderr=''),
        SimpleNamespace(returncode=0, stdout='', stderr=''),
        SimpleNamespace(returncode=0, stdout='', stderr=''),
        SimpleNamespace(returncode=0, stdout='a' * 40, stderr=''),
    ])
    calls = []
    def run(args, **kwargs):
        calls.append((list(args), dict(kwargs['env'])))
        return next(replies)
    monkeypatch.setattr(pipeline.subprocess, 'run', run)
    pipeline.clone_repo('https://github.com/example/public', token='fake-token', commit_hash='a' * 40)
    assert len(calls) == 6
    assert calls[2][0][-2:] == ['rev-parse', 'HEAD']
    assert calls[3][0][-1] == 'a' * 40
    assert all('GIT_CONFIG_VALUE_1' not in environment for _, environment in calls[1:])


@pytest.mark.parametrize('url', ['https://github.com/a/..', 'https://github.com/a/b?token=x',
                                 'https://evil.example/a/b', 'http://github.com/a/b'])
def test_invalid_repository_urls_are_rejected_before_git(monkeypatch, url):
    monkeypatch.setattr(pipeline.subprocess, 'run', lambda *_args, **_kwargs: pytest.fail('Git must not run'))
    with pytest.raises(RuntimeError):
        pipeline.clone_repo(url, token='fake-token')


def test_project_credentials_are_selected_without_cross_project_reuse(monkeypatch):
    from types import SimpleNamespace
    monkeypatch.setenv('GITHUB_TOKEN', 'fixture-default')
    monkeypatch.setattr(pipeline, 'decrypt_secret', lambda value: value)
    seen = []
    def capture(url, token=None, commit_hash=None):
        seen.append((url, token))
        raise RuntimeError('stop before scan')
    monkeypatch.setattr(pipeline, 'clone_repo', capture)
    for url, token in [('https://github.com/a/one', 'fixture-first'),
                       ('https://github.com/b/two', 'fixture-second'),
                       ('https://github.com/c/three', None)]:
        project = SimpleNamespace(repo_url=url, github_token_enc=token)
        with pytest.raises(RuntimeError, match='stop before scan'):
            pipeline.run_full_scan(None, project)
    assert [value for _, value in seen] == ['fixture-first', 'fixture-second', 'fixture-default']


def test_real_git_does_not_forward_credential_on_cross_origin_redirect():
    import threading
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

    received = {'origin': [], 'other': []}

    class Other(BaseHTTPRequestHandler):
        def do_GET(self):
            received['other'].append(self.headers.get('Authorization'))
            self.send_response(404)
            self.end_headers()

        def log_message(self, *_args):
            pass

    other = ThreadingHTTPServer(('127.0.0.1', 0), Other)

    class Origin(BaseHTTPRequestHandler):
        def do_GET(self):
            received['origin'].append(self.headers.get('Authorization'))
            self.send_response(302)
            self.send_header('Location', f'http://127.0.0.1:{other.server_port}/other.git/info/refs')
            self.send_header('Content-Length', '0')
            self.end_headers()

        def log_message(self, *_args):
            pass

    origin = ThreadingHTTPServer(('127.0.0.1', 0), Origin)
    threads = [threading.Thread(target=server.serve_forever, daemon=True) for server in (origin, other)]
    for thread in threads:
        thread.start()
    try:
        env = pipeline._git_base_environment()
        env.update(GIT_CONFIG_COUNT='2', GIT_CONFIG_KEY_1=f'http.http://127.0.0.1:{origin.server_port}/.extraheader',
                   GIT_CONFIG_VALUE_1='Authorization: Basic fixture-only')
        result = pipeline.subprocess.run(
            ['git', 'ls-remote', f'http://127.0.0.1:{origin.server_port}/repo.git', 'HEAD'],
            env=env, capture_output=True, text=True, timeout=15,
        )
        assert result.returncode != 0
        assert received['origin'] == ['Basic fixture-only']
        assert received['other'] == []
    finally:
        for server in (origin, other):
            server.shutdown()
            server.server_close()
        for thread in threads:
            thread.join(timeout=5)
