import os
import re
import sys
import tempfile
import uuid
from datetime import datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy import create_engine, text

if 'app' not in sys.modules:
    test_db = Path(tempfile.gettempdir()) / 'sentriai_hardening_test.db'
    os.environ['SECPIPE_DATABASE_URL'] = f'sqlite:///{test_db.as_posix()}'
    os.environ['FLASK_SECRET_KEY'] = 'isolated-hardening-tests-only'
    os.environ['SECPIPE_SEED_DEMO'] = '0'

from app import app, SessionLocal
from core.auth import verify_password
from core.security import SQLiteRateLimiter
from core.db_migrations import migrate_schema
from models import User
from services.ai_service import redact_sensitive_text
from scanning.pipeline import ScannerError, validate_dast_target
import routes.auth_routes as auth_routes


def csrf(client):
    client.get('/login')
    with client.session_transaction() as session:
        return session['_csrf_token']


def test_production_ignores_demo_seed_even_with_explicit_opt_in(monkeypatch):
    from sqlalchemy.orm import Session
    from app import seed_demo_data
    from models import Base, Project

    engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(engine)
    monkeypatch.setenv('SECPIPE_SEED_DEMO', '1')
    monkeypatch.setenv('SENTRIAI_ENV', 'production')
    with Session(engine) as db:
        seed_demo_data(db)
        assert db.query(User).count() == db.query(Project).count() == 0


def test_registration_otp_is_bound_to_same_browser_and_password(monkeypatch):
    codes = []
    monkeypatch.setattr(auth_routes, 'send_verification_otp', lambda email, code: codes.append(code))
    attacker, owner = app.test_client(), app.test_client()
    email = f'pre-registration-{uuid.uuid4().hex}@example.test'
    def register(client, password):
        return client.post('/register', data={'_csrf_token': csrf(client), 'email': email,
            'name': 'Test User', 'password': password, 'confirm_password': password})
    assert register(attacker, 'AttackerTest12!').status_code == 302
    attacker_code = codes[-1]
    assert register(owner, 'OwnerTestPass12!').status_code == 302
    owner_code = codes[-1]
    invalid = owner.post('/verify-email', data={'_csrf_token': csrf(owner), 'email': email, 'code': attacker_code})
    assert invalid.status_code == 200
    response = owner.post('/verify-email', data={'_csrf_token': csrf(owner), 'email': email, 'code': owner_code})
    assert response.status_code == 302
    db = SessionLocal()
    user = db.query(User).filter_by(email=email).one()
    assert user.is_email_verified
    assert verify_password(user, 'OwnerTestPass12!')
    assert not verify_password(user, 'AttackerTest12!')
    SessionLocal.remove()


def test_password_reset_otp_keeps_naive_utc_lifetime(monkeypatch):
    from core.auth import hash_password
    from models import EmailVerificationOTP

    now = [datetime(2026, 12, 8, 12)]
    monkeypatch.setattr(auth_routes, '_otp_now', lambda: now[0])
    codes = []
    monkeypatch.setattr(auth_routes, 'send_password_reset_otp', lambda email, code: codes.append(code))
    email = f'reset-{uuid.uuid4().hex}@example.test'
    db = SessionLocal()
    user = User(name='Reset fixture', email=email, password_hash=hash_password('InitialTest123!'), is_email_verified=1)
    db.add(user)
    db.commit()
    user_id = user.id
    SessionLocal.remove()
    client = app.test_client()
    token = csrf(client)
    start = {'_csrf_token': token, 'email': email}
    assert client.post('/forgot-password', data=start).status_code == 302
    otp = SessionLocal().query(EmailVerificationOTP).filter_by(user_id=user_id).one()
    assert otp.expires_at == now[0] + timedelta(minutes=10) and otp.expires_at.tzinfo is None
    SessionLocal.remove()

    now[0] += timedelta(minutes=11)
    reset = {**start, 'password': 'RecoveredTest123!', 'confirm_password': 'RecoveredTest123!'}
    assert client.post('/reset-password', data={**reset, 'code': codes[-1]}).status_code == 200
    assert client.post('/forgot-password', data=start).status_code == 302
    now[0] += timedelta(minutes=9)
    assert client.post('/reset-password', data={**reset, 'code': codes[-1]}).status_code == 302
    db = SessionLocal()
    assert verify_password(db.get(User, user_id), 'RecoveredTest123!')
    assert db.query(EmailVerificationOTP).filter_by(user_id=user_id, used_at=now[0]).count() == 1
    SessionLocal.remove()


@pytest.mark.parametrize('value,hidden', [
    ('password = "alpha beta gamma"', 'beta gamma'),
    ('password = "alpha\\"beta gamma"', 'beta gamma'),
    ('Authorization: Basic ZmFrZTpwYXNz', 'ZmFrZTpwYXNz'),
    ('Cookie: sessionid=synthetic-example', 'synthetic-example'),
    ('Set-Cookie: app_session=synthetic-example; Path=/', 'synthetic-example'),
    ('-----BEGIN PRIVATE KEY-----\npartial-fake-key', 'partial-fake-key'),
])
def test_ai_redacts_sensitive_forms(value, hidden):
    assert hidden not in redact_sensitive_text(value)


def test_ai_redacts_before_truncating():
    assert 'fragment' not in redact_sensitive_text('password = "fragment value"', 25)


def test_csp_uses_matching_per_response_nonce_without_inline_event_handlers():
    client = app.test_client()
    first = client.get('/login')
    second = client.get('/login')
    csp = first.headers['Content-Security-Policy']
    assert "script-src 'self' 'nonce-" in csp
    assert "script-src 'self' 'unsafe-inline'" not in csp
    nonce = re.search(r"'nonce-([^']+)'", csp).group(1)
    assert f"nonce='{nonce}'" in first.get_data(as_text=True)
    assert first.headers['Content-Security-Policy'] != second.headers['Content-Security-Policy']


def test_rate_limits_persist_across_instances(tmp_path):
    path = tmp_path / 'limits.sqlite3'
    first, second = SQLiteRateLimiter(path), SQLiteRateLimiter(path)
    assert first.allowed('login:synthetic', 2, 60)
    assert second.allowed('login:synthetic', 2, 60)
    assert not SQLiteRateLimiter(path).available('login:synthetic', 2, 60)
    second.clear('login:synthetic')
    assert first.available('login:synthetic', 2, 60)


def test_otp_migration_preserves_existing_rows():
    engine = create_engine('sqlite:///:memory:')
    with engine.begin() as connection:
        connection.execute(text('CREATE TABLE email_verification_otps (id INTEGER PRIMARY KEY, user_id INTEGER, code_hash TEXT)'))
        connection.execute(text("INSERT INTO email_verification_otps VALUES (1, 7, 'existing-hash')"))
    migrate_schema(engine)
    migrate_schema(engine)
    with engine.connect() as connection:
        columns = {row[1] for row in connection.execute(text('PRAGMA table_info(email_verification_otps)'))}
        row = connection.execute(text('SELECT user_id, code_hash FROM email_verification_otps WHERE id=1')).one()
    assert {'registration_nonce_hash', 'pending_password_hash', 'pending_name'} <= columns
    assert tuple(row) == (7, 'existing-hash')


def test_ai_policy_migration_defaults_existing_projects_to_minimal():
    engine = create_engine('sqlite:///:memory:')
    with engine.begin() as connection:
        connection.execute(text('CREATE TABLE projects (id INTEGER PRIMARY KEY, repo_url TEXT)'))
        connection.execute(text("INSERT INTO projects VALUES (1, 'https://github.com/example/project')"))
    migrate_schema(engine)
    migrate_schema(engine)
    with engine.connect() as connection:
        row = connection.execute(text('SELECT ai_share_mode, ai_policy_revision FROM projects WHERE id=1')).one()
    assert tuple(row) == ('minimal', 1)


def test_production_blocks_private_targets_unless_explicitly_enabled(monkeypatch):
    monkeypatch.setenv('SENTRIAI_ENV', 'production')
    monkeypatch.delenv('DAST_ALLOW_PRIVATE_TARGETS', raising=False)
    with pytest.raises(ScannerError):
        validate_dast_target('http://127.0.0.1:8000/')
    monkeypatch.setenv('DAST_ALLOW_PRIVATE_TARGETS', '1')
    assert 'host.docker.internal' in validate_dast_target('http://127.0.0.1:8000/')
