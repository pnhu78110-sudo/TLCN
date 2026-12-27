from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
import sys

from core.auth import verify_password
from models import Base, Project, Team, TeamMember, User


def empty_session():
    engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(engine)
    return sessionmaker(bind=engine)()


def seed_function(monkeypatch, tmp_path):
    if 'app' not in sys.modules:
        monkeypatch.setenv('PYTHON_DOTENV_DISABLED', '1')
        monkeypatch.setenv('SECPIPE_DATABASE_URL', 'sqlite:///' + (tmp_path / 'app.db').as_posix())
        monkeypatch.setenv('SENTRIAI_ENV', 'development')
        monkeypatch.setenv('FLASK_ENV', 'development')
        monkeypatch.setenv('FLASK_SECRET_KEY', 'isolated-demo-test-key')
    from app import seed_demo_data
    return seed_demo_data


def test_demo_seed_requires_opt_in_and_explicit_development(monkeypatch, tmp_path):
    seed_demo_data = seed_function(monkeypatch, tmp_path)
    for environment, enabled, flask_environment in (
        ('production', '1', ''), ('prod', '1', ''), ('', '1', ''),
        ('development', '1', 'production'), ('development', '0', ''),
    ):
        monkeypatch.setenv('SENTRIAI_ENV', environment)
        monkeypatch.setenv('FLASK_ENV', flask_environment)
        monkeypatch.setenv('SECPIPE_SEED_DEMO', enabled)
        session = empty_session()
        seed_demo_data(session)
        assert session.query(User).count() == 0
        assert session.query(Project).count() == 0
        session.close()


def test_demo_seed_creates_member_and_is_idempotent(monkeypatch, tmp_path):
    seed_demo_data = seed_function(monkeypatch, tmp_path)
    monkeypatch.setenv('SENTRIAI_ENV', 'development')
    monkeypatch.setenv('FLASK_ENV', 'development')
    monkeypatch.setenv('SECPIPE_SEED_DEMO', '1')
    session = empty_session()
    seed_demo_data(session)
    member = session.query(User).filter_by(email='member@example.test').one()
    assert verify_password(member, 'demo1234')
    assert session.query(TeamMember).filter_by(user_id=member.id, role='member').count() == 1
    assert session.query(Team).count() == 1
    assert session.query(Project).one().name == 'Dự án minh họa'
    seed_demo_data(session)
    assert session.query(User).count() == 3
    assert session.query(Project).count() == 1
    session.close()


def test_demo_seed_does_not_add_accounts_to_existing_data(monkeypatch, tmp_path):
    seed_demo_data = seed_function(monkeypatch, tmp_path)
    monkeypatch.setenv('SENTRIAI_ENV', 'development')
    monkeypatch.setenv('FLASK_ENV', 'development')
    monkeypatch.setenv('SECPIPE_SEED_DEMO', '1')
    session = empty_session()
    session.add(User(name='Existing', email='existing@example.test', password_hash='test', is_email_verified=1))
    session.commit()
    seed_demo_data(session)
    assert session.query(User).count() == 1
    assert session.query(Project).count() == 0
    session.close()
