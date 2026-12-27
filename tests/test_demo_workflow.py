import os
from pathlib import Path
import subprocess
import sys


def test_empty_database_demo_workflow_in_isolated_process(tmp_path):
    code = r'''
from datetime import datetime, timedelta
from app import app, SessionLocal
from models import Finding, Project, TeamMember, User

owner = app.test_client()
assert owner.get('/').status_code == 302
db = SessionLocal()
assert db.query(User).count() == 3
project = db.query(Project).one()
member = db.query(User).filter_by(email='member@example.test').one()
assert db.query(TeamMember).filter_by(user_id=member.id, team_id=project.team_id, role='member').count() == 1
finding = db.query(Finding).filter_by(title='SQL Injection qua tham số truy vấn').one()
project_id, member_id, finding_id = project.id, member.id, finding.id
SessionLocal.remove()

def token(client):
    client.get('/login')
    with client.session_transaction() as session:
        return session['_csrf_token']

assert owner.post('/login', data={'email': 'ddung@student.edu.vn', 'password': 'demo1234', '_csrf_token': token(owner)}).status_code == 302
listing = owner.get(f'/project/{project_id}/findings?scope=code')
assert listing.status_code == 200
assert 'SQL Injection' in listing.get_data(as_text=True), 'Seed finding is not visible in the UI.'
assert owner.post(f'/project/{project_id}/findings/{finding_id}/assign', data={
    'assignee_user_id': member_id, 'assignment_due_at': (datetime.now() + timedelta(days=2)).strftime('%Y-%m-%d'),
    '_csrf_token': token(owner)}).status_code == 302
db = SessionLocal()
assert db.get(Finding, finding_id).status == 'assigned'
SessionLocal.remove()

member_client = app.test_client()
assert member_client.post('/login', data={'email': 'member@example.test', 'password': 'demo1234', '_csrf_token': token(member_client)}).status_code == 302
assert member_client.post(f'/project/{project_id}/findings/{finding_id}/assignment/accept', data={'_csrf_token': token(member_client)}).status_code == 302
assert member_client.post(f'/project/{project_id}/findings/{finding_id}/submit-verification', data={
    'verification_note': 'Minh họa gửi yêu cầu xác minh.', '_csrf_token': token(member_client)}).status_code == 302
db = SessionLocal()
assert db.get(Finding, finding_id).status == 'pending_verification'
SessionLocal.remove()
assert owner.post(f'/project/{project_id}/findings/{finding_id}/status', data={
    'status': 'fixed', 'reason': 'Kiểm tra minh họa.', '_csrf_token': token(owner)}).status_code == 302
db = SessionLocal()
assert db.get(Finding, finding_id).status == 'pending_verification'
SessionLocal.remove()
'''
    env = os.environ.copy()
    env.update({
        'PYTHON_DOTENV_DISABLED': '1', 'SENTRIAI_ENV': 'development', 'FLASK_ENV': 'development',
        'SECPIPE_SEED_DEMO': '1', 'FLASK_SECRET_KEY': 'isolated-demo-test-key',
        'SECPIPE_DATABASE_URL': 'sqlite:///' + (tmp_path / 'demo.db').as_posix(),
    })
    result = subprocess.run([sys.executable, '-c', code], cwd=Path(__file__).resolve().parent.parent,
                            env=env, capture_output=True, text=True, timeout=45)
    assert result.returncode == 0, result.stderr
