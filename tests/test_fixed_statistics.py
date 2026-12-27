from datetime import datetime, timedelta, timezone
import json
import pytest

from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session

from core.db_migrations import migrate_schema
from models import Base, Finding, FindingStatusLog, Project, ScanRun, ScanToolRun, Team, User
from services.fixed_statistics import confirmed_fix_counts
from services.finding_verification import rescan_verification_state, same_code_finding


def test_fixed_count_requires_a_retained_verified_scan_and_detects_changed_reappearance():
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name="test")
        user = User(name="owner", email="test@example.test", password_hash="hash")
        db.add_all([team, user]); db.flush()
        project = Project(team_id=team.id, name="test", repo_url="https://github.com/test/test")
        db.add(project); db.flush()
        now = datetime.now(timezone.utc)
        source = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="full", created_at=now)
        check = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="full", created_at=now + timedelta(minutes=1),
                        code_coverage_json=json.dumps({"files": [{"path": "app.py", "status": {"bandit": "tool ghi nhận file"}}]}))
        db.add_all([source, check]); db.flush()
        finding = Finding(scan_run_id=source.id, tool="bandit", severity="high", status="fixed",
                          title="SQL", rule_id="B608", file_path="app.py", fingerprint="same",
                          raw_output=json.dumps({"issue_severity": "HIGH"}))
        db.add_all([finding, ScanToolRun(scan_run_id=check.id, tool="bandit", status="completed")]); db.flush()
        log = FindingStatusLog(finding_id=finding.id, changed_by=user.id, old_status="pending_verification",
                               new_status="fixed", verification_run_id=check.id)
        db.add(log); db.flush()
        groups = lambda values: [[value] for value in values]
        assert confirmed_fix_counts(db, project, groups) == (1, 1)

        changed = ScanRun(project_id=project.id, status="completed", scan_scope="code", scan_mode="changed", created_at=now + timedelta(minutes=2))
        db.add(changed); db.flush()
        db.add(Finding(scan_run_id=changed.id, tool="bandit", severity="high", status="new", title="SQL", rule_id="B608",
                       file_path="app.py", fingerprint="same", raw_output=json.dumps({"issue_severity": "HIGH"})))
        db.flush()
        assert confirmed_fix_counts(db, project, groups) == (0, 0)
        log.verification_run_id = None
        db.flush()
        assert confirmed_fix_counts(db, project, groups) == (0, 0)


def test_legacy_status_log_migrates_without_inventing_verification_run():
    engine = create_engine("sqlite:///:memory:")
    with engine.begin() as connection:
        connection.execute(text("CREATE TABLE finding_status_log (id INTEGER PRIMARY KEY, note TEXT)"))
        connection.execute(text("INSERT INTO finding_status_log (id, note) VALUES (1, 'old')"))
    migrate_schema(engine)
    migrate_schema(engine)
    assert "verification_run_id" in {item["name"] for item in inspect(engine).get_columns("finding_status_log")}
    with engine.connect() as connection:
        assert connection.execute(text("SELECT verification_run_id FROM finding_status_log WHERE id=1")).scalar() is None


@pytest.mark.parametrize('tool', ['bandit', 'semgrep', 'osv-scanner'])
def test_changed_origin_requires_full_rescan_with_tool_coverage(tool):
    engine = create_engine('sqlite:///:memory:')
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name='scope')
        owner = User(name='owner', email='scope@example.test', password_hash='hash')
        db.add_all([team, owner]); db.flush()
        project = Project(team_id=team.id, name='scope', repo_url='https://github.com/test/test')
        db.add(project); db.flush()
        now = datetime.now(timezone.utc)
        source = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed', created_at=now)
        candidate = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed', created_at=now + timedelta(minutes=1))
        db.add_all([source, candidate]); db.flush()
        path = 'requirements.txt' if tool == 'osv-scanner' else 'src/app.py'
        raw = ({'issue_severity': 'HIGH'} if tool == 'bandit' else
               {'extra': {'severity': 'ERROR'}} if tool == 'semgrep' else
               {'package': {'name': 'flask', 'version': '1', 'ecosystem': 'PyPI'},
                'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234']}]})
        finding = Finding(scan_run_id=source.id, tool=tool, severity='high', status='fixed',
                          title='test', rule_id='CVE-2020-1234' if tool == 'osv-scanner' else 'rule',
                          file_path=path, fingerprint='test-fingerprint', raw_output=json.dumps(raw))
        db.add_all([finding, ScanToolRun(scan_run_id=candidate.id, tool=tool, status='completed')]); db.flush()
        db.add(FindingStatusLog(finding_id=finding.id, changed_by=owner.id, old_status='pending_verification',
                                new_status='fixed', verification_run_id=candidate.id)); db.flush()
        groups = lambda values: [[value] for value in values]
        assert rescan_verification_state(db, finding)['state'] == 'code_coverage_unavailable'
        assert confirmed_fix_counts(db, project, groups) == (0, 0)
        candidate.code_coverage_json = json.dumps({'files': [{'path': 'other.py', 'status': {tool: 'tool ghi nhận file'}}],
                                                   'tool_summaries': {'osv-scanner': {'checked_sources': ['other.txt']}}})
        db.flush()
        assert not rescan_verification_state(db, finding)['can_verify']
        candidate.code_coverage_json = json.dumps({'files': [{'path': path, 'status': {tool: 'lỗi phân tích/đọc'}}]})
        db.flush()
        assert not rescan_verification_state(db, finding)['can_verify']
        candidate.code_coverage_json = json.dumps({'files': [{'path': path, 'status': {tool: 'tool ghi nhận file'}}],
                                                   'tool_summaries': {'osv-scanner': {'checked_sources': [path]}}})
        db.flush()
        assert rescan_verification_state(db, finding)['can_verify']
        assert confirmed_fix_counts(db, project, groups) == (1, 1)
        if tool != 'osv-scanner':
            candidate.code_scan_include_paths = 'unrelated'
            db.flush()
            assert not rescan_verification_state(db, finding)['can_verify']
            candidate.code_scan_include_paths = 'src'
            candidate.code_scan_exclude_paths = 'app.py'
            db.flush()
            assert not rescan_verification_state(db, finding)['can_verify']
            candidate.code_scan_exclude_paths = ''
            candidate.code_scan_include_paths = './src'
            db.flush()
            assert rescan_verification_state(db, finding)['can_verify']
        candidate.status = 'partial'; db.flush()
        assert not rescan_verification_state(db, finding)['can_verify']
        candidate.status = 'completed'; candidate.repository_generation = project.repository_generation + 1; db.flush()
        assert not rescan_verification_state(db, finding)['can_verify']
        candidate.repository_generation = project.repository_generation
        tool_run = db.query(ScanToolRun).filter_by(scan_run_id=candidate.id, tool=tool).one()
        tool_run.status = 'failed'; db.flush()
        assert rescan_verification_state(db, finding)['state'] == 'tool_not_completed'
        tool_run.status = 'completed'; db.flush()
        candidate.scan_mode = 'changed'; db.flush()
        assert not rescan_verification_state(db, finding)['can_verify']
        assert confirmed_fix_counts(db, project, groups) == (0, 0)


def test_osv_same_advisory_remains_present_after_version_change():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name='osv'); db.add(team); db.flush()
        project = Project(team_id=team.id, name='osv', repo_url='https://github.com/test/test')
        db.add(project); db.flush(); now = datetime.now(timezone.utc)
        source = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed', created_at=now)
        check = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                        created_at=now + timedelta(minutes=1), code_coverage_json=json.dumps({
                            'tool_summaries': {'osv-scanner': {'checked_sources': ['requirements.txt']}}}))
        db.add_all([source, check]); db.flush()
        def record(run, version, fingerprint):
            return Finding(scan_run_id=run.id, tool='osv-scanner', severity='high', title='package',
                           rule_id='CVE-2020-1234', file_path='requirements.txt', fingerprint=fingerprint,
                           raw_output=json.dumps({'package': {'name': 'flask', 'version': version, 'ecosystem': 'PyPI'},
                                                  'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234']}]}))
        original, new = record(source, '1.0', 'old'), record(check, '2.0', 'new')
        db.add_all([original, new, ScanToolRun(scan_run_id=check.id, tool='osv-scanner', status='completed')]); db.flush()
        assert rescan_verification_state(db, original)['state'] == 'still_present'
        new.raw_output = json.dumps({'package': {'name': 'flask', 'version': '2.0'},
                                     'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234']}]})
        db.flush()
        assert rescan_verification_state(db, original)['state'] == 'candidate_evidence_invalid'
        db.delete(new); db.flush()
        original.raw_output = json.dumps({'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234']}]})
        db.flush()
        assert rescan_verification_state(db, original)['state'] == 'source_evidence_invalid'


def test_full_and_changed_same_fixed_finding_count_once_then_reappearance():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name='dedupe'); owner = User(name='owner', email='dedupe@example.test', password_hash='hash')
        db.add_all([team, owner]); db.flush()
        project = Project(team_id=team.id, name='dedupe', repo_url='https://github.com/test/test')
        db.add(project); db.flush(); now = datetime.now(timezone.utc)
        runs = [ScanRun(project_id=project.id, scan_scope='code', scan_mode=mode, status='completed',
                        created_at=now + timedelta(minutes=index)) for index, mode in enumerate(['full', 'changed', 'full'])]
        runs[-1].code_coverage_json = json.dumps({'files': [{'path': 'app.py', 'status': {'bandit': 'tool ghi nhận file'}}]})
        db.add_all(runs); db.flush()
        findings = [Finding(scan_run_id=run.id, tool='bandit', severity='high', status='fixed', title='test',
                            rule_id='B608', file_path='app.py', fingerprint='same', raw_output='{"issue_severity":"HIGH"}')
                    for run in runs[:2]]
        db.add_all(findings + [ScanToolRun(scan_run_id=runs[-1].id, tool='bandit', status='completed')]); db.flush()
        db.add_all([FindingStatusLog(finding_id=f.id, changed_by=owner.id, old_status='pending_verification',
                                    new_status='fixed', verification_run_id=runs[-1].id) for f in findings]); db.flush()
        groups = lambda values: [[value] for value in values]
        assert confirmed_fix_counts(db, project, groups) == (1, 1)
        later = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed',
                        created_at=now + timedelta(minutes=3))
        db.add(later); db.flush()
        db.add(Finding(scan_run_id=later.id, tool='bandit', severity='high', status='new', title='test',
                       rule_id='B608', file_path='app.py', fingerprint='same', raw_output='{"issue_severity":"HIGH"}'))
        db.flush()
        assert confirmed_fix_counts(db, project, groups) == (0, 0)


def test_verified_legacy_sast_occurrences_with_same_fingerprint_are_not_merged():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name='occurrences')
        owner = User(name='owner', email='occurrences@example.test', password_hash='hash')
        db.add_all([team, owner]); db.flush()
        project = Project(team_id=team.id, name='occurrences', repo_url='https://github.com/test/test')
        db.add(project); db.flush()
        now = datetime.now(timezone.utc)
        full = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed', created_at=now)
        changed = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed',
                          created_at=now + timedelta(minutes=1))
        verification = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                               created_at=now + timedelta(minutes=2), code_coverage_json=json.dumps(
                                   {'files': [{'path': 'app.py', 'status': {'semgrep': 'tool ghi nhận file'}}]}))
        db.add_all([full, changed, verification]); db.flush()
        def finding(run, line):
            return Finding(scan_run_id=run.id, tool='semgrep', severity='high', status='fixed', title='same',
                           rule_id='rule', file_path='app.py', line_number=line, fingerprint='legacy-same',
                           raw_output=json.dumps({'extra': {'severity': 'ERROR', 'lines': 'same'}}))
        occurrences = [finding(full, 10), finding(full, 20), finding(changed, 10)]
        db.add_all(occurrences + [ScanToolRun(scan_run_id=verification.id, tool='semgrep', status='completed')])
        db.flush()
        db.add_all([FindingStatusLog(finding_id=item.id, changed_by=owner.id, old_status='pending_verification',
                                    new_status='fixed', verification_run_id=verification.id)
                    for item in occurrences]); db.flush()
        assert confirmed_fix_counts(db, project, lambda values: [[item] for item in values]) == (2, 2)


@pytest.mark.parametrize('reappears_in_changed', [False, True])
def test_collision_of_legacy_sast_fingerprint_is_treated_as_ambiguous(reappears_in_changed):
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        project = Project(team=Team(name='collision'), name='collision', repo_url='https://github.com/test/test')
        db.add(project); db.flush()
        now = datetime.now(timezone.utc)
        source = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                         commit_hash='old', created_at=now)
        check = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                        commit_hash='new', created_at=now + timedelta(minutes=1), code_coverage_json=json.dumps(
                            {'files': [{'path': 'app.py', 'status': {'semgrep': 'tool ghi nhận file'}}]}))
        changed = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed',
                          commit_hash='new', created_at=now + timedelta(minutes=2))
        db.add_all([source, check, changed, ScanToolRun(scan_run=check, tool='semgrep', status='completed')]); db.flush()
        def make(run, line):
            return Finding(scan_run_id=run.id, tool='semgrep', severity='high', status='pending_verification',
                           title='same', rule_id='rule', file_path='app.py', line_number=line,
                           fingerprint='legacy-collision', raw_output=json.dumps(
                               {'extra': {'severity': 'ERROR', 'lines': 'same'}}))
        original = make(source, 10)
        other = make(source, 20)
        later = make(changed if reappears_in_changed else check, 20)
        db.add_all([original, other, later]); db.flush()
        result = rescan_verification_state(db, original)
        assert result['state'] == 'candidate_evidence_ambiguous' and not result['can_verify']
        if not reappears_in_changed:
            check.commit_hash = source.commit_hash
            later.line_number = 10
            db.flush()
            assert rescan_verification_state(db, original)['state'] == 'still_present'


def test_newer_changed_finding_blocks_owner_verification_of_older_full_scan():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name='intervening')
        owner = User(name='owner', email='intervening@example.test', password_hash='hash')
        db.add_all([team, owner]); db.flush()
        project = Project(team_id=team.id, name='intervening', repo_url='https://github.com/test/test')
        db.add(project); db.flush(); now = datetime.now(timezone.utc)
        source = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed', created_at=now)
        full = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                       created_at=now + timedelta(minutes=1), code_coverage_json=json.dumps(
                           {'files': [{'path': 'app.py', 'status': {'bandit': 'tool ghi nhận file'}}]}))
        db.add_all([source, full]); db.flush()
        original = Finding(scan_run_id=source.id, tool='bandit', severity='high', status='pending_verification',
                           title='test', rule_id='B608', file_path='app.py', fingerprint='same',
                           raw_output='{"issue_severity":"HIGH"}')
        db.add_all([original, ScanToolRun(scan_run_id=full.id, tool='bandit', status='completed')]); db.flush()
        assert rescan_verification_state(db, original)['can_verify']
        changed = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed',
                          created_at=now + timedelta(minutes=2))
        db.add(changed); db.flush()
        db.add(Finding(scan_run_id=changed.id, tool='bandit', severity='high', status='new', title='test',
                       rule_id='B608', file_path='app.py', fingerprint='same', raw_output='{"issue_severity":"HIGH"}'))
        db.flush()
        result = rescan_verification_state(db, original)
        assert result['state'] == 'still_present' and not result['can_verify']
        assert result['run'].id == changed.id
        assert rescan_verification_state(db, original, candidate_run_id=full.id)['state'] == 'still_present'
        original.status = 'fixed'
        db.add(FindingStatusLog(finding_id=original.id, changed_by=owner.id, old_status='pending_verification',
                                new_status='fixed', verification_run_id=full.id)); db.flush()
        assert confirmed_fix_counts(db, project, lambda values: [[value] for value in values]) == (0, 0)
        original.status = 'pending_verification'; db.flush()
        assert rescan_verification_state(db, original, candidate_run_id=full.id, as_of=full.created_at)['can_verify']
        changed.status = 'failed'; db.flush()
        assert rescan_verification_state(db, original)['can_verify']
        changed.status = 'completed'; changed.repository_generation = project.repository_generation + 1; db.flush()
        assert rescan_verification_state(db, original)['can_verify']
        changed.repository_generation = project.repository_generation; db.flush()
        new_full = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                           created_at=now + timedelta(minutes=3), code_coverage_json=full.code_coverage_json)
        db.add(new_full); db.flush()
        db.add(ScanToolRun(scan_run_id=new_full.id, tool='bandit', status='completed')); db.flush()
        assert rescan_verification_state(db, original)['can_verify']
        assert rescan_verification_state(db, original, candidate_run_id=full.id)['state'] == 'still_present'


def test_verified_osv_versions_share_identity_but_sast_occurrences_stay_separate():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        team = Team(name='identities'); owner = User(name='owner', email='identities@example.test', password_hash='hash')
        db.add_all([team, owner]); db.flush()
        project = Project(team_id=team.id, name='identities', repo_url='https://github.com/test/test')
        db.add(project); db.flush(); now = datetime.now(timezone.utc)
        sources = [ScanRun(project_id=project.id, scan_scope='code', scan_mode=mode, status='completed',
                           created_at=now + timedelta(seconds=index)) for index, mode in enumerate(['full', 'changed'])]
        full = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                       created_at=now + timedelta(minutes=1), code_coverage_json=json.dumps({
                           'files': [{'path': 'app.py', 'status': {'bandit': 'tool ghi nhận file'}}],
                           'tool_summaries': {'osv-scanner': {'checked_sources': ['requirements.txt']}}}))
        db.add_all([*sources, full]); db.flush()
        def osv(run, version, fingerprint, advisory='CVE-2020-1234'):
            return Finding(scan_run_id=run.id, tool='osv-scanner', severity='high', status='fixed', title='package',
                           rule_id=advisory, file_path='requirements.txt', fingerprint=fingerprint,
                           raw_output=json.dumps({'package': {'name': 'flask', 'version': version, 'ecosystem': 'PyPI'},
                                                  'groups': [{'max_severity': 8.0, 'ids': [advisory]}]}))
        a, b, other = osv(sources[0], '1', 'osv-1'), osv(sources[1], '2', 'osv-2'), osv(sources[0], '1', 'osv-other', 'CVE-2020-9999')
        bridge = osv(sources[1], '3', 'osv-bridge')
        bridge.raw_output = json.dumps({'package': {'name': 'flask', 'version': '3', 'ecosystem': 'PyPI'},
                                        'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234', 'CVE-2020-9999']}]})
        sast = [Finding(scan_run_id=sources[0].id, tool='bandit', severity='high', status='fixed',
                        title='same rule', rule_id='B608', file_path='app.py', line_number=line,
                        fingerprint=f'occurrence-{line}', raw_output='{"issue_severity":"HIGH"}') for line in (10, 20)]
        records = [a, b, other, bridge, *sast]
        db.add_all(records + [ScanToolRun(scan_run_id=full.id, tool=tool, status='completed')
                              for tool in ('bandit', 'osv-scanner')]); db.flush()
        db.add_all([FindingStatusLog(finding_id=f.id, changed_by=owner.id, old_status='pending_verification',
                                    new_status='fixed', verification_run_id=full.id) for f in records]); db.flush()
        assert same_code_finding(a, b) and not same_code_finding(a, other)
        other_source = osv(sources[0], '1', 'osv-source'); other_source.file_path = 'other-requirements.txt'
        assert not same_code_finding(a, other_source)
        other_ecosystem = osv(sources[0], '1', 'osv-1')
        other_ecosystem.raw_output = json.dumps({'package': {'name': 'flask', 'version': '1', 'ecosystem': 'npm'},
                                                  'groups': [{'max_severity': 8.0, 'ids': ['CVE-2020-1234']}]})
        assert not same_code_finding(a, other_ecosystem)
        assert confirmed_fix_counts(db, project, lambda values: [[value] for value in values]) == (4, 4)


def test_changed_scan_similar_sast_occurrence_is_not_declared_same_finding():
    engine = create_engine('sqlite:///:memory:'); Base.metadata.create_all(engine)
    with Session(engine) as db:
        project = Project(team=Team(name='occurrences'), name='occurrences', repo_url='https://github.com/test/test')
        db.add(project); db.flush(); now = datetime.now(timezone.utc)
        source = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed', created_at=now)
        full = ScanRun(project_id=project.id, scan_scope='code', scan_mode='full', status='completed',
                       created_at=now + timedelta(minutes=1), code_coverage_json=json.dumps(
                           {'files': [{'path': 'app.py', 'status': {'bandit': 'tool ghi nhận file'}}]}))
        changed = ScanRun(project_id=project.id, scan_scope='code', scan_mode='changed', status='completed',
                          created_at=now + timedelta(minutes=2))
        db.add_all([source, full, changed]); db.flush()
        def occurrence(run, line, fingerprint):
            return Finding(scan_run_id=run.id, tool='bandit', severity='high', status='new', title='same rule',
                           rule_id='B608', file_path='app.py', line_number=line, fingerprint=fingerprint,
                           raw_output='{"issue_severity":"HIGH","code":"execute(query)"}')
        original, different = occurrence(source, 10, 'first'), occurrence(changed, 20, 'second')
        db.add_all([original, different, ScanToolRun(scan_run_id=full.id, tool='bandit', status='completed')]); db.flush()
        state = rescan_verification_state(db, original)
        assert state['state'] == 'candidate_evidence_ambiguous' and not state['can_verify']
