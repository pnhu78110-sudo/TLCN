"""Conservative project-scoped policy for data sent to external AI."""

import hashlib
import json
import os
import re
import unicodedata
from contextlib import contextmanager
from contextvars import ContextVar

POLICY_VERSION = 1
MODES = {'minimal', 'detailed', 'off'}
_approved_digest = ContextVar('approved_ai_prompt_digest', default=None)


def project_policy(project):
    mode = getattr(project, 'ai_share_mode', None) or 'minimal'
    if mode not in MODES:
        mode = 'off'
    return {'mode': mode, 'revision': int(getattr(project, 'ai_policy_revision', None) or 1),
            'version': POLICY_VERSION, 'generation': int(getattr(project, 'repository_generation', None) or 1)}


def _digest(value):
    return hashlib.sha256(value.encode('utf-8')).hexdigest()


def preview_run_context(session, project, runs):
    from dast.dast_auth_context import latest_dast_context_runs
    from services.finding_summary import _finding_summary_groups, _is_empty_stopped_result
    from services.fixed_statistics import confirmed_fix_findings

    current = latest_dast_context_runs(runs, project.dast_target_url, _is_empty_stopped_result)
    full = [run for run in runs if run.scan_scope == "code" and run.scan_mode == "full"
            and not _is_empty_stopped_result(run)]
    if full:
        current.append(max(full, key=lambda run: (run.created_at, run.id)))
    verified = {}
    fixed = confirmed_fix_findings(session, project, _finding_summary_groups, verified_dast_runs=verified)
    return {run.id for run in current}, {item.id for item in [*fixed, *verified]}


def _preview_facts(finding, context=None):
    from sqlalchemy.orm import object_session
    from models import Finding, ScanRun
    from services.finding_verification import rescan_verification_state

    if not isinstance(finding, Finding) or not finding.scan_run:
        return []
    session = object_session(finding)
    run = finding.scan_run
    if not session or not run.project or not finding.id:
        return []
    single = context is None
    if single:
        runs = session.query(ScanRun).filter_by(
            project_id=run.project_id, repository_generation=run.project.repository_generation
        ).filter(ScanRun.status.in_(("completed", "partial", "stopped"))).all()
        context = preview_run_context(session, run.project, runs)
    current, verified = context
    scope = "Nguồn hiện tại" if run.id in current else "Lịch sử"
    profile = {"active": "Active", "baseline": "Baseline"}.get(run.scan_profile, "DAST") if run.scan_scope == "dast" else "Code Scan"
    from core.task_lifetime import STATUS_LABELS
    facts = [f"{scope} · {profile} · lượt #{run.display_number}", STATUS_LABELS.get(run.status, "Chưa xác định")]
    if finding.id in verified:
        facts.append("Đã xác minh khắc phục bằng lượt quét phù hợp và xác nhận của người có quyền")
    elif single:
        check = rescan_verification_state(session, finding)
        review = {"still_present": "Ghi nhận lại", "no_compatible_rescan": "Chưa kiểm thử lại bằng lượt tương thích",
                  "not_observed": "Chưa thấy lại, chờ người có quyền xác minh",
                  "csp_configuration_review": "Chờ Owner kiểm tra cấu hình CSP, chưa đối chiếu đủ từng vị trí",
                  "route_evidence_unavailable": "Chưa đủ bằng chứng kiểm thử lại vị trí và quy tắc"}
        facts.append(review.get(check["state"], "Chưa đủ bằng chứng kiểm thử lại"))
        facts.append("Chưa xác minh khắc phục")
    else:
        facts.append("Chưa xác minh khắc phục")
    return facts


def finding_snapshot_hash(finding):
    fields = ('id', 'scan_run_id', 'tool', 'severity', 'rule_id', 'title', 'status',
              'file_path', 'line_number', 'code_snippet', 'raw_output', 'fingerprint')
    snapshot = {field: getattr(finding, field, None) for field in fields}
    run = getattr(finding, 'scan_run', None)
    snapshot['review'] = _preview_facts(finding)
    snapshot['run'] = {field: getattr(run, field, None) for field in
                       ('project_id', 'repository_generation', 'scan_scope', 'scan_mode', 'dast_target_snapshot', 'status', 'scan_profile')}
    if getattr(run, 'scan_profile', None) == 'active':
        snapshot['active'] = _digest(getattr(run, 'dast_discovery_json', None) or '')
    return _digest(json.dumps(snapshot, sort_keys=True, ensure_ascii=False, default=str))


def minimal_question(question):
    """Represent a question only with fixed, non-project-specific terms."""
    normalized = unicodedata.normalize('NFKD', str(question or '').lower())
    normalized = ''.join(char for char in normalized if not unicodedata.combining(char))
    topics = (
        (r'\bsql\b|sql.?injection', 'SQL Injection'),
        (r'\bxss\b|cross.?site scripting', 'XSS'),
        (r'\bcsrf\b', 'CSRF'),
        (r'\bssrf\b', 'SSRF'),
        (r'\b(sast|sca|dast)\b', 'kết quả quét bảo mật'),
        (r'\bthu vien\b|\bdependency\b|\bpackage\b', 'thư viện phụ thuộc'),
    )
    topic = next((label for pattern, label in topics if re.search(pattern, normalized)), 'cảnh báo bảo mật')
    if re.search(r'\b(khac phuc|sua|fix|remediation)\b', normalized):
        return f'Đề xuất hướng khắc phục {topic} và cách kiểm tra lại.'
    if re.search(r'\b(anh huong|tac dong|impact)\b', normalized):
        return f'Giải thích tác động có thể có của {topic}.'
    return f'Giải thích {topic} và đề xuất cách kiểm tra, khắc phục.'


@contextmanager
def approved_provider_prompt(prompt):
    token = _approved_digest.set(_digest(prompt))
    try:
        yield
    finally:
        _approved_digest.reset(token)


def provider_prompt_is_approved(prompt):
    return _approved_digest.get() == _digest(prompt)


def minimal_finding_evidence(finding, *, context=None):
    tool = str(getattr(finding, 'tool', '') or '').lower()
    severity = str(getattr(finding, 'severity', '') or '').lower()
    if tool not in {'bandit', 'semgrep', 'osv-scanner', 'zap'}:
        raise ValueError('Công cụ không thuộc danh sách được phép gửi.')
    if severity not in {'critical', 'high', 'medium', 'low', 'informational', 'unknown'}:
        raise ValueError('Mức độ không hợp lệ.')
    parts = [f'Công cụ: {tool}', f'Mức độ: {severity}']
    parts.extend(_preview_facts(finding, context))
    status = getattr(getattr(finding, 'scan_run', None), 'status', None)
    if status in {'partial', 'stopped'}:
        parts.append('Kết quả một phần, không đủ căn cứ xác minh đã sửa')
    if tool == "zap" and getattr(getattr(finding, "scan_run", None), "scan_profile", None) == "active":
        from dast.dast_auth_context import _snapshot
        from dast.saved_evidence_view import active_assessment
        run = finding.scan_run
        label = active_assessment(run, _snapshot(run.dast_discovery_json))["label"]
        if label:
            parts.append("Bước Active · " + label)
    rule = str(getattr(finding, 'rule_id', '') or '')
    safe_rules = {
        'bandit': r'B\d{3}', 'zap': r'\d{3,8}(?:-\d{1,4})?',
        'osv-scanner': r'(?:CVE-\d{4}-\d{4,}|PYSEC-\d{4}-\d+|GHSA-[23456789cfghjmpqrvwx]{4}(?:-[23456789cfghjmpqrvwx]{4}){2})',
    }
    if tool in safe_rules and re.fullmatch(safe_rules[tool], rule, re.I):
        parts.append(f'Rule/advisory: {rule}')
    raw = str(getattr(finding, 'raw_output', '') or '')
    try:
        data = json.loads(raw)
    except (ValueError, TypeError):
        data = {}
    if tool == 'semgrep' and isinstance(data, dict):
        metadata = data.get('extra', {}).get('metadata', {}) if isinstance(data.get('extra'), dict) else {}
        cwe = metadata.get('cwe', []) if isinstance(metadata, dict) else []
        for value in cwe if isinstance(cwe, list) else [cwe]:
            match = re.match(r'(?i)^CWE-([0-9]{1,7})(?:\b|$)', str(value))
            if match:
                parts.append('CWE-' + match.group(1))
                break
    if tool == 'osv-scanner' and isinstance(data, dict):
        package = data.get('package')
        if isinstance(package, dict):
            name, version = package.get('name'), package.get('version')
            allowed_packages = {item.strip().lower() for item in
                                os.environ.get('SENTRIAI_AI_PUBLIC_PACKAGES', '').split(',') if item.strip()}
            if (isinstance(name, str) and re.fullmatch(r'[A-Za-z0-9][A-Za-z0-9_.-]{0,79}', name)
                    and name.lower() in allowed_packages
                    and not re.search(r'(?i)(?:secret|token|password|canary)', name)):
                parts.append('Gói: ' + name)
                if isinstance(version, str) and re.fullmatch(r'[0-9][A-Za-z0-9.+_-]{0,40}', version):
                    parts.append('Phiên bản: ' + version)
    return {'version': 'evidence-minimal-v1', 'sources': [
        {'id': 'E1', 'label': 'Thông tin scanner được phép chia sẻ', 'content': '; '.join(parts)}]}


def filter_detailed_text(value, *, mask_literals=True):
    """Remove common identifying and credential-bearing data before preview."""
    from services.ai_service import redact_sensitive_text
    value = str(value or '')
    value = re.sub(r'''(?is)((?:password|passwd|secret|token|api[_-]?key)[\w.-]*["']?\s*[:=]\s*)(["']{1,3}).*?\2''', r'\1[REDACTED]', value)
    value = redact_sensitive_text(value, max_length=None)
    value = re.sub(r'(?i)\b(?:https?|ftp|postgres(?:ql)?|mysql)://[^\s<>"\']+', '[URL_REMOVED]', value)
    value = re.sub(r'(?i)\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\.[A-Z]{2,}\b', '[EMAIL_REMOVED]', value)
    value = re.sub(r'(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])', '[IP_REMOVED]', value)
    value = re.sub(r'(?i)(?:[A-Z]:\\|/)(?:[\w.~-]+[\\/]){1,}[\w.~-]*', '[PATH_REMOVED]', value)
    value = re.sub(r'(?i)\b(?:j?session(?:id|_id)?|phpsessid|sid|csrf(?:token)?|api[_-]?key)\s*[:=]\s*[^\s,;&]+', '[REDACTED]', value)
    value = re.sub(r'(?i)(?:[?;&](?:[\w.-]+)=)[^\s&#;]*', '[QUERY_REMOVED]', value)
    value = re.sub(r'(?<![\w])/(?:[A-Za-z0-9_.~-]+/)+[A-Za-z0-9_.~-]*', '[PATH_REMOVED]', value)
    value = re.sub(r'(?i)\b(?:sentriai[_-]?)?canary[\w.-]*\b', '[REDACTED]', value)
    # Quoted values may be credentials even when their variable name is unknown.
    if mask_literals:
        value = re.sub(r'''(?s)("""|\'\'\'|"|\')(?:(?:\\.)|(?!\1).)*?\1''',
                       lambda match: match.group(1) + '[REDACTED]' + match.group(1), value)
    return value[:12000]


def safe_deletion(original, edited):
    """Permit deleting source text and using a fixed redaction marker."""
    edited = edited.replace('[REDACTED]', '')
    iterator = iter(original)
    return all(any(char == candidate for candidate in iterator) for char in edited)
