"""Count human-verified fixes whose supporting scan still exists."""

from models import Finding, FindingStatusLog, ScanRun
from dast.dast_config import matches_current_dast_target
from scanning.severity_evidence import scanner_evidence_state
from services.finding_verification import (
    _dast_location_evidence, _same_dast_auth_context, compatible_dast_verification,
    rescan_verification_state, same_code_finding, csp_locations, recorded_csp_review,
)


def confirmed_fix_findings(session, project, finding_summary_groups, *, scope=None, source_run_id=None, verified_dast_runs=None):
    query = (session.query(Finding).join(ScanRun)
             .filter(ScanRun.project_id == project.id,
                     ScanRun.repository_generation == project.repository_generation,
                     ScanRun.status.in_(["completed", "partial", "stopped"]), Finding.status == "fixed"))
    if scope in {"code", "dast"}:
        query = query.filter(ScanRun.scan_scope == scope)
    if source_run_id is not None:
        query = query.filter(ScanRun.id == source_run_id)
    fixed = query.order_by(ScanRun.created_at.desc(), Finding.id.desc()).all()
    if not fixed:
        return []

    runs = (session.query(ScanRun)
            .filter(ScanRun.project_id == project.id,
                    ScanRun.repository_generation == project.repository_generation,
                    ScanRun.status.in_(["completed", "partial", "stopped"]))
            .all())
    relevant_runs = [run for run in runs if
                     (run.scan_scope == "code" and run.scan_mode in {"full", "changed"}) or
                     (run.scan_scope == "dast" and matches_current_dast_target(run, project.dast_target_url))]
    relevant_ids = {run.id for run in relevant_runs}
    candidates = []
    for finding in fixed:
        if finding.scan_run_id not in relevant_ids:
            continue
        log = (session.query(FindingStatusLog)
               .filter_by(finding_id=finding.id, new_status="fixed", old_status="pending_verification")
               .order_by(FindingStatusLog.changed_at.desc(), FindingStatusLog.id.desc()).first())
        if not log or not log.verification_run_id:
            continue
        check = rescan_verification_state(session, finding, candidate_run_id=log.verification_run_id)
        if not check["can_verify"] or check["run"].id not in relevant_ids:
            continue
        candidates.append((finding, check["run"]))

    code_findings = {}
    sast_locations = {}
    for finding, _ in candidates:
        if finding.scan_run.scan_scope != 'code' or finding.tool not in {'bandit', 'semgrep'}:
            continue
        key = (finding.scan_run_id, finding.tool, finding.fingerprint)
        if key not in sast_locations:
            sast_locations[key] = {
                (item.file_path, item.line_number) for item in finding.scan_run.findings
                if item.tool == finding.tool and item.fingerprint == finding.fingerprint
                and scanner_evidence_state(item).get('severity_consistent')
            }
    ambiguous_sast_keys = {(tool, fingerprint) for (_, tool, fingerprint), locations in sast_locations.items()
                           if len(locations) > 1}
    osv_groups = []
    dast_fixed = []
    for finding, verification_run in candidates:
        reappeared = False
        for run in relevant_runs:
            if (run.scan_scope != finding.scan_run.scan_scope or not run.created_at or
                    not verification_run.created_at
                    or (run.created_at, run.id) <= (verification_run.created_at, verification_run.id)):
                continue
            if run.scan_scope == "dast" and not _same_dast_auth_context(verification_run, run):
                continue
            for later in run.findings:
                if not scanner_evidence_state(later).get("severity_consistent"):
                    continue
                if run.scan_scope == "code":
                    same = same_code_finding(finding, later)
                else:
                    same = len(finding_summary_groups([finding, later])) == 1
                if same:
                    reappeared = True
                    break
            if reappeared:
                break
        if reappeared:
            continue
        if finding.scan_run.scan_scope == "code":
            if finding.tool == 'osv-scanner':
                group = next((items for items in osv_groups
                              if all(same_code_finding(finding, item) for item in items)), None)
                if group is None:
                    osv_groups.append([finding])
                else:
                    group.append(finding)
            else:
                key = (finding.tool, finding.fingerprint)
                if key in ambiguous_sast_keys:
                    key += (finding.file_path, finding.line_number)
                code_findings.setdefault(key, finding)
        else:
            dast_fixed.append(finding)
            if verified_dast_runs is not None:
                verified_dast_runs[finding] = verification_run

    return (list(code_findings.values()) + [group[0] for group in osv_groups]
            + [group[0] for group in finding_summary_groups(dast_fixed) if group])


def covered_dast_fix_groups(groups, verified_dast_runs):
    """Project an Owner-verified status only over occurrences covered by its rescan."""
    covered = {}
    if not verified_dast_runs:
        return covered
    reviewed = {fixed: csp_locations(fixed) for fixed, run in verified_dast_runs.items()
                if str(fixed.rule_id) == "10038" and recorded_csp_review(fixed, run)}
    for group in groups:
        candidates = [item for item in group if item in verified_dast_runs]
        matched = {}
        for item in group:
            for fixed in candidates:
                verification_run = verified_dast_runs[fixed]
                if (item.scan_run.created_at and item.scan_run.created_at < verification_run.created_at
                        and compatible_dast_verification(item, verification_run)
                        and (bool(reviewed.get(fixed) and item.fingerprint == fixed.fingerprint
                                  and (locations := csp_locations(item)) and locations <= reviewed[fixed])
                             or _dast_location_evidence(item, verification_run))):
                    matched[item.id] = fixed
                    break
        if len(matched) == len({item.id for item in group}):
            covered.update(matched)
    return covered


def confirmed_fix_counts(session, project, finding_summary_groups):
    findings = confirmed_fix_findings(session, project, finding_summary_groups)
    return sum(finding.scan_run.scan_scope == 'code' for finding in findings), len(findings)
