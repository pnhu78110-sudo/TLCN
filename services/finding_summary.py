"""Group saved evidence-backed findings for dashboard, reports and AI context."""

import hashlib
import json
from urllib.parse import urlparse

from core.request_memo import request_memo
from dast.dast_auth_context import saved_auth_identity, saved_auth_kind
from models import Finding, ScanRun
from scanning.pipeline import zap_semantic_alert_key
from scanning.severity_evidence import is_scanner_diagnostic, scanner_evidence_state


def evidence_backed_findings(findings):
    """Return only findings whose saved severity recomputes from scanner JSON.

    Historic/sample records without raw scanner output remain inspectable by a
    direct link, but never contribute to dashboard, report, export or AI
    summary numbers. This prevents a template from presenting a hand-written
    row as if a scanner had returned it.
    """
    return [finding for finding in findings
            if not is_scanner_diagnostic(finding) and scanner_evidence_state(finding)["severity_consistent"]]


@request_memo(16000)
def _finding_summary_key(finding: Finding) -> tuple:
    """Identity for aggregate findings, with separate authorization-sensitive scopes."""
    run = getattr(finding, "scan_run", None)
    if getattr(run, "scan_scope", None) != "dast" or not finding.fingerprint:
        return ("row", finding.id)

    scope = (run.project_id, run.repository_generation, run.dast_target_snapshot)
    try:
        raw = json.loads(finding.raw_output or "{}")
    except (TypeError, ValueError):
        raw = {}
    instance = raw.get("instance") if isinstance(raw, dict) else None
    instance = instance if isinstance(instance, dict) else {}
    semantic = (zap_semantic_alert_key(finding.title, finding.file_path, finding.rule_id, instance)
                if finding.tool == "zap" else None)
    if semantic and semantic[0] in {"origin_configuration", "modern_web"}:
        return ("dast-semantic", *scope, *semantic)
    if finding.tool == "zap" and finding.rule_id == "10027":
        evidence = instance.get("evidence")
        if isinstance(evidence, str) and evidence:
            digest = hashlib.sha256(evidence.encode("utf-8", "replace")).hexdigest()
            return ("dast-response-comment", *scope, finding.fingerprint, digest)

    kind = saved_auth_kind(run)
    account_scope = None
    if kind == "authenticated":
        account_scope = saved_auth_identity(run)
        if not isinstance(account_scope, str) or not account_scope:
            account_scope = run.id
    identity = semantic or (finding.tool, finding.fingerprint)
    if semantic and semantic[0] in {"external_script", "error_signature"}:
        try:
            location = urlparse(finding.file_path or "")._replace(query="", fragment="").geturl()
        except ValueError:
            location = finding.file_path
        identity += (location, str(instance.get("method") or ""), str(instance.get("param") or ""))
    return ("dast", *scope, kind, account_scope, *identity)


def _finding_summary_groups(findings) -> list[list[Finding]]:
    """Group cross-profile DAST duplicates without mutating their evidence."""
    groups = {}
    for finding in findings:
        groups.setdefault(_finding_summary_key(finding), []).append(finding)
    return list(groups.values())


def _summary_representatives(findings) -> list[Finding]:
    """Pick the highest evidenced severity for each DAST risk group.

    This is for aggregate counters and exports only. Individual Baseline and
    Active records remain available in scan history and the findings view.
    """
    rank = {"critical": 0, "high": 1, "medium": 2, "low": 3, "informational": 4, "unknown": 5}
    return [min(group, key=lambda finding: (rank.get(finding.severity, 6), -(finding.id or 0)))
            for group in _finding_summary_groups(findings)]


def _is_empty_stopped_result(run: ScanRun) -> bool:
    """A stopped scan with no verified output cannot replace a usable result."""
    return run.status == "stopped" and not evidence_backed_findings(run.findings)
